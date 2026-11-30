//! #445 `cargo xtask package <app> [--out <path>]`: builds a native app's ELF the way the
//! embedded rows are built (`build_native_userspace_bin`), turns it into the image the kernel
//! loads (the steps of `kernel/build.rs` `materialize_elf_image`: file-backed `PT_LOAD` bytes
//! from the image base, `R_X86_64_RELATIVE` fixups applied for the load base), writes a
//! `clean-slate-package` file, then reads that file back through `Package::parse`.
//!
//! An app that can be packaged is a row of [`APPS`]: which crate and binary, its load base and
//! its manifest. The default output is `target/packages/<app>.csapp`.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use clean_slate_elf::{parse_load_plan, LoadPlan, LoadPlanPolicy, PF_R, PF_W, PF_X};
use clean_slate_package::{encode, GrantId, LoadSpec, ManifestSpec, Package, Segment, Version};
use clean_slate_service_fixtures::native_programs::HELLO_PROGRAM;

use crate::{build_native_userspace_bin, cargo_target_dir, XtaskError};

/// Where a bootstrap-page image is linked and mapped (`programs/userspace.ld`,
/// `SERVICE_USER_CODE_ADDRESS` in `kernel/src/service/spawn.rs`).
const SERVICE_USER_CODE_ADDRESS: u64 = 0x0000_4000_0000_0000;

const SHT_RELA: u32 = 4;
const R_X86_64_RELATIVE: u32 = 8;

/// One app `cargo xtask package` can build.
struct PackagedApp {
    /// The package's name, and what the command line names.
    name: &'static str,
    cargo_package: &'static str,
    bin: &'static str,
    load_base: u64,
    has_window: bool,
    heap_pages: u32,
    stack_pages: u32,
    grants: &'static [GrantId],
}

/// `hello` (#389) takes its stack and heap from its program table row and asks only for the
/// console it writes to.
const APPS: &[PackagedApp] = &[PackagedApp {
    name: "hello",
    cargo_package: "clean-slate-programs",
    bin: "clean-slate-hello-userspace",
    load_base: SERVICE_USER_CODE_ADDRESS,
    has_window: false,
    heap_pages: HELLO_PROGRAM.memory_pages as u32,
    stack_pages: HELLO_PROGRAM.stack_pages as u32,
    grants: &[GrantId::Console],
}];

const USAGE: &str = "usage: cargo xtask package <app> [--out <path>] (apps: hello)";

pub(crate) fn run(args: &[OsString]) -> Result<(), XtaskError> {
    let (app, out) = parse_args(args)?;
    build_native_userspace_bin(app.cargo_package, app.bin)?;
    let elf_path = cargo_target_dir()
        .join("x86_64-unknown-none")
        .join("release")
        .join(app.bin);
    let elf = fs::read(&elf_path).map_err(|error| {
        XtaskError::Validation(format!("reading {}: {error}", elf_path.display()))
    })?;
    let bytes = package_elf(app, &elf).map_err(XtaskError::Validation)?;
    let out = out.unwrap_or_else(|| {
        cargo_target_dir()
            .join("packages")
            .join(format!("{}.csapp", app.name))
    });
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(XtaskError::Io)?;
    }
    fs::write(&out, &bytes).map_err(XtaskError::Io)?;

    let written = fs::read(&out).map_err(XtaskError::Io)?;
    let package = Package::parse(&written).map_err(|error| {
        XtaskError::Validation(format!("{} does not parse: {error:?}", out.display()))
    })?;
    let grants: Vec<String> = package.grants().map(|grant| format!("{grant:?}")).collect();
    let sha256: String = package
        .sha256()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!(
        "[package] {} {} bytes name={} image={} segments={} entry={:#x} base={:#x} stack={} heap={} window={} grants=[{}] sha256={sha256}",
        out.display(),
        written.len(),
        package.name(),
        package.image().len(),
        package.segment_count(),
        package.entry_offset(),
        package.load_base(),
        package.stack_pages(),
        package.heap_pages(),
        package.has_window(),
        grants.join(","),
    );
    Ok(())
}

fn parse_args(args: &[OsString]) -> Result<(&'static PackagedApp, Option<PathBuf>), XtaskError> {
    let usage = || XtaskError::InvalidCommand(USAGE.to_owned());
    let (name, out) = match args {
        [name] => (name, None),
        [name, flag, path] if flag == "--out" => (name, Some(PathBuf::from(path))),
        _ => return Err(usage()),
    };
    let app = APPS
        .iter()
        .find(|app| name.to_str() == Some(app.name))
        .ok_or_else(usage)?;
    Ok((app, out))
}

/// The package of `app` from its linked ELF.
fn package_elf(app: &PackagedApp, elf: &[u8]) -> Result<Vec<u8>, String> {
    let (image, plan, image_base) = materialize_elf_image(elf, app.load_base, app.name)?;
    let mut segments = Vec::with_capacity(plan.segment_count);
    for segment in plan.iter_segments() {
        let offset_from_base = segment
            .vaddr
            .checked_sub(image_base)
            .ok_or("segment below the image base")?;
        segments.push(Segment {
            offset_from_base,
            // The image is the sparse file-backed blob: a segment's bytes sit at its offset.
            file_offset: offset_from_base,
            filesz: u32::try_from(segment.filesz).map_err(|_| "segment filesz over 4 GiB")?,
            memsz: u32::try_from(segment.memsz).map_err(|_| "segment memsz over 4 GiB")?,
            flags: perm_bits(segment.perms),
        });
    }
    let entry_offset = plan
        .entry
        .checked_sub(image_base)
        .ok_or("ELF entry point below the image base")?;
    let version = workspace_version()?;
    encode(
        &ManifestSpec {
            name: app.name,
            version,
            has_window: app.has_window,
            heap_pages: app.heap_pages,
            grants: app.grants,
        },
        &LoadSpec {
            load_base: app.load_base,
            entry_offset,
            stack_pages: app.stack_pages,
            segments: &segments,
        },
        &image,
    )
    .map_err(|error| format!("{}: package refused: {error:?}", app.name))
}

/// Every workspace crate takes the workspace version, so xtask's is the app's.
fn workspace_version() -> Result<Version, String> {
    let text = env!("CARGO_PKG_VERSION");
    let mut parts = text.split('.').map(str::parse::<u16>);
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) => Ok(Version {
            major,
            minor,
            patch,
        }),
        _ => Err(format!("workspace version {text} is not major.minor.patch")),
    }
}

fn perm_bits(perms: clean_slate_elf::SegmentPermissions) -> u8 {
    let mut flags = 0u8;
    if perms.read {
        flags |= PF_R as u8;
    }
    if perms.write {
        flags |= PF_W as u8;
    }
    if perms.execute {
        flags |= PF_X as u8;
    }
    flags
}

/// `kernel/build.rs` `materialize_elf_image`: only file-backed `PT_LOAD` bytes (never the
/// `p_memsz` zero fill), relocated for `load_base`, plus the validated plan and image base.
fn materialize_elf_image(
    elf: &[u8],
    load_base: u64,
    name: &str,
) -> Result<(Vec<u8>, LoadPlan, u64), String> {
    let plan = parse_load_plan(elf, &LoadPlanPolicy::native_x86_64())
        .map_err(|error| format!("{name}: load-plan validation: {error:?}"))?;
    let image_base = plan
        .image_base()
        .ok_or_else(|| format!("{name}: ELF had no PT_LOAD segments"))?;
    if image_base != load_base {
        return Err(format!(
            "{name}: link base {image_base:#x} is not the load base {load_base:#x}"
        ));
    }
    let mut image_end = image_base;
    let mut virtual_end = image_base;
    for segment in plan.iter_segments() {
        let file_end = segment
            .vaddr
            .checked_add(segment.filesz)
            .ok_or("segment file-backed end overflow")?;
        let memory_end = segment
            .vaddr
            .checked_add(segment.memsz)
            .ok_or("segment memory end overflow")?;
        if segment.filesz != 0 {
            image_end = image_end.max(file_end);
        }
        virtual_end = virtual_end.max(memory_end);
    }
    let image_len = usize::try_from(image_end - image_base).map_err(|_| "image too large")?;
    let mut image = vec![0u8; image_len];
    for segment in plan.iter_segments() {
        if segment.filesz == 0 {
            continue;
        }
        let dest = usize::try_from(segment.vaddr - image_base).map_err(|_| "segment offset")?;
        let len = usize::try_from(segment.filesz).map_err(|_| "segment filesz")?;
        let src = usize::try_from(segment.file_offset).map_err(|_| "segment file offset")?;
        let from = src
            .checked_add(len)
            .and_then(|end| elf.get(src..end))
            .ok_or("segment file range exceeded the ELF file")?;
        dest.checked_add(len)
            .and_then(|end| image.get_mut(dest..end))
            .ok_or("segment file range exceeded the image")?
            .copy_from_slice(from);
    }
    apply_rela_dyn(
        elf,
        &mut image,
        image_base,
        load_base,
        virtual_end - image_base,
        name,
    )?;
    Ok((image, plan, image_base))
}

/// `kernel/build.rs` `apply_rela_dyn`: rewrites each `R_X86_64_RELATIVE` addend from the link
/// base to `load_base`; any other relocation type is refused.
fn apply_rela_dyn(
    elf: &[u8],
    image: &mut [u8],
    link_base: u64,
    load_base: u64,
    image_span: u64,
    name: &str,
) -> Result<(), String> {
    let shoff = read_u64(elf, 0x28)?;
    let shentsize = u64::from(read_u16(elf, 0x3a)?);
    let shnum = u64::from(read_u16(elf, 0x3c)?);
    let shstrndx = u64::from(read_u16(elf, 0x3e)?);
    let shstrtab = section_data(elf, section_header(elf, shoff, shentsize, shstrndx)?)?;
    let window_end = load_base
        .checked_add(image_span)
        .ok_or_else(|| format!("{name}: relocated image span overflowed"))?;
    for index in 0..shnum {
        let header = section_header(elf, shoff, shentsize, index)?;
        let name_offset = usize::try_from(read_u32(header, 0)?).map_err(|_| "sh_name")?;
        if read_cstr(shstrtab, name_offset)? != b".rela.dyn" {
            continue;
        }
        if read_u32(header, 4)? != SHT_RELA {
            return Err(format!("{name}: .rela.dyn had an unexpected type"));
        }
        if read_u64(header, 0x38)? != 24 {
            return Err(format!("{name}: .rela.dyn entry size was not 24 bytes"));
        }
        for entry in section_data(elf, header)?.chunks(24) {
            let r_offset = read_u64(entry, 0)?;
            let r_type = read_u64(entry, 8)? as u32;
            let r_addend = read_u64(entry, 16)?;
            if r_type != R_X86_64_RELATIVE {
                return Err(format!(
                    "{name}: relocation type {r_type} in .rela.dyn (only R_X86_64_RELATIVE is supported)"
                ));
            }
            let value = r_addend.wrapping_sub(link_base).wrapping_add(load_base);
            if value < load_base || value >= window_end {
                return Err(format!(
                    "{name}: relocated value {value:#x} at {r_offset:#x} is outside [{load_base:#x}, {window_end:#x})"
                ));
            }
            let at = r_offset
                .checked_sub(link_base)
                .and_then(|offset| usize::try_from(offset).ok())
                .ok_or("relocation below the image base")?;
            image
                .get_mut(at..at.checked_add(8).ok_or("relocation overflow")?)
                .ok_or("relocation outside the file-backed image (BSS targets are unsupported)")?
                .copy_from_slice(&value.to_le_bytes());
        }
        return Ok(());
    }
    Ok(())
}

fn section_header(elf: &[u8], shoff: u64, shentsize: u64, index: u64) -> Result<&[u8], String> {
    let start = index
        .checked_mul(shentsize)
        .and_then(|offset| offset.checked_add(shoff))
        .ok_or("section header offset overflow")?;
    let end = start
        .checked_add(shentsize)
        .ok_or("section header overflow")?;
    elf.get(
        usize::try_from(start).map_err(|_| "section header")?
            ..usize::try_from(end).map_err(|_| "section header")?,
    )
    .filter(|header| header.len() >= 0x40)
    .ok_or_else(|| "section header exceeded ELF bounds".to_owned())
}

fn section_data<'a>(elf: &'a [u8], header: &[u8]) -> Result<&'a [u8], String> {
    let start = usize::try_from(read_u64(header, 0x18)?).map_err(|_| "sh_offset")?;
    let len = usize::try_from(read_u64(header, 0x20)?).map_err(|_| "sh_size")?;
    start
        .checked_add(len)
        .and_then(|end| elf.get(start..end))
        .ok_or_else(|| "section data exceeded ELF bounds".to_owned())
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&[u8], String> {
    let tail = table
        .get(offset..)
        .ok_or("section name offset exceeded the string table")?;
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("section name was not NUL-terminated")?;
    Ok(&tail[..end])
}

fn read_u16(bytes: &[u8], at: usize) -> Result<u16, String> {
    bytes
        .get(at..at + 2)
        .map(|field| u16::from_le_bytes([field[0], field[1]]))
        .ok_or_else(|| format!("ELF field at {at:#x} out of bounds"))
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, String> {
    bytes
        .get(at..at + 4)
        .and_then(|field| field.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| format!("ELF field at {at:#x} out of bounds"))
}

fn read_u64(bytes: &[u8], at: usize) -> Result<u64, String> {
    bytes
        .get(at..at + 8)
        .and_then(|field| field.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| format!("ELF field at {at:#x} out of bounds"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_app_and_out() {
        let (app, out) = parse_args(&args(&["hello"])).unwrap();
        assert_eq!(app.name, "hello");
        assert_eq!(out, None);
        let (_, out) = parse_args(&args(&["hello", "--out", "x.csapp"])).unwrap();
        assert_eq!(out, Some(PathBuf::from("x.csapp")));
    }

    #[test]
    fn refuses_unknown_app_and_bad_args() {
        for list in [
            &[][..],
            &["nope"][..],
            &["hello", "--out"][..],
            &["hello", "--bad", "x"][..],
        ] {
            assert!(parse_args(&args(list)).is_err(), "{list:?}");
        }
    }

    #[test]
    fn workspace_version_parses() {
        assert!(workspace_version().is_ok());
    }

    #[test]
    fn not_an_elf_is_refused() {
        assert!(package_elf(&APPS[0], b"not an elf").is_err());
        assert!(package_elf(&APPS[0], &[]).is_err());
    }
}
