//! The ELF-to-image step: the bytes the kernel copies to an image's load address.
//!
//! Moved unchanged from `kernel/build.rs` (#451), which calls it for every image it embeds.

use clean_slate_elf::{parse_load_plan, LoadPlan, LoadPlanPolicy};

const SHT_RELA: u32 = 4;
const R_X86_64_RELATIVE: u32 = 8;

/// Emit only file-backed PT_LOAD bytes (never `p_memsz` zero-fill) plus a validated plan.
///
/// `load_base` is the address the kernel maps the image at. `R_X86_64_RELATIVE` addends are
/// rewritten from the ELF link base to that address. Returns the image, the plan and the link
/// base (the lowest `PT_LOAD` address).
pub fn materialize_elf_image(
    elf: &[u8],
    load_base: u64,
    image_name: &str,
) -> Result<(Vec<u8>, LoadPlan, u64), String> {
    let policy = LoadPlanPolicy::native_x86_64();
    let plan =
        parse_load_plan(elf, &policy).map_err(|err| format!("load-plan validation: {err:?}"))?;
    let image_base = plan
        .image_base()
        .ok_or_else(|| "ELF had no PT_LOAD segments".to_string())?;
    // The kernel maps a desktop image at its link address and requires that address to be
    // `DESKTOP_IMAGE_BASE`. Relocating to the constant while the ELF is linked elsewhere would
    // aim every pointer at the wrong pages.
    if load_base == clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE && image_base != load_base {
        return Err(format!(
            "{image_name}: link base {image_base:#x} does not match DESKTOP_IMAGE_BASE {load_base:#x}"
        ));
    }
    let image_span = image_virtual_span(&plan, image_base)?;

    let mut image_end = image_base;
    for segment in plan.iter_segments() {
        if segment.filesz == 0 {
            continue;
        }
        let end = segment
            .vaddr
            .checked_add(segment.filesz)
            .ok_or("segment file-backed end overflow")?;
        image_end = image_end.max(end);
    }
    let image_size = usize::try_from(
        image_end
            .checked_sub(image_base)
            .ok_or("image span underflow")?,
    )
    .map_err(|_| "userspace image span exceeded addressable size")?;
    let mut image = vec![0u8; image_size];

    for segment in plan.iter_segments() {
        if segment.filesz == 0 {
            continue;
        }
        let dest_start = usize::try_from(
            segment
                .vaddr
                .checked_sub(image_base)
                .ok_or("segment virtual address underflow")?,
        )
        .map_err(|_| "segment virtual address underflow")?;
        let dest_end = dest_start
            .checked_add(usize::try_from(segment.filesz).map_err(|_| "filesz too large")?)
            .ok_or("segment file copy overflow")?;
        if dest_end > image.len() {
            return Err("segment file range exceeded materialized image".into());
        }
        let src_start =
            usize::try_from(segment.file_offset).map_err(|_| "file offset too large")?;
        let src_end = src_start
            .checked_add(usize::try_from(segment.filesz).map_err(|_| "filesz too large")?)
            .ok_or("segment file read overflow")?;
        if src_end > elf.len() {
            return Err("segment file range exceeded ELF file".into());
        }
        image[dest_start..dest_end].copy_from_slice(&elf[src_start..src_end]);
    }

    apply_rela_dyn(
        elf, &mut image, image_base, load_base, image_span, image_name,
    )?;
    Ok((image, plan, image_base))
}

/// Bytes from the link base through the last PT_LOAD byte, including BSS (`p_memsz`).
fn image_virtual_span(plan: &LoadPlan, image_base: u64) -> Result<u64, String> {
    let mut virtual_end = image_base;
    for segment in plan.iter_segments() {
        if segment.memsz == 0 {
            continue;
        }
        let end = segment
            .vaddr
            .checked_add(segment.memsz)
            .ok_or("segment memory end overflow")?;
        virtual_end = virtual_end.max(end);
    }
    virtual_end
        .checked_sub(image_base)
        .ok_or_else(|| "image span underflow".to_string())
}

fn apply_rela_dyn(
    elf: &[u8],
    image: &mut [u8],
    link_base: u64,
    load_base: u64,
    image_span: u64,
    image_name: &str,
) -> Result<(), String> {
    let e_shoff = u64::from_le_bytes(elf[0x28..0x30].try_into().map_err(|_| "e_shoff")?);
    let e_shentsize =
        u16::from_le_bytes(elf[0x3a..0x3c].try_into().map_err(|_| "e_shentsize")?) as u64;
    let e_shnum = u16::from_le_bytes(elf[0x3c..0x3e].try_into().map_err(|_| "e_shnum")?) as u64;
    let e_shstrndx =
        u16::from_le_bytes(elf[0x3e..0x40].try_into().map_err(|_| "e_shstrndx")?) as u64;

    let shstrtab = section_data(elf, e_shoff, e_shentsize, e_shnum, e_shstrndx)?;

    for index in 0..e_shnum {
        let header = section_header(elf, e_shoff, e_shentsize, index)?;
        let name_offset =
            u32::from_le_bytes(header[0..4].try_into().map_err(|_| "sh_name")?) as usize;
        let name = read_cstr(shstrtab, name_offset)?;
        if name != ".rela.dyn" {
            continue;
        }
        let sh_type = u32::from_le_bytes(header[4..8].try_into().map_err(|_| "sh_type")?);
        if sh_type != SHT_RELA {
            return Err(".rela.dyn section had an unexpected type".into());
        }
        let sh_offset = u64::from_le_bytes(header[0x18..0x20].try_into().map_err(|_| "sh_offset")?);
        let sh_size = u64::from_le_bytes(header[0x20..0x28].try_into().map_err(|_| "sh_size")?);
        let sh_entsize =
            u64::from_le_bytes(header[0x38..0x40].try_into().map_err(|_| "sh_entsize")?);
        if sh_entsize != 24 {
            return Err(".rela.dyn entry size was not 24 bytes".into());
        }
        // An addend that does not point inside the image lands outside this window after the
        // rebase. `load_base` is whatever the caller passed; the kernel assert on
        // `{prefix}_RELOCATED_BASE` is what checks that address against the map site.
        let window_end = load_base
            .checked_add(image_span)
            .ok_or_else(|| format!("{image_name}: relocated image span overflowed"))?;
        let count = sh_size / sh_entsize;
        for entry_index in 0..count {
            let entry_offset = sh_offset + entry_index * sh_entsize;
            let entry_end = entry_offset + sh_entsize;
            if entry_end > elf.len() as u64 {
                return Err("relocation entry exceeded ELF bounds".into());
            }
            let entry = &elf[entry_offset as usize..entry_end as usize];
            let r_offset = u64::from_le_bytes(entry[0..8].try_into().map_err(|_| "r_offset")?);
            let r_info = u64::from_le_bytes(entry[8..16].try_into().map_err(|_| "r_info")?);
            let r_addend = i64::from_le_bytes(entry[16..24].try_into().map_err(|_| "r_addend")?);
            let r_type = (r_info & 0xff_ff_ff_ff) as u32;
            match r_type {
                R_X86_64_RELATIVE => {
                    // lld stores absolute virtual addends for this fixed-base PIE link script.
                    let value = (r_addend as u64)
                        .wrapping_sub(link_base)
                        .wrapping_add(load_base);
                    if value < load_base || value >= window_end {
                        return Err(format!(
                            "{image_name}: relocated value {value:#x} at r_offset {r_offset:#x} is outside [{load_base:#x}, {window_end:#x})"
                        ));
                    }
                    write_u64(image, link_base, r_offset, value)?;
                }
                _ => {
                    return Err(format!(
                        "unsupported relocation type {r_type} in .rela.dyn (only R_X86_64_RELATIVE is supported)"
                    ));
                }
            }
        }
        return Ok(());
    }

    Ok(())
}

fn write_u64(image: &mut [u8], load_base: u64, vaddr: u64, value: u64) -> Result<(), String> {
    let offset = usize::try_from(
        vaddr
            .checked_sub(load_base)
            .ok_or("relocation below image base")?,
    )
    .map_err(|_| "relocation virtual address underflow")?;
    let end = offset.checked_add(8).ok_or("relocation write overflow")?;
    if end > image.len() {
        return Err("relocation write exceeded file-backed image (BSS targets are unsupported at embed time)".into());
    }
    image[offset..end].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn section_header(elf: &[u8], shoff: u64, shentsize: u64, index: u64) -> Result<&[u8], String> {
    let start = shoff + index * shentsize;
    let end = start + shentsize;
    if end > elf.len() as u64 {
        return Err("section header exceeded ELF bounds".into());
    }
    Ok(&elf[start as usize..end as usize])
}

fn section_data(
    elf: &[u8],
    shoff: u64,
    shentsize: u64,
    _shnum: u64,
    index: u64,
) -> Result<&[u8], String> {
    let header = section_header(elf, shoff, shentsize, index)?;
    let sh_offset = u64::from_le_bytes(header[0x18..0x20].try_into().map_err(|_| "sh_offset")?);
    let sh_size = u64::from_le_bytes(header[0x20..0x28].try_into().map_err(|_| "sh_size")?);
    let start = sh_offset as usize;
    let end = start
        .checked_add(sh_size as usize)
        .ok_or("section data overflow")?;
    if end > elf.len() {
        return Err("section data exceeded ELF bounds".into());
    }
    Ok(&elf[start..end])
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&str, String> {
    if offset >= table.len() {
        return Err("section name offset exceeded string table".into());
    }
    let tail = &table[offset..];
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("section name was not NUL-terminated")?;
    std::str::from_utf8(&tail[..end]).map_err(|_| "section name was not valid UTF-8".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::desktop::DESKTOP_IMAGE_BASE;

    const BASE: u64 = 0x0000_4000_0000_0000;
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;
    const TEXT: &[u8] = &[0xcc; 16];
    const SHSTRTAB: &[u8] = b"\0.shstrtab\0.rela.dyn\0";
    const SHOFF: usize = 0x3200;

    fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
        bytes[offset..offset + value.len()].copy_from_slice(value);
    }

    /// One `PT_LOAD` header at `at`: `(flags, file offset, vaddr, filesz, memsz)`.
    fn phdr(
        bytes: &mut [u8],
        at: usize,
        (flags, offset, vaddr, filesz, memsz): (u32, u64, u64, u64, u64),
    ) {
        put(bytes, at, &1u32.to_le_bytes());
        put(bytes, at + 4, &flags.to_le_bytes());
        put(bytes, at + 0x08, &offset.to_le_bytes());
        put(bytes, at + 0x10, &vaddr.to_le_bytes());
        put(bytes, at + 0x18, &vaddr.to_le_bytes());
        put(bytes, at + 0x20, &filesz.to_le_bytes());
        put(bytes, at + 0x28, &memsz.to_le_bytes());
        put(bytes, at + 0x30, &0x1000u64.to_le_bytes());
    }

    /// Section header `index`: `(name offset, type, file offset, size, entry size)`.
    fn shdr(
        bytes: &mut [u8],
        index: usize,
        (name, kind, offset, size, entsize): (u32, u32, u64, u64, u64),
    ) {
        let at = SHOFF + index * 64;
        put(bytes, at, &name.to_le_bytes());
        put(bytes, at + 4, &kind.to_le_bytes());
        put(bytes, at + 0x18, &offset.to_le_bytes());
        put(bytes, at + 0x20, &size.to_le_bytes());
        put(bytes, at + 0x38, &entsize.to_le_bytes());
    }

    /// An ELF linked at `base`: 16 bytes of text, then a page on, data whose first word points
    /// at text byte 8 (one `.rela.dyn` entry of type `rel_type`), followed by 8 bytes of BSS.
    fn elf(base: u64, rel_type: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; SHOFF + 3 * 64];
        put(&mut bytes, 0, &[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        put(&mut bytes, 0x10, &2u16.to_le_bytes()); // ET_EXEC
        put(&mut bytes, 0x12, &62u16.to_le_bytes()); // EM_X86_64
        put(&mut bytes, 0x14, &1u32.to_le_bytes());
        put(&mut bytes, 0x18, &base.to_le_bytes()); // e_entry
        put(&mut bytes, 0x20, &64u64.to_le_bytes()); // e_phoff
        put(&mut bytes, 0x28, &(SHOFF as u64).to_le_bytes());
        put(&mut bytes, 0x34, &64u16.to_le_bytes());
        put(&mut bytes, 0x36, &56u16.to_le_bytes());
        put(&mut bytes, 0x38, &2u16.to_le_bytes());
        put(&mut bytes, 0x3a, &64u16.to_le_bytes());
        put(&mut bytes, 0x3c, &3u16.to_le_bytes());
        put(&mut bytes, 0x3e, &1u16.to_le_bytes()); // e_shstrndx
        phdr(&mut bytes, 64, (PF_R | PF_X, 0x1000, base, 16, 16));
        phdr(
            &mut bytes,
            64 + 56,
            (PF_R | PF_W, 0x2000, base + 0x1000, 8, 16),
        );
        put(&mut bytes, 0x1000, TEXT);
        put(&mut bytes, 0x2000, &0xdead_beefu64.to_le_bytes());
        put(&mut bytes, 0x3000, SHSTRTAB);
        put(&mut bytes, 0x3100, &(base + 0x1000).to_le_bytes()); // r_offset
        put(&mut bytes, 0x3108, &u64::from(rel_type).to_le_bytes()); // r_info
        put(&mut bytes, 0x3110, &(base + 8).to_le_bytes()); // r_addend
        shdr(&mut bytes, 1, (1, 3, 0x3000, SHSTRTAB.len() as u64, 0));
        shdr(&mut bytes, 2, (11, SHT_RELA, 0x3100, 24, 24));
        bytes
    }

    fn word(image: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(image[offset..offset + 8].try_into().unwrap())
    }

    #[test]
    fn copies_file_bytes_and_applies_relocations_at_the_link_base() {
        let (image, plan, image_base) =
            materialize_elf_image(&elf(BASE, R_X86_64_RELATIVE), BASE, "test").unwrap();
        assert_eq!(image_base, BASE);
        assert_eq!(plan.entry, BASE);
        assert_eq!(plan.segment_count, 2);
        // BSS past the data's file bytes is not in the image.
        assert_eq!(image.len(), 0x1008);
        assert_eq!(&image[..16], TEXT);
        assert!(image[16..0x1000].iter().all(|byte| *byte == 0));
        assert_eq!(word(&image, 0x1000), BASE + 8);
    }

    #[test]
    fn relocations_follow_a_different_load_base() {
        let load = BASE + 0x20_0000;
        let (image, _, image_base) =
            materialize_elf_image(&elf(BASE, R_X86_64_RELATIVE), load, "test").unwrap();
        assert_eq!(image_base, BASE);
        assert_eq!(word(&image, 0x1000), load + 8);
    }

    #[test]
    fn a_desktop_image_must_be_linked_at_the_desktop_base() {
        let linked = elf(DESKTOP_IMAGE_BASE, R_X86_64_RELATIVE);
        assert!(materialize_elf_image(&linked, DESKTOP_IMAGE_BASE, "desktop").is_ok());
        let elsewhere = elf(BASE, R_X86_64_RELATIVE);
        let error = materialize_elf_image(&elsewhere, DESKTOP_IMAGE_BASE, "desktop").unwrap_err();
        assert!(
            error.contains("does not match DESKTOP_IMAGE_BASE"),
            "{error}"
        );
    }

    #[test]
    fn refuses_other_relocation_types_and_bad_elves() {
        let error = materialize_elf_image(&elf(BASE, 1), BASE, "test").unwrap_err();
        assert!(error.contains("unsupported relocation type 1"), "{error}");
        let error = materialize_elf_image(b"not an elf", BASE, "test").unwrap_err();
        assert!(error.starts_with("load-plan validation"), "{error}");
    }
}
