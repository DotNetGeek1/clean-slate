//! `cs run` (#454): the app's `.csapp` package (the format of `clean-slate-package`, #445), and
//! the checks the guest's installer and loader would refuse it for, made on the host first so
//! that a refusal costs no boot.
//!
//! The package is what `cargo xtask package` writes for an in-tree app: the image `cs build`
//! made, the load table from the same ELF, and the manifest from `[package.metadata.clean-slate]`.
//! An installed app is started as a program (#446), so it must be a console app linked at the
//! program address, ask only for grants an installed app may have (`INSTALLABLE_GRANTS`), and
//! ask for at most the memory an install record may approve.

use clean_slate_native_abi::apps::{
    reserved_app_name, valid_app_name, APPROVED_HEAP_PAGES_MAX, APPROVED_STACK_PAGES_MAX,
    APPS_MAX_BYTES, APP_NAME_MAX, INSTALLABLE_GRANTS,
};
use clean_slate_package::{
    encode, GrantId, LoadSpec, ManifestSpec, Package, Segment, Version, SEGMENT_R, SEGMENT_W,
    SEGMENT_X,
};
use clean_slate_sdk_build::image::materialize_elf_image;
use clean_slate_sdk_build::Layout;

use crate::manifest::{AppManifest, GRANTS};

/// The stack an installed app gets: the most an install record approves (64 KiB). The app's
/// manifest has no stack field; this is what `app inspect` shows and the record approves.
pub const STACK_PAGES: u32 = APPROVED_STACK_PAGES_MAX as u32;

/// The package format's grant for a manifest grant name. [`GRANTS`] lists the names in id order.
pub fn grant_id(name: &str) -> Option<GrantId> {
    let index = GRANTS.iter().position(|grant| *grant == name)?;
    GrantId::ALL.get(index).copied()
}

/// The manifest grant name of `grant`.
pub fn grant_name(grant: GrantId) -> &'static str {
    GRANTS[usize::from(grant.id()) - 1]
}

/// Why the app cannot be run as an installed app, before anything is booted. Each message
/// names the field to change.
pub fn check_runnable(manifest: &AppManifest) -> Result<(), String> {
    let name = &manifest.name;
    if manifest.window {
        return Err(format!(
            "{name} is a windowed app (window = true); cs run starts console apps only: the kernel starts an installed app as a console program (#446) and cannot open its window yet. Build it with cs build and run its host tests with cargo test"
        ));
    }
    if !valid_app_name(name.as_bytes()) {
        return Err(format!(
            "[package.metadata.clean-slate] name `{name}` cannot be installed: an installed app's name is at most {APP_NAME_MAX} bytes without `/`"
        ));
    }
    if reserved_app_name(name.as_bytes()) {
        return Err(format!(
            "[package.metadata.clean-slate] name `{name}` is taken by a built-in program or service; choose another"
        ));
    }
    let never: Vec<&str> = manifest
        .grants
        .iter()
        .filter(|grant| grant_id(grant).is_none_or(|id| INSTALLABLE_GRANTS & (1 << id.id()) == 0))
        .map(String::as_str)
        .collect();
    if !never.is_empty() {
        let installable: Vec<&str> = GrantId::ALL
            .into_iter()
            .filter(|id| INSTALLABLE_GRANTS & (1 << id.id()) != 0)
            .map(grant_name)
            .collect();
        return Err(format!(
            "{name} asks for {}, which an installed app cannot be given (it may ask for {}); remove it from [package.metadata.clean-slate] grants",
            never.join(", "),
            installable.join(", ")
        ));
    }
    let asks = |grant: &str| manifest.grants.iter().any(|g| g == grant);
    if asks("ConsoleClient") && asks("ConsoleSession") {
        return Err(format!(
            "{name} asks for both ConsoleClient and ConsoleSession; an installed app may have one console kind"
        ));
    }
    if manifest.heap_pages > u64::from(APPROVED_HEAP_PAGES_MAX) {
        return Err(format!(
            "[package.metadata.clean-slate] heap-pages = {} is over the {APPROVED_HEAP_PAGES_MAX} pages an installed app may have (APPROVED_HEAP_PAGES_MAX)",
            manifest.heap_pages
        ));
    }
    Ok(())
}

/// `MAJOR.MINOR.PATCH`, each a `u16`, as the package records it.
pub fn package_version(text: &str) -> Result<Version, String> {
    let mut parts = text.split('.').map(str::parse::<u16>);
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) => Ok(Version {
            major,
            minor,
            patch,
        }),
        _ => Err(format!(
            "[package.metadata.clean-slate] version `{text}` is not MAJOR.MINOR.PATCH with each part at most 65535, which a package records"
        )),
    }
}

/// A segment's `R`, `W` and `X` as the package's flag bits.
fn perm_bits(read: bool, write: bool, execute: bool) -> u8 {
    let mut flags = 0;
    if read {
        flags |= SEGMENT_R;
    }
    if write {
        flags |= SEGMENT_W;
    }
    if execute {
        flags |= SEGMENT_X;
    }
    flags
}

/// The package of a console app from its linked ELF, read back with `Package::parse`. Returns
/// the bytes and the package's SHA-256 in hex.
pub fn package_app(manifest: &AppManifest, elf: &[u8]) -> Result<(Vec<u8>, String), String> {
    check_runnable(manifest)?;
    let name = &manifest.name;
    let load_base = Layout::Program.base();
    let (image, plan, link_base) = materialize_elf_image(elf, load_base, name)?;
    if link_base != load_base {
        return Err(format!(
            "{name} is linked at {link_base:#x}, not at the program address {load_base:#x}"
        ));
    }
    let mut segments = Vec::with_capacity(plan.segment_count);
    for segment in plan.iter_segments() {
        let offset_from_base = segment
            .vaddr
            .checked_sub(load_base)
            .ok_or("a segment is below the image base")?;
        segments.push(Segment {
            offset_from_base,
            file_offset: offset_from_base,
            filesz: u32::try_from(segment.filesz).map_err(|_| "a segment is over 4 GiB")?,
            memsz: u32::try_from(segment.memsz).map_err(|_| "a segment is over 4 GiB")?,
            flags: perm_bits(
                segment.perms.read,
                segment.perms.write,
                segment.perms.execute,
            ),
        });
    }
    let entry_offset = plan
        .entry
        .checked_sub(load_base)
        .ok_or("the entry point is below the image base")?;
    let grants: Vec<GrantId> = manifest
        .grants
        .iter()
        .filter_map(|grant| grant_id(grant))
        .collect();
    let heap_pages = u32::try_from(manifest.heap_pages).map_err(|_| "heap-pages is too large")?;
    let bytes = encode(
        &ManifestSpec {
            name,
            version: package_version(&manifest.version)?,
            has_window: false,
            heap_pages,
            grants: &grants,
        },
        &LoadSpec {
            load_base,
            entry_offset,
            stack_pages: STACK_PAGES,
            segments: &segments,
        },
        &image,
    )
    .map_err(|error| format!("{name}: the package format refused it: {error:?}"))?;
    if bytes.len() as u64 > APPS_MAX_BYTES {
        return Err(format!(
            "{name}'s package is {} bytes, over the {} KiB the apps folder holds (APPS_MAX_BYTES)",
            bytes.len(),
            APPS_MAX_BYTES / 1024
        ));
    }
    let package = Package::parse(&bytes)
        .map_err(|error| format!("{name}: the package does not read back: {error:?}"))?;
    let sha256 = package
        .sha256()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((bytes, sha256))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(grants: &[&str]) -> AppManifest {
        AppManifest {
            package: "demo".into(),
            name: "demo".into(),
            version: "0.1.0".into(),
            grants: grants.iter().map(|g| (*g).to_owned()).collect(),
            heap_pages: 0,
            window: false,
        }
    }

    #[test]
    fn grant_names_are_the_package_formats_in_id_order() {
        assert_eq!(GRANTS.len(), GrantId::ALL.len());
        for (index, grant) in GrantId::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(grant.id()), index + 1);
            assert_eq!(format!("{grant:?}"), GRANTS[index]);
            assert_eq!(grant_id(GRANTS[index]), Some(grant));
            assert_eq!(grant_name(grant), GRANTS[index]);
        }
        assert_eq!(grant_id("Network"), None);
    }

    #[test]
    fn what_an_installed_app_may_not_be() {
        assert_eq!(check_runnable(&manifest(&["Console"])), Ok(()));
        assert_eq!(check_runnable(&manifest(&[])), Ok(()));
        let err = check_runnable(&manifest(&["Console", "HomeDirectory"])).unwrap_err();
        assert_eq!(
            err,
            "demo asks for HomeDirectory, which an installed app cannot be given (it may ask for Console, ConsoleClient, ConsoleSession, NetworkClient, Spawn); remove it from [package.metadata.clean-slate] grants"
        );
        let err = check_runnable(&manifest(&["ConsoleClient", "ConsoleSession"])).unwrap_err();
        assert!(err.contains("one console kind"), "{err}");

        let window = AppManifest {
            window: true,
            ..manifest(&["Console", "GraphicsAppRole"])
        };
        assert!(check_runnable(&window).unwrap_err().starts_with(
            "demo is a windowed app (window = true); cs run starts console apps only"
        ));

        let heap = AppManifest {
            heap_pages: 257,
            ..manifest(&[])
        };
        assert!(check_runnable(&heap)
            .unwrap_err()
            .contains("over the 256 pages an installed app may have"));

        let long = AppManifest {
            name: "a".repeat(APP_NAME_MAX + 1),
            ..manifest(&[])
        };
        assert!(check_runnable(&long)
            .unwrap_err()
            .contains("at most 26 bytes"));
        let reserved = AppManifest {
            name: "hello".into(),
            ..manifest(&[])
        };
        assert!(check_runnable(&reserved)
            .unwrap_err()
            .contains("taken by a built-in"));
    }

    #[test]
    fn versions() {
        assert_eq!(
            package_version("1.2.3"),
            Ok(Version {
                major: 1,
                minor: 2,
                patch: 3
            })
        );
        for bad in ["1.2", "1.2.3.4", "1.2.x", "1.2.65536", ""] {
            assert!(package_version(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_non_elf_is_not_packaged() {
        let err = package_app(&manifest(&["Console"]), b"not an elf").unwrap_err();
        assert!(err.starts_with("load-plan validation"), "{err}");
    }
}
