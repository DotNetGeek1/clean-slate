//! SlateFS names (#535), **unstable**: the runtime normalises a name before it sends it, and the
//! storage service only checks that what arrives is already a valid name.
//!
//! A name is valid UTF-8 in Unicode Normalization Form C, 1 to 255 bytes after normalisation,
//! case-sensitive and case-preserving, never `.` or `..`, with no NUL or `/` (`docs/SLATEFS-CORE.md`
//! section 1). [`normalize`] turns any canonically equivalent spelling into the same bytes, or
//! refuses it with [`InvalidName`]; it never truncates. [`UNICODE_VERSION`] is the Unicode version both sides are pinned to, in the
//! encoding the volume record stores. The v2 storage client (#537, #551) calls this; the v4
//! storage protocol keeps its own name rules.

pub use clean_slate_names::{
    normalize, validate, InvalidName, Name, MAX_NAME_BYTES, UNICODE_VERSION,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_what_the_service_accepts() {
        let name = normalize("Cafe\u{301}".as_bytes()).unwrap();
        assert_eq!(name.as_str(), "Caf\u{e9}");
        assert_eq!(validate(name.as_bytes()), Ok("Caf\u{e9}"));
        assert_eq!(validate("Cafe\u{301}".as_bytes()), Err(InvalidName::NotNfc));
        assert_eq!(
            normalize(&[b'a'; MAX_NAME_BYTES + 1]),
            Err(InvalidName::TooLong)
        );
        assert_eq!(UNICODE_VERSION >> 16, 18);
    }
}
