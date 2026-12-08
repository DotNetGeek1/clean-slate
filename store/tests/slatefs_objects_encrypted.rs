//! `slatefs_objects.rs` again, every test on encrypted volumes (#546: "`slatefs_objects` runs in
//! both plain and encrypted modes"). The crate name ends in `_encrypted`, which turns on
//! `slatefs_testkit`'s encrypted mode: volumes are formatted with feature bit 0 and every mount
//! goes through `slatefs_testkit::mount`, which attaches fixture keys.

include!("slatefs_objects.rs");
