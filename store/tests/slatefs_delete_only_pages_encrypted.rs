//! `slatefs_delete_only_pages.rs` again, every test on encrypted volumes (#723 on #546). The
//! crate name ends in `_encrypted`, which turns on `slatefs_testkit`'s encrypted mode: volumes
//! are formatted with feature bit 0 added to the features each test asks for, and every mount
//! goes through `slatefs_testkit::mount`, which attaches fixture keys.

include!("slatefs_delete_only_pages.rs");
