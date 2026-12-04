//! Desktop launch contract (#118): the launch page the kernel writes for
//! the compositor, the desktop shell and native apps, and the console line every one of them
//! uses for serial diagnostics.
//!
//! The page is read-only data at [`DESKTOP_LAUNCH_ADDRESS`]; authority never comes from it. The
//! first two words keep the #112 client-fixture layout (`{ self_pid, graphics_resource_id }`).

use core::fmt;

/// Address of the launch page (shared with the #112 compositor and its client fixture).
pub const DESKTOP_LAUNCH_ADDRESS: u64 = 0x0000_4000_0000_1000;
/// Link and load address of every desktop image (`userspace.ld`): 1 MiB above the user region
/// base, so the launch page and the user stack below it never overlap code or data.
pub const DESKTOP_IMAGE_BASE: u64 = 0x0000_4000_0010_0000;
/// Lowest user-stack page; the page below it (above the launch page) stays unmapped as a guard.
pub const DESKTOP_STACK_ADDRESS: u64 = DESKTOP_LAUNCH_ADDRESS + 2 * 4096;

const _: () = assert!(DESKTOP_STACK_ADDRESS < DESKTOP_IMAGE_BASE);

/// Launch page layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesktopLaunchPage {
    /// The process's own pid, for diagnostics only.
    pub self_pid: u64,
    /// Resource id of the compositor's `Graphics` port (`ResourceRef::graphics`).
    pub graphics_resource_id: u64,
    /// `IPC_SEND` handle on the kernel console sink, or [`NO_CONSOLE`].
    pub console_handle: u64,
    /// `LAUNCH_FLAG_*` bits. Unknown bits are ignored.
    pub flags: u64,
    /// Visual quality tier: [`LAUNCH_TIER_Q0`] or [`LAUNCH_TIER_Q1`].
    pub tier: u64,
    /// `READ | WRITE | DIRECTORY` handle on the row's directory, or [`NO_HOME`]: the home
    /// directory for `Grant::HomeDirectory` (#390), the documents directory for
    /// `Grant::DocumentsDirectory` (#414). A row holds at most one directory grant. For
    /// `Grant::SettingsReader` (#473), which a row holds instead of one, it is a
    /// `READ | DIRECTORY` handle on the Settings row's state directory.
    pub home_handle: u64,
    /// That directory's table object ([`crate::directory::HOME_DIRECTORY_ID`] or
    /// [`crate::directory::DOCUMENTS_DIRECTORY_ID`]), or [`NO_HOME`].
    pub home_directory_id: u64,
    /// `READ | WRITE | DIRECTORY` handle on the app's own state directory
    /// (`Grant::AppState`, #464), or [`NO_APP_STATE`]. A row may hold it beside a directory
    /// grant, so it has fields of its own, appended after the #414 layout.
    pub state_handle: u64,
    /// That directory's table object ([`crate::directory::app_state_directory_id`] of the
    /// row's id), or [`NO_APP_STATE`].
    pub state_directory_id: u64,
    /// `READ | WRITE | DIRECTORY` handle on the apps folder (`Grant::AppInstaller`, #447), the
    /// names-only `INSPECT | DIRECTORY` one (`Grant::AppNames`, #448: the desktop shell's rail,
    /// which lists names and reads no file), or [`NO_APPS`]. No row holds both grants.
    /// Appended after the #464 layout.
    pub apps_handle: u64,
    /// That folder's fixed id ([`crate::apps::APPS_DIRECTORY_ID`]), or [`NO_APPS`].
    pub apps_directory_id: u64,
    /// The handle on the one file a person handed this instance when starting it (#459,
    /// [`crate::handover`]), or [`NO_HAND_OVER`]. Appended after the #447 layout.
    pub hand_over_handle: u64,
    /// That file's store id, or [`NO_HAND_OVER`].
    pub hand_over_object: u64,
    /// [`HAND_OVER_FLAG_WRITABLE`] when the handle carries `WRITE`; 0 otherwise.
    pub hand_over_flags: u64,
    /// The length of the file's name in `hand_over_name`; 0 when nothing was handed over.
    pub hand_over_name_len: u64,
    /// The file's name as the store's lookup found it, zero-padded.
    pub hand_over_name: [u8; crate::handover::HANDED_OVER_NAME_MAX],
}

/// Bytes the launch policy writes.
pub const DESKTOP_LAUNCH_BYTES: usize = core::mem::size_of::<DesktopLaunchPage>();

const _: () = assert!(DESKTOP_LAUNCH_BYTES == 152);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, graphics_resource_id) == 8);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, console_handle) == 16);
// Fields are only appended (#464): every earlier field keeps its offset.
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, home_directory_id) == 48);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, state_handle) == 56);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, state_directory_id) == 64);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, apps_handle) == 72);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, apps_directory_id) == 80);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, hand_over_handle) == 88);
const _: () = assert!(core::mem::offset_of!(DesktopLaunchPage, hand_over_name) == 120);

/// `console_handle` when the launch policy granted no console.
pub const NO_CONSOLE: u64 = u64::MAX;
/// `home_handle` and `home_directory_id` when the row holds no directory grant.
pub const NO_HOME: u64 = u64::MAX;
/// `state_handle` and `state_directory_id` when the row does not hold `Grant::AppState`.
pub const NO_APP_STATE: u64 = u64::MAX;
/// `apps_handle` and `apps_directory_id` when the row holds neither `Grant::AppInstaller` nor
/// `Grant::AppNames`.
pub const NO_APPS: u64 = u64::MAX;
/// `hand_over_handle` and `hand_over_object` when no file was handed over (#459).
pub const NO_HAND_OVER: u64 = u64::MAX;
/// `hand_over_flags` bit: the handed-over file's handle carries `WRITE`.
pub const HAND_OVER_FLAG_WRITABLE: u64 = 1 << 0;
/// Per-input serial lines (`[APP ] input`, `[APP ] focus`, `[INPT] focus`, `[WIN ] moved`).
/// Set only by `system-test-hooks`. Lifecycle lines are printed either way (decision D5, #218).
/// Bit 0 (the retired self-test fault key) is reserved.
pub const LAUNCH_FLAG_INPUT_TRACE: u64 = 1 << 1;
/// The row's console record is a console session's (`Grant::ConsoleSession`, #311): the
/// process's stream belongs to the session, whose end is a hang-up. Without it a stream is a
/// plain client's, on the serial line, which outlives console service restarts (#392).
pub const LAUNCH_FLAG_CONSOLE_SESSION: u64 = 1 << 2;
/// Opaque Q0: no translucency.
pub const LAUNCH_TIER_Q0: u64 = 0;
/// Q1: translucent shell furniture, no blur or animation.
pub const LAUNCH_TIER_Q1: u64 = 1;

impl DesktopLaunchPage {
    /// `true` when per-input serial lines should be printed.
    pub const fn input_trace(&self) -> bool {
        self.flags & LAUNCH_FLAG_INPUT_TRACE != 0
    }

    /// `true` for the opaque tier; any unknown value falls back to Q1.
    pub const fn is_opaque_tier(&self) -> bool {
        self.tier == LAUNCH_TIER_Q0
    }

    /// The console handle, if one was granted.
    pub const fn console(&self) -> Option<u64> {
        if self.console_handle == NO_CONSOLE {
            None
        } else {
            Some(self.console_handle)
        }
    }

    /// `(handle, table object id)` of the row's directory (home or documents), if one was
    /// granted.
    pub const fn home(&self) -> Option<(u64, u64)> {
        if self.home_handle == NO_HOME || self.home_directory_id == NO_HOME {
            None
        } else {
            Some((self.home_handle, self.home_directory_id))
        }
    }

    /// `(handle, table object id)` of the app's own state directory (#464), if the row holds
    /// `Grant::AppState`.
    pub const fn app_state(&self) -> Option<(u64, u64)> {
        if self.state_handle == NO_APP_STATE || self.state_directory_id == NO_APP_STATE {
            None
        } else {
            Some((self.state_handle, self.state_directory_id))
        }
    }

    /// `(handle, folder id)` of the apps folder (#447), if the row holds
    /// `Grant::AppInstaller` or, names only, `Grant::AppNames` (#448).
    pub const fn apps(&self) -> Option<(u64, u64)> {
        if self.apps_handle == NO_APPS || self.apps_directory_id == NO_APPS {
            None
        } else {
            Some((self.apps_handle, self.apps_directory_id))
        }
    }

    /// The file a person handed this instance when starting it (#459), if any. The page is
    /// not authority: the app checks the handle in its own capability table before using it
    /// (`clean_slate_runtime::picker::verified_file`).
    pub fn handed_over(&self) -> Option<crate::handover::HandedOver> {
        if self.hand_over_handle == NO_HAND_OVER || self.hand_over_object == NO_HAND_OVER {
            return None;
        }
        let len = usize::try_from(self.hand_over_name_len).ok()?;
        let name = self.hand_over_name.get(..len)?;
        crate::handover::HandedOver::new(
            self.hand_over_handle,
            self.hand_over_object,
            self.hand_over_flags & HAND_OVER_FLAG_WRITABLE != 0,
            name,
        )
    }
}

/// Syscall 3 `IPC_SEND(handle, ptr, len)` is native console output: the kernel prints
/// `[IPC ] console pid=<pid>: <text>` on serial and returns the byte count. It writes only to
/// the console sink: a handle that names anything else, a torn-down sink included, is `EBADF`;
/// a live sink's handle the caller does not hold is `EACCES`; the caller's capability revoked
/// while the sink lives is `ESTALE`; and an unreadable buffer or a length of 0 or over
/// [`CONSOLE_LINE_BYTES`] is `EINVAL`. A handle of another family (a lifecycle or
/// block-device handle, or a capability-table handle) is `EBADF`, whatever its low bits are:
/// the kernel tags every handle with its family in bits 56..64 (`docs/ARCHITECTURE.md`,
/// *Handle families*). Handles are opaque; pass back the value the kernel gave.
pub const SYSCALL_NR_IPC_SEND: u64 = 3;
/// Longest console message the kernel accepts.
pub const CONSOLE_LINE_BYTES: usize = 64;

/// One console message, truncated (on a char boundary) at [`CONSOLE_LINE_BYTES`].
#[derive(Clone, Copy)]
pub struct ConsoleLine {
    bytes: [u8; CONSOLE_LINE_BYTES],
    len: usize,
}

impl ConsoleLine {
    pub const fn new() -> Self {
        Self {
            bytes: [0; CONSOLE_LINE_BYTES],
            len: 0,
        }
    }

    /// Formats `args` into a fresh line.
    pub fn format(args: fmt::Arguments<'_>) -> Self {
        let mut line = Self::new();
        let _ = fmt::write(&mut line, args);
        line
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for ConsoleLine {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Write for ConsoleLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            let mut utf8 = [0u8; 4];
            let encoded = ch.encode_utf8(&mut utf8).as_bytes();
            if self.len + encoded.len() > CONSOLE_LINE_BYTES {
                return Err(fmt::Error);
            }
            self.bytes[self.len..self.len + encoded.len()].copy_from_slice(encoded);
            self.len += encoded.len();
        }
        Ok(())
    }
}

impl fmt::Debug for ConsoleLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ConsoleLine").field(&self.as_str()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_lines_truncate_on_char_boundaries() {
        let line = ConsoleLine::format(format_args!("[APP ] clicks={}", 3));
        assert_eq!(line.as_str(), "[APP ] clicks=3");
        let long = "x".repeat(CONSOLE_LINE_BYTES + 9);
        assert_eq!(
            ConsoleLine::format(format_args!("{long}")).as_bytes().len(),
            CONSOLE_LINE_BYTES
        );
        let wide = "é".repeat(CONSOLE_LINE_BYTES);
        let line = ConsoleLine::format(format_args!("{wide}"));
        assert_eq!(line.as_bytes().len(), CONSOLE_LINE_BYTES);
        assert!(core::str::from_utf8(line.as_bytes()).is_ok());
    }

    #[test]
    fn launch_page_flags_and_tier() {
        let page = DesktopLaunchPage {
            self_pid: 7,
            graphics_resource_id: 0x5300,
            console_handle: NO_CONSOLE,
            flags: 1 << 0,
            tier: LAUNCH_TIER_Q0,
            home_handle: NO_HOME,
            home_directory_id: NO_HOME,
            state_handle: NO_APP_STATE,
            state_directory_id: NO_APP_STATE,
            apps_handle: NO_APPS,
            apps_directory_id: NO_APPS,
            hand_over_handle: NO_HAND_OVER,
            hand_over_object: NO_HAND_OVER,
            hand_over_flags: 0,
            hand_over_name_len: 0,
            hand_over_name: [0; crate::handover::HANDED_OVER_NAME_MAX],
        };
        assert_eq!(page.handed_over(), None);
        assert!(!page.input_trace());
        assert!(page.is_opaque_tier());
        assert_eq!(page.console(), None);
        assert_eq!(page.home(), None);
        let page = DesktopLaunchPage {
            console_handle: 4,
            flags: LAUNCH_FLAG_INPUT_TRACE,
            tier: 9,
            ..page
        };
        assert!(page.input_trace());
        assert!(!page.is_opaque_tier());
        assert_eq!(page.console(), Some(4));
        let page = DesktopLaunchPage {
            home_handle: 0x48,
            home_directory_id: crate::directory::HOME_DIRECTORY_ID,
            ..page
        };
        assert_eq!(page.home(), Some((0x48, 0x004D_0000)));
        assert_eq!(page.app_state(), None);
        // #464: the state directory has fields of its own, beside the directory grant's.
        let state = crate::directory::app_state_directory_id(0x5303);
        let page = DesktopLaunchPage {
            state_handle: 0x4A,
            state_directory_id: state,
            ..page
        };
        assert_eq!(page.app_state(), Some((0x4A, state)));
        assert_eq!(page.home(), Some((0x48, 0x004D_0000)));
        assert_eq!(page.apps(), None);
        // #447: the apps folder has fields of its own, beside home's.
        let page = DesktopLaunchPage {
            apps_handle: 0x4B,
            apps_directory_id: crate::apps::APPS_DIRECTORY_ID,
            ..page
        };
        assert_eq!(page.apps(), Some((0x4B, crate::apps::APPS_DIRECTORY_ID)));
        assert_eq!(page.home(), Some((0x48, 0x004D_0000)));
        assert_eq!(page.handed_over(), None);
        // #459: a handed-over file has fields of its own, after the apps folder's.
        let mut name = [0u8; crate::handover::HANDED_OVER_NAME_MAX];
        name[..8].copy_from_slice(b"note.txt");
        let page = DesktopLaunchPage {
            hand_over_handle: 0x4C,
            hand_over_object: (1 << 63) + 5,
            hand_over_flags: HAND_OVER_FLAG_WRITABLE,
            hand_over_name_len: 8,
            hand_over_name: name,
            ..page
        };
        let file = page.handed_over().unwrap();
        assert_eq!((file.handle, file.object), (0x4C, (1 << 63) + 5));
        assert!(file.writable);
        assert_eq!(file.name(), b"note.txt");
        assert_eq!(page.apps(), Some((0x4B, crate::apps::APPS_DIRECTORY_ID)));
        // A name length past the field, or none, names no file.
        for len in [0, 33, u64::MAX] {
            let bad = DesktopLaunchPage {
                hand_over_name_len: len,
                ..page
            };
            assert_eq!(bad.handed_over(), None, "{len}");
        }
        let read_only = DesktopLaunchPage {
            hand_over_flags: 0,
            ..page
        };
        assert!(!read_only.handed_over().unwrap().writable);
    }
}
