//! The launcher port (#237): a client asks init to start a manifest row by name, and lists the
//! rows it may start.
//!
//! Init serves one port, `ResourceRef::launcher_port()`, registered by the kernel when it
//! launches init; init's `LAUNCH_SERVE` handle is in its bootstrap page. A row with
//! `Grant::LauncherClient` gets a root `LAUNCH_CONNECT | LAUNCH_START` on it. #600: a row with
//! `Grant::LauncherStartWith` (the file picker) gets `LAUNCH_CONNECT` alone, which allows
//! `START_WITH` only: init answers its `LIST` with an empty list and its `START` with
//! [`StartResult::Refused`], sends it no `CHANGED`, and the kernel records each such refusal
//! ([`LauncherRequest::refused_without_start_right`]). There is no exec of a path:
//! a name names a manifest row that declares it, and init starts that row with exactly the
//! grants the row declares, as it does at boot.
//!
//! Requests (client to init), one 64-byte port frame each; bytes past the payload are zero:
//!
//! | Byte | `LIST` | `START`, `START_WITH` | `SYSTEM_STOP` |
//! |------|--------|---------|---------------|
//! | 0 | [`LAUNCHER_REQUEST_LIST`] | [`LAUNCHER_REQUEST_START`], [`LAUNCHER_REQUEST_START_WITH`] | [`LAUNCHER_REQUEST_SYSTEM_STOP`] |
//! | 1 | 0 | name length, 1..=[`LAUNCHER_NAME_MAX`] | [`StopAction`] (#375) |
//! | 2.. | zero | name | zero |
//!
//! `LIST` is answered with one [`LAUNCHER_EVENT_ENTRY`] per listed row, in manifest order, and
//! then one [`LAUNCHER_EVENT_LIST_END`]. `START` is answered with one
//! [`LAUNCHER_EVENT_START_RESULT`]. `START_WITH` (#459) is a `START` that attaches the file the
//! client staged for that row (`crate::handover`): init passes the client's pid from the
//! kernel's envelope to the kernel with the start, and the kernel mints the new instance a
//! capability on the file only if that very client staged it for that very row. It is answered
//! like `START`, with [`StartResult::HandOverRefused`] when the kernel found nothing to attach.
//! `SYSTEM_STOP` (#373) is answered with one [`LAUNCHER_EVENT_STOP_RESULT`]; init accepts it only from a connection whose capability
//! holds `LAUNCH_POWER`, which the kernel's trusted envelope reports, and refuses it otherwise
//! without closing the connection. Its [`StopAction`] says what init does once every service
//! is down: stay up (the #373 behaviour), or call the kernel's `POWER` (#372) to power the
//! machine off or reset it. Each connection also gets a [`LAUNCHER_EVENT_CHANGED`],
//! laid out as an entry, whenever a listed row's state or instance changes, so a client that
//! listed once stays current. An unknown or malformed request closes the connection.
//!
//! Events (init to client):
//!
//! | Byte | `ENTRY` / `CHANGED` | `LIST_END` | `START_RESULT` |
//! |------|---------------------|------------|----------------|
//! | 0 | kind | [`LAUNCHER_EVENT_LIST_END`] | [`LAUNCHER_EVENT_START_RESULT`] |
//! | 1 | [`AppState`] | entry count | [`StartResult`] |
//! | 2 | name length | zero | zero |
//! | 3 | zero | zero | zero |
//! | 4..8 | service id, little-endian | zero | service id (0 when the name is unknown) |
//! | 8..12 | instance generation (0 before the first start) | zero | zero |
//! | 12..16 | zero | zero | zero |
//! | 16..24 | pid of the live instance, 0 when none | zero | zero |
//! | 24..56 | name | zero | zero |
//!
//! `STOP_RESULT` is byte 0 [`LAUNCHER_EVENT_STOP_RESULT`], byte 1 a [`StopResult`], the rest
//! zero.

use crate::port::PORT_FRAME_BYTES;

/// Longest row name, in bytes. Names are printable ASCII without spaces.
pub const LAUNCHER_NAME_MAX: usize = 32;

pub const LAUNCHER_REQUEST_LIST: u8 = 1;
pub const LAUNCHER_REQUEST_START: u8 = 2;
pub const LAUNCHER_REQUEST_SYSTEM_STOP: u8 = 3;
/// `START` with the client's staged hand-over attached (#459).
pub const LAUNCHER_REQUEST_START_WITH: u8 = 4;

pub const LAUNCHER_EVENT_ENTRY: u8 = 1;
pub const LAUNCHER_EVENT_LIST_END: u8 = 2;
pub const LAUNCHER_EVENT_START_RESULT: u8 = 3;
pub const LAUNCHER_EVENT_CHANGED: u8 = 4;
pub const LAUNCHER_EVENT_STOP_RESULT: u8 = 5;

const NAME_OFFSET: usize = 24;
const _: () = assert!(NAME_OFFSET + LAUNCHER_NAME_MAX <= PORT_FRAME_BYTES);

type Frame = [u8; PORT_FRAME_BYTES];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LauncherFrameError {
    UnknownKind,
    Name,
    UnknownValue,
    ReservedNonZero,
}

/// A row name: 1..=[`LAUNCHER_NAME_MAX`] bytes of printable ASCII other than space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AppName {
    len: u8,
    bytes: [u8; LAUNCHER_NAME_MAX],
}

impl AppName {
    pub const fn new(name: &[u8]) -> Option<Self> {
        if name.is_empty() || name.len() > LAUNCHER_NAME_MAX {
            return None;
        }
        let mut bytes = [0u8; LAUNCHER_NAME_MAX];
        let mut index = 0;
        while index < name.len() {
            let byte = name[index];
            if byte <= b' ' || byte > b'~' {
                return None;
            }
            bytes[index] = byte;
            index += 1;
        }
        Some(Self {
            len: name.len() as u8,
            bytes,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The name as text; always valid, since only printable ASCII is accepted.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    fn decode(len: u8, bytes: &[u8]) -> Result<Self, LauncherFrameError> {
        let len = usize::from(len);
        if len == 0 || len > LAUNCHER_NAME_MAX || len > bytes.len() {
            return Err(LauncherFrameError::Name);
        }
        if bytes[len..].iter().any(|byte| *byte != 0) {
            return Err(LauncherFrameError::ReservedNonZero);
        }
        Self::new(&bytes[..len]).ok_or(LauncherFrameError::Name)
    }
}

impl core::fmt::Debug for AppName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AppName({:?})", self.as_str())
    }
}

/// What init reports for a listed row.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppState {
    /// Not running, and init will start it only when asked: never started, or its last
    /// instance exited or faulted.
    Idle = 0,
    /// Started; it has not reported ready yet.
    Starting = 1,
    /// Reported ready.
    Running = 2,
    /// Its instance ended and init will start it again by its restart policy.
    Restarting = 3,
    /// Init gave up on it, or a row it depends on is down; a `START` is refused.
    Down = 4,
}

impl AppState {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Idle),
            1 => Some(Self::Starting),
            2 => Some(Self::Running),
            3 => Some(Self::Restarting),
            4 => Some(Self::Down),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Restarting => "restarting",
            Self::Down => "down",
        }
    }
}

/// Init's answer to a `START`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartResult {
    /// Init asked the kernel to start the row.
    Started = 0,
    /// An instance is already starting or running; nothing was started.
    AlreadyRunning = 1,
    /// No listed row has that name.
    UnknownName = 2,
    /// The row's instance ended and init is restarting it, or a row it depends on is not
    /// running yet; ask again later.
    Busy = 3,
    /// Init gave up on the row or on a row it depends on, the kernel refused the start, or
    /// (#600) the connection lacks `LAUNCH_START`, whatever the name (service 0).
    Refused = 4,
    /// A `START_WITH` (#459) the kernel would not attach a file to: the row takes no hand-over,
    /// or the client staged none for it. Nothing was started.
    HandOverRefused = 5,
}

impl StartResult {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Started),
            1 => Some(Self::AlreadyRunning),
            2 => Some(Self::UnknownName),
            3 => Some(Self::Busy),
            4 => Some(Self::Refused),
            5 => Some(Self::HandOverRefused),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::AlreadyRunning => "already-running",
            Self::UnknownName => "unknown-name",
            Self::Busy => "busy",
            Self::Refused => "refused",
            Self::HandOverRefused => "hand-over-refused",
        }
    }
}

/// What init does once a system stop has stopped every service (#375).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAction {
    /// Stay up with nothing running, and wait (#373).
    Stay = 0,
    /// Power the machine off: `POWER` op `OFF`.
    PowerOff = 1,
    /// Reset the machine: `POWER` op `RESET`.
    Restart = 2,
}

impl StopAction {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Stay),
            1 => Some(Self::PowerOff),
            2 => Some(Self::Restart),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Stay => "stay",
            Self::PowerOff => "power-off",
            Self::Restart => "restart",
        }
    }
}

/// Init's answer to a `SYSTEM_STOP` (#373).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopResult {
    /// Init is stopping every service, last started first.
    Accepted = 0,
    /// A system stop is already under way.
    AlreadyStopping = 1,
    /// The connection does not hold `LAUNCH_POWER`; nothing was stopped.
    Refused = 2,
}

impl StopResult {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Accepted),
            1 => Some(Self::AlreadyStopping),
            2 => Some(Self::Refused),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::AlreadyStopping => "already-stopping",
            Self::Refused => "refused",
        }
    }
}

/// #596: set in the `reason` of a launcher request record (`crate::port::PortRecvRecord`)
/// when the requester was the live instance of the serial shell's row, the only one that may
/// start a row that is not listed (#480), at the moment init received the request. The kernel
/// stamps it, and records the not-listed refusal of a request without it, at that same
/// receive; init decides from the stamp, never from its own view of which instance is live,
/// so the two cannot disagree. Every other bit is 0.
pub const LAUNCHER_FROM_UNLISTED_STARTER: u32 = 1 << 0;

/// Why a `START` was refused, in the audit chain (#582). The client's answer does not change.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchRefusal {
    /// A system stop is under way (#373): the client was answered [`StartResult::Refused`].
    /// Init reports it with `PORT_OP_REPORT_LAUNCH_REFUSAL` (`crate::port`) after answering.
    SystemStopping = 1,
    /// The row is not listed (#480) and the client is not the serial shell's live instance:
    /// answered [`StartResult::UnknownName`], as for a name no row has. #596: the kernel
    /// records it itself when init receives the request, and refuses it as a report.
    NotListed = 2,
}

impl LaunchRefusal {
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::SystemStopping),
            2 => Some(Self::NotListed),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LauncherRequest {
    List,
    Start(AppName),
    /// Start the row with the file the client staged for it attached (#459).
    StartWith(AppName),
    /// Stop the whole system (#373), then do the [`StopAction`] (#375); needs `LAUNCH_POWER`.
    SystemStop(StopAction),
}

impl LauncherRequest {
    pub fn encode(&self) -> Frame {
        let mut frame = [0u8; PORT_FRAME_BYTES];
        match self {
            Self::List => frame[0] = LAUNCHER_REQUEST_LIST,
            Self::SystemStop(action) => {
                frame[0] = LAUNCHER_REQUEST_SYSTEM_STOP;
                frame[1] = *action as u8;
            }
            Self::Start(name) | Self::StartWith(name) => {
                frame[0] = if matches!(self, Self::Start(_)) {
                    LAUNCHER_REQUEST_START
                } else {
                    LAUNCHER_REQUEST_START_WITH
                };
                frame[1] = name.len;
                frame[2..2 + name.as_bytes().len()].copy_from_slice(name.as_bytes());
            }
        }
        frame
    }

    /// #600: whether a connection whose capability holds `rights` (the bits the kernel stamps
    /// on the request's envelope) is refused this request for want of `LAUNCH_START`: `LIST`
    /// and `START` need it, `START_WITH` and `SYSTEM_STOP` do not. The kernel records the
    /// refusal when init receives the request, and init answers it, both by this.
    pub fn refused_without_start_right(&self, rights: u32) -> bool {
        matches!(self, Self::List | Self::Start(_))
            && rights & clean_slate_capability::Rights::LAUNCH_START.bits() == 0
    }

    /// #628: whether a connection whose capability holds `rights` is refused this request for
    /// want of `LAUNCH_POWER`: only `SYSTEM_STOP` needs it. The kernel records the refusal when
    /// init receives the request, and init answers it, both by this.
    pub fn refused_without_power_right(&self, rights: u32) -> bool {
        matches!(self, Self::SystemStop(_))
            && rights & clean_slate_capability::Rights::LAUNCH_POWER.bits() == 0
    }

    pub fn decode(frame: &Frame) -> Result<Self, LauncherFrameError> {
        match frame[0] {
            LAUNCHER_REQUEST_LIST => {
                zero_after(frame, 1)?;
                Ok(Self::List)
            }
            LAUNCHER_REQUEST_START => AppName::decode(frame[1], &frame[2..]).map(Self::Start),
            LAUNCHER_REQUEST_START_WITH => {
                AppName::decode(frame[1], &frame[2..]).map(Self::StartWith)
            }
            LAUNCHER_REQUEST_SYSTEM_STOP => {
                let action =
                    StopAction::from_u8(frame[1]).ok_or(LauncherFrameError::UnknownValue)?;
                zero_after(frame, 2)?;
                Ok(Self::SystemStop(action))
            }
            _ => Err(LauncherFrameError::UnknownKind),
        }
    }
}

/// One listed row as init reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppEntry {
    pub service: u32,
    pub state: AppState,
    /// 0 before the first start.
    pub generation: u32,
    /// The live instance's pid; 0 when none.
    pub pid: u64,
    pub name: AppName,
}

impl AppEntry {
    fn encode_into(&self, kind: u8) -> Frame {
        let mut frame = [0u8; PORT_FRAME_BYTES];
        frame[0] = kind;
        frame[1] = self.state as u8;
        frame[2] = self.name.len;
        frame[4..8].copy_from_slice(&self.service.to_le_bytes());
        frame[8..12].copy_from_slice(&self.generation.to_le_bytes());
        frame[16..24].copy_from_slice(&self.pid.to_le_bytes());
        let name = self.name.as_bytes();
        frame[NAME_OFFSET..NAME_OFFSET + name.len()].copy_from_slice(name);
        frame
    }

    fn decode_from(frame: &Frame) -> Result<Self, LauncherFrameError> {
        let state = AppState::from_u8(frame[1]).ok_or(LauncherFrameError::UnknownValue)?;
        if frame[3] != 0 || frame[12..16].iter().any(|byte| *byte != 0) {
            return Err(LauncherFrameError::ReservedNonZero);
        }
        let name = AppName::decode(frame[2], &frame[NAME_OFFSET..])?;
        Ok(Self {
            service: u32_at(frame, 4),
            state,
            generation: u32_at(frame, 8),
            pid: u64::from_le_bytes(frame[16..24].try_into().unwrap_or([0; 8])),
            name,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LauncherEvent {
    /// An answer to `LIST`.
    Entry(AppEntry),
    /// The end of a `LIST` answer, with the number of entries sent.
    ListEnd { count: u8 },
    /// The answer to `START`; `service` is 0 for [`StartResult::UnknownName`].
    StartResult { result: StartResult, service: u32 },
    /// A listed row's state or instance changed.
    Changed(AppEntry),
    /// The answer to `SYSTEM_STOP`.
    StopResult(StopResult),
}

impl LauncherEvent {
    pub fn encode(&self) -> Frame {
        match self {
            Self::Entry(entry) => entry.encode_into(LAUNCHER_EVENT_ENTRY),
            Self::Changed(entry) => entry.encode_into(LAUNCHER_EVENT_CHANGED),
            Self::ListEnd { count } => {
                let mut frame = [0u8; PORT_FRAME_BYTES];
                frame[0] = LAUNCHER_EVENT_LIST_END;
                frame[1] = *count;
                frame
            }
            Self::StartResult { result, service } => {
                let mut frame = [0u8; PORT_FRAME_BYTES];
                frame[0] = LAUNCHER_EVENT_START_RESULT;
                frame[1] = *result as u8;
                frame[4..8].copy_from_slice(&service.to_le_bytes());
                frame
            }
            Self::StopResult(result) => {
                let mut frame = [0u8; PORT_FRAME_BYTES];
                frame[0] = LAUNCHER_EVENT_STOP_RESULT;
                frame[1] = *result as u8;
                frame
            }
        }
    }

    pub fn decode(frame: &Frame) -> Result<Self, LauncherFrameError> {
        match frame[0] {
            LAUNCHER_EVENT_ENTRY => AppEntry::decode_from(frame).map(Self::Entry),
            LAUNCHER_EVENT_CHANGED => AppEntry::decode_from(frame).map(Self::Changed),
            LAUNCHER_EVENT_LIST_END => {
                zero_after(frame, 2)?;
                Ok(Self::ListEnd { count: frame[1] })
            }
            LAUNCHER_EVENT_START_RESULT => {
                let result =
                    StartResult::from_u8(frame[1]).ok_or(LauncherFrameError::UnknownValue)?;
                if frame[2..4].iter().any(|byte| *byte != 0) {
                    return Err(LauncherFrameError::ReservedNonZero);
                }
                zero_after(frame, 8)?;
                Ok(Self::StartResult {
                    result,
                    service: u32_at(frame, 4),
                })
            }
            LAUNCHER_EVENT_STOP_RESULT => {
                let result =
                    StopResult::from_u8(frame[1]).ok_or(LauncherFrameError::UnknownValue)?;
                zero_after(frame, 2)?;
                Ok(Self::StopResult(result))
            }
            _ => Err(LauncherFrameError::UnknownKind),
        }
    }
}

fn u32_at(frame: &Frame, offset: usize) -> u32 {
    u32::from_le_bytes([
        frame[offset],
        frame[offset + 1],
        frame[offset + 2],
        frame[offset + 3],
    ])
}

fn zero_after(frame: &Frame, from: usize) -> Result<(), LauncherFrameError> {
    if frame[from..].iter().any(|byte| *byte != 0) {
        Err(LauncherFrameError::ReservedNonZero)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> AppName {
        AppName::new(text.as_bytes()).unwrap()
    }

    /// #600: without `LAUNCH_START` a connection may send only `START_WITH` and `SYSTEM_STOP`.
    #[test]
    fn list_and_start_need_the_start_right_and_start_with_does_not() {
        use clean_slate_capability::Rights;
        let connect = Rights::LAUNCH_CONNECT.bits();
        let full = Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_START).bits();
        for (request, needs) in [
            (LauncherRequest::List, true),
            (LauncherRequest::Start(name("documents")), true),
            (LauncherRequest::StartWith(name("documents")), false),
            (LauncherRequest::SystemStop(StopAction::PowerOff), false),
        ] {
            assert_eq!(request.refused_without_start_right(connect), needs);
            assert!(!request.refused_without_start_right(full));
        }
    }

    /// #628: without `LAUNCH_POWER` only a `SYSTEM_STOP` is refused for want of it.
    #[test]
    fn system_stop_needs_the_power_right_and_nothing_else_does() {
        use clean_slate_capability::Rights;
        let start = Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_START).bits();
        let power = Rights::LAUNCH_CONNECT.union(Rights::LAUNCH_POWER).bits();
        for request in [
            LauncherRequest::List,
            LauncherRequest::Start(name("documents")),
            LauncherRequest::StartWith(name("documents")),
        ] {
            assert!(!request.refused_without_power_right(start));
        }
        let stop = LauncherRequest::SystemStop(StopAction::PowerOff);
        assert!(stop.refused_without_power_right(start));
        assert!(!stop.refused_without_power_right(power));
    }

    #[test]
    fn names_are_printable_ascii_without_spaces_and_bounded() {
        assert_eq!(name("terminal").as_str(), "terminal");
        assert!(AppName::new(b"").is_none());
        assert!(AppName::new(b"two words").is_none());
        assert!(AppName::new(b"tab\t").is_none());
        assert!(AppName::new(&[0xc3, 0xa9]).is_none());
        assert!(AppName::new(&[b'a'; LAUNCHER_NAME_MAX]).is_some());
        assert!(AppName::new(&[b'a'; LAUNCHER_NAME_MAX + 1]).is_none());
    }

    #[test]
    fn requests_round_trip() {
        for request in [
            LauncherRequest::List,
            LauncherRequest::SystemStop(StopAction::Stay),
            LauncherRequest::SystemStop(StopAction::PowerOff),
            LauncherRequest::SystemStop(StopAction::Restart),
            LauncherRequest::Start(name("terminal")),
            LauncherRequest::Start(AppName::new(&[b'z'; LAUNCHER_NAME_MAX]).unwrap()),
            LauncherRequest::StartWith(name("documents")),
        ] {
            assert_eq!(LauncherRequest::decode(&request.encode()), Ok(request));
        }
    }

    #[test]
    fn malformed_requests_are_refused() {
        let mut frame = LauncherRequest::List.encode();
        frame[5] = 1;
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::ReservedNonZero)
        );
        let mut frame = LauncherRequest::Start(name("abc")).encode();
        frame[1] = 0;
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::Name)
        );
        let mut frame = LauncherRequest::Start(name("abc")).encode();
        frame[1] = LAUNCHER_NAME_MAX as u8 + 1;
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::Name)
        );
        let mut frame = LauncherRequest::Start(name("abc")).encode();
        frame[10] = b'x';
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::ReservedNonZero)
        );
        let mut frame = LauncherRequest::Start(name("abc")).encode();
        frame[3] = b' ';
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::Name)
        );
        let mut frame = LauncherRequest::SystemStop(StopAction::PowerOff).encode();
        assert_eq!(frame[1], 1);
        frame[2] = 1;
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::ReservedNonZero)
        );
        let mut frame = LauncherRequest::SystemStop(StopAction::Stay).encode();
        frame[1] = 3;
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::UnknownValue)
        );
        let mut frame = [0u8; PORT_FRAME_BYTES];
        frame[0] = 9;
        assert_eq!(
            LauncherRequest::decode(&frame),
            Err(LauncherFrameError::UnknownKind)
        );
    }

    #[test]
    fn events_round_trip() {
        let entry = AppEntry {
            service: 0x5700,
            state: AppState::Running,
            generation: 3,
            pid: 41,
            name: name("terminal"),
        };
        for event in [
            LauncherEvent::Entry(entry),
            LauncherEvent::Changed(AppEntry {
                state: AppState::Idle,
                pid: 0,
                ..entry
            }),
            LauncherEvent::ListEnd { count: 2 },
            LauncherEvent::StartResult {
                result: StartResult::AlreadyRunning,
                service: 0x5700,
            },
            LauncherEvent::StartResult {
                result: StartResult::UnknownName,
                service: 0,
            },
            LauncherEvent::StartResult {
                result: StartResult::HandOverRefused,
                service: 0x5305,
            },
            LauncherEvent::StopResult(StopResult::Accepted),
            LauncherEvent::StopResult(StopResult::AlreadyStopping),
            LauncherEvent::StopResult(StopResult::Refused),
        ] {
            assert_eq!(LauncherEvent::decode(&event.encode()), Ok(event));
        }
    }

    #[test]
    fn the_entry_layout_is_the_documented_one() {
        let frame = LauncherEvent::Entry(AppEntry {
            service: 0x0102_0304,
            state: AppState::Starting,
            generation: 0x0a0b_0c0d,
            pid: 0x1122_3344_5566_7788,
            name: name("ab"),
        })
        .encode();
        assert_eq!(frame[0], LAUNCHER_EVENT_ENTRY);
        assert_eq!(frame[1], AppState::Starting as u8);
        assert_eq!(frame[2], 2);
        assert_eq!(frame[4..8], [4, 3, 2, 1]);
        assert_eq!(frame[8..12], [0x0d, 0x0c, 0x0b, 0x0a]);
        assert_eq!(frame[16..24], 0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&frame[24..26], b"ab");
        assert!(frame[26..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn unknown_states_and_results_are_refused() {
        let mut frame = LauncherEvent::ListEnd { count: 0 }.encode();
        frame[0] = LAUNCHER_EVENT_START_RESULT;
        frame[1] = 9;
        assert_eq!(
            LauncherEvent::decode(&frame),
            Err(LauncherFrameError::UnknownValue)
        );
        let mut frame = LauncherEvent::Entry(AppEntry {
            service: 1,
            state: AppState::Idle,
            generation: 0,
            pid: 0,
            name: name("a"),
        })
        .encode();
        frame[1] = 5;
        assert_eq!(
            LauncherEvent::decode(&frame),
            Err(LauncherFrameError::UnknownValue)
        );
        for raw in 0..=4 {
            assert_eq!(AppState::from_u8(raw).map(|state| state as u8), Some(raw));
        }
        for raw in 0..=5 {
            assert_eq!(
                StartResult::from_u8(raw).map(|result| result as u8),
                Some(raw)
            );
        }
        assert_eq!(StartResult::from_u8(6), None);
    }
}
