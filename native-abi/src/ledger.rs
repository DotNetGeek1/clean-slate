//! The privacy-ledger query port (#410): what the audit service answers about which app
//! touched which files and network destinations, and what was refused.
//!
//! The audit service registers the one port `ResourceRef::ledger_port()`
//! (`ResourceClass::Ledger`, id `LEDGER_PORT_ID`) for each of its instances and serves it
//! with `AUDIT_READ`. A row with `Grant::LedgerReader` holds a root `LEDGER_READ` capability
//! on it, which lets it ask the requests below and nothing else; it never sees the raw
//! audit stream. The port has no network grant, and nothing in the ledger leaves the machine.
//!
//! A client sends one [`LedgerRequest`] frame and reads the answer before sending the next:
//! up to [`LEDGER_PAGE_ROWS`] row frames, then one [`PageEnd`]. A page that does not hold
//! every row ends with a nonzero [`PageEnd::next`], the cursor to ask with for the rest.
//! A client that sends while an answer is still queued may find it cut short: the service
//! disconnects a connection whose event queue is full (reason [`LEDGER_DISCONNECT_OVERRUN`]).
//!
//! Every row frame starts with its tag byte. Times are [`Seen`] stamps: the boot the
//! record was read in, and the Unix time in nanoseconds when that boot had a wall clock,
//! otherwise the monotonic time since that boot began (#308, fail-closed). A `since` filter
//! compares Unix times; a row last seen without a wall clock is always listed, since its age
//! is unknown.
//!
//! | Row | Tag | Layout (byte offsets) |
//! |-----|-----|-----------------------|
//! | [`AppRow`] | 1 | 2 flags (bit 7 [`LEDGER_FLAG_CLOSED`]), 4 first boot (u16), 6 last boot, 8 app, 16 first ns, 24 last ns, 32 files (u16), 34 destinations, 36 refusals, 40 files rolled off (u64), 48 destinations rolled off, 56 refusals rolled off |
//! | [`FileRow`] | 2 | 1 modes, 2 flags, 3 name length, 4 first boot, 6 last boot, 8 count (u32), 12 object, 20 first ns, 28 last ns, 36 name (28 bytes) |
//! | [`DestinationRow`] | 3 | 1 transport, 2 flags, 3 name length, 4 first boot, 6 last boot, 8 connections closed (lookups for a name), 12 first connections, 16 destination, 24 first ns, 32 last ns, 40 bytes in (u64) and 48 bytes out, or for a name 40 the name (24 bytes) |
//! | [`RefusalRow`] | 4 | 1 class, 2 flags, 3 outcome tag, 4 first boot, 6 last boot, 8 count (u32), 12 target, 20 first ns, 28 last ns, 36 error code, 37 file mode, 40 rights (u32) |
//! | [`PasteRow`] | 5 | 2 flags (bit 7 [`LEDGER_FLAG_CLOSED`]), 4 first boot, 6 last boot, 8 pastes (u32), 12 source app, 20 first ns, 28 last ns, 36 bytes (u64) |
//! | [`ProgramRow`] | 6 | 1 name length, 2 flags (bit 7 [`LEDGER_FLAG_CLOSED`]), 8 app, 16 name (32 bytes) |
//! | [`PageEnd`] | 0x7f | 1 status, 4 next cursor (u32, 0 = no more), 8 rows matching (u32), 16 rows rolled off (u64) |
//!
//! An app is the kernel-attested app word (#478, `crate::spawn`): a manifest row id, or for a
//! spawned program its root row's id and its program number. An [`LedgerQuery::Apps`] answer
//! names each program it lists: a [`ProgramRow`] comes right before that program's [`AppRow`].
//! A [`LedgerQuery::Pastes`] answer names each spawned program a paste came from the same way,
//! right before the [`PasteRow`], when the ledger knows its name. Only `AppRow`s and
//! `PasteRow`s count towards a page and its cursor.
//!
//! Flags: bit 0 the first stamp is wall-clock time, bit 1 the last one is, bit 2 the name
//! was cut, bit 3 the file is gone (its slot has no name now), bit 4 the file is in the
//! `Documents/` folder, bit 5 the name could not be read, bit 6 the refusal is a spawned
//! program's capability refusal (#478): its class is what the program asked for, its target 0
//! (the handles it named are not kept), its outcome why it was refused. Bit 7, on an
//! [`AppRow`] and the [`ProgramRow`] before it, marks a closed summary (#525).
//!
//! A spawned program's summary is keyed by its app word and names the program the number stood
//! for when the summary began. When the program table gives that number another name (a later
//! image), the ledger closes the summary and starts a new one under the new name: the old
//! activity stays under the old name and nothing more is filed into it. An apps listing lists a
//! closed summary too, its [`ProgramRow`] (with the old name) and its [`AppRow`] both flagged
//! [`LEDGER_FLAG_CLOSED`], so a reader never takes it for the live summary of that app word,
//! which may be listed beside it. A pastes answer keeps pastes from a program number under each
//! name apart: a [`PasteRow`] of pastes made under a name the table no longer gives the number,
//! and the [`ProgramRow`] before it with that name (when the ledger still has it), are flagged
//! [`LEDGER_FLAG_CLOSED`]. The other queries answer for the live summary only. A closed
//! summary rolls off like any other app, the one seen longest ago first; when the table gives
//! the number its old name back, the closed summary of that name is opened again.

use crate::port::PORT_FRAME_BYTES;
use crate::spawn::PROGRAM_NAME_MAX;

type Frame = [u8; PORT_FRAME_BYTES];

/// The first four bytes of a request.
pub const LEDGER_REQUEST_MAGIC: [u8; 4] = *b"LDG1";
/// Rows one page holds at most.
pub const LEDGER_PAGE_ROWS: usize = 8;
/// The reason a server disconnect gives when the client's event queue was full.
pub const LEDGER_DISCONNECT_OVERRUN: u32 = 1;
/// Name bytes a [`FileRow`] carries: a whole directory name.
pub const LEDGER_FILE_NAME_BYTES: usize = 28;
/// How much of `name` a ledger file name keeps: all of it when it fits
/// [`LEDGER_FILE_NAME_BYTES`], else the longest prefix that ends on a character boundary of its
/// UTF-8 (on a byte boundary when it is not UTF-8).
pub fn ledger_name_len(name: &[u8]) -> usize {
    if name.len() <= LEDGER_FILE_NAME_BYTES {
        return name.len();
    }
    match core::str::from_utf8(&name[..LEDGER_FILE_NAME_BYTES]) {
        Ok(_) => LEDGER_FILE_NAME_BYTES,
        Err(error) if error.error_len().is_none() => error.valid_up_to(),
        Err(_) => LEDGER_FILE_NAME_BYTES,
    }
}

/// Name bytes a [`DestinationRow`] for a looked-up name carries; a longer name is cut.
pub const LEDGER_LOOKUP_NAME_BYTES: usize = 24;

pub const LEDGER_FLAG_FIRST_WALL: u8 = 1 << 0;
pub const LEDGER_FLAG_LAST_WALL: u8 = 1 << 1;
pub const LEDGER_FLAG_NAME_CUT: u8 = 1 << 2;
pub const LEDGER_FLAG_GONE: u8 = 1 << 3;
pub const LEDGER_FLAG_DOCUMENTS: u8 = 1 << 4;
pub const LEDGER_FLAG_NAME_UNREAD: u8 = 1 << 5;
/// On a [`RefusalRow`]: a capability refusal of a spawned program (#478), not a file or a
/// network destination.
pub const LEDGER_FLAG_CAPABILITY: u8 = 1 << 6;
/// On an [`AppRow`] and the [`ProgramRow`] before it: a closed summary (#525), the activity of
/// a program number under a name the program table no longer gives it.
pub const LEDGER_FLAG_CLOSED: u8 = 1 << 7;
/// On a [`FileRow`] (#561): the file is in the apps folder, not in home. The bit is
/// [`LEDGER_FLAG_CAPABILITY`]'s, which only refusal rows carry.
pub const LEDGER_FLAG_APPS: u8 = 1 << 6;

const TAG_APP: u8 = 1;
const TAG_FILE: u8 = 2;
const TAG_DESTINATION: u8 = 3;
const TAG_REFUSAL: u8 = 4;
const TAG_PASTE: u8 = 5;
const TAG_PROGRAM: u8 = 6;
const TAG_END: u8 = 0x7f;

/// What a request lists.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerQuery {
    /// Every app with activity in the ledger, as [`AppRow`]s.
    Apps = 1,
    /// One app's files, as [`FileRow`]s.
    Files = 2,
    /// One app's network destinations and looked-up names, as [`DestinationRow`]s.
    Destinations = 3,
    /// One app's refusals, as [`RefusalRow`]s.
    Refusals = 4,
    /// The clipboard pastes one app received, by the app they came from, as [`PasteRow`]s
    /// (#507).
    Pastes = 5,
    /// #623: the file repeat accesses the storage service reported it lost before counting
    /// them (its access ledger was full), as the kernel recorded them, naming no app. The
    /// answer is a [`PageEnd`] alone whose `rolled` holds that count; `app` and `cursor` are
    /// ignored.
    RepeatsLost = 7,
}

impl LedgerQuery {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Apps),
            2 => Some(Self::Files),
            3 => Some(Self::Destinations),
            4 => Some(Self::Refusals),
            5 => Some(Self::Pastes),
            7 => Some(Self::RepeatsLost),
            _ => None,
        }
    }
}

/// One request: 0 magic, 4 query, 8 cursor (u32), 16 app (ignored for [`LedgerQuery::Apps`]),
/// 24 since (Unix ns, 0 for everything); the rest zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerRequest {
    pub query: LedgerQuery,
    /// Rows to skip: 0 for the first page, then the last page's [`PageEnd::next`].
    pub cursor: u32,
    /// The app (manifest row id) whose rows to list.
    pub app: u64,
    /// List only rows last seen at or after this Unix time (ns); 0 lists all.
    pub since_unix_ns: u64,
}

impl LedgerRequest {
    pub const fn new(query: LedgerQuery, app: u64) -> Self {
        Self {
            query,
            cursor: 0,
            app,
            since_unix_ns: 0,
        }
    }

    pub fn encode(&self) -> Frame {
        let mut frame = [0u8; PORT_FRAME_BYTES];
        frame[..4].copy_from_slice(&LEDGER_REQUEST_MAGIC);
        frame[4] = self.query as u8;
        frame[8..12].copy_from_slice(&self.cursor.to_le_bytes());
        frame[16..24].copy_from_slice(&self.app.to_le_bytes());
        frame[24..32].copy_from_slice(&self.since_unix_ns.to_le_bytes());
        frame
    }

    /// `None` for a frame that is not a well-formed request.
    pub fn decode(frame: &Frame) -> Option<Self> {
        if frame[..4] != LEDGER_REQUEST_MAGIC
            || frame[5..8].iter().any(|&b| b != 0)
            || frame[12..16].iter().any(|&b| b != 0)
            || frame[32..].iter().any(|&b| b != 0)
        {
            return None;
        }
        Some(Self {
            query: LedgerQuery::from_u8(frame[4])?,
            cursor: u32_at(frame, 8),
            app: u64_at(frame, 16),
            since_unix_ns: u64_at(frame, 24),
        })
    }
}

/// #624: the request byte (offset 4, where a [`LedgerRequest`] has its query) of a
/// [`ClearNamesRequest`]. No [`LedgerQuery`] has it, so a reader's decode refuses the frame.
pub const LEDGER_OP_CLEAR_NAMES: u8 = 6;

/// Which kept file names a [`ClearNamesRequest`] clears (#624).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearScope {
    /// Every app's.
    All = 1,
    /// One app's.
    App = 2,
    /// One file of one app.
    File = 3,
}

impl ClearScope {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::All),
            2 => Some(Self::App),
            3 => Some(Self::File),
            _ => None,
        }
    }
}

/// #624: ask the audit service to forget the names it keeps for gone files (the names an app's
/// own folder gave them, #573). It needs `Rights::LEDGER_CLEAR` on the ledger port beside
/// `LEDGER_READ`; only the native shells' `Grant::LedgerClearer` gives it. The kernel looks at
/// every such request when the audit service receives it and records it, allowed or refused
/// (`kernel/src/service/ledger_clear.rs`), so the clear itself is on the audit chain. The
/// record names the requester, the ledger port and the `ledger_clear` right, and nothing of
/// the request: not its scope, app or file id, and never a name.
///
/// Frame: 0 magic, 4 [`LEDGER_OP_CLEAR_NAMES`], 5 scope, 16 app (0 for [`ClearScope::All`]),
/// 24 object (the file's store id, 0 unless [`ClearScope::File`]); the rest zero. The answer is
/// one [`PageEnd`]: `matching` the names cleared, or status [`LedgerStatus::Refused`] without
/// the right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClearNamesRequest {
    pub scope: ClearScope,
    pub app: u64,
    pub object: u64,
}

impl ClearNamesRequest {
    pub fn encode(&self) -> Frame {
        let mut frame = [0u8; PORT_FRAME_BYTES];
        frame[..4].copy_from_slice(&LEDGER_REQUEST_MAGIC);
        frame[4] = LEDGER_OP_CLEAR_NAMES;
        frame[5] = self.scope as u8;
        frame[16..24].copy_from_slice(&self.app.to_le_bytes());
        frame[24..32].copy_from_slice(&self.object.to_le_bytes());
        frame
    }

    /// `None` for a frame that is not a well-formed clear: a scope with an app or object it
    /// does not take, or a nonzero byte outside the fields.
    pub fn decode(frame: &Frame) -> Option<Self> {
        if !Self::is_clear(frame)
            || frame[6..16].iter().any(|&b| b != 0)
            || frame[32..].iter().any(|&b| b != 0)
        {
            return None;
        }
        let request = Self {
            scope: ClearScope::from_u8(frame[5])?,
            app: u64_at(frame, 16),
            object: u64_at(frame, 24),
        };
        let fits = match request.scope {
            ClearScope::All => request.app == 0 && request.object == 0,
            ClearScope::App => request.app != 0 && request.object == 0,
            ClearScope::File => request.app != 0 && request.object != 0,
        };
        fits.then_some(request)
    }

    /// Whether `frame` asks for a clear at all, well formed or not: the magic and the clear
    /// byte. The kernel records every such request, so a malformed one is no way around the
    /// record.
    pub fn is_clear(frame: &Frame) -> bool {
        frame[..4] == LEDGER_REQUEST_MAGIC && frame[4] == LEDGER_OP_CLEAR_NAMES
    }

    /// How the request `frame`, from a connection whose capability holds `rights` (the bits on
    /// the request's kernel envelope), is judged: `None` when it is no clear; refused without
    /// `LEDGER_CLEAR`, whatever else it holds; else allowed when well formed, malformed
    /// otherwise. The kernel records the refused and allowed ones when the audit service
    /// receives them, and the service answers by this same judgement, so the two agree.
    pub fn judge(frame: &Frame, rights: u32) -> Option<ClearJudgement> {
        if !Self::is_clear(frame) {
            return None;
        }
        if rights & clean_slate_capability::Rights::LEDGER_CLEAR.bits() == 0 {
            return Some(ClearJudgement::Refused);
        }
        Some(Self::decode(frame).map_or(ClearJudgement::Malformed, ClearJudgement::Allowed))
    }
}

/// [`ClearNamesRequest::judge`]'s answer for a clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearJudgement {
    /// The connection lacks `LEDGER_CLEAR`.
    Refused,
    /// The connection holds it, and the frame is no well-formed clear.
    Malformed,
    Allowed(ClearNamesRequest),
}

/// When a row's first or last record was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The audit store's boot number (1 for the first boot it kept).
    pub boot: u16,
    /// Unix ns when `wall`, otherwise monotonic ns since that boot began.
    pub ns: u64,
    pub wall: bool,
}

impl Seen {
    /// Whether a row last seen at `self` is listed by a request with `since_unix_ns`.
    pub const fn listed_since(&self, since_unix_ns: u64) -> bool {
        since_unix_ns == 0 || !self.wall || self.ns >= since_unix_ns
    }
}

fn put_seen(frame: &mut Frame, flags: &mut u8, first: Seen, last: Seen, boots: usize, ns: usize) {
    frame[boots..boots + 2].copy_from_slice(&first.boot.to_le_bytes());
    frame[boots + 2..boots + 4].copy_from_slice(&last.boot.to_le_bytes());
    frame[ns..ns + 8].copy_from_slice(&first.ns.to_le_bytes());
    frame[ns + 8..ns + 16].copy_from_slice(&last.ns.to_le_bytes());
    if first.wall {
        *flags |= LEDGER_FLAG_FIRST_WALL;
    }
    if last.wall {
        *flags |= LEDGER_FLAG_LAST_WALL;
    }
}

fn get_seen(frame: &Frame, flags: u8, boots: usize, ns: usize) -> (Seen, Seen) {
    (
        Seen {
            boot: u16_at(frame, boots),
            ns: u64_at(frame, ns),
            wall: flags & LEDGER_FLAG_FIRST_WALL != 0,
        },
        Seen {
            boot: u16_at(frame, boots + 2),
            ns: u64_at(frame, ns + 8),
            wall: flags & LEDGER_FLAG_LAST_WALL != 0,
        },
    )
}

/// One app with activity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppRow {
    /// The app word, the kernel-attested identity its records carry: the manifest row id, with
    /// the program number for a spawned program (#478).
    pub app: u64,
    pub first: Seen,
    pub last: Seen,
    pub files: u16,
    pub destinations: u16,
    pub refusals: u16,
    pub files_rolled: u64,
    pub destinations_rolled: u64,
    pub refusals_rolled: u64,
    /// A closed summary ([`LEDGER_FLAG_CLOSED`], #525), not the app word's live one.
    pub closed: bool,
}

/// The name of the spawned program an app word names (#478), as the ledger keeps it: the
/// program-table name, or later a package name. Sent right before the program's [`AppRow`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgramRow {
    pub app: u64,
    pub name: [u8; PROGRAM_NAME_MAX],
    pub name_len: u8,
    /// The name of a closed summary ([`LEDGER_FLAG_CLOSED`], #525): what the number stood for
    /// before the program table gave it another name.
    pub closed: bool,
}

impl ProgramRow {
    /// The row for `app` named `name` (cut to [`PROGRAM_NAME_MAX`] bytes).
    pub fn new(app: u64, name: &[u8]) -> Self {
        let len = name.len().min(PROGRAM_NAME_MAX);
        let mut row = Self {
            app,
            name_len: len as u8,
            ..Self::default()
        };
        row.name[..len].copy_from_slice(&name[..len]);
        row
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(PROGRAM_NAME_MAX)]
    }
}

/// One file an app touched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileRow {
    pub object: u64,
    /// Bit `m` is set when the app accessed it in `FileAccess` mode `m` (0 read .. 4 rename).
    pub modes: u8,
    /// Accesses recorded (saturating).
    pub count: u32,
    pub first: Seen,
    pub last: Seen,
    /// [`LEDGER_FLAG_GONE`], [`LEDGER_FLAG_DOCUMENTS`], [`LEDGER_FLAG_NAME_UNREAD`],
    /// [`LEDGER_FLAG_APPS`] (#561), and (#573) [`LEDGER_FLAG_NAME_CUT`] when the name was
    /// longer than [`LEDGER_FILE_NAME_BYTES`] and is cut at a character boundary.
    pub name_flags: u8,
    pub name: [u8; LEDGER_FILE_NAME_BYTES],
    pub name_len: u8,
}

impl FileRow {
    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(LEDGER_FILE_NAME_BYTES)]
    }
}

/// One network destination an app connected to or accepted from, or one name it looked up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestinationRow {
    /// `NetDestination` encoding; for a looked-up name a `Resolve` destination holding the
    /// latest first answer's address.
    pub destination: u64,
    /// Connections closed (for a name: lookups), summed over the records.
    pub connections: u32,
    /// First connections: one per service instance that saw the app reach it.
    pub opens: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub first: Seen,
    pub last: Seen,
    pub name: [u8; LEDGER_LOOKUP_NAME_BYTES],
    pub name_len: u8,
    pub name_cut: bool,
}

impl DestinationRow {
    /// Whether the row is a looked-up name rather than a connection's destination.
    pub const fn is_lookup(&self) -> bool {
        (self.destination >> 48) as u8 == 0
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(LEDGER_LOOKUP_NAME_BYTES)]
    }
}

/// One kind of refusal of one app, for one target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefusalRow {
    /// `ResourceClass` of what was refused: `Network` or `PersistentObject`.
    pub class: u8,
    /// The record's `AuditOutcome` tag and error code.
    pub outcome_tag: u8,
    pub error_code: u8,
    /// The destination (`NetDestination` encoding) or object.
    pub target: u64,
    pub rights: u32,
    /// For a file, the `FileAccess` mode asked for.
    pub mode: u8,
    pub count: u32,
    pub first: Seen,
    pub last: Seen,
    /// A spawned program's capability refusal ([`LEDGER_FLAG_CAPABILITY`]).
    pub capability: bool,
}

/// Clipboard text one app received from another (#507): how many pastes and how many bytes,
/// never the text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasteRow {
    /// The app that set the text: its app word, a manifest row id with the program number for
    /// a spawned program (#478); 0 when it had none.
    pub source: u64,
    /// Pastes recorded (saturating).
    pub count: u32,
    /// Bytes pasted, summed.
    pub bytes: u64,
    pub first: Seen,
    pub last: Seen,
    /// Pastes from a spawned program under a name the program table no longer gives its number
    /// ([`LEDGER_FLAG_CLOSED`], #525); the [`ProgramRow`] before it, when the ledger still
    /// has that name, gives it.
    pub closed: bool,
}

/// The end of one page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageEnd {
    pub status: LedgerStatus,
    /// The cursor for the next page, or 0 when this page held the last row.
    pub next: u32,
    /// Rows the request matches in all.
    pub matching: u32,
    /// Rows the list has rolled off over its life (apps for [`LedgerQuery::Apps`]); for
    /// [`LedgerQuery::RepeatsLost`], the repeats lost (#623).
    pub rolled: u64,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LedgerStatus {
    #[default]
    Ok = 0,
    /// The ledger has no such app.
    NoSuchApp = 1,
    /// The frame was not a well-formed request.
    BadRequest = 2,
    /// The ledger is not loaded (the store failed); nothing can be listed.
    Unavailable = 3,
    /// #624: a [`ClearNamesRequest`] on a connection whose capability lacks
    /// `Rights::LEDGER_CLEAR`. Nothing was cleared; the kernel recorded the refusal.
    Refused = 4,
}

impl LedgerStatus {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::NoSuchApp),
            2 => Some(Self::BadRequest),
            3 => Some(Self::Unavailable),
            4 => Some(Self::Refused),
            _ => None,
        }
    }
}

/// One frame of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerRow {
    App(AppRow),
    Program(ProgramRow),
    File(FileRow),
    Destination(DestinationRow),
    Refusal(RefusalRow),
    End(PageEnd),
    Paste(PasteRow),
}

impl LedgerRow {
    pub fn encode(&self) -> Frame {
        let mut f = [0u8; PORT_FRAME_BYTES];
        let mut flags = 0u8;
        match self {
            Self::App(row) => {
                f[0] = TAG_APP;
                put_seen(&mut f, &mut flags, row.first, row.last, 4, 16);
                f[8..16].copy_from_slice(&row.app.to_le_bytes());
                f[32..34].copy_from_slice(&row.files.to_le_bytes());
                f[34..36].copy_from_slice(&row.destinations.to_le_bytes());
                f[36..38].copy_from_slice(&row.refusals.to_le_bytes());
                f[40..48].copy_from_slice(&row.files_rolled.to_le_bytes());
                f[48..56].copy_from_slice(&row.destinations_rolled.to_le_bytes());
                f[56..64].copy_from_slice(&row.refusals_rolled.to_le_bytes());
                if row.closed {
                    flags |= LEDGER_FLAG_CLOSED;
                }
            }
            Self::Program(row) => {
                f[0] = TAG_PROGRAM;
                let name = row.name();
                f[1] = name.len() as u8;
                f[8..16].copy_from_slice(&row.app.to_le_bytes());
                f[16..16 + name.len()].copy_from_slice(name);
                if row.closed {
                    flags |= LEDGER_FLAG_CLOSED;
                }
            }
            Self::File(row) => {
                f[0] = TAG_FILE;
                f[1] = row.modes;
                flags = row.name_flags
                    & (LEDGER_FLAG_GONE
                        | LEDGER_FLAG_DOCUMENTS
                        | LEDGER_FLAG_NAME_UNREAD
                        | LEDGER_FLAG_APPS
                        | LEDGER_FLAG_NAME_CUT);
                let len = usize::from(row.name_len).min(LEDGER_FILE_NAME_BYTES);
                f[3] = len as u8;
                put_seen(&mut f, &mut flags, row.first, row.last, 4, 20);
                f[8..12].copy_from_slice(&row.count.to_le_bytes());
                f[12..20].copy_from_slice(&row.object.to_le_bytes());
                f[36..36 + len].copy_from_slice(&row.name[..len]);
            }
            Self::Destination(row) => {
                f[0] = TAG_DESTINATION;
                f[1] = (row.destination >> 48) as u8;
                put_seen(&mut f, &mut flags, row.first, row.last, 4, 24);
                f[8..12].copy_from_slice(&row.connections.to_le_bytes());
                f[12..16].copy_from_slice(&row.opens.to_le_bytes());
                f[16..24].copy_from_slice(&row.destination.to_le_bytes());
                if row.is_lookup() {
                    let len = usize::from(row.name_len).min(LEDGER_LOOKUP_NAME_BYTES);
                    f[3] = len as u8;
                    f[40..40 + len].copy_from_slice(&row.name[..len]);
                    if row.name_cut {
                        flags |= LEDGER_FLAG_NAME_CUT;
                    }
                } else {
                    f[40..48].copy_from_slice(&row.bytes_in.to_le_bytes());
                    f[48..56].copy_from_slice(&row.bytes_out.to_le_bytes());
                }
            }
            Self::Refusal(row) => {
                f[0] = TAG_REFUSAL;
                f[1] = row.class;
                f[3] = row.outcome_tag;
                if row.capability {
                    flags |= LEDGER_FLAG_CAPABILITY;
                }
                put_seen(&mut f, &mut flags, row.first, row.last, 4, 20);
                f[8..12].copy_from_slice(&row.count.to_le_bytes());
                f[12..20].copy_from_slice(&row.target.to_le_bytes());
                f[36] = row.error_code;
                f[37] = row.mode;
                f[40..44].copy_from_slice(&row.rights.to_le_bytes());
            }
            Self::Paste(row) => {
                f[0] = TAG_PASTE;
                put_seen(&mut f, &mut flags, row.first, row.last, 4, 20);
                f[8..12].copy_from_slice(&row.count.to_le_bytes());
                f[12..20].copy_from_slice(&row.source.to_le_bytes());
                f[36..44].copy_from_slice(&row.bytes.to_le_bytes());
                if row.closed {
                    flags |= LEDGER_FLAG_CLOSED;
                }
            }
            Self::End(end) => {
                f[0] = TAG_END;
                f[1] = end.status as u8;
                f[4..8].copy_from_slice(&end.next.to_le_bytes());
                f[8..12].copy_from_slice(&end.matching.to_le_bytes());
                f[16..24].copy_from_slice(&end.rolled.to_le_bytes());
            }
        }
        f[2] = flags;
        f
    }

    /// `None` for a frame no server writes.
    pub fn decode(f: &Frame) -> Option<Self> {
        let flags = f[2];
        Some(match f[0] {
            TAG_APP => {
                let (first, last) = get_seen(f, flags, 4, 16);
                Self::App(AppRow {
                    app: u64_at(f, 8),
                    first,
                    last,
                    files: u16_at(f, 32),
                    destinations: u16_at(f, 34),
                    refusals: u16_at(f, 36),
                    files_rolled: u64_at(f, 40),
                    destinations_rolled: u64_at(f, 48),
                    refusals_rolled: u64_at(f, 56),
                    closed: flags & LEDGER_FLAG_CLOSED != 0,
                })
            }
            TAG_PROGRAM => {
                let len = usize::from(f[1]);
                if len > PROGRAM_NAME_MAX {
                    return None;
                }
                let mut row = ProgramRow::new(u64_at(f, 8), &f[16..16 + len]);
                row.closed = flags & LEDGER_FLAG_CLOSED != 0;
                Self::Program(row)
            }
            TAG_FILE => {
                let (first, last) = get_seen(f, flags, 4, 20);
                let len = usize::from(f[3]);
                if len > LEDGER_FILE_NAME_BYTES {
                    return None;
                }
                let mut name = [0u8; LEDGER_FILE_NAME_BYTES];
                name[..len].copy_from_slice(&f[36..36 + len]);
                Self::File(FileRow {
                    object: u64_at(f, 12),
                    modes: f[1],
                    count: u32_at(f, 8),
                    first,
                    last,
                    name_flags: flags
                        & (LEDGER_FLAG_GONE
                            | LEDGER_FLAG_DOCUMENTS
                            | LEDGER_FLAG_NAME_UNREAD
                            | LEDGER_FLAG_APPS
                            | LEDGER_FLAG_NAME_CUT),
                    name,
                    name_len: len as u8,
                })
            }
            TAG_DESTINATION => {
                let (first, last) = get_seen(f, flags, 4, 24);
                let mut row = DestinationRow {
                    destination: u64_at(f, 16),
                    connections: u32_at(f, 8),
                    opens: u32_at(f, 12),
                    first,
                    last,
                    ..DestinationRow::default()
                };
                if row.is_lookup() {
                    let len = usize::from(f[3]);
                    if len > LEDGER_LOOKUP_NAME_BYTES {
                        return None;
                    }
                    row.name[..len].copy_from_slice(&f[40..40 + len]);
                    row.name_len = len as u8;
                    row.name_cut = flags & LEDGER_FLAG_NAME_CUT != 0;
                } else {
                    row.bytes_in = u64_at(f, 40);
                    row.bytes_out = u64_at(f, 48);
                }
                Self::Destination(row)
            }
            TAG_REFUSAL => {
                let (first, last) = get_seen(f, flags, 4, 20);
                Self::Refusal(RefusalRow {
                    class: f[1],
                    outcome_tag: f[3],
                    error_code: f[36],
                    target: u64_at(f, 12),
                    rights: u32_at(f, 40),
                    mode: f[37],
                    count: u32_at(f, 8),
                    first,
                    last,
                    capability: flags & LEDGER_FLAG_CAPABILITY != 0,
                })
            }
            TAG_PASTE => {
                let (first, last) = get_seen(f, flags, 4, 20);
                Self::Paste(PasteRow {
                    source: u64_at(f, 12),
                    count: u32_at(f, 8),
                    bytes: u64_at(f, 36),
                    first,
                    last,
                    closed: flags & LEDGER_FLAG_CLOSED != 0,
                })
            }
            TAG_END => Self::End(PageEnd {
                status: LedgerStatus::from_u8(f[1])?,
                next: u32_at(f, 4),
                matching: u32_at(f, 8),
                rolled: u64_at(f, 16),
            }),
            _ => return None,
        })
    }
}

fn u16_at(f: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([f[at], f[at + 1]])
}

fn u32_at(f: &[u8], at: usize) -> u32 {
    let mut le = [0u8; 4];
    le.copy_from_slice(&f[at..at + 4]);
    u32::from_le_bytes(le)
}

fn u64_at(f: &[u8], at: usize) -> u64 {
    let mut le = [0u8; 8];
    le.copy_from_slice(&f[at..at + 8]);
    u64::from_le_bytes(le)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(boot: u16, ns: u64, wall: bool) -> Seen {
        Seen { boot, ns, wall }
    }

    #[test]
    fn requests_round_trip_and_junk_is_refused() {
        let mut request = LedgerRequest::new(LedgerQuery::Files, 0x5400);
        request.cursor = 8;
        request.since_unix_ns = 1_700_000_000_000_000_000;
        let frame = request.encode();
        assert_eq!(LedgerRequest::decode(&frame), Some(request));
        let mut pastes = LedgerRequest::new(LedgerQuery::Pastes, 0x5306);
        pastes.cursor = 8;
        assert_eq!(LedgerRequest::decode(&pastes.encode()), Some(pastes));
        // #623: the repeats-lost query.
        let lost = LedgerRequest::new(LedgerQuery::RepeatsLost, 0);
        assert_eq!(LedgerRequest::decode(&lost.encode()), Some(lost));
        // #656: no query shares the clear's request byte. RepeatsLost once did (both were
        // 6), so the audit service judged every repeats-lost query a malformed clear and the
        // kernel recorded it as a clear request: `ledger` never showed the count in a boot.
        for raw in 0..=u8::MAX {
            if let Some(query) = LedgerQuery::from_u8(raw) {
                assert_ne!(query as u8, LEDGER_OP_CLEAR_NAMES, "{query:?}");
                let frame = LedgerRequest::new(query, 0x5400).encode();
                assert!(!ClearNamesRequest::is_clear(&frame), "{query:?}");
            }
        }
        let mut bad = frame;
        bad[4] = 9;
        assert_eq!(LedgerRequest::decode(&bad), None);
        let mut bad = frame;
        bad[40] = 1;
        assert_eq!(LedgerRequest::decode(&bad), None);
        let mut bad = frame;
        bad[0] = b'X';
        assert_eq!(LedgerRequest::decode(&bad), None);
    }

    /// #624: a clear round-trips, a reader's decode refuses it, and a scope with fields it does
    /// not take is refused; any frame with the clear byte is a clear to the kernel.
    #[test]
    fn clear_requests_round_trip_and_ill_fitting_ones_are_refused() {
        let cases = [
            ClearNamesRequest {
                scope: ClearScope::All,
                app: 0,
                object: 0,
            },
            ClearNamesRequest {
                scope: ClearScope::App,
                app: 0x5306,
                object: 0,
            },
            ClearNamesRequest {
                scope: ClearScope::File,
                app: 0x5306,
                object: 0x8000_0000_0000_000b,
            },
        ];
        for request in cases {
            let frame = request.encode();
            assert_eq!(ClearNamesRequest::decode(&frame), Some(request));
            assert!(ClearNamesRequest::is_clear(&frame));
            assert_eq!(LedgerRequest::decode(&frame), None, "not a query");
        }
        let ill = [
            (ClearScope::All, 5, 0),
            (ClearScope::All, 0, 5),
            (ClearScope::App, 0, 0),
            (ClearScope::App, 5, 5),
            (ClearScope::File, 0, 5),
            (ClearScope::File, 5, 0),
        ];
        for (scope, app, object) in ill {
            let frame = ClearNamesRequest { scope, app, object }.encode();
            assert_eq!(ClearNamesRequest::decode(&frame), None, "{scope:?}");
            assert!(ClearNamesRequest::is_clear(&frame));
        }
        let good = cases[2].encode();
        for at in [5, 6, 15, 32, 63] {
            let mut bad = good;
            bad[at] = if at == 5 { 9 } else { 1 };
            assert_eq!(ClearNamesRequest::decode(&bad), None, "byte {at}");
        }
        let query = LedgerRequest::new(LedgerQuery::Files, 0x5306).encode();
        assert!(!ClearNamesRequest::is_clear(&query));
        assert_eq!(LedgerStatus::from_u8(4), Some(LedgerStatus::Refused));
        assert_eq!(LedgerStatus::from_u8(5), None);
    }

    /// #624: the clear right decides first; a query is no clear whatever the rights.
    #[test]
    fn a_clear_is_judged_on_the_envelopes_rights() {
        use clean_slate_capability::Rights;
        let read = Rights::LEDGER_READ.bits();
        let clear = Rights::LEDGER_READ.union(Rights::LEDGER_CLEAR).bits();
        let request = ClearNamesRequest {
            scope: ClearScope::App,
            app: 0x5306,
            object: 0,
        };
        let frame = request.encode();
        assert_eq!(
            ClearNamesRequest::judge(&frame, read),
            Some(ClearJudgement::Refused)
        );
        assert_eq!(
            ClearNamesRequest::judge(&frame, clear),
            Some(ClearJudgement::Allowed(request))
        );
        let mut bad = frame;
        bad[40] = 1;
        assert_eq!(
            ClearNamesRequest::judge(&bad, read),
            Some(ClearJudgement::Refused),
            "malformed without the right is still a refused clear"
        );
        assert_eq!(
            ClearNamesRequest::judge(&bad, clear),
            Some(ClearJudgement::Malformed)
        );
        let query = LedgerRequest::new(LedgerQuery::Files, 0x5306).encode();
        assert_eq!(ClearNamesRequest::judge(&query, clear), None);
        assert_eq!(ClearNamesRequest::judge(&query, 0), None);
    }

    #[test]
    fn every_row_round_trips() {
        let mut name = [0u8; LEDGER_FILE_NAME_BYTES];
        name[..27].copy_from_slice(&[b'n'; 27]);
        let mut lookup = [0u8; LEDGER_LOOKUP_NAME_BYTES];
        lookup[..11].copy_from_slice(b"example.com");
        let rows = [
            LedgerRow::App(AppRow {
                app: 0x5400,
                first: seen(1, 5, false),
                last: seen(2, 1_700_000_000_000_000_000, true),
                files: 3,
                destinations: 2,
                refusals: 1,
                files_rolled: 7,
                destinations_rolled: 8,
                refusals_rolled: 9,
                closed: false,
            }),
            LedgerRow::App(AppRow {
                app: 0x2_0000_5400,
                refusals: 1,
                closed: true,
                ..AppRow::default()
            }),
            LedgerRow::Program(ProgramRow {
                closed: true,
                ..ProgramRow::new(0x2_0000_5400, b"a")
            }),
            LedgerRow::Program(ProgramRow::new(0x2_0000_5400, &[b'p'; PROGRAM_NAME_MAX])),
            LedgerRow::Program(ProgramRow::new(0x1_0000_5400, b"hello")),
            LedgerRow::File(FileRow {
                object: 0x4D0101,
                modes: 0b11,
                count: 42,
                first: seen(1, 10, true),
                last: seen(3, 20, true),
                name_flags: LEDGER_FLAG_DOCUMENTS,
                name,
                name_len: 27,
            }),
            LedgerRow::Destination(DestinationRow {
                destination: (1u64 << 48) | (0x0a00_0202u64 << 16) | 80,
                connections: 4,
                opens: 1,
                bytes_in: u64::from(u32::MAX) + 5,
                bytes_out: 9,
                first: seen(1, 1, false),
                last: seen(1, 2, false),
                ..DestinationRow::default()
            }),
            LedgerRow::Destination(DestinationRow {
                destination: 0x0a00_0202u64 << 16,
                connections: 2,
                first: seen(1, 1, false),
                last: seen(1, 2, false),
                name: lookup,
                name_len: 11,
                name_cut: true,
                ..DestinationRow::default()
            }),
            LedgerRow::Refusal(RefusalRow {
                class: 7,
                outcome_tag: 2,
                error_code: 5,
                target: 99,
                rights: 1 << 10,
                mode: 0,
                count: 3,
                first: seen(1, 1, true),
                last: seen(1, 2, false),
                capability: false,
            }),
            LedgerRow::Refusal(RefusalRow {
                class: 2,
                outcome_tag: 1,
                error_code: 1,
                count: 1280,
                first: seen(1, 1, true),
                last: seen(1, 2, true),
                capability: true,
                ..RefusalRow::default()
            }),
            LedgerRow::Paste(PasteRow {
                source: 0x5305,
                count: 3,
                bytes: 16_384 * 3,
                first: seen(1, 1, true),
                last: seen(2, 9, false),
                closed: false,
            }),
            LedgerRow::Paste(PasteRow {
                source: 0x2_0000_5400,
                count: 1,
                closed: true,
                ..PasteRow::default()
            }),
            LedgerRow::End(PageEnd {
                status: LedgerStatus::NoSuchApp,
                next: 16,
                matching: 20,
                rolled: 2,
            }),
        ];
        for row in rows {
            assert_eq!(LedgerRow::decode(&row.encode()), Some(row), "{row:?}");
        }
        assert_eq!(LedgerRow::decode(&[0u8; PORT_FRAME_BYTES]), None);
        let mut long = LedgerRow::Program(ProgramRow::new(1, b"x")).encode();
        long[1] = PROGRAM_NAME_MAX as u8 + 1;
        assert_eq!(LedgerRow::decode(&long), None);
    }

    #[test]
    fn since_lists_rows_without_a_clock() {
        assert!(seen(1, 5, false).listed_since(100));
        assert!(!seen(1, 5, true).listed_since(100));
        assert!(seen(1, 100, true).listed_since(100));
        assert!(seen(1, 0, true).listed_since(0));
    }
}
