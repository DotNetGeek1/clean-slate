//! #410: the privacy ledger's index, kept by the audit service next to its hash chain.
//!
//! The chain (`audit_store`) stays the record of truth. The index summarises the privacy
//! ledger's records in it per app, keyed by the kernel-attested app (the manifest row id), so a
//! summary outlives pids and reboots:
//!
//! - files: object, the modes it was accessed in, first and last seen, count (#409);
//! - destinations: destination, transport, first and last seen, first connections, closed
//!   connections and the bytes they moved, and names looked up with their lookup count (#408);
//! - refusals: class, outcome, target, first and last seen, count. Those are the refusals the
//!   kernel attributes to an app: a directory capability refusing a file (#409) and the network
//!   policy refusing a destination (#221 stage E); and a spawned program's capability refusals
//!   (#478), which name only the program's pid and its program number, filed under the app
//!   the kernel's launch record of that pid gave it, one entry per class and outcome. A row's
//!   own capability denials name only a pid and stay in the chain alone.
//! - pastes (#507): the apps it received clipboard text from, with how many pastes and how
//!   many bytes, first and last seen. Never the text. The source is an app word like any
//!   other, so a paste from a spawned program names that program (#478).
//!
//! Each app has [`LEDGER_FILES_PER_APP`] files, [`LEDGER_DESTINATIONS_PER_APP`] destinations
//! and [`LEDGER_REFUSALS_PER_APP`] refusals at most; a new entry in a full list replaces the
//! entry seen longest ago, and the list counts what it rolled off. The index holds
//! [`LEDGER_MAX_APPS`] apps; a new app replaces the one seen longest ago, counted in
//! [`LedgerIndex::apps_rolled`].
//!
//! A spawned program (#478) is an app of its own: its records carry the app word of its root
//! row and its program number (`clean_slate_native_abi::spawn`), so it gets its own summary,
//! which keeps the program's name next to the number ([`AppSummary::program_name`]): the
//! program-table entry's name when the summary began. A row's own summary has no program.
//!
//! The index persists across images, and a later image may give a program number to another
//! program (#525). Activity of a number whose live summary names the program differently from
//! the program table now closes that summary ([`AppSummary::is_closed`]) and goes to one under
//! the table's name: a closed summary of that name opened again, or a new one. A closed
//! summary keeps everything filed under the old name, takes nothing more, and takes a slot like
//! any app: it rolls off when it is the app seen longest ago, counted in
//! [`LedgerIndex::apps_rolled`]. [`LedgerIndex::app`] answers with live summaries only; the
//! ledger port lists closed ones flagged as such. A summary whose name the table no longer
//! gives is closed as soon as the index is loaded. Pastes from a program are filed by their
//! source and the program's name when it made them ([`PasteEntry::source_name`]), so a
//! receiving app's pastes from a number under an earlier name stay in their own entry, named
//! and flagged closed, apart from those made under the current name. An index rebuilt from the chain cannot tell
//! the images apart (records carry the number alone), so it files the chain's activity of a
//! number under the name the table gives it now.
//!
//! On disk ([`LEDGER_INDEX_NAME`] in the audit store) the index is a
//! [`LEDGER_HEADER_BYTES`]-byte header naming the chain position it summarises (segment,
//! records, head hash), then one [`LEDGER_SLOT_BYTES`]-byte slot per app: its
//! [`LEDGER_APP_BLOCK_BYTES`]-byte block, then (since version 2, #507) its
//! [`LEDGER_PASTE_BLOCK_BYTES`]-byte paste block. Version 3 (#478) keeps that layout and adds
//! the program name to the block's head, in bytes versions 1 and 2 leave zero, and the
//! unfiled refusal count to the header. Version 4 (#525) adds the closed mark to the block's
//! head, and each paste entry's source name tag (paste entry bytes 24..32), in bytes earlier
//! versions leave zero; an earlier index's paste entries take the name the table gives their
//! source at open; the version changes so that an image from
//! before it, which would take a closed summary for a live one, rebuilds its index from the
//! chain instead of reading it. Version 5 (#561) adds, between the header and the first slot,
//! the installed programs' names ([`LEDGER_NAMES_BLOCK_BYTES`], `installed`). A version 1
//! index (app blocks alone), a version 2, a version 3 and a version 4 one still open as they
//! are, with no pastes for version 1, every block a row's before version 3, none closed before
//! version 4 and no installed names before version 5; the index is then rewritten whole as
//! version 5. Version 6 (#573) adds, after each slot's paste block, the names the index last
//! saw its files under ([`LEDGER_FILE_NAMES_BLOCK_BYTES`], [`KnownName`]); an index of an
//! earlier version opens with none learned, and is rewritten whole as version 6. Version 7
//! (#623) keeps version 6's layout and adds to the header, in bytes earlier versions leave
//! zero, the count of file repeats the storage service reported lost
//! ([`LedgerIndex::repeats_lost`]); an index of an earlier version opens with none, and is
//! rewritten whole as version 7. An image from before version 7 does not read a version 7
//! index: it rebuilds its index from the chain. See `ledger_store` for how it is kept in step
//! with the chain.
//!
//! **Names of an app's own files that are gone (#573).** The ledger keeps store ids, and the
//! storage service records ids only: a file's name is looked up in home when the ledger is
//! asked (`ledger_query`). A file deleted or replaced since (a Save in Documents renames a new
//! file over the old one, and the old object is deleted) has no name there any more. So after
//! each drain the audit service walks the app's own folders (the Documents folder, from its
//! fixed id; the apps folder) for the files an app reached through that folder's own
//! capability and that had new activity ([`LedgerIndex::learn_names`]: one walk per folder,
//! through its own names-only capabilities), and keeps the last name each had
//! ([`FileEntry::known`]). The name is the store's own, read through the audit service's own
//! grant, or (#625, below) the very name a request the store served gave the file or found it
//! under; nothing else an app says names a file. Such a file that is gone is then shown with that
//! name and its folder (`Documents/Untitled (gone)`); one whose name was never learned before
//! it went is shown by its id. #625: the walk comes after a drain, so a file made and replaced
//! within one drain was never named by it; the kernel now writes the name with the record of a
//! create, rename or removal through an own folder's capability (from the request the app
//! submitted, `clean_slate_native_abi::object::FILE_ACCESS_PHASE_NAME`), and the index keeps it
//! at once ([`LedgerIndex::apply`]). The audit service hands those name records to the index and
//! never to the chain, so the chain still holds no names. A file reached through any
//! other capability (home's: the shell, a picked file) keeps no name: gone, it is shown by its
//! id, as before #573, and its name is never written to the index. The bound is one name per
//! file entry (at most 28 bytes, cut at a character boundary and marked cut, as a row
//! carries): a name lives and rolls off with its entry, and costs
//! [`LEDGER_FILE_NAMES_BLOCK_BYTES`] per app slot on disk. An app's file list keeps a file
//! known gone in preference to one that is not: when the list is full, the gone file seen
//! longest ago rolls off first, so ordinary saving (a new object each time) does not push a
//! live file, such as a picked one, off the list. An own folder's file is known gone when a walk
//! did not find it. No walk looks for home's files: there a file the app made and then deleted or
//! replaced through home is known gone (#828), and any other is not.
//!
//! Installed programs (#561, numbers `PROGRAM_INSTALLED_MIN` and above) are in no program
//! table: the index learns each one's name from the install record the kernel writes when the
//! storage service reports an install (`clean_slate_native_abi::apps::AppAudit`, a head record
//! and the name in records after it), checks it is an installable name no built-in has, and
//! keeps it (`installed`). A summary of an installed program goes by that name; activity
//! before the name is learned goes to the program's live summary, which takes the name once it
//! is learned. A later record naming the number otherwise closes the old summary as a renamed
//! program's is (#525). Pastes from an installed program keep no name tag: its number is never
//! given to another program.

use core::mem::offset_of;

use clean_slate_capability::access::{net_name_chunk_bytes, NetCloseBytes, NetLookup};
use clean_slate_capability::{
    AccessRecord, AuditEvent, AuditKind, AuditOutcome, NetAccessPhase, NetDestination,
    NetTransport, PolicyRefusal, ResourceClass, AUDIT_EVENT_SIZE_BYTES, AUDIT_FLAG_LAUNCH,
};
use clean_slate_native_abi::apps::{
    app_audit_name_chunk, AppAudit, APPS_DIRECTORY_ID, APP_AUDIT_PHASE_NAME, APP_NAME_MAX,
    PROGRAM_INSTALLED_MIN,
};
use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
use clean_slate_native_abi::ledger::PasteRow;
use clean_slate_native_abi::ledger::{
    AppRow, DestinationRow, FileRow, RefusalRow, Seen, LEDGER_FILE_NAME_BYTES,
    LEDGER_LOOKUP_NAME_BYTES,
};
use clean_slate_native_abi::object::{
    FileAccess, FileNameChunk, FolderRecord, FILE_ACCESS_PHASE_NAME, FILE_ACCESS_PHASE_REPEATS_LOST,
};
use clean_slate_native_abi::spawn::{app_program, PROGRAM_NAME_MAX};
use clean_slate_service_fixtures::native_programs::program_by_id;

use crate::audit_reader::{decode_access, decode_file_refusal, AuditRecord};
use crate::audit_store::{ChainHash, StoredRecord};

/// Apps the index holds.
pub const LEDGER_MAX_APPS: usize = 16;
/// Files one app's summary holds.
pub const LEDGER_FILES_PER_APP: usize = 16;
/// Destinations and looked-up names one app's summary holds.
pub const LEDGER_DESTINATIONS_PER_APP: usize = 16;
/// Refusals one app's summary holds.
pub const LEDGER_REFUSALS_PER_APP: usize = 8;
/// Apps one app's summary holds pastes from (#507).
pub const LEDGER_PASTES_PER_APP: usize = 8;

/// The index's entry in the audit store.
pub const LEDGER_INDEX_NAME: &[u8] = b"ledger.idx";
/// The first eight bytes of the index.
pub const LEDGER_INDEX_MAGIC: [u8; 8] = *b"CSLEDGR1";
/// The version this index writes: 7 since the count of repeats the storage service lost
/// (#623). Versions 1 (no paste blocks), 2 (paste blocks, #507), 3 (program names and the
/// unfiled count, #478), 4 (closed summaries, #525), 5 (installed programs' names, #561) and 6
/// (the names of files that are gone, #573) are read.
pub const LEDGER_INDEX_VERSION: u64 = 7;
/// The names of files that are gone (#573), before the count of repeats lost.
pub const LEDGER_INDEX_VERSION_6: u64 = 6;
/// Installed programs' names (#561), before the names of files that are gone.
pub const LEDGER_INDEX_VERSION_5: u64 = 5;
/// Closed summaries (#525), before installed programs' names.
pub const LEDGER_INDEX_VERSION_4: u64 = 4;
/// The first version, without paste blocks.
pub const LEDGER_INDEX_VERSION_1: u64 = 1;
/// The paste blocks (#507), before program names and the unfiled count.
pub const LEDGER_INDEX_VERSION_2: u64 = 2;
/// Program names and the unfiled count (#478), before closed summaries.
pub const LEDGER_INDEX_VERSION_3: u64 = 3;
pub const LEDGER_HEADER_BYTES: usize = 128;
pub const LEDGER_APP_BLOCK_BYTES: usize = 4096;
/// One app's pastes (#507), right after its app block.
pub const LEDGER_PASTE_BLOCK_BYTES: usize = PASTES_AT + LEDGER_PASTES_PER_APP * PASTE_BYTES;
/// One app's last-known file names (#573), right after its paste block.
pub const LEDGER_FILE_NAMES_BLOCK_BYTES: usize = LEDGER_FILES_PER_APP * FILE_NAME_BYTES;
/// One app's slot on disk in the current version: its app block, its paste block, then its
/// file names block.
pub const LEDGER_SLOT_BYTES: usize =
    LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES + LEDGER_FILE_NAMES_BLOCK_BYTES;
/// The index's largest length on disk: a full ledger.
pub const LEDGER_INDEX_BYTES: usize = ledger_index_bytes(LEDGER_MAX_APPS);

/// The index's length on disk with `apps` apps: the header, the installed programs' names
/// (#561) and one slot per app. The audit store rewrites every object on each commit, so an
/// index only as long as its apps keeps the cost of each chain append small while few apps are
/// in it.
pub const fn ledger_index_bytes(apps: usize) -> usize {
    LEDGER_HEADER_BYTES + LEDGER_NAMES_BLOCK_BYTES + apps * LEDGER_SLOT_BYTES
}

/// The bytes between the header and the first slot in index `version`: the installed
/// programs' names from version 5 (#561), nothing before.
pub const fn ledger_names_bytes(version: u64) -> usize {
    if version >= LEDGER_INDEX_VERSION_5 {
        LEDGER_NAMES_BLOCK_BYTES
    } else {
        0
    }
}

/// What a slot takes on disk in index `version` (1 to 7; 7 lays slots out as 6 does).
pub const fn ledger_slot_bytes(version: u64) -> usize {
    if version == LEDGER_INDEX_VERSION_1 {
        LEDGER_APP_BLOCK_BYTES
    } else if version < LEDGER_INDEX_VERSION_6 {
        LEDGER_APP_BLOCK_BYTES + LEDGER_PASTE_BLOCK_BYTES
    } else {
        LEDGER_SLOT_BYTES
    }
}

const PASTE_BYTES: usize = 80;
/// One file's last-known name on disk (#573): length, folder, two zero bytes, the name.
const FILE_NAME_BYTES: usize = 32;
const FILE_NAME_AT: usize = 4;
const _: () = assert!(FILE_NAME_AT + LEDGER_FILE_NAME_BYTES == FILE_NAME_BYTES);
const PASTES_AT: usize = 32;

const APP_HEAD_BYTES: usize = 128;
/// In the block head (version 4, #525): 1 for a closed summary, 0 otherwise.
const CLOSED_AT: usize = 59;
/// In the block head: the program name's length, then the name.
const PROGRAM_NAME_LEN_AT: usize = 88;
const PROGRAM_NAME_AT: usize = 96;
const _: () = assert!(PROGRAM_NAME_AT + PROGRAM_NAME_MAX == APP_HEAD_BYTES);
const FILE_BYTES: usize = 80;
const DESTINATION_BYTES: usize = 128;
const REFUSAL_BYTES: usize = 80;
const FILES_AT: usize = APP_HEAD_BYTES;
const DESTINATIONS_AT: usize = FILES_AT + LEDGER_FILES_PER_APP * FILE_BYTES;
const REFUSALS_AT: usize = DESTINATIONS_AT + LEDGER_DESTINATIONS_PER_APP * DESTINATION_BYTES;
const _: () =
    assert!(REFUSALS_AT + LEDGER_REFUSALS_PER_APP * REFUSAL_BYTES == LEDGER_APP_BLOCK_BYTES);

/// When a record was read: the store's boot, the kernel's monotonic time, and the wall-clock
/// time when the boot had one (0 otherwise).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    pub boot: u64,
    pub mono_ns: u64,
    pub wall_ns: u64,
}

impl Stamp {
    pub const ZERO: Self = Self {
        boot: 0,
        mono_ns: 0,
        wall_ns: 0,
    };

    /// Order of reading: by boot, then by monotonic time in it.
    const fn key(&self) -> (u64, u64) {
        (self.boot, self.mono_ns)
    }

    /// The stamp as the query port shows it.
    pub fn seen(&self) -> Seen {
        let wall = self.wall_ns != 0;
        Seen {
            boot: u16::try_from(self.boot).unwrap_or(u16::MAX),
            ns: if wall { self.wall_ns } else { self.mono_ns },
            wall,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        put(out, 0, self.boot);
        put(out, 8, self.mono_ns);
        put(out, 16, self.wall_ns);
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            boot: get(bytes, 0),
            mono_ns: get(bytes, 8),
            wall_ns: get(bytes, 16),
        }
    }
}

trait LastSeen {
    fn last(&self) -> Stamp;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileEntry {
    pub object: u64,
    /// The directory the object was reached through, as of its latest record.
    pub directory: u64,
    /// Bit `m` for each `FileAccess` mode `m` recorded.
    pub modes: u8,
    pub count: u64,
    pub first: Stamp,
    pub last: Stamp,
    /// The name and folder the audit service last found the object under (#573), kept for
    /// when it is gone.
    pub known: KnownName,
}

/// Where a known file name was found (#573).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KnownFolder {
    /// In home, outside `Documents/` (in home itself or a folder of its own).
    #[default]
    Home = 0,
    /// In `Documents/` or a folder in it.
    Documents = 1,
    /// In the apps folder (#561).
    Apps = 2,
}

/// The name a file last had in the store and the folder it was in (#573), as the audit service
/// read them through its own grants; empty until one is found. Also whether the file is known
/// to be gone: a walk of its folder that listed the whole folder did not find it, or (#828) it
/// is a file the app made and then deleted or replaced through home.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnownName {
    name: [u8; LEDGER_FILE_NAME_BYTES],
    len: u8,
    pub folder: KnownFolder,
    /// The name was longer than [`LEDGER_FILE_NAME_BYTES`] and is cut.
    pub cut: bool,
    /// The file is known to be gone.
    pub gone: bool,
}

/// How much of `name` fits [`LEDGER_FILE_NAME_BYTES`]: all of it, or the longest prefix that
/// ends on a character boundary of its UTF-8 (on a byte boundary when it is not UTF-8).
pub fn fitting_len(name: &[u8]) -> usize {
    clean_slate_native_abi::ledger::ledger_name_len(name)
}

impl KnownName {
    pub const NONE: Self = Self {
        name: [0; LEDGER_FILE_NAME_BYTES],
        len: 0,
        folder: KnownFolder::Home,
        cut: false,
        gone: false,
    };

    /// `name` in `folder`, cut at a character boundary to fit [`LEDGER_FILE_NAME_BYTES`].
    pub fn new(name: &[u8], folder: KnownFolder) -> Self {
        let mut known = Self::NONE;
        let len = fitting_len(name);
        known.name[..len].copy_from_slice(&name[..len]);
        known.len = len as u8;
        known.folder = folder;
        known.cut = len < name.len();
        known
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.len)]
    }

    pub fn is_none(&self) -> bool {
        self.len == 0
    }

    /// The name's row bytes: the name and its length.
    pub fn row_name(&self) -> ([u8; LEDGER_FILE_NAME_BYTES], u8) {
        (self.name, self.len)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestinationEntry {
    /// `NetDestination` encoding. For a looked-up name, a `Resolve` destination holding the
    /// latest first answer's address; the name is the key.
    pub destination: u64,
    /// `Connected` and `Accepted` records: first connections.
    pub opens: u64,
    /// Connections closed (`Closed` counts), or for a name its lookups.
    pub count: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub name: [u8; LEDGER_LOOKUP_NAME_BYTES],
    pub name_len: u8,
    pub name_cut: bool,
    pub first: Stamp,
    pub last: Stamp,
}

impl DestinationEntry {
    pub const fn is_lookup(&self) -> bool {
        (self.destination >> 48) as u8 == NetTransport::Resolve as u8
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(LEDGER_LOOKUP_NAME_BYTES)]
    }
}

/// Clipboard text the app received from one other app (#507).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasteEntry {
    /// The app that set the text: its app word, with the program number for a spawned program
    /// (#478); 0 when it had none.
    pub source: u64,
    /// Pastes recorded.
    pub count: u64,
    /// Bytes pasted, summed.
    pub bytes: u64,
    /// The source program's name when these pastes came from it, as [`name_tag`] (#525): a
    /// program number the table later gives another name starts a new entry, so pastes are
    /// never filed under, or named after, a program that did not make them. 0 for a source
    /// with no program name (a row, or a number the table does not have).
    pub source_name: u64,
    pub first: Stamp,
    pub last: Stamp,
}

impl LastSeen for PasteEntry {
    fn last(&self) -> Stamp {
        self.last
    }
}

const EMPTY_PASTE: PasteEntry = PasteEntry {
    source: 0,
    count: 0,
    bytes: 0,
    source_name: 0,
    first: Stamp::ZERO,
    last: Stamp::ZERO,
};

impl PasteEntry {
    /// Whether the pastes came from the source program under a name the program table no
    /// longer gives its number (#525). Never for an installed program (#561): its number is
    /// never given to another program, so its entry keeps no name tag.
    pub fn is_closed(&self) -> bool {
        !is_installed(self.source) && self.source_name != name_tag(table_name(self.source))
    }

    pub fn row(&self) -> PasteRow {
        PasteRow {
            source: self.source,
            count: u32::try_from(self.count).unwrap_or(u32::MAX),
            bytes: self.bytes,
            first: self.first.seen(),
            last: self.last.seen(),
            closed: self.is_closed(),
        }
    }
}

/// A program name as a paste entry keeps it (#525): 0 for no name, else the first eight bytes
/// of the name's SHA-256 with the low bit set. Two different names share a tag only by a
/// SHA-256 collision in 63 bits, which the program table's own names (and, from #446, package
/// names, chosen by their publishers) are not checked against: a publisher could make two of
/// its own packages share a tag, never a tag of another publisher's name without a second
/// preimage.
///
/// The tag is unkeyed, so an outsider could search offline for a name whose tag collides with
/// another's (about 2^63 work). That would matter only if a program number passed from one
/// name to an unrelated one: installed programs' numbers are never reused on a store (#447
/// allocates them from a persistent high-water mark), so the remaining case is a built-in
/// program renamed between images. A keyed tag is the stronger fix if numbers ever become
/// reusable.
pub fn name_tag(name: &[u8]) -> u64 {
    use sha2::{Digest, Sha256};
    if name.is_empty() {
        return 0;
    }
    let hash = Sha256::digest(name);
    let mut word = [0u8; 8];
    word.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(word) | 1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusalEntry {
    pub class: u8,
    pub outcome: AuditOutcome,
    pub target: u64,
    pub rights: u32,
    pub mode: u8,
    pub count: u64,
    pub first: Stamp,
    pub last: Stamp,
    /// A spawned program's capability refusal (#478): `target` is 0, the entry counts every
    /// refusal of `class` for `outcome`.
    pub capability: bool,
}

impl LastSeen for FileEntry {
    fn last(&self) -> Stamp {
        self.last
    }
}
impl LastSeen for DestinationEntry {
    fn last(&self) -> Stamp {
        self.last
    }
}
impl LastSeen for RefusalEntry {
    fn last(&self) -> Stamp {
        self.last
    }
}

/// One app's summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppSummary {
    /// The app word: the manifest row id, with the program number for a spawned program
    /// (#478); 0 for an empty slot.
    pub app: u64,
    /// The program's name, for a spawned program whose number named one when the summary began.
    program_name: [u8; PROGRAM_NAME_MAX],
    program_name_len: u8,
    /// Closed (#525): the program table names the number differently now, so the summary keeps
    /// the activity filed under the old name and takes nothing more.
    closed: bool,
    pub first: Stamp,
    pub last: Stamp,
    files: [FileEntry; LEDGER_FILES_PER_APP],
    file_count: usize,
    destinations: [DestinationEntry; LEDGER_DESTINATIONS_PER_APP],
    destination_count: usize,
    refusals: [RefusalEntry; LEDGER_REFUSALS_PER_APP],
    refusal_count: usize,
    pub files_rolled: u64,
    pub destinations_rolled: u64,
    pub refusals_rolled: u64,
    pastes: [PasteEntry; LEDGER_PASTES_PER_APP],
    paste_count: usize,
    pub pastes_rolled: u64,
}

const EMPTY_FILE: FileEntry = FileEntry {
    object: 0,
    directory: 0,
    modes: 0,
    count: 0,
    first: Stamp::ZERO,
    last: Stamp::ZERO,
    known: KnownName::NONE,
};
const EMPTY_DESTINATION: DestinationEntry = DestinationEntry {
    destination: 0,
    opens: 0,
    count: 0,
    bytes_in: 0,
    bytes_out: 0,
    name: [0; LEDGER_LOOKUP_NAME_BYTES],
    name_len: 0,
    name_cut: false,
    first: Stamp::ZERO,
    last: Stamp::ZERO,
};
const EMPTY_REFUSAL: RefusalEntry = RefusalEntry {
    class: 0,
    outcome: AuditOutcome {
        tag: AuditOutcome::TAG_ALLOWED,
        error_code: 0,
    },
    target: 0,
    rights: 0,
    mode: 0,
    count: 0,
    first: Stamp::ZERO,
    last: Stamp::ZERO,
    capability: false,
};

impl Default for RefusalEntry {
    fn default() -> Self {
        EMPTY_REFUSAL
    }
}

impl AppSummary {
    pub const EMPTY: Self = Self {
        app: 0,
        program_name: [0; PROGRAM_NAME_MAX],
        program_name_len: 0,
        closed: false,
        first: Stamp::ZERO,
        last: Stamp::ZERO,
        files: [EMPTY_FILE; LEDGER_FILES_PER_APP],
        file_count: 0,
        destinations: [EMPTY_DESTINATION; LEDGER_DESTINATIONS_PER_APP],
        destination_count: 0,
        refusals: [EMPTY_REFUSAL; LEDGER_REFUSALS_PER_APP],
        refusal_count: 0,
        files_rolled: 0,
        destinations_rolled: 0,
        refusals_rolled: 0,
        pastes: [EMPTY_PASTE; LEDGER_PASTES_PER_APP],
        paste_count: 0,
        pastes_rolled: 0,
    };

    /// A new summary for `app`. A spawned program's is named from the program table (#478);
    /// a number the table does not have (a later image's program, or an installed package's)
    /// leaves the name empty.
    pub fn for_app(app: u64) -> Self {
        let mut summary = Self { app, ..Self::EMPTY };
        summary.set_program_name(table_name(app));
        summary
    }

    fn set_program_name(&mut self, name: &[u8]) {
        let len = name.len().min(PROGRAM_NAME_MAX);
        self.program_name = [0; PROGRAM_NAME_MAX];
        self.program_name[..len].copy_from_slice(&name[..len]);
        self.program_name_len = len as u8;
    }

    /// The spawned program's name (#478); empty for a row's own summary.
    pub fn program_name(&self) -> &[u8] {
        &self.program_name[..usize::from(self.program_name_len).min(PROGRAM_NAME_MAX)]
    }

    /// Whether the summary is closed (#525): its program number has another name in the
    /// program table now. [`LedgerIndex::app`] never answers with a closed summary.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// The apps this app received pastes from (#507).
    pub fn pastes(&self) -> &[PasteEntry] {
        &self.pastes[..self.paste_count]
    }

    /// The paste block this summary takes on disk (#507), after its app block.
    ///
    /// | Offset | Field |
    /// | --- | --- |
    /// | 0 | entries (u8) |
    /// | 8 | `pastes_rolled` |
    /// | 32 | entries of 80 bytes: 0 source app, 8 count, 16 bytes, 24 the source's name tag ([`PasteEntry::source_name`], version 4; zero before), 32 first, 56 last |
    pub fn encode_pastes(&self, out: &mut [u8; LEDGER_PASTE_BLOCK_BYTES]) {
        out.fill(0);
        out[0] = self.paste_count as u8;
        put(out, 8, self.pastes_rolled);
        for (index, paste) in self.pastes().iter().enumerate() {
            let at = &mut out[PASTES_AT + index * PASTE_BYTES..][..PASTE_BYTES];
            put(at, 0, paste.source);
            put(at, 8, paste.count);
            put(at, 16, paste.bytes);
            put(at, 24, paste.source_name);
            paste.first.encode(&mut at[32..56]);
            paste.last.encode(&mut at[56..80]);
        }
    }

    /// Loads the pastes `bytes` holds; false (nothing changed) for a block no summary encodes
    /// to.
    pub fn decode_pastes(&mut self, bytes: &[u8; LEDGER_PASTE_BLOCK_BYTES]) -> bool {
        let count = usize::from(bytes[0]);
        if count > LEDGER_PASTES_PER_APP || (self.app == 0 && count > 0) {
            return false;
        }
        // Only a spawned program's source has a name, and a name's tag has bit 0 set.
        let malformed = (0..count).any(|index| {
            let at = &bytes[PASTES_AT + index * PASTE_BYTES..][..PASTE_BYTES];
            let tag = get(at, 24);
            tag != 0 && (app_program(get(at, 0)) == 0 || tag & 1 == 0)
        });
        if malformed {
            return false;
        }
        for index in 0..count {
            let at = &bytes[PASTES_AT + index * PASTE_BYTES..][..PASTE_BYTES];
            self.pastes[index] = PasteEntry {
                source: get(at, 0),
                count: get(at, 8),
                bytes: get(at, 16),
                source_name: get(at, 24),
                first: Stamp::decode(&at[32..56]),
                last: Stamp::decode(&at[56..80]),
            };
        }
        self.paste_count = count;
        self.pastes_rolled = get(bytes, 8);
        true
    }

    /// Writes the file names block (#573): for each file entry, in order, its known name.
    ///
    /// | Offset | Field |
    /// | --- | --- |
    /// | 32 × i | entry i: 0 name length (0 none, 1..=28), 1 bits 0..2 the folder (0 home, 1 Documents, 2 apps), bit 2 gone, bit 3 cut, 2..4 zero, 4..32 the name, zero-padded |
    pub fn encode_file_names(&self, out: &mut [u8; LEDGER_FILE_NAMES_BLOCK_BYTES]) {
        out.fill(0);
        for (index, file) in self.files().iter().enumerate() {
            let at = &mut out[index * FILE_NAME_BYTES..][..FILE_NAME_BYTES];
            let name = file.known.name();
            at[0] = name.len() as u8;
            at[1] = file.known.folder as u8
                | u8::from(file.known.gone) << 2
                | u8::from(file.known.cut) << 3;
            at[FILE_NAME_AT..FILE_NAME_AT + name.len()].copy_from_slice(name);
        }
    }

    /// Loads the known names `bytes` holds into the file entries; false (nothing changed) for a
    /// block no summary encodes to: a length past 28, an unknown folder, a byte that should be
    /// zero, or a name for an entry the summary does not have.
    pub fn decode_file_names(&mut self, bytes: &[u8; LEDGER_FILE_NAMES_BLOCK_BYTES]) -> bool {
        let valid = (0..LEDGER_FILES_PER_APP).all(|index| {
            let at = &bytes[index * FILE_NAME_BYTES..][..FILE_NAME_BYTES];
            let len = usize::from(at[0]);
            if index >= self.file_count {
                return at.iter().all(|&b| b == 0);
            }
            let folder = at[1] & 0b11;
            len <= LEDGER_FILE_NAME_BYTES
                && at[1] & !0b1111 == 0
                && folder <= KnownFolder::Apps as u8
                // A name's folder and cut mark come with a name; gone may come alone.
                && (len > 0 || at[1] & !0b100 == 0)
                && at[2..FILE_NAME_AT].iter().all(|&b| b == 0)
                && at[FILE_NAME_AT + len..].iter().all(|&b| b == 0)
        });
        if !valid {
            return false;
        }
        for index in 0..self.file_count {
            let at = &bytes[index * FILE_NAME_BYTES..][..FILE_NAME_BYTES];
            let len = usize::from(at[0]);
            let folder = match at[1] & 0b11 {
                1 => KnownFolder::Documents,
                2 => KnownFolder::Apps,
                _ => KnownFolder::Home,
            };
            let mut known = if len == 0 {
                KnownName::NONE
            } else {
                KnownName::new(&at[FILE_NAME_AT..FILE_NAME_AT + len], folder)
            };
            known.gone = at[1] & 0b100 != 0;
            known.cut = len > 0 && at[1] & 0b1000 != 0;
            self.files[index].known = known;
        }
        true
    }

    pub fn files(&self) -> &[FileEntry] {
        &self.files[..self.file_count]
    }

    pub fn destinations(&self) -> &[DestinationEntry] {
        &self.destinations[..self.destination_count]
    }

    pub fn refusals(&self) -> &[RefusalEntry] {
        &self.refusals[..self.refusal_count]
    }

    pub fn row(&self) -> AppRow {
        AppRow {
            app: self.app,
            first: self.first.seen(),
            last: self.last.seen(),
            files: self.file_count as u16,
            destinations: self.destination_count as u16,
            refusals: self.refusal_count as u16,
            files_rolled: self.files_rolled,
            destinations_rolled: self.destinations_rolled,
            refusals_rolled: self.refusals_rolled,
            closed: self.closed,
        }
    }

    fn touch(&mut self, at: Stamp) {
        if self.first == Stamp::ZERO {
            self.first = at;
        }
        if at.key() >= self.last.key() {
            self.last = at;
        }
    }

    /// The block this summary takes on disk.
    pub fn encode(&self, out: &mut [u8; LEDGER_APP_BLOCK_BYTES]) {
        out.fill(0);
        put(out, 0, self.app);
        self.first.encode(&mut out[8..32]);
        self.last.encode(&mut out[32..56]);
        out[56] = self.file_count as u8;
        out[57] = self.destination_count as u8;
        out[58] = self.refusal_count as u8;
        out[CLOSED_AT] = u8::from(self.closed);
        put(out, 64, self.files_rolled);
        put(out, 72, self.destinations_rolled);
        put(out, 80, self.refusals_rolled);
        let name = self.program_name();
        out[PROGRAM_NAME_LEN_AT] = name.len() as u8;
        out[PROGRAM_NAME_AT..PROGRAM_NAME_AT + name.len()].copy_from_slice(name);
        for (index, file) in self.files().iter().enumerate() {
            let at = &mut out[FILES_AT + index * FILE_BYTES..][..FILE_BYTES];
            put(at, 0, file.object);
            put(at, 8, file.directory);
            put(at, 16, file.count);
            at[24] = file.modes;
            file.first.encode(&mut at[32..56]);
            file.last.encode(&mut at[56..80]);
        }
        for (index, dest) in self.destinations().iter().enumerate() {
            let at = &mut out[DESTINATIONS_AT + index * DESTINATION_BYTES..][..DESTINATION_BYTES];
            put(at, 0, dest.destination);
            put(at, 8, dest.opens);
            put(at, 16, dest.count);
            put(at, 24, dest.bytes_in);
            put(at, 32, dest.bytes_out);
            at[40..64].copy_from_slice(&dest.name);
            at[64] = dest.name_len;
            at[65] = u8::from(dest.name_cut);
            dest.first.encode(&mut at[72..96]);
            dest.last.encode(&mut at[96..120]);
        }
        for (index, refusal) in self.refusals().iter().enumerate() {
            let at = &mut out[REFUSALS_AT + index * REFUSAL_BYTES..][..REFUSAL_BYTES];
            at[0] = refusal.class;
            at[1] = refusal.outcome.tag;
            at[2] = refusal.outcome.error_code;
            at[3] = refusal.mode;
            at[4..8].copy_from_slice(&refusal.rights.to_le_bytes());
            put(at, 8, refusal.target);
            put(at, 16, refusal.count);
            at[24] = u8::from(refusal.capability);
            refusal.first.encode(&mut at[32..56]);
            refusal.last.encode(&mut at[56..80]);
        }
    }

    /// The summary a block holds, or `None` for a block no summary encodes to.
    pub fn decode(bytes: &[u8; LEDGER_APP_BLOCK_BYTES]) -> Option<Self> {
        let mut summary = Self::EMPTY;
        summary.decode_from(bytes).then_some(summary)
    }

    /// [`Self::decode`] in place (#561): a summary is 5 KiB, and the audit service's stack has
    /// no room for the copies a returned one costs. `false` (the summary then holds nothing
    /// meaningful) for a block no summary encodes to.
    pub fn decode_from(&mut self, bytes: &[u8; LEDGER_APP_BLOCK_BYTES]) -> bool {
        *self = Self::EMPTY;
        let summary = self;
        summary.app = get(bytes, 0);
        summary.first = Stamp::decode(&bytes[8..32]);
        summary.last = Stamp::decode(&bytes[32..56]);
        summary.file_count = usize::from(bytes[56]);
        summary.destination_count = usize::from(bytes[57]);
        summary.refusal_count = usize::from(bytes[58]);
        let name_len = usize::from(bytes[PROGRAM_NAME_LEN_AT]);
        summary.closed = bytes[CLOSED_AT] == 1;
        if summary.file_count > LEDGER_FILES_PER_APP
            || bytes[CLOSED_AT] > 1
            // Only a spawned program's summary is ever closed.
            || (summary.closed && app_program(summary.app) == 0)
            || summary.destination_count > LEDGER_DESTINATIONS_PER_APP
            || summary.refusal_count > LEDGER_REFUSALS_PER_APP
            || (summary.app == 0
                && (summary.file_count + summary.destination_count + summary.refusal_count) > 0)
            || name_len > PROGRAM_NAME_MAX
            || (name_len > 0 && app_program(summary.app) == 0)
        {
            return false;
        }
        summary.program_name[..name_len]
            .copy_from_slice(&bytes[PROGRAM_NAME_AT..PROGRAM_NAME_AT + name_len]);
        summary.program_name_len = name_len as u8;
        summary.files_rolled = get(bytes, 64);
        summary.destinations_rolled = get(bytes, 72);
        summary.refusals_rolled = get(bytes, 80);
        for index in 0..summary.file_count {
            let at = &bytes[FILES_AT + index * FILE_BYTES..][..FILE_BYTES];
            summary.files[index] = FileEntry {
                object: get(at, 0),
                directory: get(at, 8),
                count: get(at, 16),
                modes: at[24],
                first: Stamp::decode(&at[32..56]),
                last: Stamp::decode(&at[56..80]),
                known: KnownName::NONE,
            };
        }
        for index in 0..summary.destination_count {
            let at = &bytes[DESTINATIONS_AT + index * DESTINATION_BYTES..][..DESTINATION_BYTES];
            let mut name = [0u8; LEDGER_LOOKUP_NAME_BYTES];
            name.copy_from_slice(&at[40..64]);
            summary.destinations[index] = DestinationEntry {
                destination: get(at, 0),
                opens: get(at, 8),
                count: get(at, 16),
                bytes_in: get(at, 24),
                bytes_out: get(at, 32),
                name,
                name_len: at[64].min(LEDGER_LOOKUP_NAME_BYTES as u8),
                name_cut: at[65] != 0,
                first: Stamp::decode(&at[72..96]),
                last: Stamp::decode(&at[96..120]),
            };
        }
        for index in 0..summary.refusal_count {
            let at = &bytes[REFUSALS_AT + index * REFUSAL_BYTES..][..REFUSAL_BYTES];
            let mut rights = [0u8; 4];
            rights.copy_from_slice(&at[4..8]);
            summary.refusals[index] = RefusalEntry {
                class: at[0],
                outcome: AuditOutcome {
                    tag: at[1],
                    error_code: at[2],
                },
                mode: at[3],
                rights: u32::from_le_bytes(rights),
                target: get(at, 8),
                count: get(at, 16),
                first: Stamp::decode(&at[32..56]),
                last: Stamp::decode(&at[56..80]),
                capability: at[24] != 0,
            };
        }
        true
    }
}

/// The entry of `entries[..*len]` that `matches`, or a new one made by `make`: appended while
/// there is room, otherwise in place of the entry seen longest ago, which `rolled` counts.
fn upsert<'a, T: LastSeen + Copy>(
    entries: &'a mut [T],
    len: &mut usize,
    rolled: &mut u64,
    matches: impl Fn(&T) -> bool,
    make: impl FnOnce() -> T,
) -> &'a mut T {
    if let Some(index) = entries[..*len].iter().position(matches) {
        return &mut entries[index];
    }
    let index = if *len < entries.len() {
        *len += 1;
        *len - 1
    } else {
        *rolled = rolled.saturating_add(1);
        oldest(&entries[..*len])
    };
    entries[index] = make();
    &mut entries[index]
}

fn oldest<T: LastSeen>(entries: &[T]) -> usize {
    let mut index = 0;
    for (at, entry) in entries.iter().enumerate() {
        if entry.last().key() < entries[index].last().key() {
            index = at;
        }
    }
    index
}

impl LastSeen for AppSummary {
    fn last(&self) -> Stamp {
        self.last
    }
}

/// A `Lookup` record whose `Name` records are still arriving.
#[derive(Clone, Copy, Debug)]
struct PendingLookup {
    actor: u64,
    app: u64,
    destination: u64,
    count: u64,
    name_len: usize,
    name: [u8; LEDGER_LOOKUP_NAME_BYTES],
    received: usize,
    at: Stamp,
}

/// Spawned programs whose pid the index maps to their app at once (#478).
pub const LEDGER_PROGRAM_PIDS: usize = 16;

/// One running program the index knows of (#478): a pid, its app word, the order of its launch
/// record among this boot's, and whether a lost run was read after that launch (#523), so its
/// end record may have been in it. A free entry has pid 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProgramEntry {
    pid: u64,
    app: u64,
    launched: u64,
    may_have_ended: bool,
}

const NO_PROGRAM: ProgramEntry = ProgramEntry {
    pid: 0,
    app: 0,
    launched: 0,
    may_have_ended: false,
};

/// Every app's summary.
#[derive(Clone, Debug)]
pub struct LedgerIndex {
    apps: [AppSummary; LEDGER_MAX_APPS],
    app_count: usize,
    /// Apps replaced by newer ones since the index began.
    pub apps_rolled: u64,
    /// Slots changed since [`Self::take_dirty`] last ran.
    dirty: u32,
    pending: Option<PendingLookup>,
    /// The running spawned programs of boot `programs_boot`, from the kernel's launch and end
    /// records. A program's capability refusals name only its pid and program number. Pids
    /// are not reused within a boot; the map starts again with each boot's records.
    programs: [ProgramEntry; LEDGER_PROGRAM_PIDS],
    /// Launch records read in boot `programs_boot`.
    launches: u64,
    programs_boot: u64,
    /// Spawned programs' refusals that could not be filed: no launch record named their pid
    /// (#478). Kept with the index, so the omission stays visible.
    pub unfiled: u64,
    /// #623: file repeat accesses the storage service reported it gave up uncounted (its
    /// access ledger was full), from the kernel's repeats-lost records. No app is named for
    /// them: the kernel cannot attest whose they were. Kept with the index (version 7).
    pub repeats_lost: u64,
    /// #561: installed programs' names, from the install and removal records.
    installed: InstalledNames,
    /// Whether [`Self::installed`] changed since [`Self::take_names_dirty`] last ran.
    names_dirty: bool,
    /// #561: an install or removal record whose name records are still arriving.
    pending_app: Option<PendingApp>,
    /// #573: slots whose file names [`Self::learn_names`] is to look up: new file activity
    /// since its last pass, or loaded with names the index has not looked up this run.
    names_wanted: u32,
    /// #625: a file access record of an app's own folder whose name records are still
    /// arriving.
    pending_file: Option<PendingFileName>,
}

/// #625: a file access record whose name records may follow it (an app's own folder, a create,
/// rename or delete), and the part of the name read so far.
#[derive(Clone, Copy, Debug)]
struct PendingFileName {
    actor: u64,
    app: u64,
    object: u64,
    folder: KnownFolder,
    /// The sequence the next name record must have: nothing may come between.
    next: u64,
    name: [u8; LEDGER_FILE_NAME_BYTES],
    len: usize,
    cut: bool,
    received: usize,
}

/// An install or removal head record (#561) and the part of the name read so far.
#[derive(Clone, Copy, Debug)]
struct PendingApp {
    actor: u64,
    audit: AppAudit,
    name: [u8; APP_NAME_MAX],
    received: usize,
}

/// Whether `app` is an installed program's app word (#561): its number is above the program
/// table's.
pub fn is_installed(app: u64) -> bool {
    app_program(app) >= PROGRAM_INSTALLED_MIN
}

const _: () = assert!(LEDGER_MAX_APPS <= 32);
const _: () = assert!(LEDGER_FILES_PER_APP <= 16);

/// #573: the folders whose files keep their names when gone: those an app reaches through the
/// folder's own capability. Each is walked from its fixed id, so its files are known to be in
/// it whatever its name.
const OWN_FOLDERS: [(u64, KnownFolder); 2] = [
    (DOCUMENTS_DIRECTORY_ID, KnownFolder::Documents),
    (APPS_DIRECTORY_ID, KnownFolder::Apps),
];

/// Whether a file reached through `directory` keeps its name when gone (#573).
pub fn keeps_its_name(directory: u64) -> bool {
    OWN_FOLDERS.iter().any(|(root, _)| *root == directory)
}

impl Default for LedgerIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl LedgerIndex {
    pub const fn new() -> Self {
        Self {
            apps: [AppSummary::EMPTY; LEDGER_MAX_APPS],
            app_count: 0,
            apps_rolled: 0,
            dirty: 0,
            pending: None,
            programs: [NO_PROGRAM; LEDGER_PROGRAM_PIDS],
            launches: 0,
            programs_boot: 0,
            unfiled: 0,
            repeats_lost: 0,
            installed: InstalledNames::new(),
            names_dirty: false,
            pending_app: None,
            names_wanted: 0,
            pending_file: None,
        }
    }

    /// Forgets everything, before a rebuild. Every slot is dirty, so the next write replaces
    /// the whole index.
    pub fn clear(&mut self) {
        // Field by field: the audit service's stack cannot hold a whole index (it is static).
        for summary in &mut self.apps {
            *summary = AppSummary::EMPTY;
        }
        self.app_count = 0;
        self.apps_rolled = 0;
        self.pending = None;
        self.forget_programs();
        self.unfiled = 0;
        self.repeats_lost = 0;
        self.installed.clear();
        self.names_dirty = true;
        self.pending_app = None;
        self.pending_file = None;
        self.dirty = (1u64 << LEDGER_MAX_APPS).wrapping_sub(1) as u32;
        self.names_wanted = 0;
    }

    /// #573: every slot's file names are to be looked up at the next [`Self::learn_names`]
    /// (after the index is opened: a name may have changed while the service was not running).
    pub fn want_all_names(&mut self) {
        self.names_wanted = (1u64 << LEDGER_MAX_APPS).wrapping_sub(1) as u32;
    }

    /// Whether a slot has file names to look up.
    pub fn wants_names(&self) -> bool {
        self.names_wanted & ((1u64 << self.app_count).wrapping_sub(1) as u32) != 0
    }

    /// #573: walks each of an app's own folders that has a file with new activity (the
    /// Documents folder from its fixed id, the apps folder) once, through `names`, the walk the
    /// ledger query uses through the audit service's own names-only capabilities, so a name is
    /// always the store's; keeps each such file's current name as its [`FileEntry::known`]
    /// name, and marks one the whole folder was listed without as gone (it is then not looked
    /// for again unless it has new activity). A file reached through any other capability is
    /// not looked up and keeps no name. Returns how many names it learned or changed.
    pub fn learn_names(&mut self, names: &mut impl crate::ledger_query::FileNames) -> usize {
        let wanted = self.names_wanted & ((1u64 << self.app_count).wrapping_sub(1) as u32);
        self.names_wanted = 0;
        if wanted == 0 {
            return 0;
        }
        let mut learned = 0;
        for (root, folder) in OWN_FOLDERS {
            let looked_for = |file: &FileEntry| file.directory == root && !file.known.gone;
            let any = (0..self.app_count).any(|slot| {
                wanted & (1 << slot) != 0 && self.apps[slot].files().iter().any(looked_for)
            });
            if !any {
                continue;
            }
            // Bit (slot, index) of each file found by this walk.
            let mut found = [0u16; LEDGER_MAX_APPS];
            let apps = &mut self.apps;
            let app_count = self.app_count;
            let dirty = &mut self.dirty;
            let listed = names.walk(root, &mut |child: &FolderRecord| {
                if child.is_folder() {
                    return;
                }
                for slot in 0..app_count {
                    if wanted & (1 << slot) == 0 {
                        continue;
                    }
                    let count = apps[slot].file_count;
                    for (index, file) in apps[slot].files[..count].iter_mut().enumerate() {
                        if file.object != child.id || file.directory != root {
                            continue;
                        }
                        found[slot] |= 1 << index;
                        let known = KnownName::new(child.name(), folder);
                        if file.known != known {
                            file.known = known;
                            *dirty |= 1 << slot;
                            learned += 1;
                        }
                    }
                }
            });
            if !listed {
                continue;
            }
            let app_count = self.app_count;
            for (slot, summary) in self.apps[..app_count].iter_mut().enumerate() {
                if wanted & (1 << slot) == 0 {
                    continue;
                }
                let count = summary.file_count;
                for (index, file) in summary.files[..count].iter_mut().enumerate() {
                    if file.directory == root && found[slot] & (1 << index) == 0 && !file.known.gone
                    {
                        file.known.gone = true;
                        self.dirty |= 1 << slot;
                    }
                }
            }
        }
        learned
    }

    /// #624: forgets the names kept for gone files, as the person asked: every app's (`app`
    /// `None`), or `app`'s (each of its summaries, closed ones too), or of that app only the
    /// file `object`. A live file's name is not kept in this sense (the ledger shows the
    /// store's current name), so it is left alone. The entry stays, gone and nameless, so it
    /// is shown by its id as a file that never had a name read; its name is not learned again
    /// (a walk looks for no gone file), and a rebuild from the chain cannot bring it back (the
    /// chain holds no names). Each changed slot is dirty, so the next index write leaves the
    /// name out. Returns how many names it cleared.
    pub fn clear_kept_names(&mut self, app: Option<u64>, object: Option<u64>) -> usize {
        let mut cleared = 0;
        for slot in 0..self.app_count {
            let summary = &mut self.apps[slot];
            if app.is_some_and(|app| summary.app != app) {
                continue;
            }
            let count = summary.file_count;
            for file in &mut summary.files[..count] {
                if !file.known.gone
                    || file.known.is_none()
                    || object.is_some_and(|object| file.object != object)
                {
                    continue;
                }
                file.known = KnownName {
                    gone: true,
                    ..KnownName::NONE
                };
                self.dirty |= 1 << slot;
                cleared += 1;
            }
        }
        cleared
    }

    /// The installed programs' names (#561).
    pub fn installed_names(&self) -> &InstalledNames {
        &self.installed
    }

    /// Loads the installed programs' names from the block `bytes` on disk (#561), in place;
    /// `false` (and no names) when it is not a block the index wrote.
    pub fn load_installed_names(&mut self, bytes: &[u8]) -> bool {
        self.installed.load(bytes)
    }

    /// Whether the installed programs' names changed since the last call, and marks them
    /// clean.
    pub fn take_names_dirty(&mut self) -> bool {
        core::mem::take(&mut self.names_dirty)
    }

    /// The name `app`'s program goes by now: empty for a row's own app; the program table's
    /// for a built-in number (empty when the table has none); for an installed program
    /// (#561) the name its install record gave, `None` while the index has not learned it.
    pub fn current_name(&self, app: u64) -> Option<([u8; PROGRAM_NAME_MAX], usize)> {
        let name = if is_installed(app) {
            self.installed.name_of(app_program(app))?
        } else {
            table_name(app)
        };
        let mut out = [0u8; PROGRAM_NAME_MAX];
        let len = name.len().min(PROGRAM_NAME_MAX);
        out[..len].copy_from_slice(&name[..len]);
        Some((out, len))
    }

    /// #561: the index has learned (or relearned) installed program `program`'s name: each
    /// live summary of it without a name takes it (it was the same program all along, as the
    /// number is never given twice), and one under another name is closed, as #525 closes a
    /// renamed program's.
    fn name_installed(&mut self, program: u16) {
        let Some(learned) = self.installed.name_of(program) else {
            return;
        };
        let (mut name, len) = ([0u8; APP_NAME_MAX], learned.len());
        name[..len].copy_from_slice(learned);
        for slot in 0..self.app_count {
            let summary = &mut self.apps[slot];
            if app_program(summary.app) != program || summary.closed {
                continue;
            }
            if summary.program_name().is_empty() {
                summary.set_program_name(&name[..len]);
                self.dirty |= 1 << slot;
            } else if summary.program_name() != &name[..len] {
                summary.closed = true;
                self.dirty |= 1 << slot;
            }
        }
    }

    /// An install or removal head record (#561): its name records come next.
    fn begin_app(&mut self, access: &AccessRecord, audit: AppAudit) {
        self.finish();
        self.pending_app = Some(PendingApp {
            actor: access.actor.0,
            audit,
            name: [0; APP_NAME_MAX],
            received: 0,
        });
    }

    /// A name record (#561): the next part of the pending install's name. Out of turn, it
    /// ends the pending install, which names nothing.
    fn add_app_name(&mut self, access: &AccessRecord) {
        let Some(mut pending) = self.pending_app.take() else {
            return;
        };
        let name_len = usize::from(pending.audit.name_len);
        let offset = access.count as usize;
        if pending.actor != access.actor.0 || offset != pending.received || offset >= name_len {
            return;
        }
        let chunk = app_audit_name_chunk(access.resource_id, access.detail);
        let take = (name_len - offset).min(chunk.len());
        pending.name[offset..offset + take].copy_from_slice(&chunk[..take]);
        pending.received += take;
        if pending.received < name_len {
            self.pending_app = Some(pending);
            return;
        }
        let audit = pending.audit;
        if self
            .installed
            .learn(audit.program, &pending.name[..name_len], audit.removed)
        {
            self.names_dirty = true;
            self.name_installed(audit.program);
        }
    }

    pub fn apps(&self) -> &[AppSummary] {
        &self.apps[..self.app_count]
    }

    /// `app`'s live summary: never a closed one (#525).
    pub fn app(&self, app: u64) -> Option<&AppSummary> {
        self.apps()
            .iter()
            .find(|summary| summary.app == app && !summary.closed)
    }

    /// The slots changed since the last call, as a bit mask, and marks them clean.
    pub fn take_dirty(&mut self) -> u32 {
        core::mem::take(&mut self.dirty)
    }

    /// #624: marks `slots` (a [`Self::take_dirty`] mask) changed again, and the installed
    /// programs' names when `names` (a [`Self::take_names_dirty`] answer): a write that took
    /// them and failed gives them back, so the next write still carries them.
    pub fn restore_dirty(&mut self, slots: u32, names: bool) {
        self.dirty |= slots;
        self.names_dirty |= names;
    }

    /// #624: whether anything changed since the index was last written: a slot or the
    /// installed programs' names.
    pub fn is_dirty(&self) -> bool {
        self.dirty != 0 || self.names_dirty
    }

    /// Slot `slot`'s summary, an empty one past the last app.
    pub fn slot(&self, slot: usize) -> &AppSummary {
        &self.apps[slot]
    }

    /// Loads slot `slot` from disk.
    /// Slot `slot`'s summary, to load from disk in place ([`Self::loaded_slot`] then counts
    /// it).
    pub fn slot_mut(&mut self, slot: usize) -> &mut AppSummary {
        &mut self.apps[slot]
    }

    /// Slot `slot` was loaded in place.
    pub fn loaded_slot(&mut self, slot: usize) {
        if self.apps[slot].app != 0 {
            self.app_count = self.app_count.max(slot + 1);
        }
    }

    pub fn load_slot(&mut self, slot: usize, summary: AppSummary) {
        self.apps[slot] = summary;
        if summary.app != 0 {
            self.app_count = self.app_count.max(slot + 1);
        }
    }

    /// Whether the slots `0..app_count` all hold apps and the rest none: what a loaded index
    /// must look like.
    pub fn is_compact(&self) -> bool {
        self.apps
            .iter()
            .enumerate()
            .all(|(slot, summary)| (slot < self.app_count) == (summary.app != 0))
    }

    /// Closes `app`'s live summary when the program table names its number differently now
    /// (#525), as its next activity would. [`crate::ledger_store`] calls it for every summary
    /// once an index is loaded, so the listing and the paste entries naming the program agree
    /// from the start.
    pub fn close_renamed(&mut self, app: u64) {
        // #561: an installed program whose name the index has not learned keeps its summary.
        let Some((name, len)) = self.current_name(app) else {
            return;
        };
        let name = &name[..len];
        let renamed = self.apps().iter().position(|summary| {
            summary.app == app
                && !summary.closed
                && summary.program_name() != name
                && !(is_installed(app) && summary.program_name().is_empty())
        });
        if let Some(slot) = renamed {
            self.apps[slot].closed = true;
            self.dirty |= 1 << slot;
        }
    }

    /// Names each paste entry of an index from before version 4, which kept no source name
    /// (#525): with the name the index's own summary of the source keeps, when it has one,
    /// else the name the program table gives the source now. [`crate::ledger_store`] calls it
    /// once the whole index is loaded, before [`Self::close_all_renamed`].
    pub fn name_old_pastes(&mut self) {
        for slot in 0..self.app_count {
            for entry in 0..self.apps[slot].paste_count {
                let source = self.apps[slot].pastes[entry].source;
                // #561: an installed program's pastes keep no name tag.
                let name = self.apps[..self.app_count]
                    .iter()
                    .find(|summary| summary.app == source)
                    .map_or_else(|| table_name(source), AppSummary::program_name);
                let tag = if is_installed(source) {
                    0
                } else {
                    name_tag(name)
                };
                self.apps[slot].pastes[entry].source_name = tag;
            }
        }
    }

    /// [`Self::close_renamed`] for every app in the index.
    pub fn close_all_renamed(&mut self) {
        for slot in 0..self.app_count {
            let app = self.apps[slot].app;
            self.close_renamed(app);
        }
    }

    /// The summary new activity of `app` goes in (#525): its live summary while that names the
    /// program as the program table does now. When the table names the number differently (a
    /// later image gave it to another program), the live summary is closed, keeping what was
    /// filed under the old name, and the activity goes to the summary under the table's name:
    /// a closed one of that name opened again, else a new one.
    ///
    /// #561: an installed program goes by the name its install record gave. While the index
    /// has not learned it, activity goes to the live summary whatever it is called (a new one
    /// has no name); a live summary without a name takes the name once it is learned.
    fn summary_for(&mut self, app: u64) -> &mut AppSummary {
        let current = self.current_name(app);
        let (name_bytes, name_len) = current.unwrap_or(([0; PROGRAM_NAME_MAX], 0));
        let name = &name_bytes[..name_len];
        let live = self
            .apps()
            .iter()
            .position(|summary| summary.app == app && !summary.closed);
        let found = match live {
            Some(slot) if current.is_none() || self.apps[slot].program_name() == name => Some(slot),
            Some(slot) if is_installed(app) && self.apps[slot].program_name().is_empty() => {
                self.apps[slot].set_program_name(name);
                Some(slot)
            }
            _ => {
                if let Some(slot) = live {
                    self.apps[slot].closed = true;
                    self.dirty |= 1 << slot;
                }
                let reopened = self.apps().iter().position(|summary| {
                    summary.app == app && summary.closed && summary.program_name() == name
                });
                if let Some(slot) = reopened {
                    self.apps[slot].closed = false;
                }
                reopened
            }
        };
        let slot = match found {
            Some(slot) => slot,
            None => {
                let slot = if self.app_count < LEDGER_MAX_APPS {
                    self.app_count += 1;
                    self.app_count - 1
                } else {
                    self.apps_rolled = self.apps_rolled.saturating_add(1);
                    oldest(&self.apps[..self.app_count])
                };
                // In place: a summary is 5 KiB, too much for the audit service's stack twice.
                let summary = &mut self.apps[slot];
                *summary = AppSummary::EMPTY;
                summary.app = app;
                summary.set_program_name(name);
                slot
            }
        };
        self.dirty |= 1 << slot;
        &mut self.apps[slot]
    }

    /// Adds one stored record: `event` as the kernel wrote it, read in boot `boot`, with its
    /// wall-clock time `wall_ns` (0 without one). Records that are not the ledger's change
    /// nothing, except that they end a lookup whose name was still arriving.
    pub fn apply(&mut self, event: &[u8; AUDIT_EVENT_SIZE_BYTES], wall_ns: u64, boot: u64) {
        let mono_ns = word(event, offset_of!(AuditEvent, timestamp_ns));
        let at = Stamp {
            boot,
            mono_ns,
            wall_ns,
        };
        if let Some(access) = decode_access(event) {
            if access.net_phase() == Some(NetAccessPhase::Name) {
                self.add_name(&access);
                return;
            }
            // #625: a file's name, after the access record it goes with.
            if access.class == ResourceClass::PersistentObject
                && access.phase == FILE_ACCESS_PHASE_NAME
            {
                self.add_file_name(&access);
                return;
            }
            // #623: the storage service's repeats lost, counted for no app. Only the kernel
            // writes access records, and it writes this phase only for the object service's
            // role (`OBJECT_SUBOP_REPORT_REPEATS_LOST`).
            if access.class == ResourceClass::PersistentObject
                && access.phase == FILE_ACCESS_PHASE_REPEATS_LOST
            {
                self.finish();
                self.repeats_lost = self.repeats_lost.saturating_add(u64::from(access.count));
                return;
            }
            // #561: an install or removal, then its name.
            if access.class == ResourceClass::PersistentObject {
                let head = AppAudit::from_head(
                    access.phase,
                    access.resource_id,
                    access.detail,
                    access.count,
                );
                if let Some(audit) = head {
                    self.begin_app(&access, audit);
                    return;
                }
                if access.phase == APP_AUDIT_PHASE_NAME {
                    self.add_app_name(&access);
                    return;
                }
            }
            self.finish();
            self.add_access(&access, at);
            return;
        }
        self.finish();
        if let Some(refused) = decode_file_refusal(event) {
            let record = AuditRecord::decode(event);
            if refused.app != 0 {
                self.add_refusal(
                    refused.app,
                    RefusalEntry {
                        class: ResourceClass::PersistentObject as u8,
                        outcome: record.outcome,
                        target: refused.resource_id,
                        rights: refused.requested.bits(),
                        mode: refused.phase,
                        ..RefusalEntry::default()
                    },
                    u64::from(refused.count.max(1)),
                    at,
                );
            }
            return;
        }
        if let Some((app, refusal)) = net_policy_refusal(event) {
            self.add_refusal(app, refusal, 1, at);
            return;
        }
        if self.note_program(event, boot) {
            return;
        }
        if let Some((pid, refusal, count)) = capability_refusal(event) {
            let app = self
                .programs
                .iter()
                .find(|entry| entry.pid == pid && entry.app != 0)
                .map(|entry| entry.app);
            match app {
                Some(app) => self.add_refusal(app, refusal, count, at),
                // #478: a program's refusal with no launch record to file it by is counted.
                None => self.unfiled = self.unfiled.saturating_add(count),
            }
        }
    }

    /// Follows the kernel's launch and end records of boot `boot` (#478): a launch maps the
    /// child's pid to its app word, an end forgets it. Returns whether `event` was one.
    ///
    /// Children alive at once are bounded by the kernel (`MAX_NATIVE_CHILDREN`, 6), well under
    /// [`LEDGER_PROGRAM_PIDS`], and the ring never pushes out a live program's launch record
    /// nor the end of one whose launch was read (#523), so the map fills only if end records
    /// went missing all the same. A lost run read after a launch (an [`AuditKind::Lost`]
    /// record, also followed here) may have held that program's end; entries launched before
    /// the latest lost run are the ones a full map gives up first, the one launched longest ago
    /// of them. An entry launched since cannot have lost its end: its program is running.
    pub fn note_program(&mut self, event: &[u8; AUDIT_EVENT_SIZE_BYTES], boot: u64) -> bool {
        if boot != self.programs_boot {
            self.programs = [NO_PROGRAM; LEDGER_PROGRAM_PIDS];
            self.launches = 0;
            self.programs_boot = boot;
        }
        if AuditRecord::decode(event).kind == AuditKind::Lost as u8 {
            for entry in self.programs.iter_mut().filter(|entry| entry.pid != 0) {
                entry.may_have_ended = true;
            }
            return true;
        }
        let Some((pid, app, launched)) = program_launch(event) else {
            return false;
        };
        if !launched {
            for entry in &mut self.programs {
                if entry.pid == pid {
                    *entry = NO_PROGRAM;
                }
            }
            return true;
        }
        let slot = self
            .programs
            .iter()
            .position(|entry| entry.pid == pid || entry.pid == 0)
            .unwrap_or_else(|| {
                // Full: the entry launched longest ago of those that may have ended, else of all.
                let oldest = |may_have_ended: bool| {
                    (0..LEDGER_PROGRAM_PIDS)
                        .filter(|&slot| self.programs[slot].may_have_ended == may_have_ended)
                        .min_by_key(|&slot| self.programs[slot].launched)
                };
                oldest(true).or_else(|| oldest(false)).unwrap_or(0)
            });
        self.launches += 1;
        self.programs[slot] = ProgramEntry {
            pid,
            app,
            launched: self.launches,
            may_have_ended: false,
        };
        true
    }

    /// Forgets the running programs, before [`Self::note_program`] reads a boot's records
    /// again (a restarted audit service, #478).
    pub fn forget_programs(&mut self) {
        self.programs = [NO_PROGRAM; LEDGER_PROGRAM_PIDS];
        self.launches = 0;
        self.programs_boot = 0;
    }

    /// Adds the `records` of one drain that `keep` kept, as the store appended them in boot
    /// `boot` with wall-clock times from `boot_epoch_ns`.
    pub fn apply_kept(
        &mut self,
        records: &[[u8; AUDIT_EVENT_SIZE_BYTES]],
        keep: impl Fn(&[u8; AUDIT_EVENT_SIZE_BYTES]) -> bool,
        boot_epoch_ns: Option<u64>,
        boot: u64,
    ) {
        for event in records.iter().filter(|event| keep(event)) {
            self.apply(event, StoredRecord::wall_ns_of(event, boot_epoch_ns), boot);
        }
    }

    /// Ends a lookup still waiting for its name, keeping what arrived of it.
    /// An install or removal whose name had not all arrived (#561) names nothing.
    pub fn finish(&mut self) {
        self.pending_app = None;
        // #625: a file name not all of which arrived names nothing.
        self.pending_file = None;
        let Some(pending) = self.pending.take() else {
            return;
        };
        let shown = pending
            .received
            .min(pending.name_len)
            .min(LEDGER_LOOKUP_NAME_BYTES);
        let mut name = [0u8; LEDGER_LOOKUP_NAME_BYTES];
        name[..shown].copy_from_slice(&pending.name[..shown]);
        let cut = pending.name_len > shown;
        let summary = self.summary_for(pending.app);
        summary.touch(pending.at);
        let entry = upsert(
            &mut summary.destinations,
            &mut summary.destination_count,
            &mut summary.destinations_rolled,
            |entry| entry.is_lookup() && entry.name() == &name[..shown] && entry.name_cut == cut,
            || DestinationEntry {
                name,
                name_len: shown as u8,
                name_cut: cut,
                first: pending.at,
                ..EMPTY_DESTINATION
            },
        );
        entry.destination = pending.destination;
        entry.count = entry.count.saturating_add(pending.count);
        entry.last = pending.at;
    }

    fn add_access(&mut self, access: &AccessRecord, at: Stamp) {
        if access.app == 0 {
            return;
        }
        let count = u64::from(access.count.max(1));
        match access.class {
            ResourceClass::PersistentObject => {
                let Some(mode) = FileAccess::from_u8(access.phase) else {
                    return;
                };
                let summary = self.summary_for(access.app);
                summary.touch(at);
                let object = access.resource_id;
                // #573: a full list gives up a file known gone first, so saving, which leaves a
                // gone object each time (#828: `cp` and `>` in home too), keeps live files. Among
                // gone files, one the app created itself (a save's own objects) goes before one it
                // only read, wrote or deleted, so the record that it deleted a file it did not make
                // stays longest; then the one seen longest ago.
                let known = summary.files().iter().any(|entry| entry.object == object);
                let full = summary.file_count == LEDGER_FILES_PER_APP;
                let created = 1 << FileAccess::Create.as_u8();
                let gone = summary
                    .files()
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| entry.known.gone)
                    .min_by_key(|(_, entry)| (entry.modes & created == 0, entry.last.key()))
                    .map(|(index, _)| index);
                if let (false, true, Some(index)) = (known, full, gone) {
                    summary.files_rolled = summary.files_rolled.saturating_add(1);
                    summary.files[index] = FileEntry {
                        object,
                        first: at,
                        ..EMPTY_FILE
                    };
                }
                let entry = upsert(
                    &mut summary.files,
                    &mut summary.file_count,
                    &mut summary.files_rolled,
                    |entry| entry.object == object,
                    || FileEntry {
                        object,
                        first: at,
                        ..EMPTY_FILE
                    },
                );
                // New activity: whether it is gone is to be looked at again. No walk looks for a
                // file reached through home or a folder in it, so a file the app made and then
                // deleted or replaced through home is marked here (#828). One it did not make is
                // not: the record of that deletion stays as long as a live file's.
                entry.known.gone = mode == FileAccess::Delete
                    && entry.modes & created != 0
                    && !keeps_its_name(access.detail);
                entry.directory = access.detail;
                entry.modes |= 1 << mode.as_u8();
                entry.count = entry.count.saturating_add(count);
                entry.last = at;
                // #573: its name is looked up after the drain, while the file is still there.
                let slot = self
                    .apps()
                    .iter()
                    .position(|summary| summary.app == access.app && !summary.closed);
                if let Some(slot) = slot {
                    self.names_wanted |= 1 << slot;
                }
                // #625: the name the request gave or held may follow, through an app's own
                // folder's capability only. The kernel writes it in the same syscall as this
                // record, so no other record (an install's or removal's included, written by
                // another syscall) comes between; any record that does ends the name
                // (`finish`).
                let named = matches!(
                    mode,
                    FileAccess::Create | FileAccess::Rename | FileAccess::Delete
                );
                let folder = OWN_FOLDERS
                    .iter()
                    .find(|(root, _)| *root == access.detail)
                    .map(|(_, folder)| *folder);
                if let (true, Some(folder)) = (named, folder) {
                    self.pending_file = Some(PendingFileName {
                        actor: access.actor.0,
                        app: access.app,
                        object,
                        folder,
                        next: access.sequence.wrapping_add(1),
                        name: [0; LEDGER_FILE_NAME_BYTES],
                        len: 0,
                        cut: false,
                        received: 0,
                    });
                }
            }
            ResourceClass::Graphics => self.add_paste(access, at),
            ResourceClass::Network => {
                let Some(phase) = access.net_phase() else {
                    return;
                };
                if phase == NetAccessPhase::Lookup {
                    let lookup = NetLookup::decode(access.detail);
                    self.pending = Some(PendingLookup {
                        actor: access.actor.0,
                        app: access.app,
                        destination: access.resource_id,
                        count,
                        name_len: usize::from(lookup.name_len),
                        name: [0; LEDGER_LOOKUP_NAME_BYTES],
                        received: 0,
                        at,
                    });
                    if lookup.name_len == 0 {
                        self.finish();
                    }
                    return;
                }
                let destination = access.resource_id;
                if NetDestination::decode(destination)
                    .is_none_or(|dest| dest.transport == NetTransport::Resolve)
                {
                    return;
                }
                let summary = self.summary_for(access.app);
                summary.touch(at);
                let entry = upsert(
                    &mut summary.destinations,
                    &mut summary.destination_count,
                    &mut summary.destinations_rolled,
                    |entry| entry.destination == destination,
                    || DestinationEntry {
                        destination,
                        first: at,
                        ..EMPTY_DESTINATION
                    },
                );
                match phase {
                    NetAccessPhase::Closed => {
                        let bytes = NetCloseBytes::decode(access.detail);
                        entry.count = entry.count.saturating_add(count);
                        entry.bytes_in = entry.bytes_in.saturating_add(u64::from(bytes.bytes_in));
                        entry.bytes_out =
                            entry.bytes_out.saturating_add(u64::from(bytes.bytes_out));
                    }
                    _ => entry.opens = entry.opens.saturating_add(count),
                }
                entry.last = at;
            }
            _ => {}
        }
    }

    /// #625: one name record of the file the pending access record names. It must come right
    /// after that record or the name record before it (the next sequence), from the same
    /// client and app, as the next chunk of one name; anything else ends the name, and a name
    /// not all of which arrived names nothing. A whole name becomes the file entry's known
    /// name: the name the request that created, renamed or removed the file gave or found it
    /// under, so a file made and replaced before any walk still has it.
    fn add_file_name(&mut self, access: &AccessRecord) {
        let Some(mut pending) = self.pending_file.take() else {
            return;
        };
        let chunk = FileNameChunk::decode(access.resource_id, access.detail, access.count).filter(
            |chunk| {
                access.actor.0 == pending.actor
                    && access.app == pending.app
                    && access.sequence == pending.next
                    && chunk.offset == pending.received
                    && (pending.received == 0
                        || (chunk.len == pending.len && chunk.cut == pending.cut))
            },
        );
        let Some(chunk) = chunk else {
            return;
        };
        if pending.received == 0 {
            (pending.len, pending.cut) = (chunk.len, chunk.cut);
        }
        let bytes = chunk.name_bytes();
        pending.name[chunk.offset..chunk.offset + bytes.len()].copy_from_slice(bytes);
        pending.received += bytes.len();
        pending.next = pending.next.wrapping_add(1);
        if pending.received < pending.len {
            self.pending_file = Some(pending);
            return;
        }
        let Some(slot) = self
            .apps()
            .iter()
            .position(|summary| summary.app == pending.app && !summary.closed)
        else {
            return;
        };
        let summary = &mut self.apps[slot];
        let count = summary.file_count;
        let Some(file) = summary.files[..count]
            .iter_mut()
            .find(|file| file.object == pending.object)
        else {
            return;
        };
        let known = KnownName {
            cut: pending.cut,
            ..KnownName::new(&pending.name[..pending.len], pending.folder)
        };
        if file.known != known {
            file.known = known;
            self.dirty |= 1 << slot;
        }
    }

    fn add_name(&mut self, access: &AccessRecord) {
        let Some(pending) = self.pending.as_mut() else {
            return;
        };
        let offset = access.count as usize;
        if pending.actor != access.actor.0 || offset != pending.received {
            // Not the lookup's next chunk: keep what arrived.
            self.finish();
            return;
        }
        let chunk = net_name_chunk_bytes(access.resource_id, access.detail);
        for (index, &byte) in chunk.iter().enumerate() {
            let at = offset + index;
            if at >= pending.name_len {
                break;
            }
            if at < LEDGER_LOOKUP_NAME_BYTES {
                pending.name[at] = byte;
            }
        }
        pending.received = (offset + chunk.len()).min(pending.name_len);
        if pending.received >= pending.name_len {
            self.finish();
        }
    }

    /// A paste the destination app (`access.app`) received (#507). It is filed by its source
    /// and the source program's name as the table gives it now (#525): pastes from a number
    /// under an earlier name stay in their own entry, and the source's own summary under that
    /// name is closed.
    fn add_paste(&mut self, access: &AccessRecord, at: Stamp) {
        let Some((source, detail)) = access.as_paste() else {
            return;
        };
        self.close_renamed(source);
        // #561: an installed program's number keeps its name, so its pastes need no tag.
        let source_name = if is_installed(source) {
            0
        } else {
            name_tag(table_name(source))
        };
        let summary = self.summary_for(access.app);
        summary.touch(at);
        let entry = upsert(
            &mut summary.pastes,
            &mut summary.paste_count,
            &mut summary.pastes_rolled,
            |entry| entry.source == source && entry.source_name == source_name,
            || PasteEntry {
                source,
                source_name,
                first: at,
                ..EMPTY_PASTE
            },
        );
        entry.count = entry.count.saturating_add(u64::from(access.count.max(1)));
        entry.bytes = entry.bytes.saturating_add(u64::from(detail.bytes));
        entry.last = at;
    }

    fn add_refusal(&mut self, app: u64, refusal: RefusalEntry, count: u64, at: Stamp) {
        let summary = self.summary_for(app);
        summary.touch(at);
        let entry = upsert(
            &mut summary.refusals,
            &mut summary.refusal_count,
            &mut summary.refusals_rolled,
            |entry| {
                entry.class == refusal.class
                    && entry.target == refusal.target
                    && entry.outcome == refusal.outcome
                    && entry.mode == refusal.mode
                    && entry.capability == refusal.capability
            },
            || RefusalEntry {
                first: at,
                ..refusal
            },
        );
        entry.rights |= refusal.rights;
        entry.count = entry.count.saturating_add(count);
        entry.last = at;
    }
}

/// A network policy refusal (#221 stage E) and the app it was for, which the kernel writes into
/// the record's `handle` (#410); `None` for any other record, or one without an app.
fn net_policy_refusal(event: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> Option<(u64, RefusalEntry)> {
    let record = AuditRecord::decode(event);
    let refusal = AuditOutcome::refused(PolicyRefusal::DestinationDenied);
    let is_refusal = record.kind == AuditKind::Authorize as u8
        && record.class == ResourceClass::Network as u8
        && record.outcome == refusal
        && record.actor == record.subject;
    let app = word(event, offset_of!(AuditEvent, handle));
    if !is_refusal || app == 0 {
        return None;
    }
    let requested = offset_of!(AuditEvent, requested);
    let mut rights = [0u8; 4];
    rights.copy_from_slice(&event[requested..requested + 4]);
    Some((
        app,
        RefusalEntry {
            class: ResourceClass::Network as u8,
            outcome: record.outcome,
            target: record.resource_id,
            rights: u32::from_le_bytes(rights),
            ..RefusalEntry::default()
        },
    ))
}

/// The name the program table gives `app`'s program (#478), cut to [`PROGRAM_NAME_MAX`]; empty
/// for a row's own app and for a number the table does not have.
pub fn table_name(app: u64) -> &'static [u8] {
    let program = app_program(app);
    match (program != 0).then(|| program_by_id(program)).flatten() {
        Some(entry) => {
            let name = entry.name.as_bytes();
            &name[..name.len().min(PROGRAM_NAME_MAX)]
        }
        None => &[],
    }
}

/// The program a record stamps (#478), 0 for none.
fn program_of(event: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> u16 {
    let at = offset_of!(AuditEvent, program);
    u16::from_le_bytes([event[at], event[at + 1]])
}

/// The kernel's launch or end record of a spawned program (#478): marked
/// [`AUDIT_FLAG_LAUNCH`], a grant (launch) or revoke (end) by the kernel naming the child
/// process, stamped with the child's program, its app word in `handle`.
/// `(pid, app, launched)`.
fn program_launch(event: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> Option<(u64, u64, bool)> {
    let record = AuditRecord::decode(event);
    let program = program_of(event);
    let app = word(event, offset_of!(AuditEvent, handle));
    let launched = record.kind == AuditKind::Grant as u8;
    let marked = record.flags & AUDIT_FLAG_LAUNCH != 0
        && (launched || record.kind == AuditKind::Revoke as u8)
        && record.actor == 0
        && record.class == ResourceClass::ProcessControl as u8
        && record.outcome == AuditOutcome::allowed()
        && record.subject == record.resource_id
        && program != 0
        && app_program(app) == program;
    marked.then_some((record.subject, app, launched))
}

/// A denied or refused use by a spawned program (#478), other than the privacy ledger's own
/// file and destination refusals: `(pid, entry, count)`. The entry keeps its class and outcome,
/// not the handle or resource it named.
fn capability_refusal(event: &[u8; AUDIT_EVENT_SIZE_BYTES]) -> Option<(u64, RefusalEntry, u64)> {
    let record = AuditRecord::decode(event);
    let refusal = record.kind == AuditKind::Authorize as u8
        && record.outcome.tag != AuditOutcome::TAG_ALLOWED
        && record.actor != 0
        && program_of(event) != 0;
    if !refusal {
        return None;
    }
    let requested = offset_of!(AuditEvent, requested);
    let mut rights = [0u8; 4];
    rights.copy_from_slice(&event[requested..requested + 4]);
    Some((
        record.actor,
        RefusalEntry {
            class: record.class,
            outcome: record.outcome,
            rights: u32::from_le_bytes(rights),
            capability: true,
            ..RefusalEntry::default()
        },
        // #504: a record the ring summarised counts every refusal it stands for.
        record.refusals(),
    ))
}

/// The index's header on disk.
///
/// | Offset | Field |
/// | --- | --- |
/// | 0 | magic, [`LEDGER_INDEX_MAGIC`] |
/// | 8 | version, [`LEDGER_INDEX_VERSION`] |
/// | 16 | `segment`: the chain segment the index has read through |
/// | 24 | `records`: records of that segment it has read |
/// | 32 | `apps_rolled` |
/// | 40 | `app_count` |
/// | 48 | `unfiled`: spawned programs' refusals that could not be filed (#478); zero before version 3 |
/// | 56 | `repeats_lost`: file repeats the storage service lost (#623); zero before version 7 |
/// | 64 | `head`: the chain hash of the last record read |
/// | 96 | zero |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerHeader {
    pub segment: u64,
    pub records: u64,
    pub apps_rolled: u64,
    pub app_count: u64,
    /// [`LedgerIndex::unfiled`] (#478); 0 in an index written before it existed.
    pub unfiled: u64,
    /// [`LedgerIndex::repeats_lost`] (#623); 0 in an index written before version 7.
    pub repeats_lost: u64,
    pub head: ChainHash,
}

impl LedgerHeader {
    pub fn encode(&self) -> [u8; LEDGER_HEADER_BYTES] {
        let mut bytes = [0u8; LEDGER_HEADER_BYTES];
        bytes[..8].copy_from_slice(&LEDGER_INDEX_MAGIC);
        put(&mut bytes, 8, LEDGER_INDEX_VERSION);
        put(&mut bytes, 16, self.segment);
        put(&mut bytes, 24, self.records);
        put(&mut bytes, 32, self.apps_rolled);
        put(&mut bytes, 40, self.app_count);
        put(&mut bytes, 48, self.unfiled);
        put(&mut bytes, 56, self.repeats_lost);
        bytes[64..96].copy_from_slice(&self.head);
        bytes
    }

    /// The version of the index whose header is `bytes`: 1 to [`LEDGER_INDEX_VERSION`], `None`
    /// for any other.
    pub fn version(bytes: &[u8; LEDGER_HEADER_BYTES]) -> Option<u64> {
        let version = get(bytes, 8);
        (LEDGER_INDEX_VERSION_1..=LEDGER_INDEX_VERSION)
            .contains(&version)
            .then_some(version)
    }

    /// The header `bytes` holds. Bytes 48..64 are zero before version 3; from version 3, 48
    /// holds `unfiled`; 56..64 are zero before version 7, which holds `repeats_lost` there.
    pub fn decode(bytes: &[u8; LEDGER_HEADER_BYTES]) -> Option<Self> {
        let version = get(bytes, 8);
        let zero_from = if version >= LEDGER_INDEX_VERSION {
            64
        } else if version >= LEDGER_INDEX_VERSION_3 {
            56
        } else {
            48
        };
        if bytes[..8] != LEDGER_INDEX_MAGIC
            || Self::version(bytes).is_none()
            || bytes[zero_from..64].iter().any(|&b| b != 0)
            || bytes[96..].iter().any(|&b| b != 0)
        {
            return None;
        }
        let app_count = get(bytes, 40);
        if app_count > LEDGER_MAX_APPS as u64 {
            return None;
        }
        let mut head = [0u8; 32];
        head.copy_from_slice(&bytes[64..96]);
        Some(Self {
            segment: get(bytes, 16),
            records: get(bytes, 24),
            apps_rolled: get(bytes, 32),
            app_count,
            unfiled: get(bytes, 48),
            repeats_lost: if version >= LEDGER_INDEX_VERSION {
                get(bytes, 56)
            } else {
                0
            },
            head,
        })
    }
}

impl FileEntry {
    /// The row for this file, before its name is looked up.
    pub fn row(&self) -> FileRow {
        FileRow {
            object: self.object,
            modes: self.modes,
            count: u32::try_from(self.count).unwrap_or(u32::MAX),
            first: self.first.seen(),
            last: self.last.seen(),
            ..FileRow::default()
        }
    }
}

impl DestinationEntry {
    pub fn row(&self) -> DestinationRow {
        DestinationRow {
            destination: self.destination,
            connections: u32::try_from(self.count).unwrap_or(u32::MAX),
            opens: u32::try_from(self.opens).unwrap_or(u32::MAX),
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            first: self.first.seen(),
            last: self.last.seen(),
            name: self.name,
            name_len: self.name_len,
            name_cut: self.name_cut,
        }
    }
}

impl RefusalEntry {
    pub fn row(&self) -> RefusalRow {
        RefusalRow {
            class: self.class,
            outcome_tag: self.outcome.tag,
            error_code: self.outcome.error_code,
            target: self.target,
            rights: self.rights,
            mode: self.mode,
            count: u32::try_from(self.count).unwrap_or(u32::MAX),
            first: self.first.seen(),
            last: self.last.seen(),
            capability: self.capability,
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    get(bytes, offset)
}

fn get(bytes: &[u8], offset: usize) -> u64 {
    let mut le = [0u8; 8];
    le.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(le)
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

mod installed;
pub use installed::{InstalledNames, LEDGER_INSTALLED_NAMES, LEDGER_NAMES_BLOCK_BYTES};

#[cfg(test)]
pub(crate) mod tests;
