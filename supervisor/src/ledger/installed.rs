//! #561: the names of installed programs, as the ledger learns them from the install and
//! removal audit records (`clean_slate_native_abi::apps::AppAudit`).
//!
//! An installed program's number (`PROGRAM_INSTALLED_MIN` and above) is in no program table:
//! its name comes from the record the kernel wrote when the storage service reported the
//! install, after the kernel decoded the install record itself. The bytes still come from a
//! file the installer wrote, so a name is taken only when it is an installable name that is
//! not reserved ([`audited_app_name`]): never a built-in's or a manifest row's, in any case.
//! One name stands for one installed program at a time: an install under a name another
//! program still holds (in any case) marks that program removed, as only one app of a name is
//! ever installed (the installer and the kernel's launch check both refuse a second), and the
//! ledger's ids (`0x5400:32768`, `0x5400:32769`) keep the two apart. A number is never
//! given twice on a store, so a number keeps its name; a later record naming the number
//! otherwise wins, and the index closes summaries under the old name (#525).
//!
//! The table holds [`LEDGER_INSTALLED_NAMES`] programs, twice the apps the folder holds at
//! once. When it is full, the program removed longest ago makes room; a program not known to
//! be removed is never given up for another. The storage service lets the apps folder hold at
//! most 16 `NAME.app` files (`APPS_MAX_INSTALLED`, #561 review N1b), refuses every change to
//! one it could not report, and reports every install and removal, so at most 16 programs are
//! installed at once and the table holds each of them and 16 removed ones. Only lost removal
//! records (each a loss the reader is told of) could leave it full of programs not known to be
//! removed: a new program's name is then not learned, and its summaries show its number, while
//! every name already learned stays.
//!
//! On disk (index version 5) it is [`LEDGER_NAMES_BLOCK_BYTES`] bytes right
//! after the header: one [`INSTALLED_NAME_BYTES`]-byte entry per program, oldest first, then
//! zeros:
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..2 | program number (`u16`) |
//! | 2 | name length, 1 to `APP_NAME_MAX` |
//! | 3 | 1 when the program was removed, else 0 |
//! | 4..30 | name, zero-padded |
//! | 30..32 | zero |

use clean_slate_native_abi::apps::{
    audited_app_name, same_app_name, APPS_MAX_INSTALLED, APP_NAME_MAX, PROGRAM_INSTALLED_MIN,
};

/// Installed programs whose names the index keeps.
pub const LEDGER_INSTALLED_NAMES: usize = 2 * APPS_MAX_INSTALLED;
/// One entry on disk.
pub const INSTALLED_NAME_BYTES: usize = 32;
/// The table on disk.
pub const LEDGER_NAMES_BLOCK_BYTES: usize = LEDGER_INSTALLED_NAMES * INSTALLED_NAME_BYTES;

const NAME_AT: usize = 4;
const _: () = assert!(NAME_AT + APP_NAME_MAX + 2 == INSTALLED_NAME_BYTES);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    program: u16,
    name: [u8; APP_NAME_MAX],
    len: u8,
    removed: bool,
}

const NO_ENTRY: Entry = Entry {
    program: 0,
    name: [0; APP_NAME_MAX],
    len: 0,
    removed: false,
};

impl Entry {
    fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.len)]
    }
}

/// The installed programs' names, oldest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledNames {
    entries: [Entry; LEDGER_INSTALLED_NAMES],
    len: usize,
}

impl Default for InstalledNames {
    fn default() -> Self {
        Self::new()
    }
}

impl InstalledNames {
    pub const fn new() -> Self {
        Self {
            entries: [NO_ENTRY; LEDGER_INSTALLED_NAMES],
            len: 0,
        }
    }

    /// Forgets every name, in place: the audit service's stack has no room for a whole table.
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            *entry = NO_ENTRY;
        }
        self.len = 0;
    }

    fn position(&self, program: u16) -> Option<usize> {
        self.entries[..self.len]
            .iter()
            .position(|entry| entry.program == program)
    }

    /// The name of installed program `program`, when the index has learned it.
    pub fn name_of(&self, program: u16) -> Option<&[u8]> {
        self.position(program)
            .map(|index| self.entries[index].name())
    }

    /// Whether program `program` was removed, as far as the index knows.
    pub fn is_removed(&self, program: u16) -> bool {
        self.position(program)
            .is_some_and(|index| self.entries[index].removed)
    }

    fn take(&mut self, index: usize) -> Entry {
        let entry = self.entries[index];
        self.entries.copy_within(index + 1..self.len, index);
        self.len -= 1;
        self.entries[self.len] = NO_ENTRY;
        entry
    }

    /// Learns that `program` was installed (or removed, `removed`) under `name`. Returns
    /// whether the table changed; a name or number that cannot be an installed program's
    /// changes nothing.
    pub fn learn(&mut self, program: u16, name: &[u8], removed: bool) -> bool {
        if program < PROGRAM_INSTALLED_MIN || !audited_app_name(name) {
            return false;
        }
        let mut entry = Entry {
            program,
            len: name.len() as u8,
            removed,
            ..NO_ENTRY
        };
        entry.name[..name.len()].copy_from_slice(name);
        if let Some(index) = self.position(program) {
            if self.entries[index] == entry {
                return false;
            }
            self.take(index);
        }
        if !removed {
            // One name, one installed program: another still holding it was removed.
            for other in &mut self.entries[..self.len] {
                if !other.removed && same_app_name(other.name(), name) {
                    other.removed = true;
                }
            }
        }
        if self.len == LEDGER_INSTALLED_NAMES {
            let Some(victim) = self.entries[..self.len]
                .iter()
                .position(|entry| entry.removed)
            else {
                return false;
            };
            self.take(victim);
        }
        self.entries[self.len] = entry;
        self.len += 1;
        true
    }

    /// Writes the table into the first [`LEDGER_NAMES_BLOCK_BYTES`] bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) {
        let out = &mut out[..LEDGER_NAMES_BLOCK_BYTES];
        out.fill(0);
        for (entry, at) in self.entries[..self.len]
            .iter()
            .zip(out.chunks_exact_mut(INSTALLED_NAME_BYTES))
        {
            at[..2].copy_from_slice(&entry.program.to_le_bytes());
            at[2] = entry.len;
            at[3] = u8::from(entry.removed);
            at[NAME_AT..NAME_AT + APP_NAME_MAX].copy_from_slice(&entry.name);
        }
    }

    /// Loads the table the first [`LEDGER_NAMES_BLOCK_BYTES`] bytes of `bytes` hold, in place;
    /// `false` (and an empty table) unless every entry is one [`Self::learn`] could have made
    /// (an installed number, an audited name with zero padding, a removed mark of 0 or 1,
    /// numbers distinct) and every byte after the last entry is zero.
    pub fn load(&mut self, bytes: &[u8]) -> bool {
        self.clear();
        let loaded = bytes
            .get(..LEDGER_NAMES_BLOCK_BYTES)
            .is_some_and(|bytes| self.load_entries(bytes).is_some());
        if !loaded {
            self.clear();
        }
        loaded
    }

    fn load_entries(&mut self, bytes: &[u8]) -> Option<()> {
        let out = self;
        let mut ended = false;
        for at in bytes.chunks_exact(INSTALLED_NAME_BYTES) {
            if ended || at.iter().all(|&byte| byte == 0) {
                ended = true;
                if at.iter().any(|&byte| byte != 0) {
                    return None;
                }
                continue;
            }
            let program = u16::from_le_bytes([at[0], at[1]]);
            let len = usize::from(at[2]);
            let name = at.get(NAME_AT..NAME_AT + len)?;
            if at[3] > 1
                || len > APP_NAME_MAX
                || at[NAME_AT + len..].iter().any(|&byte| byte != 0)
                || program < PROGRAM_INSTALLED_MIN
                || !audited_app_name(name)
                || out.position(program).is_some()
            {
                return None;
            }
            let mut entry = Entry {
                program,
                len: len as u8,
                removed: at[3] == 1,
                ..NO_ENTRY
            };
            entry.name[..len].copy_from_slice(name);
            out.entries[out.len] = entry;
            out.len += 1;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Option<InstalledNames> {
        let mut names = InstalledNames::new();
        names.load(bytes).then_some(names)
    }

    #[test]
    fn names_are_learned_bounded_and_survive_encoding() {
        let mut names = InstalledNames::new();
        assert!(names.learn(0x8000, b"greeter", false));
        assert!(!names.learn(0x8000, b"greeter", false), "nothing new");
        assert_eq!(names.name_of(0x8000), Some(&b"greeter"[..]));
        // Never a built-in's name, a bad name, or a number in the program table's range.
        assert!(!names.learn(0x8001, b"hello", false));
        assert!(!names.learn(0x8001, b"NSH", false));
        assert!(!names.learn(0x8001, b"a/b", false));
        assert!(!names.learn(0x7fff, b"other", false));
        assert_eq!(names.name_of(0x8001), None);
        // Removed, then the name installed again under a new number: the old one is removed.
        assert!(names.learn(0x8000, b"greeter", true));
        assert!(names.is_removed(0x8000));
        assert!(names.learn(0x8002, b"Greeter", false));
        assert!(!names.is_removed(0x8002));
        // A second install of a name still held marks the holder removed.
        assert!(names.learn(0x8003, b"greeter", false));
        assert!(names.is_removed(0x8002) && !names.is_removed(0x8003));

        let mut bytes = [0u8; LEDGER_NAMES_BLOCK_BYTES];
        names.encode(&mut bytes);
        assert_eq!(&bytes[..2], &0x8000u16.to_le_bytes());
        assert_eq!((bytes[2], bytes[3]), (7, 1));
        assert_eq!(&bytes[4..11], b"greeter");
        assert_eq!(decode(&bytes), Some(names));
        // Damaged tables are refused.
        // Program 0x1000, no name, too long a name, a bad mark, a bad name, padding.
        for (at, value) in [(1, 0x10), (2, 0), (2, 27), (3, 2), (4, b'/'), (31, 1)] {
            let mut bad = bytes;
            bad[at] = value;
            assert_eq!(decode(&bad), None, "byte {at}");
        }
        // A gap before an entry, and a repeated number.
        let mut gap = [0u8; LEDGER_NAMES_BLOCK_BYTES];
        gap[INSTALLED_NAME_BYTES..2 * INSTALLED_NAME_BYTES]
            .copy_from_slice(&bytes[..INSTALLED_NAME_BYTES]);
        assert_eq!(decode(&gap), None);
        let mut twice = bytes;
        twice.copy_within(0..INSTALLED_NAME_BYTES, 4 * INSTALLED_NAME_BYTES);
        assert_eq!(decode(&twice), None);
    }

    /// #561 review L6: a full table gives up a removed program, never one not known to be
    /// removed: the 33rd such program's name is not learned, and every learned name stays.
    #[test]
    fn a_full_table_gives_up_only_removed_programs() {
        let mut names = InstalledNames::new();
        for index in 0..LEDGER_INSTALLED_NAMES as u16 {
            let name = std::format!("app{index}");
            assert!(names.learn(0x8000 + index, name.as_bytes(), false));
        }
        assert!(names.learn(0x8005, b"app5", true));
        assert!(names.learn(0x9000, b"late", false));
        assert_eq!(names.name_of(0x8005), None, "the removed one went");
        assert_eq!(names.name_of(0x8000), Some(&b"app0"[..]));
        assert!(!names.learn(0x9001, b"later", false), "no room");
        assert_eq!(names.name_of(0x9001), None);
        for index in (0..LEDGER_INSTALLED_NAMES as u16).filter(|index| *index != 5) {
            assert!(names.name_of(0x8000 + index).is_some(), "{index}");
        }
        // A removal makes room again.
        assert!(names.learn(0x8000, b"app0", true));
        assert!(names.learn(0x9001, b"later", false));
        assert_eq!(names.name_of(0x8000), None);
    }
}
