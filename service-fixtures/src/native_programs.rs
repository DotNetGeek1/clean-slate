//! #389 the native programs a process with the spawn grant may start by name (syscall 30,
//! `clean_slate_native_abi::spawn`).
//!
//! Data only, like the manifest: the kernel looks the name up here and maps the image the
//! entry names, which it embeds like the service images (#245). A program gets no authority of
//! its own; everything it holds is what its parent passed on.

use clean_slate_native_abi::spawn::{valid_program_name, PROGRAM_BUILTIN_MAX};

/// An image the kernel embeds for the program table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramImage {
    /// `clean-slate-hello-userspace`: prints its arguments, then exits (#389 demo).
    Hello,
    /// `clean-slate-hostile-userspace`: the #477 hostile fixture.
    Hostile,
}

/// One program the kernel may start for a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeProgram {
    /// What a caller names: printable ASCII without spaces, at most `PROGRAM_NAME_MAX`. It is
    /// also the program's identity in the audit log and the privacy ledger (#478).
    pub name: &'static str,
    /// The program number records carry for `name` (#478, `clean_slate_native_abi::spawn`):
    /// 1..=`PROGRAM_BUILTIN_MAX`, unique in the table, and never given to another name once
    /// an image has shipped with it, since ledgers on disk keep it.
    pub id: u16,
    pub image: ProgramImage,
    /// User stack pages.
    pub stack_pages: u64,
    /// Native memory budget (syscall 23) in pages; 0 for none.
    pub memory_pages: u64,
}

/// `hello [--exit N | --fault | --hang | --spin MS] [words...]`: writes `hello:` and its arguments to each
/// console it was given, then exits 0, or as its first argument says.
pub const HELLO_PROGRAM: NativeProgram = NativeProgram {
    name: "hello",
    id: 1,
    image: ProgramImage::Hello,
    stack_pages: 4,
    memory_pages: 0,
};

/// `hostile <attempt>` (#477): a program that behaves like a compromised app. It reaches for
/// the network, other services' ports, the home directory, kernel and peer memory and
/// handles it was never given, and says on its console what each attempt got
/// (`clean_slate_hostile`). It is never started at boot: only a caller with the spawn grant
/// starts it, and the native shell passes on its console alone. No memory budget, so
/// nothing of its own is mapped in the native memory window its `memory-peer` attempt reads.
/// Its stack holds the runtime's TCP receive buffer (4 KiB).
pub const HOSTILE_PROGRAM: NativeProgram = NativeProgram {
    name: "hostile",
    id: 2,
    image: ProgramImage::Hostile,
    stack_pages: 8,
    memory_pages: 0,
};

pub const NATIVE_PROGRAMS: &[NativeProgram] = &[HELLO_PROGRAM, HOSTILE_PROGRAM];

const _: () = assert!(validate_programs(NATIVE_PROGRAMS));

/// The program named `name`.
pub fn find_program(name: &[u8]) -> Option<&'static NativeProgram> {
    NATIVE_PROGRAMS
        .iter()
        .find(|program| program.name.as_bytes() == name)
}

/// The program whose number is `id` (#478): how the audit service names a program the kernel
/// stamped on a record.
pub fn program_by_id(id: u16) -> Option<&'static NativeProgram> {
    NATIVE_PROGRAMS.iter().find(|program| program.id == id)
}

/// Every name is valid and unique, every number is a table number and unique, and every
/// program has a stack.
pub const fn validate_programs(programs: &[NativeProgram]) -> bool {
    let mut index = 0;
    while index < programs.len() {
        let name = programs[index].name.as_bytes();
        let id = programs[index].id;
        if !valid_program_name(name)
            || programs[index].stack_pages == 0
            || id == 0
            || id > PROGRAM_BUILTIN_MAX
        {
            return false;
        }
        let mut earlier = 0;
        while earlier < index {
            if bytes_equal(programs[earlier].name.as_bytes(), name) || programs[earlier].id == id {
                return false;
            }
            earlier += 1;
        }
        index += 1;
    }
    true
}

const fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_is_found_by_its_exact_name_only() {
        assert_eq!(find_program(b"hello"), Some(&HELLO_PROGRAM));
        assert_eq!(find_program(b"Hello"), None);
        assert_eq!(find_program(b"hell"), None);
        assert_eq!(find_program(b""), None);
    }

    #[test]
    fn hostile_is_in_the_table_with_no_memory_budget() {
        assert_eq!(find_program(b"hostile"), Some(&HOSTILE_PROGRAM));
        assert_eq!(HOSTILE_PROGRAM.image, ProgramImage::Hostile);
        assert_eq!(HOSTILE_PROGRAM.memory_pages, 0);
    }

    #[test]
    fn duplicate_or_invalid_names_are_refused() {
        assert!(!validate_programs(&[HELLO_PROGRAM, HELLO_PROGRAM]));
        let spaced = NativeProgram {
            name: "two words",
            ..HELLO_PROGRAM
        };
        assert!(!validate_programs(&[spaced]));
        let stackless = NativeProgram {
            stack_pages: 0,
            ..HELLO_PROGRAM
        };
        assert!(!validate_programs(&[stackless]));
    }

    #[test]
    fn program_numbers_are_unique_table_numbers_and_name_their_program() {
        assert_eq!(program_by_id(HOSTILE_PROGRAM.id), Some(&HOSTILE_PROGRAM));
        assert_eq!(program_by_id(HELLO_PROGRAM.id), Some(&HELLO_PROGRAM));
        assert_eq!(program_by_id(0), None);
        let same_number = NativeProgram {
            name: "other",
            ..HELLO_PROGRAM
        };
        assert!(!validate_programs(&[HELLO_PROGRAM, same_number]));
        for id in [0, PROGRAM_BUILTIN_MAX + 1] {
            assert!(!validate_programs(&[NativeProgram {
                id,
                ..HELLO_PROGRAM
            }]));
        }
    }
}
