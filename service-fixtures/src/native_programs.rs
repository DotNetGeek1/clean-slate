//! #389 the native programs a process with the spawn grant may start by name (syscall 30,
//! `clean_slate_native_abi::spawn`).
//!
//! Data only, like the manifest: the kernel looks the name up here and maps the image the
//! entry names, which it embeds like the service images (#245). A program gets no authority of
//! its own; everything it holds is what its parent passed on.

use clean_slate_native_abi::spawn::valid_program_name;

/// An image the kernel embeds for the program table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramImage {
    /// `clean-slate-hello-userspace`: prints its arguments, then exits (#389 demo).
    Hello,
}

/// One program the kernel may start for a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeProgram {
    /// What a caller names: printable ASCII without spaces, at most `PROGRAM_NAME_MAX`.
    pub name: &'static str,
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
    image: ProgramImage::Hello,
    stack_pages: 4,
    memory_pages: 0,
};

pub const NATIVE_PROGRAMS: &[NativeProgram] = &[HELLO_PROGRAM];

const _: () = assert!(validate_programs(NATIVE_PROGRAMS));

/// The program named `name`.
pub fn find_program(name: &[u8]) -> Option<&'static NativeProgram> {
    NATIVE_PROGRAMS
        .iter()
        .find(|program| program.name.as_bytes() == name)
}

/// Every name is valid and unique, and every program has a stack.
pub const fn validate_programs(programs: &[NativeProgram]) -> bool {
    let mut index = 0;
    while index < programs.len() {
        let name = programs[index].name.as_bytes();
        if !valid_program_name(name) || programs[index].stack_pages == 0 {
            return false;
        }
        let mut earlier = 0;
        while earlier < index {
            if bytes_equal(programs[earlier].name.as_bytes(), name) {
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
}
