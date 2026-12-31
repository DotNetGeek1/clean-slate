//! The storage service's stack reading (#550) on a lane's serial log. The kernel prints one only
//! for a process whose launch recorded a guarded stack, so a lane that requires it fails when
//! the launch stops recording the stack, and with it stops refusing to map the guard page.

use crate::system_shell::kernel_lines;

/// The line for an instance that ended any way but a clean stop.
pub(crate) const ENDED: &str = "[STOR] storage service ended pid=";
/// The line for a clean stop.
pub(crate) const EXITED: &str = "[STOR] storage service exited ";

/// The mapped stack: 16 pages.
const STACK_BYTES: u64 = 16 * 4096;

/// The bytes used, from the one `stack>=USED/SIZE` field of `line`.
pub(crate) fn stack_used(line: &str) -> Result<u64, String> {
    let mut fields = line
        .split_whitespace()
        .filter(|field| field.starts_with("stack"));
    let (Some(field), None) = (fields.next(), fields.next()) else {
        return Err(format!("not one stack field in {line:?}"));
    };
    field
        .strip_prefix("stack>=")
        .and_then(|reading| reading.split_once('/'))
        .and_then(|(used, size)| Some((used.parse().ok()?, size.parse::<u64>().ok()?)))
        .filter(|&(used, size)| size == STACK_BYTES && used <= size)
        .map(|(used, _)| used)
        .ok_or_else(|| format!("no stack reading out of {STACK_BYTES} bytes in {line:?}"))
}

/// Requires every line of `serial` with `prefix` to carry a stack reading, and one of them to be
/// above 0. A single 0 is allowed: an instance that wrote only zeroes to its stack reads 0.
pub(crate) fn check_stack_use(serial: &str, prefix: &str) -> Result<(), String> {
    let mut deepest = None;
    for line in kernel_lines(serial, prefix) {
        deepest = deepest.max(Some(stack_used(line)?));
    }
    match deepest {
        None => Err(format!("no {prefix:?} line")),
        Some(0) => Err(format!("every {prefix:?} line reads a stack use of 0")),
        Some(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KILLED: &str = "[SVC ] terminate service=20736 pid=1\r\n\
        [STOR] storage service ended pid=1 stack>=11160/65536\r\n\
        [SVC ] reaped service=20736 pid=1 residue=0\r\n";
    const STOPPED: &str = "nsh> [STOR] storage service exited result=1 aux=0x0 \
        heap=0x400001000000+0x800000 stack>=11160/65536\n";

    #[test]
    fn a_reading_above_zero_passes_on_its_own_line_only() {
        assert_eq!(check_stack_use(KILLED, ENDED), Ok(()));
        assert_eq!(check_stack_use(STOPPED, EXITED), Ok(()));
        assert!(check_stack_use(KILLED, EXITED).is_err());
        assert!(check_stack_use(STOPPED, ENDED).is_err());
        assert!(check_stack_use("", ENDED).is_err());
    }

    #[test]
    fn a_zero_reading_passes_only_beside_one_above_zero() {
        let zero = "[STOR] storage service ended pid=2 stack>=0/65536\n";
        assert!(check_stack_use(zero, ENDED).unwrap_err().contains("of 0"));
        assert_eq!(check_stack_use(&format!("{zero}{KILLED}"), ENDED), Ok(()));
        assert_eq!(check_stack_use(&format!("{KILLED}{zero}"), ENDED), Ok(()));
    }

    #[test]
    fn a_line_without_a_whole_reading_fails_even_beside_a_good_one() {
        for field in [
            "",
            "stack=unrecorded",
            "stack>=0/0",
            "stack>=11160",
            "stack>=11160/",
            "stack>=/65536",
            "stack>=11160/32768",
            "stack>=65537/65536",
            "stack>=11160/65536 stack>=11160/65536",
        ] {
            let bad = KILLED.replace("stack>=11160/65536", field);
            assert_ne!(bad, KILLED);
            assert!(check_stack_use(&bad, ENDED).is_err(), "{field:?}");
            assert!(
                check_stack_use(&format!("{KILLED}{bad}"), ENDED).is_err(),
                "{field:?}"
            );
        }
        let whole = KILLED.replace("11160", "65536");
        assert_eq!(check_stack_use(&whole, ENDED), Ok(()));
    }
}
