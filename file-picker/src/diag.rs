//! The picker's console lines, for lanes and people reading the serial log. They name the
//! mode and the outcome, never a file's name.

use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome};
use clean_slate_native_abi::desktop::ConsoleLine;

use crate::session::{ExitReason, Note};

/// The line for `note`, if it has one.
pub fn note_line(note: Note) -> Option<ConsoleLine> {
    let mode = |mode: PickMode| match mode {
        PickMode::Open => "open",
        PickMode::Save => "save",
    };
    Some(match note {
        Note::Quiet => return None,
        Note::Ready => ConsoleLine::format(format_args!("[PICK] ready")),
        Note::Began(m) => ConsoleLine::format(format_args!("[PICK] begin mode={}", mode(m))),
        Note::Ended(outcome) => ConsoleLine::format(format_args!(
            "[PICK] done outcome={}",
            outcome_name(outcome)
        )),
        Note::Dropped => ConsoleLine::format(format_args!("[PICK] dropped (the app left)")),
        Note::OpenedWith(result) => {
            ConsoleLine::format(format_args!("[PICK] open-with result={}", result.name()))
        }
    })
}

/// A short name for `outcome`.
pub const fn outcome_name(outcome: PickOutcome) -> &'static str {
    match outcome {
        PickOutcome::Picked(_) => "picked",
        PickOutcome::Cancelled => "cancelled",
        PickOutcome::Busy => "busy",
        PickOutcome::Unavailable => "unavailable",
        PickOutcome::Failed => "failed",
    }
}

/// The line the binary prints when it ends.
pub fn exit_line(reason: &str) -> ConsoleLine {
    ConsoleLine::format(format_args!("[PICK] exit reason={reason}"))
}

/// A short name for an [`ExitReason`].
pub const fn exit_reason(reason: ExitReason) -> &'static str {
    match reason {
        ExitReason::SetupFailed(_) => "setup-failed",
        ExitReason::HostFailed(clean_slate_runtime::Error::Gone) => "compositor-gone",
        ExitReason::HostFailed(_) => "host-failed",
        ExitReason::NoPixels => "no-pixels",
        ExitReason::Stopped => "stopped",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_name_the_mode_and_outcome_and_no_file() {
        assert_eq!(
            note_line(Note::Began(PickMode::Save)).unwrap().as_str(),
            "[PICK] begin mode=save"
        );
        assert_eq!(
            note_line(Note::Ended(PickOutcome::Cancelled))
                .unwrap()
                .as_str(),
            "[PICK] done outcome=cancelled"
        );
        assert!(note_line(Note::Quiet).is_none());
        assert_eq!(
            note_line(Note::OpenedWith(
                clean_slate_native_abi::launcher::StartResult::AlreadyRunning
            ))
            .unwrap()
            .as_str(),
            "[PICK] open-with result=already-running"
        );
        assert_eq!(exit_line("stopped").as_str(), "[PICK] exit reason=stopped");
    }
}
