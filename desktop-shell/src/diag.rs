//! Serial diagnostics of the shell, formatted here so the lines the acceptance lanes match are
//! host-tested. Each is one console message (at most 64 bytes).

use clean_slate_native_abi::desktop::ConsoleLine;
use clean_slate_native_abi::launcher::{AppName, StartResult, StopResult};
use clean_slate_native_abi::spawn::ChildStatus;
use clean_slate_ui::shell::RailPower;
use clean_slate_ui::QualityTier;

use crate::apps::Action;
use crate::session::{ExitReason, HostError, Outcome, ShellSession};

/// Emitted once both shell surfaces are committed.
pub const READY_PREFIX: &str = "[SHELL] ready";

const fn tier_name(tier: QualityTier) -> &'static str {
    match tier.clamp_m10() {
        QualityTier::Q0 => "Q0",
        _ => "Q1",
    }
}

/// `[SHELL] ready rail=88x800 surfaces=2 dock=none tier=Q1`, or `None` before the shell knows
/// its output.
pub fn ready_line(session: &ShellSession) -> Option<ConsoleLine> {
    let shell = session.shell()?;
    let rail = shell.zones().rail;
    Some(ConsoleLine::format(format_args!(
        "{READY_PREFIX} rail={}x{} surfaces={} dock=none tier={}",
        rail.width,
        rail.height,
        shell.surfaces().len(),
        tier_name(shell.tier()),
    )))
}

/// What a rail click did: `[SHELL] rail start=<name>` (asked init to start it),
/// `[SHELL] rail switch=<name> window=<handle>` (focused its window) or
/// `[SHELL] rail restore=<name> window=<handle>` (restored and focused its minimised window)
/// or `[SHELL] rail power=shutdown|restart` (asked init to stop the system, #375) or
/// `[SHELL] rail run=<name>` (starts the installed app, #448).
pub fn action_line(action: Action) -> ConsoleLine {
    match action {
        Action::Power(power) => {
            ConsoleLine::format(format_args!("[SHELL] rail power={}", power_name(power)))
        }
        Action::Start(name) => {
            ConsoleLine::format(format_args!("[SHELL] rail start={}", name.as_str()))
        }
        Action::Run(name) => {
            ConsoleLine::format(format_args!("[SHELL] rail run={}", name.as_str()))
        }
        Action::Activate {
            window,
            name,
            restore,
        } => ConsoleLine::format(format_args!(
            "[SHELL] rail {}={} window={}",
            if restore { "restore" } else { "switch" },
            name.as_str(),
            window.raw()
        )),
    }
}

/// The `power=` word for a power item.
pub const fn power_name(power: RailPower) -> &'static str {
    match power {
        RailPower::ShutDown => "shutdown",
        RailPower::Restart => "restart",
    }
}

/// `[SHELL] stop result=<result>`: init's answer to the shell's `SYSTEM_STOP` (#375).
pub fn stop_result_line(result: StopResult) -> ConsoleLine {
    ConsoleLine::format(format_args!("[SHELL] stop result={}", result.name()))
}

/// `[SHELL] launch result=<result>`: init's answer to the shell's `START`.
pub fn launch_result_line(result: StartResult) -> ConsoleLine {
    ConsoleLine::format(format_args!("[SHELL] launch result={}", result.name()))
}

/// `[SHELL] launcher listed=<count>`, once the shell has its first launcher listing (#237).
pub fn launcher_listed_line(count: usize) -> ConsoleLine {
    ConsoleLine::format(format_args!("[SHELL] launcher listed={count}"))
}

/// `[SHELL] launcher unavailable reason=<reason>`: no listing, the rail carries on without it.
pub fn launcher_unavailable_line(reason: &str) -> ConsoleLine {
    ConsoleLine::format(format_args!("[SHELL] launcher unavailable reason={reason}"))
}

/// #448: `[SHELL] installed listed=<n> shown=<m>`: a listing of the apps folder found `n`
/// installed apps the rail may show, and `m` of them fit after the rows. Printed when either
/// count changes.
pub fn installed_line(listed: usize, shown: usize) -> ConsoleLine {
    ConsoleLine::format(format_args!(
        "[SHELL] installed listed={listed} shown={shown}"
    ))
}

/// #448: `[SHELL] installed unavailable reason=<reason>`: the rail shows no installed apps.
pub fn installed_unavailable_line(reason: &str) -> ConsoleLine {
    ConsoleLine::format(format_args!(
        "[SHELL] installed unavailable reason={reason}"
    ))
}

/// #448: `[SHELL] run <name> pid=<pid>`, the installed app started, or
/// `[SHELL] run <name> refused=<status>`, the kernel did not start it (and audited every
/// refusal; an unknown name, `not-found`, and a storage error, `io-failed`, are not audited).
pub fn run_line(name: &AppName, result: Result<u64, HostError>) -> ConsoleLine {
    match result {
        Ok(pid) => ConsoleLine::format(format_args!("[SHELL] run {} pid={pid}", name.as_str())),
        Err(error) => ConsoleLine::format(format_args!(
            "[SHELL] run {} refused={}",
            name.as_str(),
            error.status().map_or("unknown", |status| status.name())
        )),
    }
}

/// #578: `[SHELL] run <name> queued`: the kernel took the start and loads the app while the
/// shell goes on; `[SHELL] run <name> pid=<pid>` or `refused=<status>` follows.
pub fn run_queued_line(name: &AppName) -> ConsoleLine {
    ConsoleLine::format(format_args!("[SHELL] run {} queued", name.as_str()))
}

/// #448: `[SHELL] ended <name> pid=<pid> exit=<code>|fault=<vector>|stopped`:
/// an installed app the shell started has ended.
pub fn ended_line(name: &AppName, pid: u64, status: ChildStatus) -> ConsoleLine {
    let name = name.as_str();
    match status {
        ChildStatus::Exited(code) => {
            ConsoleLine::format(format_args!("[SHELL] ended {name} pid={pid} exit={code}"))
        }
        ChildStatus::Faulted(vector) => ConsoleLine::format(format_args!(
            "[SHELL] ended {name} pid={pid} fault={vector}"
        )),
        ChildStatus::Stopped | ChildStatus::Running => {
            ConsoleLine::format(format_args!("[SHELL] ended {name} pid={pid} stopped"))
        }
    }
}

/// `[SHELL] exit reason=<reason>`.
pub fn exit_line(reason: &str) -> ConsoleLine {
    ConsoleLine::format(format_args!("[SHELL] exit reason={reason}"))
}

/// The `reason=` word for how the session ended. A compositor that ended, seen on a receive
/// or on a send, is `compositor-gone`: the desktop lane relaunches on that word.
pub const fn exit_reason(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Continue | Outcome::Exit(ExitReason::HostFailed(HostError::Gone)) => {
            "compositor-gone"
        }
        Outcome::Exit(ExitReason::Stopped) => "stopped",
        Outcome::Exit(_) => "setup-failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_lines_fit_one_message() {
        assert_eq!(
            launcher_listed_line(2).as_bytes(),
            b"[SHELL] launcher listed=2"
        );
        assert_eq!(
            launcher_unavailable_line("connect").as_bytes(),
            b"[SHELL] launcher unavailable reason=connect"
        );
    }

    #[test]
    fn lines_match_what_the_desktop_lane_parses() {
        assert!(ready_line(&ShellSession::new(QualityTier::Q1)).is_none());
        assert_eq!(exit_line("closed").as_str(), "[SHELL] exit reason=closed");
        let name = clean_slate_native_abi::launcher::AppName::new(b"terminal").unwrap();
        assert_eq!(
            action_line(Action::Start(name)).as_str(),
            "[SHELL] rail start=terminal"
        );
        let window = clean_slate_graphics::window::WindowHandle(3);
        assert_eq!(
            action_line(Action::Activate {
                window,
                name,
                restore: false,
            })
            .as_str(),
            "[SHELL] rail switch=terminal window=3"
        );
        assert_eq!(
            action_line(Action::Activate {
                window,
                name,
                restore: true,
            })
            .as_str(),
            "[SHELL] rail restore=terminal window=3"
        );
        assert_eq!(
            launch_result_line(StartResult::AlreadyRunning).as_str(),
            "[SHELL] launch result=already-running"
        );
        assert_eq!(
            action_line(Action::Power(RailPower::ShutDown)).as_str(),
            "[SHELL] rail power=shutdown"
        );
        assert_eq!(
            action_line(Action::Power(RailPower::Restart)).as_str(),
            "[SHELL] rail power=restart"
        );
        assert_eq!(
            stop_result_line(StopResult::Refused).as_str(),
            "[SHELL] stop result=refused"
        );
    }

    /// #448: the installed-app lines fit one console message with the longest app name.
    #[test]
    fn installed_app_lines_fit_one_message() {
        let name = AppName::new(b"greeter").unwrap();
        assert_eq!(
            action_line(Action::Run(name)).as_str(),
            "[SHELL] rail run=greeter"
        );
        assert_eq!(
            installed_line(3, 2).as_str(),
            "[SHELL] installed listed=3 shown=2"
        );
        assert_eq!(
            installed_unavailable_line("clock").as_str(),
            "[SHELL] installed unavailable reason=clock"
        );
        assert_eq!(
            run_queued_line(&name).as_str(),
            "[SHELL] run greeter queued"
        );
        assert_eq!(
            run_line(&name, Ok(12)).as_str(),
            "[SHELL] run greeter pid=12"
        );
        let refused = HostError::Failed(clean_slate_native_abi::status::STATUS_EACCES);
        assert_eq!(
            run_line(&name, Err(refused)).as_str(),
            "[SHELL] run greeter refused=access-denied"
        );
        assert_eq!(
            ended_line(&name, 12, ChildStatus::Exited(0)).as_str(),
            "[SHELL] ended greeter pid=12 exit=0"
        );
        assert_eq!(
            ended_line(&name, 12, ChildStatus::Faulted(14)).as_str(),
            "[SHELL] ended greeter pid=12 fault=14"
        );
        let longest = AppName::new(&[b'x'; clean_slate_native_abi::apps::APP_NAME_MAX]).unwrap();
        for line in [
            run_queued_line(&longest),
            run_line(
                &longest,
                Err(HostError::Failed(
                    clean_slate_native_abi::status::STATUS_EINVAL,
                )),
            ),
            ended_line(&longest, 999, ChildStatus::Exited(255)),
            ended_line(&longest, 999, ChildStatus::Stopped),
        ] {
            // Whole, not cut at the 64-byte message limit.
            assert!(line.as_str().len() < 64, "{}", line.as_str());
        }
    }

    #[test]
    fn tiers_above_q1_report_as_the_m10_clamp() {
        assert_eq!(tier_name(QualityTier::Q0), "Q0");
        assert_eq!(tier_name(QualityTier::Q1), "Q1");
        assert_eq!(tier_name(QualityTier::Q3), "Q1");
    }

    #[test]
    fn a_compositor_that_ended_mid_send_is_compositor_gone() {
        assert_eq!(exit_reason(Outcome::Continue), "compositor-gone");
        assert_eq!(exit_reason(Outcome::Exit(ExitReason::Stopped)), "stopped");
        assert_eq!(
            exit_reason(Outcome::Exit(ExitReason::HostFailed(HostError::Gone))),
            "compositor-gone"
        );
        assert_eq!(
            exit_reason(Outcome::Exit(ExitReason::HostFailed(HostError::Failed(1)))),
            "setup-failed"
        );
        assert_eq!(
            exit_reason(Outcome::Exit(ExitReason::BadOutput)),
            "setup-failed"
        );
    }
}
