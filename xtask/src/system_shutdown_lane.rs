//! `cargo xtask test-system-shutdown` (#375): the rail's Shutdown and Restart on the system
//! image's default desktop, driven over QMP and COM1 on the hooks build (for its pointer
//! lines), with `opt/clean-slate/desktop=q1` on a modern-only VirtIO-GPU. Two boots on one
//! lane-owned disk:
//!
//! 1. **Shutdown**: init settles with the ten rows running, the desktop shell holds the
//!    launcher's `connect|launch_power` right, and a screendump shows the power entry at the
//!    bottom of the rail exactly as the host renders it. A click on Shutdown makes the shell
//!    ask init for a system stop with power-off. Init stops every running row once, in reverse
//!    manifest order (every row after the rows it depends on, so each service stops before
//!    anything it needs) except the audit reader, which goes just before storage (#430), each with `[INIT] stop <name> ok`, then logs `system stopped` with
//!    the action, the kernel logs the ACPI S5 write, and QEMU exits by itself with status 0.
//! 2. **Restart**: QEMU runs without `-no-reboot`. A click on Restart stops every row the same
//!    way, the kernel resets the machine, and the guest boots a second time in the same QEMU
//!    session, all the way to the settled desktop with the shell listing its apps again.
//!
//! Before the shutdown the storage service faults twice in the middle of a save of the serial
//! shell, which must say so, and after it the file saved then must be there (#826,
//! [`crate::system_storage_crash`]).
//!
//! Each stop must also log how deep the storage service used its guarded stack (#550).

use std::time::Duration;

use clean_slate_service_fixtures::manifest::{
    next_to_stop, ServiceSpec, Start, SYSTEM_TERMINAL_DESKTOP_MANIFEST,
};
use clean_slate_ui::shell::RailPower;
use clean_slate_ui::QualityTier;

use crate::guest_reboot::KERNEL_BOOT_BANNER;
use crate::m10_desktop_visual::{center, check_power_entry, power_item};
use crate::storage_stack::{check_stack_use, EXITED};
use crate::system_boot::{ensure_data_disk, start_shell_fixture_peer};
use crate::system_desktop::{GIVE_UP_LINES, SETTLED_TERMINAL_DESKTOP};
use crate::system_desktop_faults::Session;
use crate::system_shell::{lines, SHELL_SERVICE};
use crate::system_terminal_lane::{config, launched_pid, Lane, HOOKS_FEATURE, START};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Every row gets a stop notice and up to two seconds; they all answer at once in practice.
const STOP_TIMEOUT: Duration = Duration::from_secs(120);
const ARTIFACTS: &str = "system-shutdown";
const SERIAL_LOG: &str = "system-shutdown/serial.log";
const RESTART_SERIAL_LOG: &str = "system-shutdown/serial-restart.log";
const FORBIDDEN: [&str; 5] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
    "[INIT] system stop refused",
    "[SHELL] stop result=refused",
];

/// The shell's listing of init's launchable rows: the playground, the terminal, the monitor
/// and Documents.
const LISTED: &str = "[SHELL] launcher listed=5";
/// The kernel's grant line for a `Grant::LauncherPower` row.
const POWER_GRANT: &str = "[KERN] launcher authority granted pid=";
const POWER_RIGHTS: &str = " rights=connect|launch_power";
/// The rows whose launcher grant carries the power right (#375, #392).
const POWERED_ROWS: usize = 2;
/// The kernel's ACPI S5 and reset lines (`kernel/src/power`).
pub(crate) const OFF_LINE: &str = "[PWR ] off slp_typ=";
pub(crate) const RESET_LINE: &str = "[PWR ] reset method=";

/// The `[INIT] stop` lines a system stop of the default desktop must log, in order: every
/// row init starts at boot and keeps running, last first except the audit reader, which stops
/// after every row but storage (#430; init's own `next_to_stop`), each `ok`. The monitor,
/// Documents, Settings and the hostile fixture's window (#480) are on-request rows nobody
/// started, and Settings' boot instance (#568) is a one-shot row, done
/// and gone long before. The terminal's shell (native since #392) hangs up when the terminal stops just
/// before it, and may exit ahead of its own `Stop`; since #406 the kernel reports an exit once a
/// system stop has begun as a clean stop, so that row must be `ok` too.
fn expected_stop_lines() -> Vec<String> {
    let manifest = SYSTEM_TERMINAL_DESKTOP_MANIFEST;
    let rows: Vec<Option<&ServiceSpec>> = manifest.iter().map(Some).collect();
    let mut done = vec![false; manifest.len()];
    let mut lines = Vec::new();
    while let Some(index) = next_to_stop(&rows, |index| {
        !done[index] && manifest[index].start == Start::AtBoot
    }) {
        done[index] = true;
        let spec = &manifest[index];
        lines.push(format!(
            "[INIT] stop {} ok service={}",
            spec.name(),
            spec.id.0
        ));
    }
    lines
}

/// The default desktop settled, the shell listed its apps, and (once a boot) the kernel gave
/// the shell the power right.
fn check_boot(segment: &str) -> Result<(), String> {
    if !segment.contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "init has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    if !segment.contains(LISTED) {
        return Err(format!("no {LISTED:?}"));
    }
    let powered = lines(segment)
        .filter(|line| line.contains(POWER_GRANT))
        .filter(|line| line.trim_end().ends_with(POWER_RIGHTS))
        .count();
    // The desktop shell and the terminal's shell, the native shell since #392, and nothing
    // else: the serial shell's row holds no power grant.
    if powered != POWERED_ROWS {
        return Err(format!(
            "{powered} launcher grants carry launch_power, expected {POWERED_ROWS}: the desktop shell's and the terminal shell's"
        ));
    }
    Ok(())
}

/// The text of each line of `segment` from `"[INIT] "` on.
fn init_lines(segment: &str) -> impl Iterator<Item = &str> {
    lines(segment).filter_map(|line| line.find("[INIT] ").map(|at| line[at..].trim_end()))
}

/// The shell asked for the stop and init stopped every row, last first, then named `action`.
fn check_stopped(segment: &str, power: RailPower, action: &str) -> Result<(), String> {
    let clicked = format!("[SHELL] rail power={}", power_word(power));
    if !segment.contains(&clicked) {
        return Err(format!("no {clicked:?}"));
    }
    if !segment.contains("[SHELL] stop result=accepted") {
        return Err("no \"[SHELL] stop result=accepted\"".to_owned());
    }
    let expected = expected_stop_lines();
    let requested = format!(
        "[INIT] system stop requested action={action} services={}",
        expected.len()
    );
    if !init_lines(segment).any(|line| line == requested) {
        return Err(format!("no {requested:?}"));
    }
    let stopped = format!(
        "[INIT] system stopped services={}; {action}",
        expected.len()
    );
    if !init_lines(segment).any(|line| line == stopped) {
        return Err(format!("no {stopped:?}"));
    }
    let got: Vec<&str> = init_lines(segment)
        .filter(|line| line.starts_with("[INIT] stop "))
        .collect();
    if got != expected {
        return Err(format!(
            "init's stop lines {got:?}, expected {expected:?} (every row ok, last first)"
        ));
    }
    Ok(())
}

const fn power_word(power: RailPower) -> &'static str {
    match power {
        RailPower::ShutDown => "shutdown",
        RailPower::Restart => "restart",
    }
}

/// After a reset: the kernel booted again and the desktop settled with the shell's listing.
fn check_second_boot(segment: &str) -> Result<(), String> {
    let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
    let Some(at) = segment.find(banner.as_ref()) else {
        return Err(format!("no second kernel banner {banner:?}"));
    };
    let boot = &segment[at..];
    if !boot.contains(SETTLED_TERMINAL_DESKTOP) {
        return Err(format!(
            "the second boot has not settled: no {SETTLED_TERMINAL_DESKTOP:?}"
        ));
    }
    if !boot.contains(LISTED) {
        return Err(format!("the second boot's shell has no {LISTED:?}"));
    }
    Ok(())
}

impl Lane {
    /// Clicks the power entry's `power` item.
    pub(crate) fn power_click(&mut self, power: RailPower) -> Result<(), XtaskError> {
        let Some(item) = power_item(QualityTier::Q1, power) else {
            return self
                .session
                .fail(format!("the rail has no {} item", power.label()));
        };
        self.move_to(center(item))?;
        self.session.mark();
        let mark = self.session.offset();
        self.button(true, "surface")?;
        self.button(false, "surface")?;
        self.session.mark_at(mark);
        Ok(())
    }
}

fn boot(
    disk: &std::path::Path,
    fixture_port: u16,
    rebooting: bool,
    log: &'static str,
) -> Result<Lane, XtaskError> {
    let session = Session::start_with(
        &[HOOKS_FEATURE],
        config(disk, fixture_port),
        true,
        &FORBIDDEN,
        LANE_TIMEOUT,
        log,
        rebooting,
    )?;
    let mut lane = Lane {
        session,
        pointer: START,
        artifacts: ARTIFACTS,
    };
    lane.session
        .wait("boot", STEP_TIMEOUT * 3, &mut check_boot)?;
    Ok(lane)
}

/// The serial shell's pid.
fn serial_shell(lane: &mut Lane) -> Result<u64, XtaskError> {
    lane.session
        .wait("serial shell", STEP_TIMEOUT, &mut |segment| {
            launched_pid(segment, SHELL_SERVICE)
        })
}

fn shut_down(disk: &std::path::Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("[SSD ] step: boot");
    let mut lane = boot(disk, fixture_port, false, SERIAL_LOG)?;

    println!("\n[SSD ] step: the power entry is on the rail");
    let before = lane.screendump("before")?;
    if let Err(error) = check_power_entry(&before, QualityTier::Q1, lane.pointer) {
        return lane.session.fail(error);
    }

    let shell = serial_shell(&mut lane)?;
    crate::system_storage_crash::run(&mut lane, shell)?;

    println!("\n[SSD ] step: click Shutdown");
    lane.power_click(RailPower::ShutDown)?;
    // QEMU ends right behind init's last line, and any other wait fails once it has.
    let exit = lane.session.wait_for_exit("power-off", STOP_TIMEOUT);
    let stopped = check_stopped(&lane.session.segment(), RailPower::ShutDown, "power-off");
    let status = match (exit, &stopped) {
        (Err(XtaskError::Validation(message)), Err(reason)) => {
            return Err(XtaskError::Validation(format!(
                "{message}; ordered stop: {reason}"
            )))
        }
        (exit, _) => exit?,
    };
    if let Err(reason) = stopped {
        return lane.session.fail(format!("ordered stop: {reason}"));
    }
    let transcript = lane.session.transcript();
    if !transcript.contains(OFF_LINE) {
        return lane
            .session
            .fail(format!("QEMU exited without the kernel's {OFF_LINE:?}"));
    }
    if !status.success() {
        return lane.session.fail(format!(
            "QEMU exited with {status} after the power-off, not the guest-shutdown status 0"
        ));
    }
    if let Err(error) = check_stack_use(&transcript, EXITED) {
        return lane.session.fail(error);
    }
    println!("\n[SSD ] every row stopped, last first, and the guest powered QEMU off");
    lane.session.finish()?;
    Ok(())
}

fn restart(disk: &std::path::Path, fixture_port: u16) -> Result<(), XtaskError> {
    println!("\n[SSD ] step: boot for the restart");
    let mut lane = boot(disk, fixture_port, true, RESTART_SERIAL_LOG)?;

    let shell = serial_shell(&mut lane)?;
    crate::system_storage_crash::check_after_reboot(&mut lane, shell)?;

    println!("\n[SSD ] step: click Restart");
    lane.session.expect_reboot();
    lane.power_click(RailPower::Restart)?;
    lane.session
        .wait("ordered stop", STOP_TIMEOUT, &mut |segment| {
            check_stopped(segment, RailPower::Restart, "restart")
        })?;
    lane.session.wait("reset", STEP_TIMEOUT, &mut |segment| {
        if segment.contains(RESET_LINE) {
            Ok(())
        } else {
            Err(format!("no {RESET_LINE:?}"))
        }
    })?;
    if let Err(error) = check_stack_use(&lane.session.transcript(), EXITED) {
        return lane.session.fail(error);
    }
    lane.session.mark();
    lane.session
        .wait("second boot", STEP_TIMEOUT * 3, &mut check_second_boot)?;
    println!("\n[SSD ] every row stopped, the machine reset and booted to the desktop again");
    let _ = lane.screendump("after-restart")?;
    lane.session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-shutdown`, on a fresh lane-owned disk.
pub(crate) fn run() -> Result<(), XtaskError> {
    let disk = workspace_root()
        .join("target")
        .join(ARTIFACTS)
        .join("data.img");
    if disk.is_file() {
        std::fs::remove_file(&disk)?;
    }
    ensure_data_disk(&disk)?;
    let peer = start_shell_fixture_peer()?;
    let result = shut_down(&disk, peer.port()).and_then(|()| restart(&disk, peer.port()));
    peer.shutdown();
    result?;
    println!("[SSD ] test-system-shutdown PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stopped(action: &str, power: &str) -> String {
        let mut text = format!(
            "[IPC ] console pid=7: [SHELL] rail power={power}\n\
             [IPC ] console pid=7: [SHELL] stop result=accepted\n\
             [CON ] pid=1: [INIT] system stop requested action={action} services=11\n"
        );
        for line in expected_stop_lines() {
            text.push_str(&format!("[CON ] pid=1: {line}\n"));
        }
        text.push_str(&format!(
            "[CON ] pid=1: [INIT] system stopped services=11; {action}\n"
        ));
        text
    }

    #[test]
    fn the_default_desktop_stops_its_eleven_boot_rows_last_first_and_audit_before_storage() {
        let lines = expected_stop_lines();
        assert_eq!(lines.len(), 11);
        // Settings' boot instance (#473) is done at boot (#568): the file picker (#458) is the
        // last boot row still running, and nothing depends on it.
        assert!(
            lines[0].starts_with("[INIT] stop file-picker ok"),
            "{lines:?}"
        );
        assert!(lines[1].starts_with("[INIT] stop terminal ok"), "{lines:?}");
        assert!(lines.iter().all(|line| !line.contains("monitor")));
        assert!(lines.iter().all(|line| !line.contains("settings")));
        assert!(lines[9].starts_with("[INIT] stop audit ok"), "{lines:?}");
        assert!(lines[10].starts_with("[INIT] stop storage ok"), "{lines:?}");
    }

    #[test]
    fn no_row_may_stop_as_a_fault_or_timeout() {
        let text = stopped("power-off", "shutdown");
        for (from, to) in [
            ("stop terminal-shell ok", "stop terminal-shell fault"),
            ("stop terminal-shell ok", "stop terminal-shell timeout"),
            ("stop shell ok", "stop shell fault"),
        ] {
            let bad = text.replace(from, to);
            assert_ne!(bad, text);
            assert!(check_stopped(&bad, RailPower::ShutDown, "power-off").is_err());
        }
    }

    #[test]
    fn a_stop_must_be_complete_in_order_and_name_the_action() {
        let text = stopped("power-off", "shutdown");
        assert_eq!(
            check_stopped(&text, RailPower::ShutDown, "power-off"),
            Ok(())
        );
        assert!(check_stopped(&text, RailPower::Restart, "restart").is_err());
        let restart = stopped("restart", "restart");
        assert_eq!(
            check_stopped(&restart, RailPower::Restart, "restart"),
            Ok(())
        );

        let lines = expected_stop_lines();
        let swapped = text
            .replace(&lines[0], "SWAP")
            .replace(&lines[1], &lines[0])
            .replace("SWAP", &lines[1]);
        assert!(check_stopped(&swapped, RailPower::ShutDown, "power-off")
            .unwrap_err()
            .contains("last first"));
        let timed_out = text.replace(
            &lines[3],
            &lines[3].replace(" ok service=", " timeout service="),
        );
        assert!(check_stopped(&timed_out, RailPower::ShutDown, "power-off").is_err());
        let missing = text.replace(&format!("[CON ] pid=1: {}\n", lines[5]), "");
        assert!(check_stopped(&missing, RailPower::ShutDown, "power-off").is_err());
        let refused = text.replace("result=accepted", "result=already-stopping");
        assert!(check_stopped(&refused, RailPower::ShutDown, "power-off").is_err());
        let unfinished = text.replace("system stopped services=11; power-off", "");
        assert!(check_stopped(&unfinished, RailPower::ShutDown, "power-off").is_err());
    }

    #[test]
    fn the_boot_needs_the_shell_s_power_right_and_listing() {
        let boot = format!(
            "[KERN] launcher authority granted pid=7 rights=connect|launch_power\n\
             [KERN] launcher authority granted pid=8 rights=connect|launch_power\n\
             [KERN] launcher authority granted pid=6 rights=connect\n\
             [IPC ] console pid=7: {LISTED}\n\
             [CON ] pid=1: {SETTLED_TERMINAL_DESKTOP}\n"
        );
        assert_eq!(check_boot(&boot), Ok(()));
        let plain = boot.replace("rights=connect|launch_power", "rights=connect");
        assert!(check_boot(&plain).unwrap_err().contains("launch_power"));
        let one = boot.replacen(
            "pid=8 rights=connect|launch_power",
            "pid=8 rights=connect",
            1,
        );
        assert!(check_boot(&one).is_err());
        let twice =
            format!("{boot}[KERN] launcher authority granted pid=9 rights=connect|launch_power\n");
        assert!(check_boot(&twice).is_err());
        assert!(check_boot(&boot.replace("listed=5", "listed=3")).is_err());
    }

    #[test]
    fn the_second_boot_must_reach_the_desktop() {
        let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER).into_owned();
        let second = format!(
            "{banner}\n[IPC ] console pid=7: {LISTED}\n[CON ] pid=1: {SETTLED_TERMINAL_DESKTOP}\n"
        );
        assert_eq!(check_second_boot(&second), Ok(()));
        let before_banner = format!("{LISTED}\n{SETTLED_TERMINAL_DESKTOP}\n{banner}\n");
        assert!(check_second_boot(&before_banner).is_err());
        assert!(check_second_boot(&format!("{LISTED}\n{SETTLED_TERMINAL_DESKTOP}\n")).is_err());
    }
}
