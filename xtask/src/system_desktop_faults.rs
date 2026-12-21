//! The hooks build booted with the desktop entry, driven over COM1 (#218 S6d) and, for
//! `test-system-desktop` and `test-m10-desktop`, over QMP too (S6e, S6f). [`Session`] owns QEMU, the serial
//! transcript and the QMP client; every wait fails at once on a reboot, a forbidden line or QEMU
//! going away, and names what it was waiting for.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::guest_reboot::GuestRebootDetector;
use crate::marker_spec::GuestFailureScan;
use crate::qmp::image::Screenshot;
use crate::qmp::json::JsonValue;
use crate::qmp::{InputAction, QmpClient, QmpEndpoint, QmpError, QmpTimeouts};
use crate::serial_input_lane::{
    accept_serial, find, receive_until, spawn_serial_reader, tail, Received, SerialRead,
    MAX_RECEIVE_BYTES,
};
use crate::system_boot::{
    desktop_qemu_args, desktop_qemu_args_with, start_shell_fixture_peer, system_vm_config,
};
use crate::system_desktop::{DesktopMachine, VIRTIO_GPU_Q1};
use crate::system_shell::qemu_state;
use crate::{
    announce_qemu_version, prepare_vm, xtask_artifact_root, PreparedVm, ReapOnDrop, VmLaunchConfig,
    XtaskError,
};

const STEP_TIMEOUT: Duration = Duration::from_secs(60);

/// One thing typed on COM1 and what must follow it.
pub(crate) struct Step {
    pub(crate) name: &'static str,
    pub(crate) send: &'static [u8],
}

/// Checks the output since the previous step was typed (the boot for the first call); `Ok`
/// once the step is complete.
pub(crate) type Check<'a, S> = dyn FnMut(usize, &str, Option<&S>) -> Result<S, String> + 'a;

/// #421: how many pages below and above RSP's page a hung guest's `cpu-state.txt` holds: the
/// double-fault stack is 16 KiB, so a handler anywhere on it has all of it.
const CPU_STATE_STACK_PAGES: u64 = 4;
const CPU_STATE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// The `info registers` lines worth printing in the lane's own output: where the CPU is
/// (`RIP=`), its stack pointer (`RSI=… RSP=`) and the last fault address (`CR0=… CR2=`).
fn cpu_state_summary_line(line: &str) -> bool {
    let line = line.trim_start();
    ["RIP=", "RSI=", "CR0="]
        .iter()
        .any(|prefix| line.starts_with(prefix))
}

/// The value of register `name` in `info registers` output (`RSP=000000001d213238`).
fn register_value(registers: &str, name: &str) -> Option<u64> {
    let want = format!("{name}=");
    registers
        .split_whitespace()
        .find_map(|field| field.strip_prefix(want.as_str()))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
}

/// One boot of the hooks build with the desktop entry on a modern-only VirtIO-GPU.
pub(crate) struct Session {
    child: ReapOnDrop,
    /// OVMF vars copy [`prepare_vm`] built for this boot. Declared after
    /// `child` so it drops only once [`ReapOnDrop`] has killed and reaped QEMU
    /// (fields drop in declaration order). Dropping it from [`Session::start`]
    /// deleted the `.fd` while QEMU was still opening it.
    _prepared: PreparedVm,
    writer: TcpStream,
    rx: mpsc::Receiver<SerialRead>,
    _reader: JoinHandle<()>,
    qmp: Option<QmpClient>,
    transcript: Vec<u8>,
    /// Where the output the current wait checks begins.
    mark: usize,
    reboot: GuestRebootDetector,
    failures: GuestFailureScan,
    forbidden: &'static [&'static str],
    deadline: Instant,
    /// Under the artifact root.
    transcript_path: &'static str,
}

impl Session {
    /// Boots QEMU and connects COM1, and QMP when `qmp` is set. `lane_timeout` bounds the whole
    /// session.
    pub(crate) fn start(
        features: &[&str],
        config: VmLaunchConfig,
        qmp: bool,
        forbidden: &'static [&'static str],
        lane_timeout: Duration,
        transcript_path: &'static str,
    ) -> Result<Self, XtaskError> {
        Self::start_with(
            features,
            config,
            qmp,
            forbidden,
            lane_timeout,
            transcript_path,
            false,
        )
    }

    /// [`Self::start`]; with `rebooting`, QEMU runs without `-no-reboot`, so a guest reset
    /// boots again in the same session (#375), once the lane has said so with
    /// [`Self::expect_reboot`].
    pub(crate) fn start_with(
        features: &[&str],
        config: VmLaunchConfig,
        qmp: bool,
        forbidden: &'static [&'static str],
        lane_timeout: Duration,
        transcript_path: &'static str,
        rebooting: bool,
    ) -> Result<Self, XtaskError> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let config = VmLaunchConfig {
            serial_tcp_port: Some(listener.local_addr()?.port()),
            ..config
        };
        let mut vm = prepare_vm(false, false, features, config)?;
        if rebooting {
            vm.qemu = crate::m10_power::without_no_reboot(&vm.qemu);
        }
        announce_qemu_version(&vm.qemu);
        vm.qemu.stdin(Stdio::null());
        let endpoint = if qmp {
            let endpoint = QmpEndpoint::bind()?;
            vm.qemu.args(endpoint.qemu_args());
            Some(endpoint.listen(QmpTimeouts::DEFAULT, || {}))
        } else {
            None
        };
        let deadline = Instant::now() + lane_timeout;
        let mut child = ReapOnDrop(vm.qemu.spawn()?);
        let qmp = match endpoint {
            Some(pending) => Some(pending.wait().map_err(|error| XtaskError::Qmp {
                lane: "test-system-desktop",
                step: "connect".to_owned(),
                error,
            })?),
            None => None,
        };
        let stream = accept_serial(&listener, &mut child, deadline)?;
        let writer = stream.try_clone()?;
        let (tx, rx) = mpsc::channel();
        let reader = spawn_serial_reader(stream, tx);
        Ok(Self {
            child,
            _prepared: vm,
            writer,
            rx,
            _reader: reader,
            qmp,
            transcript: Vec::new(),
            mark: 0,
            reboot: GuestRebootDetector::default(),
            failures: GuestFailureScan::default(),
            forbidden,
            deadline,
            transcript_path,
        })
    }

    pub(crate) fn transcript(&self) -> String {
        String::from_utf8_lossy(&self.transcript).into_owned()
    }

    /// Later waits see only output from here on.
    pub(crate) fn mark(&mut self) {
        self.mark = self.transcript.len();
    }

    /// Where the transcript ends now, for a later [`Self::mark_at`].
    pub(crate) fn offset(&self) -> usize {
        self.transcript.len()
    }

    pub(crate) fn mark_at(&mut self, offset: usize) {
        self.mark = offset.min(self.transcript.len());
    }

    /// Fails once the lane deadline has passed. A wait may still end on output read before it,
    /// but nothing more is typed or sent.
    fn before_deadline(&mut self, what: &str) -> Result<(), XtaskError> {
        if Instant::now() >= self.deadline {
            return self.fail(format!("lane deadline passed before {what}"));
        }
        Ok(())
    }

    pub(crate) fn type_serial(&mut self, bytes: &[u8]) -> Result<(), XtaskError> {
        self.before_deadline("typing on COM1")?;
        self.mark();
        self.writer.write_all(bytes)?;
        self.writer.flush()?;
        Ok(())
    }

    fn qmp(&mut self, what: &str) -> Result<&mut QmpClient, XtaskError> {
        self.before_deadline(&format!("the QMP command of {what:?}"))?;
        self.qmp.as_mut().ok_or_else(|| {
            XtaskError::Validation(format!("{what}: this session has no QMP connection"))
        })
    }

    fn qmp_error(what: &str, error: QmpError) -> XtaskError {
        XtaskError::Qmp {
            lane: "test-system-desktop",
            step: what.to_owned(),
            error,
        }
    }

    /// One `input-send-event`. Does not move the mark: a wait after a series of inputs sees the
    /// output of all of them.
    pub(crate) fn input(&mut self, what: &str, actions: &[InputAction]) -> Result<(), XtaskError> {
        let timeout = QmpTimeouts::DEFAULT.command;
        self.qmp(what)?
            .send_input(actions, timeout)
            .map_err(|error| Self::qmp_error(what, error))
    }

    pub(crate) fn screendump(&mut self, name: &str, ppm: &Path) -> Result<Screenshot, XtaskError> {
        self.qmp(name)?
            .screendump(ppm, Duration::from_secs(20))
            .map_err(|error| Self::qmp_error(name, error))
    }

    /// The output since the mark.
    pub(crate) fn segment(&self) -> String {
        String::from_utf8_lossy(&self.transcript[self.mark..]).into_owned()
    }

    /// Saves the transcript and fails with `message`.
    pub(crate) fn fail<T>(&mut self, message: String) -> Result<T, XtaskError> {
        self.save_cpu_state();
        let _ = self.save();
        Err(XtaskError::Validation(format!(
            "desktop boot: {message}; tail {:?}",
            tail(&self.transcript)
        )))
    }

    /// Writes QEMU's view of the guest CPU (`info registers`, the stack and the code at RIP) to
    /// `cpu-state.txt` beside the transcript and prints its RIP line. Best effort: without QMP,
    /// with QEMU gone or a monitor command failing, it says so and carries on.
    fn save_cpu_state(&mut self) {
        let running = self.child.0.try_wait().is_ok_and(|status| status.is_none());
        let Some(qmp) = self.qmp.as_mut().filter(|_| running) else {
            return;
        };
        let mut text = String::new();
        let mut run = |command: &str, text: &mut String| -> bool {
            let arguments = JsonValue::object([("command-line", JsonValue::str(command))]);
            text.push_str(&format!("(qemu) {command}\n"));
            let done = match qmp.execute(
                "human-monitor-command",
                Some(arguments),
                CPU_STATE_COMMAND_TIMEOUT,
            ) {
                Ok(reply) => {
                    text.push_str(reply.as_str().unwrap_or_default());
                    true
                }
                Err(error) => {
                    text.push_str(&format!("failed: {error}\n"));
                    false
                }
            };
            text.push('\n');
            done
        };
        if run("info registers", &mut text) {
            // HMP's `x` takes an address, not a register name. Dump the pages around RSP one
            // at a time, so a guard page fails alone: a handler that re-entered at the top of
            // its stack leaves the earlier frames above and below where it now runs.
            if let Some(rsp) = register_value(&text, "RSP") {
                let page = rsp & !0xfff;
                for index in 0..CPU_STATE_STACK_PAGES * 2 + 1 {
                    let Some(start) =
                        (page + index * 0x1000).checked_sub(CPU_STATE_STACK_PAGES * 0x1000)
                    else {
                        continue;
                    };
                    run(&format!("x/512gx {start:#x}"), &mut text);
                }
            }
        }
        let path = xtask_artifact_root()
            .join(self.transcript_path)
            .with_file_name("cpu-state.txt");
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match std::fs::write(&path, &text) {
            Ok(()) => println!("[STM ] guest CPU state: {}", path.display()),
            Err(error) => println!("[STM ] guest CPU state not saved: {error}"),
        }
        for line in text.lines().filter(|line| cpu_state_summary_line(line)) {
            println!("[STM ] cpu {}", line.trim());
        }
    }

    fn save(&self) -> Result<(), XtaskError> {
        let path = xtask_artifact_root().join(self.transcript_path);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, &self.transcript)?;
        println!("[STM ] desktop serial transcript: {}", path.display());
        Ok(())
    }

    /// Takes in serial output read before `until` ([`receive_until`]); fails on a reboot, a guest
    /// failure line, a forbidden line, or QEMU closing the port.
    ///
    /// Returns `None` while there may be more of it, and once there is not, where in the
    /// transcript it ends. Output read later but before the lane deadline follows it there, for
    /// the waits to come; output read at or after the lane deadline is only echoed, as no wait
    /// may use it.
    ///
    /// Everything the reader has queued is taken in one go, and the checks scan only what is
    /// new. The reader forwards each socket read, often a byte or two, and a check of the whole
    /// transcript per read made the lane fall seconds behind the guest under host load (#349).
    fn receive(&mut self, until: Instant, waiting: &str) -> Result<Option<usize>, XtaskError> {
        let scanned = self.transcript.len();
        let received = receive_until(
            &self.rx,
            until,
            Duration::from_millis(50),
            MAX_RECEIVE_BYTES,
            &mut self.transcript,
        );
        let mut in_time = None;
        match received {
            Received::Open => {}
            Received::Deadline(late) => {
                in_time = Some(self.transcript.len());
                match late {
                    Some(late) if late.received_at < self.deadline => {
                        self.transcript.extend_from_slice(&late.bytes);
                    }
                    Some(late) => print!("{}", String::from_utf8_lossy(&late.bytes)),
                    None => {}
                }
            }
            Received::Closed => {
                self.flush_output(scanned);
                let qemu = qemu_state(&mut self.child)?;
                return self.fail(format!("QEMU closed the serial port; QEMU {qemu}"));
            }
            Received::Failed(error) => {
                self.flush_output(scanned);
                let qemu = qemu_state(&mut self.child)?;
                return self.fail(format!(
                    "reading the serial port failed ({error}); QEMU {qemu}"
                ));
            }
            Received::ReaderStopped => {
                self.flush_output(scanned);
                return self.fail("serial reader stopped".to_owned());
            }
        }
        if self.transcript.len() > scanned {
            self.flush_output(scanned);
            self.check_new(scanned, waiting)?;
        }
        Ok(in_time)
    }

    /// Checks the output from `scanned` on for a reboot, a guest failure line or a forbidden
    /// line.
    fn check_new(&mut self, scanned: usize, waiting: &str) -> Result<(), XtaskError> {
        if let Some(reboot) = self.reboot.observe(&self.transcript) {
            return self.fail(reboot);
        }
        if let Some(failure) = self.failures.next_in(&self.transcript) {
            return self.fail(format!("{failure:?} printed in {waiting:?}"));
        }
        for forbidden in self.forbidden {
            let from = scanned.saturating_sub(forbidden.len().saturating_sub(1));
            if let Some(at) = find(&self.transcript[from..], forbidden.as_bytes()) {
                let line = String::from_utf8_lossy(&self.transcript[from + at..]);
                let line = line.lines().next().unwrap_or_default().to_owned();
                return self.fail(format!("{line:?} printed in {waiting:?}"));
            }
        }
        Ok(())
    }

    /// Echoes the output from `from` on.
    fn flush_output(&self, from: usize) {
        print!("{}", String::from_utf8_lossy(&self.transcript[from..]));
        let _ = std::io::stdout().flush();
    }

    /// Waits until `check` accepts the output since the mark, for at most `timeout`. On a
    /// timeout the error names `waiting` and the check's last reason.
    pub(crate) fn wait<T>(
        &mut self,
        waiting: &str,
        timeout: Duration,
        check: &mut dyn FnMut(&str) -> Result<T, String>,
    ) -> Result<T, XtaskError> {
        match self.poll(waiting, timeout, check)? {
            Ok(done) => Ok(done),
            Err(reason) => self.fail(format!("timed out in {waiting:?}: {reason}")),
        }
    }

    /// [`Self::wait`], but a timeout returns the check's last reason instead of failing.
    pub(crate) fn poll<T>(
        &mut self,
        waiting: &str,
        timeout: Duration,
        check: &mut dyn FnMut(&str) -> Result<T, String>,
    ) -> Result<Result<T, String>, XtaskError> {
        // Output read before the step's timeout decides the step, however late this loop gets
        // to it: a line printed just before the timeout passes it, one read after does not.
        let until = (Instant::now() + timeout).min(self.deadline);
        // Where the output read before `until` ends, once all of it is in the transcript.
        let mut in_time = None;
        loop {
            let end = in_time.unwrap_or(self.transcript.len());
            let segment = String::from_utf8_lossy(&self.transcript[self.mark..end]).into_owned();
            let reason = match check(&segment) {
                Ok(done) => return Ok(Ok(done)),
                Err(reason) => reason,
            };
            let now = Instant::now();
            if in_time.is_some() {
                if now >= self.deadline {
                    return self.fail(format!("lane deadline passed in {waiting:?}: {reason}"));
                }
                return Ok(Err(reason));
            }
            if now < until {
                if let Some(status) = self.child.try_wait()? {
                    return self.fail(format!(
                        "QEMU exited with {status} in {waiting:?}: {reason}"
                    ));
                }
            }
            in_time = match self.receive(until, waiting) {
                Ok(in_time) => in_time,
                Err(XtaskError::Validation(message)) => {
                    return Err(XtaskError::Validation(format!(
                        "{message}; the step's check: {reason}"
                    )))
                }
                Err(other) => return Err(other),
            };
        }
    }

    /// The lane is about to make the guest reset (#375): output from here on is a new boot.
    pub(crate) fn expect_reboot(&mut self) {
        self.reboot.rearm(self.transcript.len());
    }

    /// Waits for QEMU to exit on its own (#375: the guest powered off) and returns its status,
    /// taking in the serial output until then and checking it as [`Self::wait`] does. QEMU
    /// closing the serial port is expected here. As in the shared acceptance loop, the exit
    /// counts only if it is seen before the timeout.
    ///
    /// QEMU's last output can still be on its way through the reader when its exit is seen, so
    /// the output is then taken until the reader reports the port closed.
    pub(crate) fn wait_for_exit(
        &mut self,
        waiting: &str,
        timeout: Duration,
    ) -> Result<ExitStatus, XtaskError> {
        let until = (Instant::now() + timeout).min(self.deadline);
        let mut serial_open = true;
        let mut exited = None;
        loop {
            let scanned = self.transcript.len();
            if serial_open {
                match receive_until(
                    &self.rx,
                    until,
                    Duration::from_millis(50),
                    MAX_RECEIVE_BYTES,
                    &mut self.transcript,
                ) {
                    Received::Open => {}
                    // Kept for the failure checks and the saved transcript.
                    Received::Deadline(late) => {
                        self.transcript
                            .extend(late.into_iter().flat_map(|late| late.bytes));
                        serial_open = false;
                    }
                    Received::Closed | Received::Failed(_) | Received::ReaderStopped => {
                        serial_open = false;
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(50));
            }
            if self.transcript.len() > scanned {
                self.flush_output(scanned);
                self.check_new(scanned, waiting)?;
            }
            if exited.is_none() && Instant::now() < until {
                exited = self.child.try_wait()?;
            }
            match exited {
                Some(status) if !serial_open => return Ok(status),
                Some(_) => {}
                None if Instant::now() >= until => {
                    let qemu = match self.child.try_wait()? {
                        Some(status) => format!("seen to have exited ({status}) only after it"),
                        None => "still running".to_owned(),
                    };
                    return self.fail(if Instant::now() >= self.deadline {
                        format!("lane deadline passed in {waiting:?}: QEMU is {qemu}")
                    } else {
                        format!("timed out in {waiting:?}: QEMU is {qemu}")
                    });
                }
                None => {}
            }
        }
    }

    /// Requires the kernel banner and saves the transcript.
    pub(crate) fn finish(mut self) -> Result<Vec<u8>, XtaskError> {
        if let Err(missing) = self.reboot.require_kernel_banner() {
            return self.fail(missing);
        }
        self.save()?;
        Ok(self.transcript)
    }
}

/// The hooks build with the desktop entry on `machine` (a modern-only VirtIO-GPU, or the
/// `-vga std` framebuffer) and `test-system`'s fixture peer, on `disk`.
pub(crate) fn desktop_config(
    disk: &Path,
    fixture_port: u16,
    machine: &DesktopMachine,
) -> VmLaunchConfig {
    VmLaunchConfig {
        machine_extra: Some("vmport=off"),
        vga: machine.framebuffer.then_some("std"),
        extra_args: desktop_qemu_args(machine.framebuffer),
        ..system_vm_config(disk.to_path_buf(), Some(fixture_port))
    }
}

/// [`desktop_config`] on the default desktop (`q1` or `q0`): the bare desktop's rows plus the
/// terminal and its shell (#311).
pub(crate) fn terminal_desktop_config(
    disk: &Path,
    fixture_port: u16,
    machine: &DesktopMachine,
) -> VmLaunchConfig {
    VmLaunchConfig {
        extra_args: desktop_qemu_args_with(machine.framebuffer, true),
        ..desktop_config(disk, fixture_port, machine)
    }
}

/// Boots the default desktop, then types each step once the one before it is complete. Returns the
/// transcript and the state after the boot and each step.
pub(crate) fn drive<S: Clone>(
    features: &[&str],
    disk: &Path,
    steps: &[Step],
    forbidden: &'static [&'static str],
    check: &mut Check<'_, S>,
) -> Result<(Vec<u8>, Vec<S>), XtaskError> {
    let peer = start_shell_fixture_peer()?;
    let result = (|| {
        let mut session = Session::start(
            features,
            terminal_desktop_config(disk, peer.port(), &VIRTIO_GPU_Q1),
            false,
            forbidden,
            Duration::from_secs(300),
            "system/desktop-serial.log",
        )?;
        let mut states: Vec<S> = Vec::new();
        for done in 0..=steps.len() {
            if done > 0 {
                let step = &steps[done - 1];
                println!("\n[STM ] desktop step {:?}", step.name);
                session.type_serial(step.send)?;
            }
            let waiting = match done {
                0 => "boot",
                _ => steps[done - 1].name,
            };
            let before = states.last().cloned();
            let state = session.wait(waiting, STEP_TIMEOUT, &mut |segment| {
                check(done, segment, before.as_ref())
            })?;
            states.push(state);
        }
        Ok((session.finish()?, states))
    })();
    peer.shutdown();
    result
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::process::Command;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{cpu_state_summary_line, register_value, Session};
    use crate::guest_reboot::GuestRebootDetector;
    use crate::marker_spec::GuestFailureScan;
    use crate::ovmf_vars::RuntimeVarsCopy;
    use crate::serial_input_lane::test_support::{keep_printing, read_at, running_child};
    use crate::serial_input_lane::SerialRead;
    use crate::{PreparedVm, ReapOnDrop};

    /// A process that exits at once. [`ReapOnDrop`] still owns it, and it does not
    /// hold the vars file, so the copy can be deleted as soon as the session drops.
    fn helper_child() -> std::process::Child {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/c", "exit", "0"]);
            command
        } else {
            Command::new("true")
        };
        command.spawn().expect("helper process")
    }

    #[test]
    fn session_owns_the_ovmf_vars_copy_until_it_drops() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "clean-slate-session-ovmf-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let template = dir.join("template.fd");
        fs::write(&template, b"pristine").expect("template");
        let copy = RuntimeVarsCopy::create(&dir, &template).expect("vars copy");
        let vars = copy.path().to_path_buf();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let writer = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let _accepted = listener.accept().expect("accept");
        let (_tx, rx) = mpsc::channel();

        let session = Session {
            child: ReapOnDrop(helper_child()),
            _prepared: PreparedVm {
                qemu: Command::new("qemu-system-x86_64"),
                _runtime_vars: Some(copy),
            },
            writer,
            rx,
            _reader: thread::spawn(|| {}),
            qmp: None,
            transcript: Vec::new(),
            mark: 0,
            reboot: GuestRebootDetector::default(),
            failures: GuestFailureScan::default(),
            forbidden: &[],
            deadline: Instant::now() + Duration::from_secs(1),
            transcript_path: "system/session-guard-test.log",
        };

        assert_eq!(
            session
                ._prepared
                ._runtime_vars
                .as_ref()
                .map(RuntimeVarsCopy::path),
            Some(vars.as_path()),
            "the session must own the vars copy prepared for its QEMU"
        );
        assert!(vars.is_file());
        drop(session);
        assert!(
            !vars.exists(),
            "the vars copy is deleted only when the session drops"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A session on `child` whose reader is the returned sender, and the host's end of COM1.
    fn session(
        child: ReapOnDrop,
        deadline: Instant,
    ) -> (mpsc::Sender<SerialRead>, Session, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let writer = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (guest, _) = listener.accept().expect("accept");
        guest.set_nonblocking(true).expect("nonblocking");
        let (tx, rx) = mpsc::channel();
        let session = Session {
            child,
            _prepared: PreparedVm {
                qemu: Command::new("qemu-system-x86_64"),
                _runtime_vars: None,
            },
            writer,
            rx,
            _reader: thread::spawn(|| {}),
            qmp: None,
            transcript: Vec::new(),
            mark: 0,
            reboot: GuestRebootDetector::default(),
            failures: GuestFailureScan::default(),
            forbidden: &["[INIT] gave up"],
            deadline,
            transcript_path: "system/session-deadline-test.log",
        };
        (tx, session, guest)
    }

    fn wants(text: &'static str) -> impl FnMut(&str) -> Result<(), String> {
        move |segment| {
            segment
                .contains(text)
                .then_some(())
                .ok_or_else(|| format!("no {text:?}"))
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    /// #733: a step's timeout is a deadline on when its output was read, not on when the loop
    /// gets to it. What was read later is left for the next wait.
    #[test]
    fn output_read_before_a_steps_timeout_decides_it_and_later_output_does_not() {
        let now = Instant::now();
        let (tx, mut session, _guest) = session(running_child(), now + HOUR);
        for text in ["o", "ne\n"] {
            tx.send(read_at(text, now)).unwrap();
        }
        tx.send(read_at("two\n", now + HOUR / 2)).unwrap();
        let mut poll = |waiting: &str, text: &'static str| {
            session
                .poll(waiting, Duration::ZERO, &mut wants(text))
                .unwrap()
        };
        assert_eq!(poll("two", "two"), Err("no \"two\"".to_owned()));
        assert_eq!(poll("one", "one\n"), Ok(()));
        assert_eq!(poll("two again", "one\ntwo\n"), Ok(()));
        // A failure in output read after the timeout still fails the session.
        tx.send(read_at("[X] FAIL boom\n", now + HOUR / 2)).unwrap();
        let error = session
            .poll("three", Duration::ZERO, &mut wants("three"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("[X] FAIL boom"), "{error}");
    }

    /// Past the lane deadline a wait still ends on output read before it, on nothing read after
    /// it, and the session types and sends nothing.
    #[test]
    fn past_the_lane_deadline_only_waits_on_output_read_before_it_succeed() {
        let deadline = Instant::now();
        let early = deadline - Duration::from_secs(5);
        let (tx, mut session, mut guest) = session(running_child(), deadline);
        tx.send(read_at("one\ntw", early)).unwrap();
        tx.send(read_at("o\n", early)).unwrap();
        tx.send(read_at("three\n", deadline)).unwrap();
        session
            .wait("two", Duration::from_secs(60), &mut wants("two\n"))
            .expect("read in time");
        let error = session.type_serial(b"next\r").unwrap_err().to_string();
        assert!(error.contains("lane deadline passed before"), "{error}");
        let error = session.input("a key", &[]).unwrap_err().to_string();
        assert!(error.contains("lane deadline passed before"), "{error}");
        for _ in 0..2 {
            let error = session
                .wait("three", Duration::from_secs(60), &mut wants("three"))
                .unwrap_err()
                .to_string();
            assert!(error.contains("lane deadline passed in"), "{error}");
        }
        let nothing_sent = guest.read(&mut [0u8; 8]).unwrap_err();
        assert_eq!(nothing_sent.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn a_guest_that_keeps_printing_still_times_out() {
        let (tx, mut session, _guest) = session(running_child(), Instant::now() + HOUR);
        keep_printing(tx);
        let timeout = Duration::from_millis(200);
        let polled = session.poll("never", timeout, &mut wants("never")).unwrap();
        assert!(polled.is_err());
        let error = session.wait_for_exit("power-off", timeout).unwrap_err();
        let error = error.to_string();
        assert!(error.contains("timed out in \"power-off\""), "{error}");
        assert!(error.contains("still running"), "{error}");
    }

    /// QEMU's exit counts only if it is seen before the timeout, and a failure in what it
    /// printed last fails the lane.
    #[test]
    fn an_exit_counts_only_when_seen_in_time_and_with_no_failure_printed() {
        let exited = || {
            let mut child = ReapOnDrop(helper_child());
            child.0.wait().expect("helper exit");
            child
        };
        let (tx, mut in_time, _guest) = session(exited(), Instant::now() + HOUR);
        drop(tx);
        assert!(in_time.wait_for_exit("power-off", HOUR).unwrap().success());
        let (_tx, mut late, _guest) = session(exited(), Instant::now() + HOUR);
        let error = late.wait_for_exit("power-off", Duration::ZERO).unwrap_err();
        assert!(error.to_string().contains("only after it"), "{error}");
        let (tx, mut failed, _guest) = session(exited(), Instant::now() + HOUR);
        tx.send(read_at("[X] FAIL boom\n", Instant::now())).unwrap();
        drop(tx);
        let error = failed.wait_for_exit("power-off", HOUR).unwrap_err();
        assert!(error.to_string().contains("[X] FAIL boom"), "{error}");
    }

    /// QEMU's exit can be seen before the reader has handed over what it printed last: that
    /// output is still taken, up to the port closing.
    #[test]
    fn output_the_reader_hands_over_after_the_exit_is_still_taken() {
        let mut child = ReapOnDrop(helper_child());
        child.0.wait().expect("helper exit");
        let (tx, mut session, _guest) = session(child, Instant::now() + HOUR);
        let reader = thread::spawn(move || {
            for text in ["[PWR ] off", " slp_typ=0/0\n"] {
                // Longer than one pass waits, so the exit is seen first.
                thread::sleep(Duration::from_millis(200));
                tx.send(read_at(text, Instant::now())).unwrap();
            }
        });
        session
            .wait_for_exit("power-off", HOUR)
            .expect("QEMU exited in time");
        reader.join().expect("reader");
        assert_eq!(session.transcript(), "[PWR ] off slp_typ=0/0\n");
    }

    /// #421: the lane prints where a hung guest's CPU is, its stack pointer and CR2.
    #[test]
    fn a_hung_guest_s_summary_is_rip_rsp_and_cr2() {
        let registers = "RAX=0000000000000000 RBX=0000000000000001 RCX=0 RDX=0
RSI=0000000000000000 RDI=0000000000000000 RBP=0000000000000000 RSP=000000001db38690
R8 =0000000000000000 R9 =0000000000000000 R10=0 R11=0
RIP=000000001d638597 RFL=00000006 [-----P-] CPL=0 II=0 A20=1 SMM=0 HLT=0
CS =0008 0000000000000000 ffffffff 00af9a00 DPL=0 CS64 [-R-]
CR0=80010033 CR2=0000000000000000 CR3=000000001fc01000 CR4=00000668";
        let summary: Vec<&str> = registers
            .lines()
            .filter(|line| cpu_state_summary_line(line))
            .collect();
        assert_eq!(summary.len(), 3, "{summary:?}");
        assert!(summary[0].contains("RSP=000000001db38690"));
        assert!(summary[1].starts_with("RIP=000000001d638597"));
        assert!(summary[2].contains("CR2="));
        assert_eq!(register_value(registers, "RSP"), Some(0x1db3_8690));
        assert_eq!(register_value(registers, "RIP"), Some(0x1d63_8597));
        assert_eq!(register_value(registers, "R16"), None);
    }
}
