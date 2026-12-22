//! `cs run` (#627): what a `cs` killed outright (`SIGKILL`, Task Manager, a CI runner's
//! timeout) leaves behind, and how it is cleared. No handler runs on such a kill, so:
//!
//! - **QEMU dies with `cs`.** On Windows QEMU is put in a job object that kills it when its
//!   last handle closes, which happens when `cs` exits however it exits. On Linux QEMU asks the
//!   kernel for `SIGKILL` when `cs`'s thread that started it ends (`PR_SET_PDEATHSIG`); `cs`
//!   starts QEMU on its main thread. Other hosts have no such mechanism: there a killed `cs`
//!   still leaves its QEMU running.
//! - **The boot directory is removed by the next run.** Each run holds an exclusive lock on
//!   the `lock` file in its directory for as long as it lives; the operating system drops the
//!   lock when the process ends. A later `cs run` removes every `cs-run-*` directory in the
//!   temporary directory whose lock it can take. A directory without a `lock` file (from an
//!   older `cs`) is left alone, as is one whose `lock` file is younger than [`STALE_AFTER`],
//!   which covers the moment between a run creating its lock file and locking it.
//!
//! The process calls come from the C library or `kernel32`, which the standard library links
//! already; no crate is added for them.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, SystemTime};

/// The prefix of a boot directory's name in the temporary directory.
pub const DIR_PREFIX: &str = "cs-run-";
/// The file in a boot directory its run holds locked.
pub const LOCK_FILE: &str = "lock";
/// How old an unlocked `lock` file must be before its directory is removed.
pub const STALE_AFTER: Duration = Duration::from_secs(30);

/// Creates `dir`'s lock file and locks it; the run keeps the returned file open until it has
/// removed `dir`.
pub fn hold_lock(dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(LOCK_FILE))?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

/// Removes the boot directories in `root` whose run has ended without removing them: those with
/// a `lock` file at least `min_age` old that no process holds. Returns the directories removed.
pub fn sweep_stale(root: &Path, min_age: Duration) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let now = SystemTime::now();
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let named = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(DIR_PREFIX));
        if !named || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let Ok(lock) = OpenOptions::new().write(true).open(dir.join(LOCK_FILE)) else {
            continue;
        };
        let old_enough = lock
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| now.duration_since(modified).unwrap_or_default() >= min_age);
        if !old_enough || lock.try_lock().is_err() {
            continue;
        }
        // Its run is gone: nothing else takes this lock. Close it before removing the files.
        drop(lock);
        if fs::remove_dir_all(&dir).is_ok() {
            removed.push(dir);
        }
    }
    removed
}

/// Makes the process `command` starts die with `cs` where the host offers that before the
/// process starts (Linux).
pub fn die_with_cs(command: &mut Command) {
    #[cfg(target_os = "linux")]
    linux::die_with_parent(command);
    #[cfg(not(target_os = "linux"))]
    let _ = command;
}

/// What keeps a started process tied to `cs`'s life; dropping it unties nothing that matters,
/// since the run has stopped the process by then.
pub struct Tie {
    #[cfg(windows)]
    _job: windows::Job,
}

/// Ties `child` to `cs`'s life where the host does that after the start (Windows). An error
/// says the tie could not be made; the process runs anyway.
pub fn tie(child: &Child) -> io::Result<Tie> {
    #[cfg(windows)]
    {
        Ok(Tie {
            _job: windows::Job::kill_on_close(child)?,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = child;
        Ok(Tie {})
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const PR_SET_PDEATHSIG: i32 = 1;
    const SIGKILL: u64 = 9;

    extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn getppid() -> i32;
        fn getpid() -> i32;
    }

    pub fn die_with_parent(command: &mut Command) {
        // SAFETY: `getpid` has no preconditions.
        let parent = unsafe { getpid() };
        let hook = move || {
            // SAFETY: `prctl` and `getppid` are async-signal-safe C library calls with their C
            // signatures; nothing here allocates or takes a lock between fork and exec.
            unsafe {
                if prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // `cs` may have died before the request took effect: then nothing would kill
                // this process, so it does not start.
                if getppid() != parent {
                    return Err(io::Error::other("cs exited before QEMU started"));
                }
            }
            Ok(())
        };
        // SAFETY: the hook only makes async-signal-safe calls (see above).
        unsafe {
            command.pre_exec(hook);
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;

    /// `JobObjectExtendedLimitInformation`.
    const EXTENDED_LIMIT_INFORMATION: i32 = 9;
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    const KILL_ON_JOB_CLOSE: u32 = 0x2000;

    /// `JOBOBJECT_BASIC_LIMIT_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    /// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io_counters: [u64; 6],
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: i32,
            information: *const c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    /// A job object that kills its processes when its last handle, this one, closes.
    pub struct Job(Handle);

    impl Job {
        pub fn kill_on_close(child: &Child) -> io::Result<Self> {
            // SAFETY: kernel32's calls with their documented signatures; the job handle is
            // owned by the returned `Job` (or closed on failure), the limits struct is the
            // documented layout and outlives the call, and the process handle is the child's,
            // open for as long as `child` is borrowed.
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if handle.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let job = Self(handle);
                let mut limits = ExtendedLimits::default();
                limits.basic.limit_flags = KILL_ON_JOB_CLOSE;
                let set = SetInformationJobObject(
                    job.0,
                    EXTENDED_LIMIT_INFORMATION,
                    std::ptr::from_ref(&limits).cast(),
                    size_of::<ExtendedLimits>() as u32,
                );
                if set == 0 || AssignProcessToJobObject(job.0, child.as_raw_handle()) == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(job)
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle came from `CreateJobObjectW` and is closed once, here.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::*;

    /// Held by each test that locks a file or starts a process, for its whole length (#750).
    /// On Linux a started process has a copy of every open file between `fork` and `exec`, and
    /// a file's lock lasts until its last copy closes: a lock another test drops in that moment
    /// would still look held.
    static LOCKS_AND_PROCESSES: Mutex<()> = Mutex::new(());

    /// Waits for this test's turn. A test that failed in its turn does not fail the others.
    fn take_turn() -> MutexGuard<'static, ()> {
        LOCKS_AND_PROCESSES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A scratch directory, removed when the test ends.
    struct Root(PathBuf);

    impl Root {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("cs-orphan-test-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// A boot directory named `name`, with a lock file `age` old when `lock` is set.
        fn boot_dir(&self, name: &str, lock: bool, age: Duration) -> PathBuf {
            let dir = self.0.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("data.img"), b"disk").unwrap();
            if lock {
                let file = File::create(dir.join(LOCK_FILE)).unwrap();
                file.set_modified(SystemTime::now() - age).unwrap();
            }
            dir
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_a_dead_runs_old_unlocked_directory_is_removed() {
        let _turn = take_turn();
        let root = Root::new("sweep");
        let old = Duration::from_secs(120);
        let dead = root.boot_dir("cs-run-1-dead", true, old);
        let live = root.boot_dir("cs-run-2-live", true, old);
        let held = OpenOptions::new()
            .write(true)
            .open(live.join(LOCK_FILE))
            .unwrap();
        held.try_lock().unwrap();
        let young = root.boot_dir("cs-run-3-young", true, Duration::ZERO);
        let unlocked = root.boot_dir("cs-run-4-no-lock-file", false, old);
        let other = root.boot_dir("other-dir", true, old);

        let removed = sweep_stale(&root.0, STALE_AFTER);
        assert_eq!(removed, std::slice::from_ref(&dead));
        assert!(!dead.exists());
        for kept in [&live, &young, &unlocked, &other] {
            assert!(
                kept.join("data.img").exists(),
                "{} was removed",
                kept.display()
            );
        }

        // Once its run lets go, the live one is stale too.
        drop(held);
        assert_eq!(sweep_stale(&root.0, STALE_AFTER), [live]);
        assert!(sweep_stale(&root.0.join("missing"), STALE_AFTER).is_empty());
    }

    #[test]
    fn a_held_lock_is_exclusive_until_dropped() {
        let _turn = take_turn();
        let root = Root::new("hold");
        let dir = root.0.join("cs-run-5-mine");
        fs::create_dir_all(&dir).unwrap();
        let held = hold_lock(&dir).unwrap();
        assert!(sweep_stale(&root.0, Duration::ZERO).is_empty());
        assert!(dir.exists());
        // A second hold of the same directory fails: the file exists.
        assert!(hold_lock(&dir).is_err());
        drop(held);
        assert_eq!(sweep_stale(&root.0, Duration::ZERO), [dir]);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_child_tied_to_cs_starts_and_is_tied() {
        let _turn = take_turn();
        // The tie itself is proven by `cs/tests/run.rs` killing `cs` under QEMU; here only
        // that a tied command still starts and runs to its end.
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/C", "exit 0"]);
            command
        } else {
            Command::new("true")
        };
        die_with_cs(&mut command);
        let mut child = command.spawn().unwrap();
        let _tie = tie(&child).unwrap();
        assert!(child.wait().unwrap().success());
    }
}
