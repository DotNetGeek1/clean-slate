//! [`Files`] over the runtime: listings through the picker's folder capability, the kernel's
//! pick (`clean_slate_runtime::picker::grant`), and (#459) the hand-over to Documents
//! (`clean_slate_runtime::handover::stage`, then the launcher's `START_WITH`).

use alloc::vec::Vec;

use clean_slate_graphics::protocol::picker::PickMode;
use clean_slate_native_abi::launcher::{LauncherEvent, StartResult};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_native_abi::status::STATUS_ENOENT;
use clean_slate_runtime::handover::{stage, HandOverMode};
use clean_slate_runtime::launcher::Launcher;
use clean_slate_runtime::port::{self, Deadline, Wait};
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};

use crate::session::{Files, HostError};
use crate::state::MAX_ENTRIES;

/// The app "Open in Documents" starts (#459): its launcher name.
pub const OPEN_WITH_APP: &str = "documents";
/// How long the launcher may take to answer.
const LAUNCHER_TIMEOUT_NS: u64 = 5_000_000_000;
/// How long one wait for the launcher lasts before the picker reads its compositor again: the
/// compositor disconnects a client whose 64-event queue stays full, which pointer motion fills
/// in about 110 ms.
const LAUNCHER_SLICE_NS: u64 = 10_000_000;
/// The most slices one answer is waited for, so the wait ends even on a clock that stands.
const LAUNCHER_SLICES: u64 = LAUNCHER_TIMEOUT_NS / LAUNCHER_SLICE_NS;

/// The picker's storage: its folder capability `handle`, naming folder `root`.
pub struct RuntimeFiles<S: Syscalls> {
    sys: S,
    root: Folder,
}

impl<S: Syscalls> RuntimeFiles<S> {
    /// Files reached through the capability `handle` on folder `root`.
    pub const fn new(sys: S, handle: u64, root: u64) -> Self {
        Self {
            sys,
            root: Folder::new(handle, root),
        }
    }
}

impl<S: Syscalls> Files for RuntimeFiles<S> {
    fn list(&mut self, folder: u64, out: &mut Vec<FolderRecord>) -> Result<(), HostError> {
        let folder = Folder::new(self.root.handle(), folder);
        let mut entries = folder.entries();
        while let Some(record) = entries.next(&mut self.sys) {
            out.push(record?);
            if out.len() >= MAX_ENTRIES {
                break;
            }
        }
        Ok(())
    }

    fn grant(
        &mut self,
        folder: u64,
        name: &[u8],
        mode: PickMode,
    ) -> Result<(u64, FolderRecord), HostError> {
        clean_slate_runtime::picker::grant(&mut self.sys, self.root, folder, name, mode)
    }

    fn open_with(
        &mut self,
        folder: u64,
        name: &[u8],
        hold: &mut dyn FnMut(),
    ) -> Result<StartResult, HostError> {
        // The connection is held only for this, so the picker never keeps one of init's few
        // launcher slots.
        let launcher = Launcher::connect(&mut self.sys)?;
        let result = open_with_over(&mut self.sys, launcher, self.root, folder, name, hold);
        let _ = launcher.connection().close(&mut self.sys, 0);
        result
    }
}

/// The launcher's next event, waiting until `deadline` (ns) in slices of
/// [`LAUNCHER_SLICE_NS`], calling `hold` between them.
fn next_answer<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    deadline: u64,
    hold: &mut dyn FnMut(),
) -> Result<LauncherEvent, HostError> {
    for _ in 0..LAUNCHER_SLICES {
        match launcher.next_event(sys, Wait::No) {
            Err(Error::WouldBlock) => {}
            answer => return answer,
        }
        hold();
        let now = port::now(sys)?;
        if now >= deadline {
            return Err(Error::TimedOut);
        }
        let slice = Deadline::at(now.saturating_add(LAUNCHER_SLICE_NS).min(deadline));
        match launcher.next_event(sys, Wait::Until(slice)) {
            Err(Error::TimedOut) => {}
            answer => return answer,
        }
    }
    Err(Error::TimedOut)
}

/// Finds Documents' row in the launcher's list, stages the file for it (read only: the person
/// chose to open it), then asks init to start it with the file and waits for the answer,
/// calling `hold` while it waits (the session reads its compositor then).
fn open_with_over<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    root: Folder,
    folder: u64,
    name: &[u8],
    hold: &mut dyn FnMut(),
) -> Result<StartResult, HostError> {
    let deadline = port::now(sys)?.saturating_add(LAUNCHER_TIMEOUT_NS);
    launcher.request_list(sys)?;
    let mut service = None;
    loop {
        match next_answer(sys, launcher, deadline, hold)? {
            LauncherEvent::Entry(entry) if entry.name.as_str() == OPEN_WITH_APP => {
                service = Some(entry.service);
            }
            LauncherEvent::ListEnd { .. } => break,
            _ => {}
        }
    }
    let service = service.ok_or(HostError::Failed(STATUS_ENOENT))?;
    stage(sys, root, folder, name, service, HandOverMode::Read)?;
    launcher.request_start_with(sys, OPEN_WITH_APP)?;
    loop {
        if let LauncherEvent::StartResult { result, .. } =
            next_answer(sys, launcher, deadline, hold)?
        {
            return Ok(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_slate_native_abi::directory::HOME_DIRECTORY_ID;
    use clean_slate_native_abi::launcher::{AppEntry, AppName, AppState, LauncherRequest};
    use clean_slate_runtime::fake::FakeKernel;

    fn documents() -> AppEntry {
        AppEntry {
            service: 0x5305,
            state: AppState::Idle,
            generation: 0,
            pid: 0,
            name: AppName::new(b"documents").unwrap(),
        }
    }

    /// The picker's files over a fake kernel with home and `notes.txt` in it.
    fn files(may: bool) -> (RuntimeFiles<FakeKernel>, u64) {
        let mut sys = FakeKernel::new();
        sys.grant_directory(0x48, HOME_DIRECTORY_ID);
        if may {
            sys.allow_hand_over();
        }
        let note = Folder::new(0x48, HOME_DIRECTORY_ID)
            .create_file(&mut sys, b"notes.txt")
            .unwrap();
        (RuntimeFiles::new(sys, 0x48, HOME_DIRECTORY_ID), note.id)
    }

    /// #459: the file is staged for Documents' row, read only, then Documents is started
    /// with it.
    #[test]
    fn open_with_stages_the_file_for_documents_then_starts_it() {
        let (mut files, note) = files(true);
        let list = [
            LauncherEvent::Entry(documents()).encode(),
            LauncherEvent::ListEnd { count: 1 }.encode(),
        ];
        let started = [LauncherEvent::StartResult {
            result: StartResult::Started,
            service: 0x5305,
        }
        .encode()];
        files.sys.server_answer_frames(&[&list, &started]);
        assert_eq!(
            files.open_with(HOME_DIRECTORY_ID, b"notes.txt", &mut || {}),
            Ok(StartResult::Started)
        );
        assert_eq!(
            files.sys.hand_overs(),
            [(note, 0x5305, HandOverMode::Read as u64)]
        );
        let asked: Vec<_> = files
            .sys
            .server_answered()
            .iter()
            .map(LauncherRequest::decode)
            .collect();
        assert_eq!(
            asked,
            [
                Ok(LauncherRequest::List),
                Ok(LauncherRequest::StartWith(
                    AppName::new(b"documents").unwrap()
                ))
            ]
        );
    }

    /// #459: no Documents row, or a refused stage, never reaches `START_WITH`.
    #[test]
    fn open_with_starts_nothing_without_documents_or_a_stage() {
        use clean_slate_native_abi::status::STATUS_EACCES;
        for (may, listed, want) in [
            (true, false, HostError::Failed(STATUS_ENOENT)),
            (false, true, HostError::Failed(STATUS_EACCES)),
        ] {
            let (mut files, _) = files(may);
            let mut list = Vec::new();
            if listed {
                list.push(LauncherEvent::Entry(documents()).encode());
            }
            list.push(LauncherEvent::ListEnd { count: 1 }.encode());
            files.sys.server_answer_frames(&[&list]);
            assert_eq!(
                files.open_with(HOME_DIRECTORY_ID, b"notes.txt", &mut || {}),
                Err(want)
            );
            assert!(files.sys.hand_overs().is_empty());
            let asked: Vec<_> = files
                .sys
                .server_answered()
                .iter()
                .map(LauncherRequest::decode)
                .collect();
            assert_eq!(asked, [Ok(LauncherRequest::List)], "no START_WITH");
            while let Some(frame) = files.sys.server_recv_frame() {
                assert!(
                    !matches!(
                        LauncherRequest::decode(&frame),
                        Ok(LauncherRequest::StartWith(_))
                    ),
                    "no START_WITH"
                );
            }
        }
    }
}
