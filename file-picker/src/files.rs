//! [`Files`] over the runtime: listings through the picker's folder capability, the kernel's
//! pick (`clean_slate_runtime::picker::grant`), and (#459) the hand-over to Documents
//! (`clean_slate_runtime::handover::stage`, then the launcher's `START_WITH`).

use alloc::vec::Vec;

use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::protocol::picker::PickMode;
use clean_slate_native_abi::launcher::{LauncherEvent, StartResult};
use clean_slate_native_abi::object::FolderRecord;
use clean_slate_runtime::handover::{stage, HandOverMode};
use clean_slate_runtime::launcher::Launcher;
use clean_slate_runtime::port::{self, Deadline, Wait};
use clean_slate_runtime::storage::Folder;
use clean_slate_runtime::{Error, Syscalls};

use crate::session::{Files, HostError};
use crate::state::MAX_ENTRIES;

/// The app "Open in Documents" starts (#459): its launcher name.
pub const OPEN_WITH_APP: &str = "documents";
/// Its manifest row, which the stage names. #600: the picker's launcher connection may not
/// `LIST`, so the row comes from the manifest's own constant, not from init's list.
pub const OPEN_WITH_ROW: u32 = clean_slate_service_fixtures::DOCUMENTS_SERVICE_ID.0;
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
        serial: Serial,
    ) -> Result<(u64, FolderRecord), HostError> {
        clean_slate_runtime::picker::grant(&mut self.sys, self.root, folder, name, mode, serial)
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

/// Stages the file for Documents' row (read only: the person chose to open it), then asks
/// init to start it with the file and waits for the answer, calling `hold` while it waits
/// (the session reads its compositor then). `START_WITH` is the one request the picker's
/// launcher connection may make (#600); a staged row that is not Documents' attaches nothing.
fn open_with_over<S: Syscalls>(
    sys: &mut S,
    launcher: Launcher,
    root: Folder,
    folder: u64,
    name: &[u8],
    hold: &mut dyn FnMut(),
) -> Result<StartResult, HostError> {
    let deadline = port::now(sys)?.saturating_add(LAUNCHER_TIMEOUT_NS);
    stage(sys, root, folder, name, OPEN_WITH_ROW, HandOverMode::Read)?;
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
    use clean_slate_native_abi::launcher::{AppName, LauncherRequest};
    use clean_slate_runtime::fake::FakeKernel;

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
    /// with it. #600: `START_WITH` is the only launcher request the picker sends.
    #[test]
    fn open_with_stages_the_file_for_documents_then_starts_it() {
        assert_eq!(OPEN_WITH_ROW, 0x5305);
        let (mut files, note) = files(true);
        let started = [LauncherEvent::StartResult {
            result: StartResult::Started,
            service: 0x5305,
        }
        .encode()];
        files.sys.server_answer_frames(&[&started]);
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
            [Ok(LauncherRequest::StartWith(
                AppName::new(b"documents").unwrap()
            ))]
        );
    }

    /// #459: a refused stage, or a file that is not there, never reaches `START_WITH`; the
    /// picker sends no launcher request at all then.
    #[test]
    fn open_with_starts_nothing_without_a_stage() {
        use clean_slate_native_abi::status::STATUS_EACCES;
        for (may, file, want) in [
            (
                false,
                &b"notes.txt"[..],
                Some(HostError::Failed(STATUS_EACCES)),
            ),
            (true, b"missing.txt", None),
        ] {
            let (mut files, _) = files(may);
            let answer = files.open_with(HOME_DIRECTORY_ID, file, &mut || {});
            assert!(answer.is_err(), "{answer:?}");
            if let Some(want) = want {
                assert_eq!(answer, Err(want));
            }
            assert!(files.sys.hand_overs().is_empty());
            assert!(files.sys.server_answered().is_empty(), "no request");
            while let Some(frame) = files.sys.server_recv_frame() {
                assert!(
                    LauncherRequest::decode(&frame).is_err(),
                    "no launcher request: {frame:?}"
                );
            }
        }
    }
}
