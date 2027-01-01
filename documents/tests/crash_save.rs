//! #826: the storage service crashes, and Documents lives on. What was staged is gone; the kernel
//! refuses the app's next change, and then its commits until a change succeeds
//! (`FakeKernel::crash_storage`).

use clean_slate_documents::stop::{REFUSAL_MARGIN_NS, RENAME_MARGIN_NS};
use clean_slate_documents::store::{DocStore, Name, Store, SAVE_KEPT, SAVE_TEMP, SAVE_UNCONFIRMED};
use clean_slate_documents::App;
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::directory::DOCUMENTS_DIRECTORY_ID;
use clean_slate_native_abi::object::{
    ObjectSubmitAt, OBJECT_MAX_BUFFER_PAYLOAD_BYTES, OBJECT_OP_COMMIT, OBJECT_OP_RENAME,
    OBJECT_OP_WRITE_AT, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS;
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_ETIMEDOUT};
use clean_slate_native_abi::work_set::{SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::port::WorkSet;
use clean_slate_runtime::storage::{Directory, Folder};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_ui::editor::Limits;

const DOCS: u64 = 0x48;
const FOLDER: Folder = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
const IDLE_BIT: u32 = 2;
const MS: u64 = 1_000_000;
const OLD: &[u8] = b"the text before";

/// The fake kernel with a clock, and a storage service that crashes before a request.
struct Sim {
    kernel: FakeKernel,
    now_ns: u64,
    /// The ops storage took.
    taken: Vec<u64>,
    /// Another program commits before this request, counted from 0.
    commit_at: Option<usize>,
    /// A crash before this request, after the commit.
    crash_at: Option<usize>,
    /// How many requests the queue has no place for.
    busy: usize,
}

impl Syscalls for Sim {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        match (nr, args[0]) {
            (SYSCALL_NR_CLOCK, _) => self.now_ns,
            (SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT) => {
                self.now_ns = args[3];
                STATUS_ETIMEDOUT
            }
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_AT) => {
                if self.busy > 0 {
                    self.busy -= 1;
                    return STATUS_EAGAIN;
                }
                if self.commit_at == Some(self.taken.len()) {
                    FOLDER.commit(&mut self.kernel).unwrap();
                }
                if self.crash_at == Some(self.taken.len()) {
                    self.kernel.crash_storage();
                }
                // SAFETY: the runtime passes a live descriptor of `OBJECT_SUBMIT_AT_BYTES` bytes.
                let bytes: [u8; OBJECT_SUBMIT_AT_BYTES] =
                    unsafe { *(args[2] as *const [u8; OBJECT_SUBMIT_AT_BYTES]) };
                self.taken.push(ObjectSubmitAt::decode(&bytes).unwrap().op);
                self.now_ns += MS;
                self.kernel.syscall(nr, args)
            }
            _ => self.kernel.syscall(nr, args),
        }
    }
}

/// An app whose open file `notes` has a text that is not saved.
struct Setup {
    app: App,
    store: DocStore<Sim>,
    deadline_ns: u64,
}

fn setup() -> Setup {
    let mut kernel = FakeKernel::new();
    kernel.grant_directory(DOCS, DOCUMENTS_DIRECTORY_ID);
    let file = FOLDER.create_file(&mut kernel, b"notes").unwrap();
    FOLDER.file(&file).write_at(&mut kernel, 0, OLD).unwrap();
    FOLDER.commit(&mut kernel).unwrap();
    let now_ns = 5_000 * MS;
    let sim = Sim {
        kernel,
        now_ns,
        taken: Vec::new(),
        commit_at: None,
        crash_at: None,
        busy: 0,
    };
    let mut store = DocStore::new(sim, Directory::new(DOCS, DOCUMENTS_DIRECTORY_ID));
    store.use_large_writes();
    let mut app = App::new(Limits::DOCUMENT);
    app.refresh(&mut store);
    app.open(Name::new(b"notes"), &mut store);
    app.editor_mut().type_text("new: ").unwrap();
    assert!(app.is_dirty());
    app.take_lines();
    store.sys_mut().taken.clear();
    Setup {
        app,
        store,
        deadline_ns: now_ns + SERVICE_STOP_GRACE_NS,
    }
}

impl Setup {
    /// Another app's file is staged and not committed, Documents reads, and storage crashes.
    fn crash_before_the_stop(&mut self) {
        let sim = self.store.sys_mut();
        let file = FOLDER.create_file(&mut sim.kernel, b"draft").unwrap();
        FOLDER
            .file(&file)
            .write_at(&mut sim.kernel, 0, b"draft")
            .unwrap();
        self.app.refresh(&mut self.store);
        let sim = self.store.sys_mut();
        sim.kernel.crash_storage();
        sim.taken.clear();
    }

    /// What `bin/documents.rs` does at the stop notice; whether the text was saved.
    fn stop(&mut self) -> bool {
        if self.app.is_dirty() {
            self.store.take_old_refusal(Some(self.deadline_ns));
        }
        self.rescue()
    }

    fn rescue(&mut self) -> bool {
        let work = WorkSet::create(self.store.sys_mut()).unwrap();
        self.store.stop_by(Some(self.deadline_ns), work, IDLE_BIT);
        self.app.stop(&mut self.store) == 1
    }

    fn commits(&self) -> usize {
        let taken = &self.store.sys().taken;
        taken.iter().filter(|op| **op == OBJECT_OP_COMMIT).count()
    }

    /// The bytes of `name` as of the store's last commit.
    fn durable(&mut self, name: &[u8]) -> Option<Vec<u8>> {
        let kernel = &mut self.store.sys_mut().kernel;
        let file = FOLDER.lookup(kernel, name).ok()?;
        Some(kernel.object_committed(file.id).unwrap_or(&[]).to_vec())
    }

    fn text(&self) -> Vec<u8> {
        self.app.editor().bytes().to_vec()
    }
}

/// Decision 5a: an error owed for a crash before the stop is taken by one commit. Without that
/// commit the rescue has it, and the text is lost.
#[test]
fn an_old_refusal_is_taken_before_the_rescue() {
    let mut without = setup();
    without.crash_before_the_stop();
    assert!(!without.rescue());
    assert_eq!(without.durable(b"notes.unsaved"), None);

    let mut setup = setup();
    setup.crash_before_the_stop();
    assert!(setup.stop());
    assert_eq!(setup.store.sys().taken[0], OBJECT_OP_COMMIT);
    assert_eq!(setup.commits(), 1);
    let text = setup.text();
    assert_eq!(setup.durable(b"notes.unsaved"), Some(text));
    assert_eq!(setup.durable(b"notes").as_deref(), Some(OLD));
}

/// It is sent once: a busy queue's refusal is not waited out, and the rescue goes on without.
#[test]
fn the_commit_is_tried_once_and_waits_for_no_place() {
    let mut setup = setup();
    setup.store.sys_mut().busy = 1;
    let before = setup.store.sys().now_ns;
    setup.store.take_old_refusal(Some(setup.deadline_ns));
    let sim = setup.store.sys();
    assert_eq!((sim.now_ns, sim.busy, sim.taken.len()), (before, 0, 0));
    assert!(setup.rescue());
    assert_eq!(setup.commits(), 0);
}

/// Not when the rescue needs the time, and not when the time is not known.
#[test]
fn the_commit_is_not_sent_when_the_rescue_needs_the_time() {
    for (left_ns, sent) in [
        (SERVICE_STOP_GRACE_NS, 1),
        (REFUSAL_MARGIN_NS + 1, 1),
        (REFUSAL_MARGIN_NS, 0),
        (RENAME_MARGIN_NS, 0),
        (0, 0),
    ] {
        let mut setup = setup();
        let deadline = setup.store.sys().now_ns + left_ns;
        setup.store.take_old_refusal(Some(deadline));
        assert_eq!(setup.commits(), sent, "{left_ns}");
    }
    let mut setup = setup();
    setup.store.take_old_refusal(None);
    assert_eq!(setup.commits(), 0);
}

#[test]
fn an_app_with_nothing_to_save_sends_nothing() {
    let mut setup = setup();
    assert!(setup.app.save(&mut setup.store));
    setup.store.sys_mut().taken.clear();
    assert!(!setup.stop());
    assert!(setup.store.sys().taken.is_empty());
}

/// A crash during the rescue: it is never said to be saved or kept, unless it is; and the file
/// is as it was.
#[test]
fn a_rescue_that_storage_crashed_under_is_not_said_to_be_kept() {
    let mut clean = setup();
    assert!(clean.stop());
    let requests = clean.store.sys().taken.clone();
    let first_write = 1 + requests
        .iter()
        .position(|op| *op == OBJECT_OP_WRITE_AT)
        .unwrap();
    for at in 0..requests.len() {
        let mut setup = setup();
        setup.store.sys_mut().crash_at = Some(at);
        let saved = setup.stop();
        let lines = setup.app.take_lines().concat();
        assert!(!lines.contains("kept="), "{at}: {lines}");
        // From the temporary file's length on, something is staged.
        assert_eq!(saved, at < first_write - 1, "{at}: {lines}");
        let text = setup.text();
        let rescued = setup.durable(b"notes.unsaved");
        assert_eq!(rescued, saved.then_some(text), "{at}");
        assert_eq!(setup.durable(b"notes").as_deref(), Some(OLD), "{at}");
        if !saved {
            // What is left of it holds no text, or is not there: nobody else committed.
            assert!(setup.durable(SAVE_TEMP).unwrap_or_default().is_empty());
        }
    }
}

/// Another program commits between two requests of a rescue, and storage crashes later. It is
/// still never said to be kept. What is left of it then can hold more than nothing: zeros, or
/// part of the text with zeros after it, and the next start shows that as `recovered-save`.
#[test]
fn a_rescue_committed_in_part_and_then_lost_leaves_zeros_or_part_of_the_text() {
    let long = "x".repeat(OBJECT_MAX_BUFFER_PAYLOAD_BYTES);
    let longer = || {
        let mut setup = setup();
        setup.app.editor_mut().type_text(&long).unwrap();
        setup
    };
    let mut clean = longer();
    assert!(clean.stop());
    let requests = clean.store.sys().taken.len();
    let (mut zeros, mut parts) = (0, 0);
    for commit_at in 1..requests {
        for crash_at in commit_at..requests {
            let mut setup = longer();
            let sim = setup.store.sys_mut();
            (sim.commit_at, sim.crash_at) = (Some(commit_at), Some(crash_at));
            let saved = setup.stop();
            let what = format!("{commit_at} {crash_at}");
            assert!(!setup.app.take_lines().concat().contains("kept="), "{what}");
            let text = setup.text();
            let rescued = setup.durable(b"notes.unsaved");
            assert_eq!(rescued.is_some(), saved, "{what}");
            assert!(rescued.is_none_or(|rescued| rescued == text), "{what}");
            let left = setup.durable(SAVE_TEMP).unwrap_or_default();
            if left.is_empty() {
                continue;
            }
            assert!(!saved && left.len() == text.len(), "{what}");
            let whole = left.iter().zip(&text).take_while(|(a, b)| a == b).count();
            assert!(whole < text.len(), "{what}");
            assert!(left[whole..].iter().all(|byte| *byte == 0), "{what}");
            *(if whole == 0 { &mut zeros } else { &mut parts }) += 1;
            setup.store.sys_mut().kernel.restart_storage();
            let kept = setup.store.recover_leftover().unwrap();
            assert_eq!(kept, Some("recovered-save"), "{what}");
        }
    }
    assert!(zeros > 0 && parts > 0, "{zeros} {parts}");
}

/// Before a stop: the save fails with a storage error, its temporary file is removed, and the
/// same save made again works.
#[test]
fn a_save_that_storage_crashed_under_fails_and_works_again() {
    let mut clean = setup();
    assert!(clean.app.save(&mut clean.store));
    let requests = clean.store.sys().taken.clone();
    let rename = requests
        .iter()
        .position(|op| *op == OBJECT_OP_RENAME)
        .unwrap();
    for at in 0..=rename {
        let mut setup = setup();
        setup.store.sys_mut().crash_at = Some(at);
        let text = setup.text();
        let result = setup.store.write(b"notes", &text);
        if let Err(error) = result {
            assert!(error != SAVE_UNCONFIRMED && error != SAVE_KEPT);
            assert!(matches!(error, Error::Failed(_)));
            assert_eq!(setup.durable(SAVE_TEMP), None, "{at}");
            assert_eq!(setup.durable(b"notes").as_deref(), Some(OLD), "{at}");
            assert!(setup.app.save(&mut setup.store), "{at}");
        }
        assert_eq!(setup.durable(b"notes"), Some(text), "{at}");
    }
}
