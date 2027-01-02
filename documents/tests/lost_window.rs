//! #823: what Documents does when its window is lost with text not saved: the app's own loop
//! (`documents/src/run.rs`) over the runtime's fake kernel, which the compositor client and the
//! store share as they do in the guest, with a clock, a stop notice and a storage queue that is
//! busy for a time.

use std::cell::{Ref, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use clean_slate_capability::syscall_abi::SYSCALL_NR_CAP_DELEGATE;
use clean_slate_capability::{ResourceClass, Rights};
use clean_slate_documents::app::{After, Button, Prompt};
use clean_slate_documents::host::{exit_reason, Client};
use clean_slate_documents::render::{button_rect, WINDOW_SIZE};
use clean_slate_documents::run::{
    attached, End, COMPOSITOR_BIT, IDLE_BIT, LOST_GRACE_NS, STOP_BIT,
};
use clean_slate_documents::state::LastOpen;
use clean_slate_documents::stop::{CLEANUP_MARGIN_NS, RENAME_MARGIN_NS};
use clean_slate_documents::store::{DocStore, Name, SAVE_TEMP};
use clean_slate_documents::{ExitReason, Outcome, Session};
use clean_slate_graphics::geometry::{Fixed24_8, Point, Size};
use clean_slate_graphics::ids::{ClientBufferId, ObjectId, OutputId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::input::{KeyState, PointerButton};
use clean_slate_graphics::mode::{OutputInfo, REFERENCE_MODE};
use clean_slate_graphics::protocol::{Event, Features, ProtocolVersion};
use clean_slate_graphics::window::{DecorationMode, WindowStates};
use clean_slate_graphics::{Scale120, TextRun};
use clean_slate_native_abi::clock::SYSCALL_NR_CLOCK;
use clean_slate_native_abi::directory::{DOCUMENTS_DIRECTORY_ID, FOLDER_ID_BASE};
use clean_slate_native_abi::object::{
    ObjectSubmitAt, OBJECT_OP_COMMIT, OBJECT_OP_CREATE_FILE, OBJECT_OP_LOOKUP, OBJECT_OP_RENAME,
    OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE_AT, OBJECT_SUBMIT_AT_BYTES, OBJECT_SUBOP_POLL,
    OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT,
};
use clean_slate_native_abi::picker::CAPABILITY_LIST_OP;
use clean_slate_native_abi::port::PORT_OP_SEND;
use clean_slate_native_abi::service_stop::{
    SERVICE_STOP_GRACE_NS, SERVICE_STOP_OP_QUERY, SYSCALL_NR_SERVICE_STOP,
};
use clean_slate_native_abi::status::{STATUS_EAGAIN, STATUS_EINVAL, STATUS_EIO, STATUS_ETIMEDOUT};
use clean_slate_native_abi::work_set::{SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT};
use clean_slate_native_abi::SYSCALL_NR_SERVICE_PORT;
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::picker::PickedFile;
use clean_slate_runtime::storage::{Directory, Folder, Object};
use clean_slate_runtime::{Error, Syscalls};
use clean_slate_ui::editor::Limits;
use clean_slate_ui::layout::RectExt;

const DOCS: u64 = 0x48;
const ELSEWHERE: u64 = 0x0004_0011;
const ELSEWHERE_ID: u64 = (1 << 63) + 0x900;
const MS: u64 = 1_000_000;
/// How long a storage request takes.
const COST_NS: u64 = MS;
const COMPOSITOR: u64 = 1 << COMPOSITOR_BIT;
const STOP: u64 = 1 << STOP_BIT;
const TYPED: &str = "typed ";
/// The app's first line: its window is up, over a folder with one file.
const READY: &str = "[DOC ] ready files=1\n";

/// What happens while the app waits for an event; the bits, or the error, its wait returns.
type Step = Box<dyn FnOnce(&mut Sim) -> u64>;

struct Sim {
    kernel: FakeKernel,
    now_ns: u64,
    steps: VecDeque<Step>,
    /// When init asks the app to stop, and how often the app has looked.
    asked_ns: Option<u64>,
    queries: usize,
    /// Storage has no place for a request until this time.
    busy_until_ns: u64,
    /// When the window was lost: nothing is saved after that before the app lets go of it.
    lost_ns: Option<u64>,
    /// The storage requests tried since the last step began, and the ops of those taken.
    tried: usize,
    taken: Vec<u64>,
    /// Storage crashes before this request, counted from 0 since the last step began.
    crash_at: Option<usize>,
    /// A commit and a rename fail, though they are carried out; and the last one that did.
    unclear: bool,
    unclear_id: Option<u64>,
}

impl Sim {
    fn submit(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        if self.lost_ns.is_some() {
            assert_eq!(self.kernel.live_buffers(), 1, "the store's buffer alone");
        }
        self.tried += 1;
        if self.now_ns < self.busy_until_ns {
            return STATUS_EAGAIN;
        }
        // SAFETY: the runtime passes a live descriptor of `OBJECT_SUBMIT_AT_BYTES` bytes.
        let bytes: [u8; OBJECT_SUBMIT_AT_BYTES] =
            unsafe { *(args[2] as *const [u8; OBJECT_SUBMIT_AT_BYTES]) };
        let op = ObjectSubmitAt::decode(&bytes).unwrap().op;
        if self.crash_at == Some(self.taken.len()) {
            self.kernel.crash_storage();
        }
        self.taken.push(op);
        self.now_ns += COST_NS;
        let request = self.kernel.syscall(nr, args);
        if self.unclear && matches!(op, OBJECT_OP_COMMIT | OBJECT_OP_RENAME) {
            self.unclear_id = Some(request);
        }
        request
    }

    /// The deadline of the stop, once it is asked for.
    fn stop_ns(&self) -> Option<u64> {
        let asked_ns = self.asked_ns.filter(|asked_ns| *asked_ns <= self.now_ns)?;
        Some(asked_ns + SERVICE_STOP_GRACE_NS)
    }

    fn wait(&mut self, mask: u64, deadline_ns: u64) -> u64 {
        if mask == 1 << IDLE_BIT {
            assert!(deadline_ns > self.now_ns, "a sleep, not a spin");
            self.now_ns = deadline_ns;
            return STATUS_ETIMEDOUT;
        }
        assert_eq!(mask, COMPOSITOR | STOP);
        self.tried = 0;
        self.taken.clear();
        let step = self.steps.pop_front().expect("the app waits after the end");
        step(self)
    }

    /// The app's own capability table, as `verified_file` lists it.
    fn listed(&mut self, args: [u64; 6]) -> u64 {
        if args[1] != 0 {
            return 0;
        }
        let class = u64::from(ResourceClass::PersistentObject.as_u8());
        // SAFETY: `verified_file` passes a live buffer of four `u64`.
        unsafe { *(args[2] as *mut [u64; 4]) = [ELSEWHERE, class, Rights::READ.bits().into(), 1] };
        1
    }

    fn post(&mut self, events: &[Event]) {
        for event in events {
            self.kernel.server_post(&event.encode(0).unwrap());
        }
    }

    /// The bytes of the folder's file `name`, as last committed.
    fn file(&self, name: &[u8]) -> Option<Vec<u8>> {
        let child = |folder, name: &[u8]| {
            self.kernel
                .folder_children(folder)
                .into_iter()
                .find(|record| record.name() == name)
        };
        let docs = child(child(FOLDER_ID_BASE, b"home")?.id, b"Documents")?;
        let id = child(docs.id, name)?.id;
        Some(
            self.kernel
                .object_committed(id)
                .unwrap_or_default()
                .to_vec(),
        )
    }
}

/// One kernel, for the compositor client and the store.
#[derive(Clone)]
struct Os(Rc<RefCell<Sim>>);

impl Syscalls for Os {
    fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
        let mut sim = self.0.borrow_mut();
        match (nr, args[0]) {
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_SUBMIT_AT) => sim.submit(nr, args),
            (SYSCALL_NR_CAP_OBJECT, OBJECT_SUBOP_POLL) => {
                let answer = sim.kernel.syscall(nr, args);
                if sim.unclear_id == Some(args[1]) {
                    return STATUS_EIO;
                }
                answer
            }
            (SYSCALL_NR_CLOCK, _) => sim.now_ns,
            (SYSCALL_NR_WORK_SET, WORK_SET_OP_WAIT) => sim.wait(args[2], args[3]),
            (SYSCALL_NR_SERVICE_STOP, SERVICE_STOP_OP_QUERY) => {
                sim.queries += 1;
                sim.stop_ns().unwrap_or(0)
            }
            (SYSCALL_NR_SERVICE_STOP, _) => 0,
            (SYSCALL_NR_CAP_DELEGATE, CAPABILITY_LIST_OP) => sim.listed(args),
            (SYSCALL_NR_SERVICE_PORT, PORT_OP_SEND) => {
                // The compositor has taken what the app sent before.
                while sim.kernel.server_recv_frame().is_some() {}
                sim.kernel.syscall(nr, args)
            }
            _ => sim.kernel.syscall(nr, args),
        }
    }
}

// ---- what the compositor says -------------------------------------------------------------

fn object(slot: u32) -> ObjectId {
    ObjectId::decode((1 << 8) | slot).unwrap()
}

fn surface() -> SurfaceId {
    SurfaceId(object(5))
}

fn window() -> WindowId {
    WindowId(object(6))
}

/// The answers to the app's setup, up to its first frame.
fn mapped() -> [Event; 6] {
    let logical_size = Size {
        width: 1280,
        height: 800,
    };
    [
        Event::Welcome {
            version: ProtocolVersion { major: 1, minor: 0 },
            features: Features(Features::TEXT_INPUT),
            output: OutputInfo {
                id: OutputId::decode(1 << 8).unwrap(),
                mode: REFERENCE_MODE,
                logical_size,
            },
        },
        Event::BufferRegistered {
            buffer: ClientBufferId(object(1)),
        },
        Event::BufferRegistered {
            buffer: ClientBufferId(object(2)),
        },
        Event::SurfaceCreated { surface: surface() },
        Event::WindowCreated { window: window() },
        Event::Configure {
            window: window(),
            serial: Serial(1),
            size: WINDOW_SIZE,
            scale: Scale120::ONE,
            decoration: DecorationMode::Server,
            states: WindowStates::from_bits(WindowStates::ACTIVATED).unwrap(),
            bounds: WINDOW_SIZE,
        },
    ]
}

fn typed() -> Event {
    Event::Text {
        serial: Serial(9),
        time_ns: 0,
        text: TextRun::from_utf8(TYPED.as_bytes()).unwrap(),
    }
}

/// The pointer on the close question's Discard, and the press that answers it.
fn discard() -> (Event, Event) {
    let asked = Prompt::Unsaved {
        name: Name::new(b"notes"),
        then: After::Close,
    };
    let rect = button_rect(Button::Prompt(1), Some(&asked)).unwrap();
    let at = Point {
        x: rect.x + 2,
        y: rect.y + 2,
    };
    assert!(rect.contains(at));
    let enter = Event::PointerEnter {
        serial: Serial(2),
        surface: surface(),
        x: Fixed24_8(at.x << 8),
        y: Fixed24_8(at.y << 8),
    };
    let press = Event::PointerButton {
        serial: Serial(3),
        time_ns: 0,
        button: PointerButton::Left,
        state: KeyState::Pressed,
    };
    (enter, press)
}

/// The compositor posts `events`.
fn posts(events: Vec<Event>) -> Step {
    Box::new(move |sim| {
        sim.post(&events);
        COMPOSITOR
    })
}

/// The compositor ends.
fn exits(sim: &mut Sim) -> u64 {
    sim.kernel.server_exit();
    sim.lost_ns = Some(sim.now_ns);
    COMPOSITOR
}

// ---- one run of the app -------------------------------------------------------------------

/// What the file held before: two large writes.
fn old() -> String {
    "a line that was there before\n".repeat(7_000)
}

/// What the app holds after [`typed`].
fn new() -> String {
    format!("{TYPED}{}", old())
}

/// A run that has ended.
struct Run {
    end: End,
    lines: Vec<String>,
    os: Os,
}

impl Run {
    fn sim(&self) -> Ref<'_, Sim> {
        self.os.0.borrow()
    }

    fn file(&self, name: &str) -> Option<String> {
        let bytes = self.sim().file(name.as_bytes())?;
        Some(String::from_utf8(bytes).unwrap())
    }

    /// The window was lost with the text in `draft`, and the file it came from as it was.
    fn assert_saved(&self, draft: &str) {
        self.assert_text_in(draft);
        assert_eq!(self.count(OBJECT_OP_RENAME), 1);
    }

    fn assert_text_in(&self, draft: &str) {
        assert!(
            self.file(draft).as_ref() == Some(&new()),
            "{:?}",
            self.lines
        );
        self.assert_notes_as_before();
        assert_eq!(self.file(std::str::from_utf8(SAVE_TEMP).unwrap()), None);
    }

    /// How many requests of `op` storage took for the rescue.
    fn count(&self, op: u64) -> usize {
        let taken = &self.sim().taken;
        taken.iter().filter(|taken| **taken == op).count()
    }

    /// As [`Self::assert_saved`], under the name and with the lines of a Documents file.
    fn assert_saved_after_loss(&self) {
        self.assert_saved("notes.unsaved");
        self.assert_says_saved();
    }

    fn assert_says_saved(&self) {
        let saved = format!("[DOC ] saved name=notes.unsaved bytes={}\n", new().len());
        assert_eq!(self.lines, [READY, &saved]);
    }

    fn assert_notes_as_before(&self) {
        assert!(self.file("notes") == Some(old()));
    }

    /// Nothing was saved, nor asked of storage, and nothing said of it.
    fn assert_storage_left_alone(&self) {
        assert_eq!(self.sim().tried, 0);
        assert_eq!(self.file("notes.unsaved"), None);
        self.assert_notes_as_before();
        assert_eq!(self.lines, [READY]);
    }

    fn assert_compositor_gone(&self) {
        let End::Session(outcome) = self.end else {
            panic!("{:?}", self.end);
        };
        assert_eq!(outcome, Outcome::Exit(ExitReason::HostFailed(Error::Gone)));
        assert_eq!(exit_reason(outcome), "compositor-gone");
    }
}

/// Runs the app with `notes` open, or a file of its name from elsewhere, through `steps`, once
/// its window is up.
fn run_over(elsewhere: bool, steps: Vec<Step>) -> Run {
    let mut kernel = FakeKernel::new();
    kernel.grant_directory(DOCS, DOCUMENTS_DIRECTORY_ID);
    let docs = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
    let notes = docs.create_file(&mut kernel, b"notes").unwrap();
    let notes = docs.file(&notes);
    notes.write_at(&mut kernel, 0, old().as_bytes()).unwrap();
    docs.commit(&mut kernel).unwrap();
    kernel.grant_object(ELSEWHERE, ELSEWHERE_ID, true);
    let other = Object::new(ELSEWHERE, ELSEWHERE_ID);
    other.write_at(&mut kernel, 0, old().as_bytes()).unwrap();
    other.commit(&mut kernel).unwrap();
    kernel.grant_object(ELSEWHERE, ELSEWHERE_ID, false);
    let port = kernel.resource_id();

    let mut script = VecDeque::from([posts(mapped().to_vec())]);
    script.extend(steps);
    let os = Os(Rc::new(RefCell::new(Sim {
        kernel,
        now_ns: 5_000 * MS,
        steps: script,
        asked_ns: None,
        queries: 0,
        busy_until_ns: 0,
        lost_ns: None,
        tried: 0,
        taken: Vec::new(),
        crash_at: None,
        unclear: false,
        unclear_id: None,
    })));
    let mut store = DocStore::new(os.clone(), Directory::new(DOCS, DOCUMENTS_DIRECTORY_ID));
    let mut session = Box::new(Session::new(Limits::DOCUMENT));
    let app = session.app_mut();
    app.refresh(&mut store);
    if elsewhere {
        let file = PickedFile::new(ELSEWHERE, ELSEWHERE_ID, false, b"notes").unwrap();
        app.open_handed(&file, &mut store);
    } else {
        app.open(Name::new(b"notes"), &mut store);
    }
    app.take_lines();
    let mut client = Client::connect(os.clone(), port).unwrap();
    let mut lines = Vec::new();
    let end = attached(
        &mut |line| lines.push(line.to_owned()),
        &mut client,
        &mut store,
        &mut LastOpen::<DocStore<Os>>::new(None),
        &mut session,
    );
    client.shut_down();
    assert!(
        session.app_mut().take_lines().is_empty(),
        "all lines logged"
    );
    assert!(os.0.borrow().steps.is_empty(), "ended early: {end:?}");
    Run { end, lines, os }
}

fn run(steps: Vec<Step>) -> Run {
    run_over(false, steps)
}

/// Runs the app with text typed and not saved, which then loses its window as `then` says.
fn lose_typed_text(then: fn(&mut Sim) -> u64) -> Run {
    run(vec![posts(vec![typed()]), Box::new(then)])
}

// ---- the window is lost with text not saved -----------------------------------------------

#[test]
fn unsaved_text_is_kept_when_the_compositor_ends() {
    let run = lose_typed_text(exits);
    run.assert_compositor_gone();
    run.assert_saved_after_loss();
}

/// The compositor closes the connection with text still to be read: the app takes the text in
/// before it finds out, when it sends the frame that shows it.
#[test]
fn text_read_as_the_connection_closes_is_kept() {
    let run = run(vec![Box::new(|sim| {
        sim.post(&[typed()]);
        sim.kernel.server_disconnect(7);
        sim.lost_ns = Some(sim.now_ns);
        COMPOSITOR
    })]);
    run.assert_compositor_gone();
    run.assert_saved_after_loss();
}

#[test]
fn unsaved_text_is_kept_when_the_wait_fails() {
    let run = lose_typed_text(|sim| {
        sim.lost_ns = Some(sim.now_ns);
        STATUS_EINVAL
    });
    assert_eq!(run.end, End::WaitFailed);
    run.assert_saved_after_loss();
}

#[test]
fn unsaved_text_of_a_file_from_elsewhere_is_kept_in_documents() {
    let run = run_over(true, vec![posts(vec![typed()]), Box::new(exits)]);
    run.assert_compositor_gone();
    run.assert_saved("notes.other.unsaved");
    let saved = format!("[DOC ] saved-other bytes={}\n", new().len());
    assert_eq!(run.lines, [READY, &saved]);
}

// ---- nothing to save ----------------------------------------------------------------------

#[test]
fn a_lost_window_with_everything_saved_writes_and_says_nothing() {
    let run = run(vec![Box::new(exits)]);
    run.assert_compositor_gone();
    run.assert_storage_left_alone();
}

#[test]
fn discarded_text_is_not_saved_when_the_window_closes() {
    let (enter, press) = discard();
    let run = run(vec![
        posts(vec![typed()]),
        posts(vec![Event::CloseRequested { window: window() }, enter]),
        posts(vec![press]),
    ]);
    assert_eq!(run.end, End::Session(Outcome::Exit(ExitReason::Closed)));
    run.assert_storage_left_alone();
}

/// The window goes as it is being closed, so the app ends as at any loss, its text still not
/// saved. The person gave that text up.
#[test]
fn discarded_text_is_not_saved_when_the_close_fails() {
    let (enter, press) = discard();
    let run = run(vec![
        posts(vec![typed()]),
        posts(vec![Event::CloseRequested { window: window() }, enter]),
        Box::new(move |sim| {
            sim.post(&[press]);
            sim.kernel.server_disconnect(7);
            sim.lost_ns = Some(sim.now_ns);
            COMPOSITOR
        }),
    ]);
    run.assert_compositor_gone();
    run.assert_storage_left_alone();
}

// ---- how long it tries --------------------------------------------------------------------

/// Longer than a stop would give.
#[test]
fn a_storage_queue_busy_for_five_seconds_is_waited_out() {
    let run = lose_typed_text(|sim| {
        sim.busy_until_ns = sim.now_ns + 5_000 * MS;
        exits(sim)
    });
    run.assert_compositor_gone();
    run.assert_saved_after_loss();
}

/// The app gave the save up with storage busy to the end, as shortly before `deadline_ns` as at
/// a stop.
fn assert_given_up_before(run: &Run, deadline_ns: u64) {
    run.assert_compositor_gone();
    let busy = "[DOC ] error op=recover status=would-block\n";
    assert_eq!(run.lines, [READY, busy]);
    assert_eq!(run.file("notes.unsaved"), None);
    run.assert_notes_as_before();
    let now_ns = run.sim().now_ns;
    assert!(
        (deadline_ns - RENAME_MARGIN_NS..deadline_ns - CLEANUP_MARGIN_NS).contains(&now_ns),
        "{now_ns} of {deadline_ns}"
    );
}

#[test]
fn a_storage_queue_that_stays_busy_ends_the_app_in_time() {
    let run = lose_typed_text(|sim| {
        sim.busy_until_ns = u64::MAX;
        exits(sim)
    });
    let lost_ns = run.sim().lost_ns.unwrap();
    assert_given_up_before(&run, lost_ns + LOST_GRACE_NS);
}

/// Init asked the app to stop a second ago, and the app finds the window gone before it sees the
/// notice: the kernel still ends it at the stop's deadline.
#[test]
fn a_stop_asked_for_before_the_loss_sets_the_deadline() {
    let run = lose_typed_text(|sim| {
        sim.asked_ns = Some(sim.now_ns - 1_000 * MS);
        sim.busy_until_ns = u64::MAX;
        exits(sim)
    });
    let stop_ns = run.sim().stop_ns().unwrap();
    assert_given_up_before(&run, stop_ns);
}

#[test]
fn a_stop_asked_for_during_the_save_sets_the_deadline() {
    let run = lose_typed_text(|sim| {
        sim.asked_ns = Some(sim.now_ns + 4_000 * MS);
        sim.busy_until_ns = u64::MAX;
        exits(sim)
    });
    let stop_ns = run.sim().stop_ns().unwrap();
    assert_given_up_before(&run, stop_ns);
}

/// The save goes on, and the app ends as at a loss.
#[test]
fn a_stop_asked_for_during_the_writes_lets_the_save_finish() {
    let run = lose_typed_text(|sim| {
        sim.asked_ns = Some(sim.now_ns + 6 * COST_NS);
        exits(sim)
    });
    // It comes during the sixth request, the first write.
    let expected = [
        OBJECT_OP_COMMIT,
        OBJECT_OP_LOOKUP,
        OBJECT_OP_LOOKUP,
        OBJECT_OP_CREATE_FILE,
        OBJECT_OP_TRUNCATE,
        OBJECT_OP_WRITE_AT,
        OBJECT_OP_WRITE_AT,
        OBJECT_OP_RENAME,
    ];
    assert_eq!(run.sim().taken, expected);
    run.assert_compositor_gone();
    run.assert_saved_after_loss();
}

/// The app answers the stop, and saves once. It knows the deadline then, and looks once.
#[test]
fn a_stop_and_a_loss_together_are_a_stop() {
    let run = lose_typed_text(|sim| {
        sim.asked_ns = Some(sim.now_ns);
        sim.kernel.server_exit();
        COMPOSITOR | STOP
    });
    assert_eq!(run.end, End::Stopped);
    run.assert_saved("notes.unsaved");
    let saved = format!("[DOC ] saved name=notes.unsaved bytes={}\n", new().len());
    assert_eq!(run.lines, [READY, &saved, "[DOC ] stop saved=1\n"]);
    assert_eq!(run.sim().queries, 1);
}

/// With a second left, the commit that takes an old refusal is not sent first.
#[test]
fn a_stop_asked_for_before_the_loss_leaves_no_time_for_the_commit() {
    let run = lose_typed_text(|sim| {
        sim.asked_ns = Some(sim.now_ns - 1_000 * MS);
        exits(sim)
    });
    let expected = [
        OBJECT_OP_LOOKUP,
        OBJECT_OP_LOOKUP,
        OBJECT_OP_CREATE_FILE,
        OBJECT_OP_TRUNCATE,
        OBJECT_OP_WRITE_AT,
        OBJECT_OP_WRITE_AT,
        OBJECT_OP_RENAME,
    ];
    assert_eq!(run.sim().taken, expected);
    run.assert_saved_after_loss();
}

// ---- a save that fails is made once more --------------------------------------------------

/// The kernel owes the app an error for a crash of storage before the loss, and the queue has no
/// place for the commit that was to take it. So the rescue's first change gets it.
#[test]
fn an_old_refusal_that_the_rescue_gets_does_not_lose_the_text() {
    let run = lose_typed_text(|sim| {
        let docs = Folder::new(DOCS, DOCUMENTS_DIRECTORY_ID);
        let draft = docs.create_file(&mut sim.kernel, b"draft").unwrap();
        let draft = docs.file(&draft);
        draft.write_at(&mut sim.kernel, 0, b"draft").unwrap();
        sim.kernel.crash_storage();
        sim.busy_until_ns = sim.now_ns + 1;
        exits(sim)
    });
    run.assert_compositor_gone();
    assert_eq!(run.count(OBJECT_OP_COMMIT), 0);
    assert_eq!(run.count(OBJECT_OP_CREATE_FILE), 2);
    run.assert_saved_after_loss();
}

/// Loses the window of `notes`, or of a file of its name from elsewhere, with storage crashing
/// before request `at` of the rescue, which is an `op`.
fn lose_with_a_crash_at(elsewhere: bool, at: usize, op: u64) -> Run {
    let crash = move |sim: &mut Sim| {
        sim.crash_at = Some(at);
        exits(sim)
    };
    let run = run_over(elsewhere, vec![posts(vec![typed()]), Box::new(crash)]);
    assert_eq!(run.sim().taken[at], op);
    run.assert_compositor_gone();
    run
}

/// What the crash left of the first try: nothing after a write, which removes its temporary file;
/// after the rename the file stays, and the second try moves it aside. The crash took its text.
fn assert_left_by_the_first_try(run: &Run, op: u64) {
    let left = (op == OBJECT_OP_RENAME).then(String::new);
    assert_eq!(run.file("recovered-save"), left);
}

const CRASHES: [u64; 3] = [OBJECT_OP_WRITE_AT, OBJECT_OP_WRITE_AT, OBJECT_OP_RENAME];

#[test]
fn a_crash_of_storage_during_the_rescue_does_not_lose_the_text() {
    for (at, op) in (5..).zip(CRASHES) {
        let run = lose_with_a_crash_at(false, at, op);
        run.assert_text_in("notes.unsaved");
        run.assert_says_saved();
        assert_left_by_the_first_try(&run, op);
    }
}

#[test]
fn a_crash_of_storage_does_not_lose_the_text_of_a_file_from_elsewhere() {
    for (at, op) in (6..).zip(CRASHES) {
        let run = lose_with_a_crash_at(true, at, op);
        run.assert_text_in("notes.other.unsaved");
        assert_eq!(run.file("notes.other2.unsaved"), None);
        let saved = format!("[DOC ] saved-other bytes={}\n", new().len());
        assert_eq!(run.lines, [READY, &saved]);
        assert_left_by_the_first_try(&run, op);
    }
}

/// Two tries at a loss, and one line for both. One when a stop leaves no time for another, and
/// one at a stop.
#[test]
fn a_save_that_goes_on_failing_is_made_twice_at_a_loss_and_once_at_a_stop() {
    let asked_before = |sim: &mut Sim| {
        sim.asked_ns = Some(sim.now_ns - 1_000 * MS);
        exits(sim)
    };
    let stopped = |sim: &mut Sim| {
        sim.asked_ns = Some(sim.now_ns);
        STOP
    };
    type Loss = fn(&mut Sim) -> u64;
    let cases: [(Loss, usize); 3] = [(exits, 2), (asked_before, 1), (stopped, 1)];
    for (then, tries) in cases {
        let fails = move |sim: &mut Sim| {
            sim.kernel.fail_object_writes(usize::MAX);
            then(sim)
        };
        let run = run(vec![posts(vec![typed()]), Box::new(fails)]);
        assert_eq!(run.count(OBJECT_OP_WRITE_AT), tries);
        let failed = "[DOC ] error op=recover status=io-failed\n";
        assert_eq!(run.lines[..2], [READY, failed]);
        let stop = run.lines[2..].concat();
        let expected = if run.end == End::Stopped {
            "[DOC ] stop saved=0\n"
        } else {
            ""
        };
        assert_eq!(stop, expected);
        assert_eq!(run.file("notes.unsaved"), None);
        run.assert_notes_as_before();
    }
}

/// The rename may have been made, and its commit failed twice: the text may be saved already.
#[test]
fn a_save_that_is_not_confirmed_is_not_made_again() {
    let run = lose_typed_text(|sim| {
        sim.unclear = true;
        exits(sim)
    });
    run.assert_compositor_gone();
    assert_eq!(run.count(OBJECT_OP_CREATE_FILE), 1);
    run.assert_saved("notes.unsaved");
    assert_eq!(
        run.lines,
        [READY, "[DOC ] error op=recover status=pending\n"]
    );
}
