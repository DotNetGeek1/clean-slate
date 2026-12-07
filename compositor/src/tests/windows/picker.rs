//! #458 file picker routing: only the focused app may ask, the kernel names the picker, only
//! that picker answers, and every way a pick ends reaches both sides and the kernel.

use super::*;
use clean_slate_graphics::ids::Serial;
use clean_slate_graphics::protocol::picker::{PickMode, PickOutcome, PickedFile};
use clean_slate_graphics::protocol::Features;

use crate::compositor::picker::{paint_system_mark, PickerLog, SYSTEM_TITLE_PREFIX};

const PICK: Features = Features(Features::FILE_PICKER);
const PICKER_PID: u64 = 4;

struct Desk {
    h: Harness,
    /// Focused, with a window.
    a: Client,
    /// Mapped after A, so not focused.
    b: Client,
    /// The picker service: connected, no window yet.
    p: Client,
    sa: SurfaceId,
}

fn desk() -> Desk {
    let mut h = Harness::with_policy(LanePolicy::decorated(), port_params(), Config::DEFAULT);
    let mut a = h.connect(2);
    h.hello_with(&mut a, PICK);
    let mut b = h.connect(3);
    h.hello_with(&mut b, PICK);
    let mut p = h.connect(PICKER_PID);
    h.hello_with(&mut p, PICK);
    let ba = h.buffer(&mut a, SIDE, SIDE, RED);
    let bb = h.buffer(&mut b, SIDE, SIDE, BLUE);
    let (sa, _, _) = map(&mut h, &mut a, ba, A_AT);
    map(&mut h, &mut b, bb, B_AT);
    h.drain(&a);
    h.drain(&b);
    h.drain(&p);
    h.kernel_picker.picker = Some(PICKER_PID);
    assert_eq!(h.comp.wm().focus, Some(a.key(sa)));
    Desk { h, a, b, p, sa }
}

fn results(inbox: &Inbox) -> Vec<PickOutcome> {
    answers(inbox)
        .into_iter()
        .map(|(_, outcome)| outcome)
        .collect()
}

/// #572: each answer with the serial it quotes.
fn answers(inbox: &Inbox) -> Vec<(Serial, PickOutcome)> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::PickerResult { serial, outcome } => Some((*serial, *outcome)),
            _ => None,
        })
        .collect()
}

fn begins(inbox: &Inbox) -> Vec<PickMode> {
    sessions(inbox).into_iter().map(|(_, mode)| mode).collect()
}

/// #572: each `PickerBegin` with its session's serial.
fn sessions(inbox: &Inbox) -> Vec<(Serial, PickMode)> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::PickerBegin { serial, mode } => Some((*serial, *mode)),
            _ => None,
        })
        .collect()
}

fn cancels(inbox: &Inbox) -> Vec<Serial> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::PickerCancel { serial } => Some(*serial),
            _ => None,
        })
        .collect()
}

fn file() -> PickOutcome {
    PickOutcome::Picked(PickedFile::new(0x0002_0009, (1 << 63) + 5, false, b"notes.txt").unwrap())
}

/// Sends `PickerOpen` with the next serial of the test's counter: greater than every one any
/// client named before, so it is never refused for its serial.
fn open(h: &mut Harness, c: &mut Client, mode: PickMode) -> Serial {
    static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
    let serial = Serial(NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed));
    open_as(h, c, serial, mode);
    serial
}

fn open_as(h: &mut Harness, c: &mut Client, serial: Serial, mode: PickMode) {
    h.send(c, Request::PickerOpen { serial, mode });
    h.pump();
}

fn done(h: &mut Harness, p: &mut Client, serial: Serial, outcome: PickOutcome) {
    h.send(p, Request::PickerDone { serial, outcome });
    h.pump();
}

#[test]
fn the_focused_app_gets_a_picker_and_the_pickers_answer() {
    let Desk {
        mut h,
        mut a,
        b,
        mut p,
        ..
    } = desk();
    let asked = open(&mut h, &mut a, PickMode::Open);
    assert_eq!(h.kernel_picker.open, Some((2, PickMode::Open)));
    let [(session, PickMode::Open)] = sessions(&h.drain(&p))[..] else {
        panic!("one open session");
    };
    assert_eq!(
        h.kernel_picker.serial,
        Some(session),
        "the kernel's session is begun with the serial the picker is told"
    );
    assert!(results(&h.drain(&a)).is_empty(), "nothing until the pick");
    assert!(h.drain(&b).events.is_empty());

    done(&mut h, &mut p, session, file());
    assert_eq!(answers(&h.drain(&a)), [(asked, file())]);
    assert!(h.drain(&p).errors().is_empty());
    assert_eq!(h.kernel_picker.open, None, "the end reaches the kernel");
    assert_eq!(h.comp.picker().session(), None);
    let mut lines = Vec::new();
    h.comp.drain_picks(&mut |line| lines.push(*line));
    assert_eq!(
        lines,
        [
            PickerLog::Began {
                requester: 2,
                picker: PICKER_PID,
                mode: PickMode::Open
            },
            PickerLog::Ended {
                requester: 2,
                outcome: file()
            }
        ]
    );
}

#[test]
fn an_app_without_focus_gets_no_picker() {
    let Desk {
        mut h, mut b, p, ..
    } = desk();
    open(&mut h, &mut b, PickMode::Save);
    assert_eq!(results(&h.drain(&b)), [PickOutcome::Unavailable]);
    assert_eq!(h.kernel_picker.begun, 0, "the kernel is never asked");
    assert!(begins(&h.drain(&p)).is_empty());
}

#[test]
fn one_pick_at_a_time() {
    let Desk {
        mut h, mut a, p, ..
    } = desk();
    open(&mut h, &mut a, PickMode::Open);
    h.drain(&p);
    open(&mut h, &mut a, PickMode::Save);
    assert_eq!(results(&h.drain(&a)), [PickOutcome::Busy]);
    assert_eq!(h.kernel_picker.begun, 1);
    assert_eq!(h.kernel_picker.open, Some((2, PickMode::Open)));
    assert!(begins(&h.drain(&p)).is_empty());
}

#[test]
fn only_the_named_picker_may_answer() {
    let Desk {
        mut h,
        mut a,
        mut b,
        mut p,
        ..
    } = desk();
    // No session: even the picker's answer is refused.
    done(&mut h, &mut p, Serial(1), file());
    assert_eq!(h.drain(&p).errors(), [ProtocolError::NotPermitted]);

    open(&mut h, &mut a, PickMode::Open);
    let [(session, _)] = sessions(&h.drain(&p))[..] else {
        panic!("one session");
    };
    // Another app forging an answer, and the requester answering itself, with the session's
    // serial: knowing it gives nothing.
    h.send(
        &mut b,
        Request::PickerDone {
            serial: session,
            outcome: file(),
        },
    );
    h.send(
        &mut a,
        Request::PickerDone {
            serial: session,
            outcome: file(),
        },
    );
    h.pump();
    assert_eq!(h.drain(&b).errors(), [ProtocolError::NotPermitted]);
    let inbox = h.drain(&a);
    assert_eq!(inbox.errors(), [ProtocolError::NotPermitted]);
    assert!(results(&inbox).is_empty());
    assert!(h.comp.picker().session().is_some());
}

#[test]
fn no_running_picker_means_unavailable() {
    let Desk {
        mut h, mut a, p, ..
    } = desk();
    h.kernel_picker.picker = None;
    open(&mut h, &mut a, PickMode::Open);
    assert_eq!(results(&h.drain(&a)), [PickOutcome::Unavailable]);
    // The kernel names a pid with no connection that asked for the feature.
    h.kernel_picker.picker = Some(9);
    open(&mut h, &mut a, PickMode::Open);
    assert_eq!(results(&h.drain(&a)), [PickOutcome::Unavailable]);
    assert_eq!(
        h.kernel_picker.open, None,
        "a session nobody serves is ended"
    );
    assert!(begins(&h.drain(&p)).is_empty());
}

#[test]
fn the_feature_must_be_negotiated() {
    let mut h = Harness::with_policy(LanePolicy::decorated(), port_params(), Config::DEFAULT);
    let mut a = h.connect(2);
    h.hello_with(&mut a, Features(Features::TEXT_INPUT));
    h.send(
        &mut a,
        Request::PickerOpen {
            serial: Serial(1),
            mode: PickMode::Open,
        },
    );
    h.pump();
    assert_eq!(h.drain(&a).errors(), [ProtocolError::UnsupportedFeature]);
}

#[test]
fn the_picker_learns_when_the_app_leaves() {
    let Desk {
        mut h, mut a, p, ..
    } = desk();
    open(&mut h, &mut a, PickMode::Save);
    let [(session, _)] = sessions(&h.drain(&p))[..] else {
        panic!("one session");
    };
    h.port.exit_holder(a.holder);
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(cancels(&h.drain(&p)), [session]);
    assert_eq!(h.kernel_picker.open, None);
    assert_eq!(h.comp.picker().session(), None);
}

#[test]
fn the_app_learns_when_the_picker_leaves() {
    let Desk {
        mut h, mut a, p, ..
    } = desk();
    let asked = open(&mut h, &mut a, PickMode::Open);
    h.port.exit_holder(p.holder);
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(answers(&h.drain(&a)), [(asked, PickOutcome::Failed)]);
    assert_eq!(h.kernel_picker.open, None);
}

#[test]
fn the_pickers_window_takes_focus_from_the_app_it_serves() {
    let Desk {
        mut h,
        mut a,
        mut p,
        sa,
        ..
    } = desk();
    // Before any pick, the picker's client is an app like any other: no focus stealing.
    open(&mut h, &mut a, PickMode::Open);
    h.drain(&p);
    let bp = h.buffer(&mut p, SIDE, SIDE, GREEN);
    let (sp, wp, _) = map(&mut h, &mut p, bp, Point { x: 30, y: 20 });
    assert_eq!(h.comp.wm().focus, Some(p.key(sp)));
    assert_ne!(h.comp.wm().focus, Some(a.key(sa)));
    h.roundtrip(
        &mut p,
        Request::SetTitle {
            window: wp,
            title: WindowTitle::from_str_truncating("Open a file"),
        },
    );
    assert!(SYSTEM_TITLE_PREFIX.starts_with("System"));
}

/// #458 L-1: an app without focus learns nothing, not even that a pick is open.
#[test]
fn an_unfocused_app_is_told_unavailable_even_while_a_pick_is_open() {
    let Desk {
        mut h,
        mut a,
        mut b,
        p,
        ..
    } = desk();
    open(&mut h, &mut a, PickMode::Open);
    h.drain(&p);
    open(&mut h, &mut b, PickMode::Open);
    assert_eq!(results(&h.drain(&b)), [PickOutcome::Unavailable]);
}

/// #458 L-2: the compositor marks the picker's title bar with a stripe no client can draw,
/// and only while the kernel names it the picker.
#[test]
fn only_the_pickers_frame_carries_the_system_mark() {
    use clean_slate_raster::Canvas;
    let Desk {
        mut h,
        mut a,
        mut p,
        ..
    } = desk();
    let at = Point { x: 30, y: 20 };
    let bp = h.buffer(&mut p, SIDE, SIDE, GREEN);
    // Mapped before any pick: an ordinary window, no mark.
    let (_, wp, _) = map(&mut h, &mut p, bp, at);
    h.pump();
    let bar = TestChrome.title_bar_rect(frame(at));
    let mark = Point {
        x: bar.x + (bar.width / 2) as i32,
        y: bar.y,
    };
    let before = px(&h, mark);
    // The expected stripe colour, painted the way the compositor paints it.
    let layout = clean_slate_graphics::BufferLayout::packed(
        1,
        1,
        clean_slate_graphics::pixel::PixelFormat::Xrgb8888,
    )
    .unwrap();
    let mut one = vec![0u8; layout.byte_len()];
    paint_system_mark(
        &mut Canvas::new(&mut one, layout).unwrap(),
        Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        },
    );
    assert_ne!(before[..3], one[..3]);
    open(&mut h, &mut a, PickMode::Open);
    h.drain(&p);
    // Retitle to repaint the frame.
    h.roundtrip(
        &mut p,
        Request::SetTitle {
            window: wp,
            title: WindowTitle::from_str_truncating("Open a file"),
        },
    );
    h.pump();
    assert_eq!(px(&h, mark)[..3], one[..3], "the picker's bar is marked");
}

/// #572: two requests from one client, the first abandoned by the app: the compositor answers
/// the second at once (`Busy`), and when the first ends its result quotes the first's serial,
/// so the app can tell it from the answer to the request it now waits on.
#[test]
fn each_result_quotes_its_own_requests_serial() {
    let Desk {
        mut h,
        mut a,
        mut p,
        ..
    } = desk();
    open_as(&mut h, &mut a, Serial(1), PickMode::Save);
    let [(first, PickMode::Save)] = sessions(&h.drain(&p))[..] else {
        panic!("one save session");
    };
    // The app stopped waiting and asks again while the first pick is still open.
    open_as(&mut h, &mut a, Serial(2), PickMode::Save);
    assert_eq!(answers(&h.drain(&a)), [(Serial(2), PickOutcome::Busy)]);
    // The first pick ends: its answer quotes its own serial, not the newer one.
    done(&mut h, &mut p, first, file());
    assert_eq!(answers(&h.drain(&a)), [(Serial(1), file())]);
    // The app asks once more: a new session, numbered anew, whose answer quotes serial 3.
    open_as(&mut h, &mut a, Serial(3), PickMode::Save);
    let [(second, PickMode::Save)] = sessions(&h.drain(&p))[..] else {
        panic!("a second session");
    };
    assert_ne!(second, first);
    done(&mut h, &mut p, second, PickOutcome::Cancelled);
    assert_eq!(answers(&h.drain(&a)), [(Serial(3), PickOutcome::Cancelled)]);
    // The other order: the abandoned pick ends before the compositor reads the new request.
    open_as(&mut h, &mut a, Serial(4), PickMode::Open);
    let [(third, _)] = sessions(&h.drain(&p))[..] else {
        panic!("a third session");
    };
    done(&mut h, &mut p, third, PickOutcome::Cancelled);
    open_as(&mut h, &mut a, Serial(5), PickMode::Open);
    let [(fourth, _)] = sessions(&h.drain(&p))[..] else {
        panic!("a fourth session");
    };
    done(&mut h, &mut p, fourth, file());
    assert_eq!(
        answers(&h.drain(&a)),
        [(Serial(4), PickOutcome::Cancelled), (Serial(5), file())]
    );
}

/// #572: a reused or smaller serial is refused before anything else, and starts no pick.
#[test]
fn a_serial_must_grow() {
    let Desk {
        mut h, mut a, p, ..
    } = desk();
    open_as(&mut h, &mut a, Serial(7), PickMode::Open);
    h.drain(&p);
    for stale in [Serial(7), Serial(6)] {
        open_as(&mut h, &mut a, stale, PickMode::Open);
        let inbox = h.drain(&a);
        assert_eq!(inbox.errors(), [ProtocolError::SerialMismatch]);
        assert!(
            answers(&inbox).is_empty(),
            "no answer quotes a refused serial"
        );
    }
    assert_eq!(h.kernel_picker.begun, 1);
    // A refused request names nothing: the next greater serial is still taken.
    open_as(&mut h, &mut a, Serial(8), PickMode::Open);
    assert_eq!(answers(&h.drain(&a)), [(Serial(8), PickOutcome::Busy)]);
}

/// #572: the picker's late answer for a session that ended (the app left) is not taken for
/// the next app's session, even when the two apps named the same serial.
#[test]
fn a_late_answer_from_an_ended_session_is_refused() {
    let Desk {
        mut h,
        mut a,
        mut b,
        mut p,
        sa,
    } = desk();
    open_as(&mut h, &mut a, Serial(1), PickMode::Open);
    let [(first, _)] = sessions(&h.drain(&p))[..] else {
        panic!("one session");
    };
    // A leaves; the picker is told, but has already sent its answer.
    h.port.exit_holder(a.holder);
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(cancels(&h.drain(&p)), [first]);
    assert_ne!(h.comp.wm().focus, Some(a.key(sa)));
    // B, focused now, asks with the same serial A used.
    open_as(&mut h, &mut b, Serial(1), PickMode::Open);
    let [(second, _)] = sessions(&h.drain(&p))[..] else {
        panic!("B's session");
    };
    assert_ne!(second, first);
    done(&mut h, &mut p, first, file());
    assert_eq!(h.drain(&p).errors(), [ProtocolError::SerialMismatch]);
    assert!(answers(&h.drain(&b)).is_empty(), "B's pick is still open");
    assert_eq!(h.kernel_picker.open, Some((3, PickMode::Open)));
    done(&mut h, &mut p, second, PickOutcome::Cancelled);
    assert_eq!(answers(&h.drain(&b)), [(Serial(1), PickOutcome::Cancelled)]);
}

/// #572 N3: a refused serial and a stale answer are noted in the picker log, one bounded
/// console line each.
#[test]
fn serial_refusals_are_logged() {
    let Desk {
        mut h,
        mut a,
        mut b,
        mut p,
        ..
    } = desk();
    open_as(&mut h, &mut a, Serial(5), PickMode::Open);
    let [(first, _)] = sessions(&h.drain(&p))[..] else {
        panic!("one session");
    };
    open_as(&mut h, &mut a, Serial(5), PickMode::Open);
    h.port.exit_holder(a.holder);
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    h.drain(&p);
    open_as(&mut h, &mut b, Serial(1), PickMode::Open);
    h.drain(&p);
    done(&mut h, &mut p, first, file());
    let mut lines = Vec::new();
    h.comp.drain_picks(&mut |line| lines.push(*line));
    assert!(
        lines.contains(&PickerLog::SerialRefused { requester: 2 }),
        "{lines:?}"
    );
    assert!(
        lines.contains(&PickerLog::StaleDone { picker: PICKER_PID }),
        "{lines:?}"
    );
    for line in [
        PickerLog::SerialRefused {
            requester: u64::MAX,
        },
        PickerLog::StaleDone { picker: u64::MAX },
    ] {
        let text = crate::diag::picker_line(&line);
        assert!(
            text.as_str().len() < clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES,
            "{}",
            text.as_str()
        );
    }
    assert_eq!(
        crate::diag::picker_line(&PickerLog::StaleDone { picker: 4 }).as_str(),
        "[COMP] picker stale-done picker=4"
    );
    assert_eq!(
        crate::diag::picker_line(&PickerLog::SerialRefused { requester: 2 }).as_str(),
        "[COMP] picker serial-refused requester=2"
    );
}
