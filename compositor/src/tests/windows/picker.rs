//! #458 file picker routing: only the focused app may ask, the kernel names the picker, only
//! that picker answers, and every way a pick ends reaches both sides and the kernel.

use super::*;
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
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::PickerResult { outcome } => Some(*outcome),
            _ => None,
        })
        .collect()
}

fn begins(inbox: &Inbox) -> Vec<PickMode> {
    inbox
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            Event::PickerBegin { mode } => Some(*mode),
            _ => None,
        })
        .collect()
}

fn is_cancel(inbox: &Inbox) -> bool {
    inbox
        .events
        .iter()
        .any(|(_, e)| matches!(e, Event::PickerCancel))
}

fn file() -> PickOutcome {
    PickOutcome::Picked(PickedFile::new(0x0002_0009, (1 << 63) + 5, false, b"notes.txt").unwrap())
}

fn open(h: &mut Harness, c: &mut Client, mode: PickMode) {
    h.send(c, Request::PickerOpen { mode });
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
    open(&mut h, &mut a, PickMode::Open);
    assert_eq!(h.kernel_picker.open, Some((2, PickMode::Open)));
    assert_eq!(begins(&h.drain(&p)), [PickMode::Open]);
    assert!(results(&h.drain(&a)).is_empty(), "nothing until the pick");
    assert!(h.drain(&b).events.is_empty());

    h.send(&mut p, Request::PickerDone { outcome: file() });
    h.pump();
    assert_eq!(results(&h.drain(&a)), [file()]);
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
    h.send(&mut p, Request::PickerDone { outcome: file() });
    h.pump();
    assert_eq!(h.drain(&p).errors(), [ProtocolError::NotPermitted]);

    open(&mut h, &mut a, PickMode::Open);
    h.drain(&p);
    // Another app forging an answer, and the requester answering itself.
    h.send(&mut b, Request::PickerDone { outcome: file() });
    h.send(&mut a, Request::PickerDone { outcome: file() });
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
    h.drain(&p);
    h.port.exit_holder(a.holder);
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert!(is_cancel(&h.drain(&p)));
    assert_eq!(h.kernel_picker.open, None);
    assert_eq!(h.comp.picker().session(), None);
}

#[test]
fn the_app_learns_when_the_picker_leaves() {
    let Desk {
        mut h, mut a, p, ..
    } = desk();
    open(&mut h, &mut a, PickMode::Open);
    h.port.exit_holder(p.holder);
    h.waiter.raise(WAKE_NOTICES);
    h.pump();
    assert_eq!(results(&h.drain(&a)), [PickOutcome::Failed]);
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
