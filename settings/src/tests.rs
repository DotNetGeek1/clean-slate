//! Host tests: the record's encoding and its decoding of untrusted bytes; loading and saving
//! over the runtime's fake object store, and a reboot (the window saves, the boot instance
//! reads and applies); each page's choices and what they send; refusals; the window's
//! session; the boot exchange; and the reference renders.

use std::boxed::Box;
use std::string::String;
use std::vec;
use std::vec::Vec;

use clean_slate_graphics::geometry::{Fixed24_8, Point, Size};
use clean_slate_graphics::ids::{ClientBufferId, ObjectId, OutputId, Serial, SurfaceId, WindowId};
use clean_slate_graphics::input::{KeyState, KeyUsage, Modifiers, PointerButton};
use clean_slate_graphics::keymap::LayoutId;
use clean_slate_graphics::mode::{DisplayMode, ModeEntry, ModeFlags, OutputInfo};
use clean_slate_graphics::protocol::{
    Event, ProtocolError, ProtocolVersion, Request, OP_LIST_DISPLAY_MODES, OP_SET_DISPLAY_MODE,
    OP_SET_KEYBOARD_LAYOUT,
};
use clean_slate_graphics::window::{DecorationMode, WindowStates};
use clean_slate_graphics::{BufferLayout, PixelFormat, Scale120};
use clean_slate_native_abi::desktop::CONSOLE_LINE_BYTES;
use clean_slate_native_abi::directory::app_state_directory_id;
use clean_slate_native_abi::object::{OBJECT_OP_READ, OBJECT_OP_READ_AT};
use clean_slate_raster::{pixel_at, visible_crc32, Canvas};
use clean_slate_runtime::fake::FakeKernel;
use clean_slate_runtime::storage::Directory;
use clean_slate_runtime::Error;
use clean_slate_ui::tokens::Rgba;

use crate::app::{
    App, Modes, Page, Summary, Target, Tone, CONFIRM_ARM_NS, CONFIRM_NS, REVERT_ATTEMPTS,
    REVERT_RETRY_NS,
};
use crate::apply::{nothing_line, Applied, BootApply, Sender};
use crate::record::{DisplaySize, Settings, TextSize, RECORD_MAX_BYTES, STATE_FILE};
use crate::reference::{self, State};
use crate::render::{self, choice_rect, page_rect, target_at, WINDOW_SIZE};
use crate::report::{ready_line, state_line};
use crate::session::{buffer_layout, BufferSlot, Host, HostError, Outcome, Session, FEATURES};
use crate::store::{load, save, ReadOnlyState, Source, StateDir, StateRead, StateWrite};

const STATE_HANDLE: u64 = 0x4A;
/// The Settings row's id in the manifest (`SETTINGS_SERVICE_ID`).
const SETTINGS_ROW: u32 = 0x5306;

fn size(width: u32, height: u32) -> DisplaySize {
    DisplaySize { width, height }
}

fn german_1024() -> Settings {
    Settings {
        layout: LayoutId::DE,
        display: Some(size(1024, 768)),
        text: TextSize::Large,
    }
}

// ---- the record ---------------------------------------------------------------------------

#[test]
fn the_record_is_three_short_lines_and_decodes_back() {
    let settings = german_1024();
    let encoded = settings.encode();
    assert_eq!(
        encoded.as_str(),
        "layout=de\ndisplay=1024x768\ntext=large\n"
    );
    let decoded = Settings::decode(encoded.as_str().as_bytes());
    assert_eq!(decoded.settings, settings);
    assert!(!decoded.damaged);
    // No display size: the line is left out.
    let plain = Settings::DEFAULT.encode();
    assert_eq!(plain.as_str(), "layout=us\ntext=standard\n");
    assert_eq!(
        Settings::decode(plain.as_str().as_bytes()).settings,
        Settings::DEFAULT
    );
    // The longest record still fits.
    let longest = Settings {
        layout: LayoutId::UK,
        display: Some(size(1920, 1080)),
        text: TextSize::Standard,
    };
    assert!(longest.encode().len() < RECORD_MAX_BYTES);
}

#[test]
fn a_record_line_that_is_not_understood_keeps_the_default_for_it() {
    for (bytes, expected) in [
        (
            &b"layout=xx\ndisplay=1024x768\ntext=large\n"[..],
            Settings {
                layout: LayoutId::US,
                ..german_1024()
            },
        ),
        (
            b"layout=de\ndisplay=320x200\ntext=large\n",
            Settings {
                display: None,
                ..german_1024()
            },
        ),
        (
            b"layout=de\ndisplay=1024x768\ntext=huge\n",
            Settings {
                text: TextSize::Standard,
                ..german_1024()
            },
        ),
        (
            b"layout=de\ndisplay=1024x768\ntext=large\ncolour=red\n",
            german_1024(),
        ),
        (
            b"layout=de\ndisplay=1024x768\ntext=large\nnoequals\n",
            german_1024(),
        ),
    ] {
        let decoded = Settings::decode(bytes);
        assert_eq!(
            decoded.settings,
            expected,
            "{:?}",
            std::str::from_utf8(bytes)
        );
        assert!(decoded.damaged);
    }
    // Sizes: digits only, four at most each, inside the mode bounds.
    for bad in [
        &b"display=1024x"[..],
        b"display=x768",
        b"display=10240x768",
        b"display=1024x+768",
        b"display=1920x1200",
        b"display=1024*768",
    ] {
        let decoded = Settings::decode(bad);
        assert_eq!(
            decoded.settings.display,
            None,
            "{:?}",
            std::str::from_utf8(bad)
        );
        assert!(decoded.damaged);
    }
    // A record longer than the bound is ignored whole.
    let mut long = Vec::from(&b"layout=de\n"[..]);
    long.resize(RECORD_MAX_BYTES + 1, b'\n');
    let decoded = Settings::decode(&long);
    assert_eq!(decoded.settings, Settings::DEFAULT);
    assert!(decoded.damaged);
    // Empty lines are nothing.
    assert!(!Settings::decode(b"\n\nlayout=fr\n\n").damaged);
}

// ---- the store ----------------------------------------------------------------------------

fn state_dir() -> StateDir<FakeKernel> {
    let id = app_state_directory_id(SETTINGS_ROW);
    let mut sys = FakeKernel::new();
    sys.grant_directory(STATE_HANDLE, id);
    let mut state = StateDir::new(sys, Directory::new(STATE_HANDLE, id));
    assert_eq!(state.ensure(), Ok(true));
    state
}

#[test]
fn loading_reports_where_the_settings_came_from() {
    assert_eq!(load(None), (Settings::DEFAULT, Source::Off));
    let mut state = state_dir();
    assert_eq!(load(Some(&mut state)), (Settings::DEFAULT, Source::None));
    save(&mut state, &german_1024()).unwrap();
    assert_eq!(load(Some(&mut state)), (german_1024(), Source::Restored));
    state.write(b"layout=fr\ntext=tiny\n").unwrap();
    let (settings, source) = load(Some(&mut state));
    assert_eq!(settings.layout, LayoutId::FR);
    assert_eq!(source, Source::Damaged);
    // A record grown past the bound reads as damaged defaults, not cut short.
    state.write(&[b'\n'; RECORD_MAX_BYTES + 10]).unwrap();
    assert_eq!(load(Some(&mut state)), (Settings::DEFAULT, Source::Damaged));
}

#[test]
fn the_record_is_one_file_in_the_state_directory() {
    let mut state = state_dir();
    save(&mut state, &german_1024()).unwrap();
    save(&mut state, &Settings::DEFAULT).unwrap();
    let dir = Directory::new(STATE_HANDLE, app_state_directory_id(SETTINGS_ROW));
    let mut sys = state.into_sys();
    assert_eq!(dir.table(&mut sys).unwrap().live_count(), 1);
    let entry = dir.open(&mut sys, STATE_FILE).unwrap();
    assert_eq!(entry.len as usize, Settings::DEFAULT.encode().len());
}

/// A store whose reads or writes fail.
struct Broken;

impl StateRead for Broken {
    fn read(&mut self, _out: &mut [u8]) -> Result<usize, Error> {
        Err(Error::Failed(clean_slate_native_abi::status::STATUS_EIO))
    }
}

impl StateWrite for Broken {
    fn write(&mut self, _data: &[u8]) -> Result<(), Error> {
        Err(Error::Failed(clean_slate_native_abi::status::STATUS_EIO))
    }
}

/// #665: a settings read that finds storage busy (`WouldBlock`) is made again after a wait,
/// `LOAD_BUSY_TRIES` times in all, so a busy boot does not fall back to the defaults; a real
/// read failure is not retried.
#[test]
fn a_busy_read_is_tried_again_a_bounded_number_of_times() {
    use crate::store::{load_waiting, LOAD_BUSY_TRIES};
    struct Busy {
        busy: u32,
        reads: u32,
        error: Error,
    }
    impl StateRead for Busy {
        fn read(&mut self, out: &mut [u8]) -> Result<usize, Error> {
            self.reads += 1;
            if self.reads <= self.busy {
                return Err(self.error);
            }
            let record = german_1024().encode();
            let bytes = record.as_str().as_bytes();
            out[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
    }
    let mut waits = 0;
    let mut store = Busy {
        busy: 2,
        reads: 0,
        error: Error::WouldBlock,
    };
    assert_eq!(
        load_waiting(Some(&mut store), &mut || waits += 1),
        (german_1024(), Source::Restored)
    );
    assert_eq!((store.reads, waits), (3, 2));

    let mut waits = 0;
    let mut store = Busy {
        busy: u32::MAX,
        reads: 0,
        error: Error::WouldBlock,
    };
    assert_eq!(
        load_waiting(Some(&mut store), &mut || waits += 1),
        (Settings::DEFAULT, Source::Off)
    );
    assert_eq!((store.reads, waits), (LOAD_BUSY_TRIES, LOAD_BUSY_TRIES - 1));

    let mut waits = 0;
    let mut store = Busy {
        busy: 1,
        reads: 0,
        error: Error::Failed(clean_slate_native_abi::status::STATUS_EIO),
    };
    assert_eq!(
        load_waiting(Some(&mut store), &mut || waits += 1),
        (Settings::DEFAULT, Source::Off)
    );
    assert_eq!((store.reads, waits), (1, 0));
}

#[test]
fn an_unreadable_store_is_off_and_a_failed_save_stops_saving() {
    assert_eq!(load(Some(&mut Broken)), (Settings::DEFAULT, Source::Off));
    let mut app = App::new(Settings::DEFAULT, true);
    app.show(Page::Text);
    app.choose(1);
    let settings = app.take_save().expect("a save");
    let ok = save(&mut Broken, &settings).is_ok();
    app.saved(ok);
    assert_eq!(
        lines(&mut app),
        ["[SET ] text=large\n", "[SET ] save failed\n"]
    );
    assert_eq!(app.notice().unwrap().tone, Tone::Warning);
    // The choice still applies; nothing more is saved.
    assert_eq!(app.text_size(), TextSize::Large);
    app.choose(0);
    assert_eq!(app.take_save(), None);
    // Without a state directory nothing is ever saved.
    let mut off = App::new(Settings::DEFAULT, false);
    off.show(Page::Text);
    off.choose(1);
    assert_eq!(off.take_save(), None);
}

/// #826: storage crashed at any step of a save: it failed, the old record is whole, and
/// Settings says that the choice is not saved and saves nothing more.
#[test]
fn a_save_that_a_storage_crash_cut_short_has_failed() {
    struct Crashing(FakeKernel, Option<usize>);
    impl clean_slate_runtime::Syscalls for Crashing {
        fn syscall(&mut self, nr: u64, args: [u64; 6]) -> u64 {
            use clean_slate_native_abi::object::{OBJECT_SUBOP_SUBMIT_AT, SYSCALL_NR_CAP_OBJECT};
            if nr == SYSCALL_NR_CAP_OBJECT && args[0] == OBJECT_SUBOP_SUBMIT_AT {
                if self.1 == Some(0) {
                    self.0.crash_storage();
                }
                self.1 = self.1.and_then(|left| left.checked_sub(1));
            }
            self.0.syscall(nr, args)
        }
    }
    let id = app_state_directory_id(SETTINGS_ROW);
    let dir = Directory::new(STATE_HANDLE, id);
    // The table's read and the first write; from then on something was staged.
    for at in 2..6 {
        let mut state = state_dir();
        save(&mut state, &german_1024()).unwrap();
        let mut state = StateDir::new(Crashing(state.into_sys(), Some(at)), dir);
        let mut app = App::new(german_1024(), true);
        app.show(Page::Text);
        app.choose(0);
        let settings = app.take_save().expect("a save");
        let saved = save(&mut state, &settings);
        assert_eq!(
            saved,
            Err(Error::Failed(clean_slate_native_abi::status::STATUS_EIO)),
            "{at}"
        );
        app.saved(saved.is_ok());
        assert_eq!(
            app.notice().unwrap().text.as_str(),
            "Not saved: the choice lasts until Settings closes"
        );
        app.choose(1);
        assert_eq!(app.take_save(), None, "nothing more is saved");
        let mut sys = state.into_sys().0;
        sys.restart_storage();
        let mut state = StateDir::new(sys, dir);
        assert_eq!(load(Some(&mut state)), (german_1024(), Source::Restored));
    }
}

/// The issue's acceptance: a choice survives a reboot. The window saves it through the
/// Settings row's read-write handle; at the next boot the `settings-apply` instance reads the
/// same directory through a read-only one and sends it to the compositor.
#[test]
fn a_choice_survives_a_reboot_through_the_boot_instance() {
    // First boot: the user picks German, 1024x768 and large text.
    let mut state = state_dir();
    let (settings, source) = load(Some(&mut state));
    assert_eq!(source, Source::None);
    let mut app = App::new(settings, true);
    app.set_output(1280, 800);
    app.tick(SECOND);
    app.choose(2);
    persist(&mut app, &mut state);
    app.show(Page::Text);
    app.choose(1);
    persist(&mut app, &mut state);
    offer_modes(
        &mut app,
        &[(1024, 768, true), (1280, 800, true)],
        (1280, 800),
    );
    app.show(Page::Display);
    app.choose(0);
    assert_eq!(app.take_save(), None, "not before the display changed");
    app.event(&output_changed(1024, 768));
    assert_eq!(app.take_save(), None, "not before it was kept");
    app.event(&key_at(0x28, SECOND + CONFIRM_ARM_NS)); // Enter: keep it
    persist(&mut app, &mut state);

    // Second boot: what the store committed, read through the boot instance's handle.
    let id = app_state_directory_id(SETTINGS_ROW);
    let mut sys = state.into_sys();
    sys.restart_storage();
    let before = sys.object_requests().len();
    let mut boot = ReadOnlyState::new(sys, Directory::new(STATE_HANDLE, id));
    let (settings, source) = load(Some(&mut boot));
    assert_eq!(source, Source::Restored);
    assert_eq!(settings, german_1024());
    // The boot instance only reads; its store type has no write path either.
    let ops = &boot.sys().object_requests()[before..];
    assert!(!ops.is_empty());
    assert!(ops
        .iter()
        .all(|&(op, ..)| op == OBJECT_OP_READ || op == OBJECT_OP_READ_AT));
    assert!(BootApply::needed(source));
    let mut apply = BootApply::new(settings);
    let mut host = Sent::default();
    assert_eq!(apply.start(&mut host), None);
    assert_eq!(apply.handle(&welcome(1280, 800), &mut host), None);
    assert_eq!(
        host.0[1..],
        [
            Request::SetKeyboardLayout {
                layout: LayoutId::DE
            },
            Request::SetDisplayMode {
                width: 1024,
                height: 768
            },
            Request::ListDisplayModes,
        ]
    );
}

fn persist(app: &mut App, state: &mut StateDir<FakeKernel>) {
    let settings = app.take_save().expect("a choice to save");
    let ok = save(state, &settings).is_ok();
    app.saved(ok);
    app.take_lines();
}

// ---- the app ------------------------------------------------------------------------------

fn lines(app: &mut App) -> Vec<String> {
    app.take_lines()
        .iter()
        .map(|line| String::from(line.as_str()))
        .collect()
}

fn offer_modes(app: &mut App, modes: &[(u32, u32, bool)], current: (u32, u32)) {
    app.list_modes();
    assert_eq!(app.take_requests().last(), Some(&Request::ListDisplayModes));
    for (index, &(width, height, settable)) in modes.iter().enumerate() {
        let mut flags = if settable {
            ModeFlags::SETTABLE
        } else {
            ModeFlags(0)
        };
        if (width, height) == current {
            flags = flags.union(ModeFlags::CURRENT);
        }
        app.event(&Event::DisplayModeOffered {
            index: index as u8,
            count: modes.len() as u8,
            entry: ModeEntry {
                width_px: width,
                height_px: height,
                flags,
            },
        });
    }
}

fn output_changed(width: u32, height: u32) -> Event {
    Event::OutputChanged {
        output: output(width, height),
    }
}

fn output(width: u32, height: u32) -> OutputInfo {
    OutputInfo {
        id: OutputId::decode(1 << 8).expect("output id"),
        mode: DisplayMode::packed(width, height).expect("mode"),
        logical_size: Size { width, height },
    }
}

fn refused(opcode: u16) -> Event {
    Event::Error {
        object: 0,
        request_opcode: opcode,
        code: ProtocolError::NotPermitted,
    }
}

#[test]
fn a_layout_is_sent_and_saved_at_once_and_a_refusal_puts_the_old_one_back() {
    let mut app = App::new(Settings::DEFAULT, true);
    assert_eq!(app.page(), Page::Keyboard);
    assert_eq!(app.choice_count(Page::Keyboard), 4);
    let first = app.choice(Page::Keyboard, 0).unwrap();
    assert_eq!(
        (first.label.as_str(), first.detail.as_str(), first.selected),
        ("English (US)", "us", true)
    );
    app.choose(3);
    assert_eq!(
        app.take_requests(),
        [Request::SetKeyboardLayout {
            layout: LayoutId::FR
        }]
    );
    assert_eq!(app.take_save().map(|s| s.layout), Some(LayoutId::FR));
    app.saved(true);
    assert_eq!(
        lines(&mut app),
        [
            "[SET ] kb=fr\n",
            "[SET ] saved kb=fr mode=- text=standard\n"
        ]
    );
    // The same layout again sends nothing.
    app.choose(3);
    assert!(app.take_requests().is_empty());
    assert_eq!(app.take_save(), None);

    app.choose(2);
    app.take_requests();
    app.take_save();
    app.event(&refused(OP_SET_KEYBOARD_LAYOUT));
    assert_eq!(app.settings().layout, LayoutId::FR);
    assert_eq!(app.take_save().map(|s| s.layout), Some(LayoutId::FR));
    assert_eq!(app.notice().unwrap().tone, Tone::Warning);
}

#[test]
fn a_display_size_is_saved_only_once_it_took_effect() {
    let mut app = App::new(Settings::DEFAULT, true);
    app.set_output(1280, 800);
    app.tick(SECOND);
    app.show(Page::Display);
    assert_eq!(app.modes_state(), Modes::Waiting);
    offer_modes(
        &mut app,
        &[(800, 600, true), (1280, 800, true), (1440, 900, false)],
        (1280, 800),
    );
    assert_eq!(app.modes_state(), Modes::Listed);
    assert_eq!(app.focus(), 1, "the keyboard starts on the current size");
    let current = app.choice(Page::Display, 1).unwrap();
    assert_eq!(current.label.as_str(), "1280 x 800");
    assert_eq!(current.detail.as_str(), "current");
    assert!(current.selected);
    let unsettable = app.choice(Page::Display, 2).unwrap();
    assert!(!unsettable.enabled);
    assert_eq!(unsettable.detail.as_str(), "not settable");

    // A size the display cannot set sends nothing.
    app.choose(2);
    assert!(app.take_requests().is_empty());
    assert_eq!(app.notice().unwrap().tone, Tone::Warning);

    app.choose(0);
    assert_eq!(
        app.take_requests(),
        [Request::SetDisplayMode {
            width: 800,
            height: 600
        }]
    );
    assert_eq!(app.take_save(), None);
    assert_eq!(
        app.choice(Page::Display, 0).unwrap().detail.as_str(),
        "changing"
    );
    // Another choice waits for the first.
    app.choose(1);
    assert!(app.take_requests().is_empty());
    app.event(&output_changed(800, 600));
    assert_eq!(app.current(), Some(size(800, 600)));
    assert_eq!(app.take_save(), None, "saved only once kept");
    assert!(app.confirm().is_some());
    app.event(&key_at(0x28, SECOND + CONFIRM_ARM_NS)); // Enter keeps it.
    assert_eq!(app.take_save().unwrap().display, Some(size(800, 600)));
    assert!(app.choice(Page::Display, 0).unwrap().selected);
    assert_eq!(
        lines(&mut app),
        [
            "[SET ] mode=800x600 asked\n",
            "[SET ] mode=800x600 applied\n",
            "[SET ] mode=800x600 kept\n"
        ]
    );

    // A refused change keeps the size in force and the saved choice.
    app.choose(1);
    app.take_requests();
    app.event(&refused(OP_SET_DISPLAY_MODE));
    assert_eq!(app.pending_mode(), None);
    assert_eq!(app.take_save(), None);
    assert_eq!(app.settings().display, Some(size(800, 600)));
    assert_eq!(
        app.notice().unwrap().text.as_str(),
        "The display refused 1280 x 800"
    );

    // Choosing the size already in force keeps it as the choice without a request.
    let mut fresh = App::new(Settings::DEFAULT, true);
    fresh.set_output(1280, 800);
    offer_modes(&mut fresh, &[(1280, 800, true)], (1280, 800));
    fresh.show(Page::Display);
    fresh.choose(0);
    assert!(fresh.take_requests().is_empty());
    assert_eq!(fresh.take_save().unwrap().display, Some(size(1280, 800)));
}

/// The app on the display page at 1280x800 at t=10 s, having asked for 800x600 and seen it.
fn confirming() -> App {
    let mut app = App::new(Settings::DEFAULT, true);
    app.set_output(1280, 800);
    app.tick(SECOND * 10);
    offer_modes(
        &mut app,
        &[(800, 600, true), (1280, 800, true)],
        (1280, 800),
    );
    app.show(Page::Display);
    app.choose(0);
    app.take_requests();
    app.event(&output_changed(800, 600));
    app.take_lines();
    app
}

const SECOND: u64 = 1_000_000_000;

#[test]
fn a_new_mode_counts_down_and_is_reverted_unless_kept() {
    let mut app = confirming();
    let confirm = app.confirm().expect("asks to keep it");
    assert_eq!(confirm.previous, size(1280, 800));
    assert_eq!(confirm.shown, size(800, 600));
    assert_eq!(confirm.deadline_ns, SECOND * 10 + CONFIRM_NS);
    assert_eq!(app.seconds_left(), CONFIRM_NS / SECOND);
    // The countdown wakes the app each second.
    assert_eq!(app.next_tick(), Some(SECOND * 11));
    app.tick(SECOND * 11 + SECOND / 2);
    assert_eq!(app.seconds_left(), CONFIRM_NS / SECOND - 1);
    assert_eq!(app.next_tick(), Some(SECOND * 12));
    assert!(app.take_requests().is_empty());
    // The deadline passes: the previous size goes back, and nothing is saved.
    app.tick(SECOND * 10 + CONFIRM_NS);
    assert_eq!(app.confirm(), None);
    assert_eq!(app.next_tick(), None);
    assert_eq!(
        app.take_requests(),
        [Request::SetDisplayMode {
            width: 1280,
            height: 800
        }]
    );
    assert_eq!(app.take_save(), None);
    app.event(&output_changed(1280, 800));
    assert_eq!(app.confirm(), None, "going back asks nothing");
    assert_eq!(app.take_save(), None);
    assert_eq!(app.settings().display, None);
    assert_eq!(
        lines(&mut app),
        [
            "[SET ] mode=1280x800 reverting reason=timeout\n",
            "[SET ] mode=1280x800 reverted\n"
        ]
    );
}

#[test]
fn escape_and_the_revert_button_revert_and_keep_saves() {
    // Escape.
    let mut app = confirming();
    app.event(&key(0x29, 0));
    assert_eq!(app.confirm(), None);
    assert_eq!(app.take_requests().len(), 1);
    assert_eq!(app.take_save(), None);
    assert!(lines(&mut app)[0].ends_with("reason=escape\n"));
    // The Revert button: while asking, only the two buttons are targets.
    let mut app = confirming();
    let page = render::page_rect(TextSize::Standard, Page::Keyboard);
    assert_eq!(target_at(&app, centre(page)), None);
    let revert = render::confirm_button_rect(Target::Revert).unwrap();
    assert_eq!(target_at(&app, centre(revert)), Some(Target::Revert));
    click_at(&mut app, centre(revert));
    assert_eq!(app.confirm(), None);
    assert!(lines(&mut app)[0].ends_with("reason=button\n"));
    // Keep.
    let mut app = confirming();
    let keep = render::confirm_button_rect(Target::Keep).unwrap();
    press_at(&mut app, centre(keep), SECOND * 10 + CONFIRM_ARM_NS);
    assert_eq!(app.take_save().unwrap().display, Some(size(800, 600)));
    assert!(app.take_requests().is_empty());
    // Other keys do nothing while asking.
    let mut app = confirming();
    app.event(&key(0x2B, 0));
    app.event(&key(0x51, 0));
    assert_eq!(app.page(), Page::Display);
    assert!(app.confirm().is_some());
}

#[test]
fn a_second_change_waits_for_the_first_to_be_kept_or_reverted() {
    let mut app = confirming();
    app.choose(1);
    assert!(app.take_requests().is_empty());
    assert_eq!(app.notice().unwrap().tone, Tone::Warning);
    assert!(app.confirm().is_some());
    // While going back, another choice also waits.
    app.event(&key(0x29, 0));
    app.take_requests();
    app.choose(0);
    assert!(app.take_requests().is_empty());
    // A display that keeps refusing to go back is asked again, a bounded number of times,
    // then the app says so and lets the next choice through.
    let back = Request::SetDisplayMode {
        width: 1280,
        height: 800,
    };
    let mut now = SECOND * 10;
    for _ in 1..REVERT_ATTEMPTS {
        app.event(&refused(OP_SET_DISPLAY_MODE));
        assert_eq!(app.next_tick(), Some(now + REVERT_RETRY_NS));
        app.choose(0);
        assert!(app.take_requests().is_empty(), "still going back");
        app.tick(now + REVERT_RETRY_NS - 1);
        assert!(app.take_requests().is_empty(), "not before its time");
        now += REVERT_RETRY_NS;
        app.tick(now);
        assert_eq!(app.take_requests(), [back]);
    }
    app.event(&refused(OP_SET_DISPLAY_MODE));
    assert_eq!(app.next_tick(), None);
    assert_eq!(
        app.notice().unwrap().text.as_str(),
        "Could not go back to 1280 x 800; choose it again"
    );
    let lines = lines(&mut app);
    assert_eq!(
        lines.last().map(String::as_str),
        Some("[SET ] mode=1280x800 revert refused code=51 gave-up\n")
    );
    assert_eq!(
        lines.iter().filter(|l| l.ends_with("retrying\n")).count(),
        REVERT_ATTEMPTS as usize - 1
    );
    app.choose(1);
    assert_eq!(app.take_requests(), [back]);
}

#[test]
fn a_refused_revert_that_then_takes_effect_is_reverted() {
    let mut app = confirming();
    app.event(&key(0x29, 0));
    app.take_requests();
    app.event(&refused(OP_SET_DISPLAY_MODE));
    app.tick(SECOND * 10 + REVERT_RETRY_NS);
    assert_eq!(app.take_requests().len(), 1);
    app.event(&output_changed(1280, 800));
    assert_eq!(app.next_tick(), None);
    assert!(lines(&mut app)
        .last()
        .is_some_and(|l| l.ends_with("reverted\n")));
    assert_eq!(app.settings().display, None);
}

fn click_at(app: &mut App, at: Point) {
    press_at(app, at, 0);
}

/// Moves the pointer to `at` and presses there at `time_ns`.
fn press_at(app: &mut App, at: Point, time_ns: u64) {
    app.event(&Event::PointerMotion {
        time_ns,
        x: fixed(at.x),
        y: fixed(at.y),
    });
    app.event(&Event::PointerButton {
        serial: Serial(3),
        time_ns,
        button: PointerButton::Left,
        state: KeyState::Pressed,
    });
}

#[test]
fn keep_is_armed_only_a_while_after_the_confirmation_appears() {
    let opened = SECOND * 10;
    let armed = opened + CONFIRM_ARM_NS;
    let keep = centre(render::confirm_button_rect(Target::Keep).unwrap());
    let mut app = confirming();
    assert_eq!(app.confirm().unwrap().opened_ns, opened);
    // Enter at once, just before the arming delay, or as a repeat after it: nothing.
    app.event(&key_at(0x28, opened));
    app.event(&key_at(0x28, armed - 1));
    app.event(&Event::KeyRepeat {
        serial: Serial(9),
        time_ns: armed + SECOND,
        usage: KeyUsage(0x28),
        modifiers: Modifiers::from_bits(0).unwrap(),
    });
    // Keep clicked at once or just before the delay: nothing either.
    press_at(&mut app, keep, opened);
    press_at(&mut app, keep, armed - 1);
    assert!(app.confirm().is_some());
    assert_eq!(app.take_save(), None);
    assert!(app.take_requests().is_empty());
    // Escape is never held back.
    let mut early = confirming();
    early.event(&key_at(0x29, opened));
    assert_eq!(early.confirm(), None);
    assert_eq!(early.take_requests().len(), 1);
    // Revert neither.
    let mut early = confirming();
    let revert = centre(render::confirm_button_rect(Target::Revert).unwrap());
    press_at(&mut early, revert, opened);
    assert_eq!(early.confirm(), None);
    // Once armed, Enter keeps.
    app.event(&key_at(0x28, armed));
    assert_eq!(app.confirm(), None);
    assert_eq!(app.take_save().unwrap().display, Some(size(800, 600)));
}

#[test]
fn the_confirmation_takes_over_what_the_pointer_is_over() {
    let mut app = App::new(Settings::DEFAULT, true);
    app.set_output(1280, 800);
    app.tick(SECOND * 10);
    offer_modes(
        &mut app,
        &[(800, 600, true), (1280, 800, true)],
        (1280, 800),
    );
    app.show(Page::Display);
    // The pointer rests on the page underneath, then the new mode takes effect.
    let at = centre(choice_rect(TextSize::Standard, Page::Display, 1));
    app.event(&Event::PointerMotion {
        time_ns: 0,
        x: fixed(at.x),
        y: fixed(at.y),
    });
    assert_eq!(app.hover(), Some(Target::Choice(1)));
    app.choose(0);
    app.take_requests();
    app.event(&output_changed(800, 600));
    assert!(app.confirm().is_some());
    assert_eq!(app.hover(), target_at(&app, at));
    assert_ne!(app.hover(), Some(Target::Choice(1)));
    // Kept, the page is back under the pointer.
    app.event(&key_at(0x28, SECOND * 10 + CONFIRM_ARM_NS));
    assert_eq!(app.hover(), Some(Target::Choice(1)));
}

#[test]
fn without_a_clock_a_new_mode_is_reverted_at_once() {
    // The clock fails while asking.
    let mut app = confirming();
    app.clock_lost();
    assert_eq!(app.confirm(), None);
    assert_eq!(app.next_tick(), None, "nothing left to wake for");
    assert_eq!(app.take_requests().len(), 1);
    assert!(lines(&mut app)[0].ends_with("reason=clock\n"));
    // A refused revert is sent again at once rather than on a clock that does not move.
    app.event(&refused(OP_SET_DISPLAY_MODE));
    assert!(app.next_tick().is_some());
    app.clock_lost();
    assert_eq!(app.take_requests().len(), 1);
    assert_eq!(app.next_tick(), None);

    // The clock was never read (now 0): no countdown starts.
    let mut app = App::new(Settings::DEFAULT, true);
    app.set_output(1280, 800);
    offer_modes(&mut app, &[(800, 600, true)], (1280, 800));
    app.show(Page::Display);
    app.choose(0);
    app.take_requests();
    app.event(&output_changed(800, 600));
    assert_eq!(app.confirm(), None);
    assert_eq!(app.next_tick(), None);
    assert_eq!(
        app.take_requests(),
        [Request::SetDisplayMode {
            width: 1280,
            height: 800
        }]
    );
    // Whatever is pending, the next wake is never at or before the clock as last told.
    let mut app = confirming();
    app.tick(SECOND * 10 + CONFIRM_NS - 1);
    assert!(app.next_tick().unwrap() > SECOND * 10 + CONFIRM_NS - 1);
}

#[test]
fn closing_or_stopping_sends_an_unkept_mode_back() {
    // Closing while asking.
    let mut app = confirming();
    assert!(app.close_requested());
    assert_eq!(
        app.take_requests(),
        [Request::SetDisplayMode {
            width: 1280,
            height: 800
        }]
    );
    assert!(lines(&mut app)[0].ends_with("reason=close\n"));
    assert_eq!(app.take_save(), None);
    // Closing while the new mode is still on its way.
    let mut app = App::new(Settings::DEFAULT, true);
    app.set_output(1280, 800);
    app.tick(SECOND);
    offer_modes(&mut app, &[(800, 600, true)], (1280, 800));
    app.show(Page::Display);
    app.choose(0);
    app.take_requests();
    app.leave(crate::app::RevertReason::Stop);
    assert_eq!(app.pending_mode(), None);
    assert_eq!(
        app.take_requests(),
        [Request::SetDisplayMode {
            width: 1280,
            height: 800
        }]
    );
    // Nothing waiting: closing sends nothing.
    let mut app = App::new(Settings::DEFAULT, true);
    assert!(app.close_requested());
    assert!(app.take_requests().is_empty());
}

/// [`running`], at t=10 s, with 800x600 asked for and shown and the confirmation up.
fn session_confirming() -> (Box<Session>, FakeHost) {
    let (mut session, mut host) = running();
    session.tick(SECOND * 10, &mut host);
    for (index, (width, flags)) in [(800, ModeFlags::SETTABLE), (1280, ModeFlags::CURRENT)]
        .into_iter()
        .enumerate()
    {
        let entry = ModeEntry {
            width_px: width,
            height_px: if width == 800 { 600 } else { 800 },
            flags: flags.union(ModeFlags::SETTABLE),
        };
        let event = Event::DisplayModeOffered {
            index: index as u8,
            count: 2,
            entry,
        };
        session.handle(&event, &mut host);
    }
    session.app_mut().show(Page::Display);
    session.app_mut().choose(0);
    session.handle(&output_changed(800, 600), &mut host);
    assert!(session.app().confirm().is_some());
    host.take();
    (session, host)
}

#[test]
fn a_session_closed_or_stopped_while_asking_sends_the_old_mode_first() {
    let back = Request::SetDisplayMode {
        width: 1280,
        height: 800,
    };
    let (mut session, mut host) = session_confirming();
    let out = session.handle(&Event::CloseRequested { window: window() }, &mut host);
    assert!(matches!(out, Outcome::Exit(crate::ExitReason::Closed)));
    let sent = host.take();
    let at = sent.iter().position(|r| *r == back).expect("sent back");
    assert!(
        at < sent
            .iter()
            .position(|r| matches!(r, Request::DestroyWindow { .. }))
            .unwrap()
    );

    let (mut session, mut host) = session_confirming();
    assert_eq!(session.stop(&mut host), Outcome::Continue);
    assert_eq!(host.take(), [back]);
    assert!(session
        .app_mut()
        .take_lines()
        .iter()
        .any(|l| l.as_str().ends_with("reason=stop\n")));

    // The clock lost in the session reverts too.
    let (mut session, mut host) = session_confirming();
    session.clock_lost(&mut host);
    assert!(host.take().contains(&back));
}

#[test]
fn a_refused_list_says_so_and_a_new_list_replaces_the_old() {
    let mut app = App::new(Settings::DEFAULT, true);
    app.list_modes();
    app.event(&refused(OP_LIST_DISPLAY_MODES));
    assert_eq!(app.modes_state(), Modes::Unavailable);
    offer_modes(&mut app, &[(640, 480, true), (800, 600, true)], (800, 600));
    assert_eq!(app.modes().count(), 2);
    offer_modes(&mut app, &[(1024, 768, true)], (1024, 768));
    assert_eq!(app.modes().count(), 1);
    assert_eq!(app.choice_count(Page::Display), 1);
    // An entry of another length mid-list is dropped.
    app.event(&Event::DisplayModeOffered {
        index: 1,
        count: 3,
        entry: ModeEntry {
            width_px: 640,
            height_px: 480,
            flags: ModeFlags::SETTABLE,
        },
    });
    assert_eq!(app.modes().count(), 1);
}

#[test]
fn text_size_changes_the_window_and_is_saved() {
    let mut app = App::new(Settings::DEFAULT, true);
    app.show(Page::Text);
    assert_eq!(app.choice(Page::Text, 0).unwrap().detail.as_str(), "13 px");
    app.choose(1);
    assert!(app.take_requests().is_empty(), "nothing to send");
    assert_eq!(app.text_size(), TextSize::Large);
    assert_eq!(app.take_save().unwrap().text, TextSize::Large);
    assert!(render::row_height(TextSize::Large) > render::row_height(TextSize::Standard));
}

fn key(usage: u16, modifiers: u16) -> Event {
    Event::Key {
        serial: Serial(9),
        time_ns: 0,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: Modifiers::from_bits(modifiers).unwrap(),
    }
}

/// A key pressed at `time_ns`, no modifiers.
fn key_at(usage: u16, time_ns: u64) -> Event {
    Event::Key {
        serial: Serial(9),
        time_ns,
        usage: KeyUsage(usage),
        state: KeyState::Pressed,
        modifiers: Modifiers::from_bits(0).unwrap(),
    }
}

#[test]
fn the_keyboard_moves_between_pages_and_options() {
    let mut app = App::new(Settings::DEFAULT, true);
    app.event(&key(0x51, 0)); // Down
    app.event(&key(0x51, 0));
    assert_eq!(app.focus(), 2);
    app.event(&key(0x28, 0)); // Enter
    assert_eq!(app.settings().layout, LayoutId::DE);
    app.event(&key(0x52, 0)); // Up
    app.event(&key(0x2C, 0)); // Space
    assert_eq!(app.settings().layout, LayoutId::UK);
    app.event(&key(0x2B, 0)); // Tab
    assert_eq!(app.page(), Page::Display);
    app.event(&key(0x2B, 0));
    assert_eq!(app.page(), Page::Text);
    app.event(&key(0x2B, Modifiers::SHIFT));
    assert_eq!(app.page(), Page::Display);
    // The display page is a grid: Left and Right step one, Up and Down a row.
    app.set_output(640, 480);
    offer_modes(
        &mut app,
        &[
            (640, 480, true),
            (800, 600, true),
            (1024, 768, true),
            (1280, 800, true),
        ],
        (640, 480),
    );
    assert_eq!(app.focus(), 0);
    app.event(&key(0x51, 0));
    assert_eq!(app.focus(), 2);
    app.event(&key(0x4F, 0));
    assert_eq!(app.focus(), 3);
    app.event(&key(0x51, 0));
    assert_eq!(app.focus(), 3, "no row below");
}

fn fixed(v: i32) -> Fixed24_8 {
    Fixed24_8(v << 8)
}

fn centre(r: clean_slate_graphics::Rect) -> Point {
    Point {
        x: r.x + r.width as i32 / 2,
        y: r.y + r.height as i32 / 2,
    }
}

#[test]
fn the_pointer_finds_pages_and_options_at_both_text_sizes() {
    for text in TextSize::ALL {
        let mut app = App::new(
            Settings {
                text,
                ..Settings::DEFAULT
            },
            true,
        );
        for page in Page::ALL {
            assert_eq!(
                target_at(&app, centre(page_rect(text, page))),
                Some(Target::Page(page))
            );
        }
        for index in 0..4 {
            assert_eq!(
                target_at(&app, centre(choice_rect(text, Page::Keyboard, index))),
                Some(Target::Choice(index))
            );
        }
        // The display page's sixteen entries all sit above the status line.
        let modes: Vec<(u32, u32, bool)> = (0..16).map(|i| (640 + i * 8, 480, true)).collect();
        offer_modes(&mut app, &modes, (640, 480));
        let last = choice_rect(text, Page::Display, 15);
        assert!(
            last.y + last.height as i32 <= render::status_rect().y,
            "{text:?}"
        );
    }
}

// ---- the session --------------------------------------------------------------------------

struct FakeHost {
    sent: Vec<Request>,
    buffers: [Vec<u8>; 2],
}

impl FakeHost {
    fn new() -> Self {
        let pixels = || vec![0; buffer_layout().expect("layout").byte_len()];
        Self {
            sent: Vec::new(),
            buffers: [pixels(), pixels()],
        }
    }

    fn take(&mut self) -> Vec<Request> {
        core::mem::take(&mut self.sent)
    }
}

impl Host for FakeHost {
    fn send(&mut self, request: &Request, _transfer: Option<BufferSlot>) -> Result<(), HostError> {
        self.sent.push(*request);
        Ok(())
    }

    fn pixels(&mut self, slot: BufferSlot) -> Option<&mut [u8]> {
        self.buffers
            .get_mut(usize::from(slot.0))
            .map(Vec::as_mut_slice)
    }
}

fn object(slot: u32) -> ObjectId {
    ObjectId::decode((1 << 8) | slot).expect("object id")
}

fn surface() -> SurfaceId {
    SurfaceId(object(5))
}

fn window() -> WindowId {
    WindowId(object(6))
}

fn welcome(width: u32, height: u32) -> Event {
    Event::Welcome {
        version: ProtocolVersion { major: 1, minor: 0 },
        features: FEATURES,
        output: output(width, height),
    }
}

fn running() -> (Box<Session>, FakeHost) {
    let mut session = Box::new(Session::new(App::new(Settings::DEFAULT, true)));
    let mut host = FakeHost::new();
    assert_eq!(session.start(&mut host), Outcome::Continue);
    for event in [
        welcome(1280, 800),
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
            states: WindowStates::from_bits(WindowStates::ACTIVATED).expect("states"),
            bounds: WINDOW_SIZE,
        },
    ] {
        assert_eq!(session.handle(&event, &mut host), Outcome::Continue);
    }
    assert!(session.is_running());
    (session, host)
}

#[test]
fn the_session_maps_its_window_then_asks_for_the_modes() {
    let (session, mut host) = running();
    let sent = host.take();
    assert!(matches!(
        sent[0],
        Request::Hello { features, .. } if features == FEATURES
    ));
    assert!(sent.contains(&Request::SetSizeLimits {
        window: window(),
        min: WINDOW_SIZE,
        max: WINDOW_SIZE,
    }));
    assert_eq!(sent.last(), Some(&Request::ListDisplayModes));
    assert_eq!(session.app().current(), Some(size(1280, 800)));
}

#[test]
fn a_click_on_an_option_sends_its_request_and_repaints() {
    let (mut session, mut host) = running();
    host.take();
    // Release both buffers so a repaint can go out.
    for slot in [1, 2] {
        session.handle(
            &Event::BufferReleased {
                buffer: ClientBufferId(object(slot)),
            },
            &mut host,
        );
    }
    let at = centre(choice_rect(TextSize::Standard, Page::Keyboard, 1));
    for event in [
        Event::PointerEnter {
            serial: Serial(2),
            surface: surface(),
            x: fixed(at.x),
            y: fixed(at.y),
        },
        Event::PointerButton {
            serial: Serial(3),
            time_ns: 0,
            button: PointerButton::Left,
            state: KeyState::Pressed,
        },
    ] {
        assert_eq!(session.handle(&event, &mut host), Outcome::Continue);
    }
    let sent = host.take();
    assert!(sent.contains(&Request::SetKeyboardLayout {
        layout: LayoutId::UK
    }));
    assert!(sent.iter().any(|r| matches!(r, Request::Commit { .. })));
    assert_eq!(session.app_mut().take_save().unwrap().layout, LayoutId::UK);
}

#[test]
fn closing_destroys_the_window() {
    let (mut session, mut host) = running();
    host.take();
    let out = session.handle(&Event::CloseRequested { window: window() }, &mut host);
    assert!(matches!(out, Outcome::Exit(crate::ExitReason::Closed)));
    assert_eq!(host.take()[0], Request::DestroyWindow { window: window() });
}

// ---- the boot exchange --------------------------------------------------------------------

#[derive(Default)]
struct Sent(Vec<Request>);

impl Sender for Sent {
    fn send(&mut self, request: &Request) -> Result<(), HostError> {
        self.0.push(*request);
        Ok(())
    }
}

fn offered(index: u8, count: u8) -> Event {
    Event::DisplayModeOffered {
        index,
        count,
        entry: ModeEntry {
            width_px: 1280,
            height_px: 800,
            flags: ModeFlags::SETTABLE,
        },
    }
}

#[test]
fn the_boot_exchange_ends_at_the_lists_last_entry() {
    let mut apply = BootApply::new(german_1024());
    let mut host = Sent::default();
    apply.start(&mut host);
    assert!(matches!(host.0[0], Request::Hello { features, .. } if features == FEATURES));
    // The output already runs the saved size: no SetDisplayMode.
    assert_eq!(apply.handle(&welcome(1024, 768), &mut host), None);
    assert_eq!(
        host.0[1..],
        [
            Request::SetKeyboardLayout {
                layout: LayoutId::DE
            },
            Request::ListDisplayModes
        ]
    );
    assert_eq!(apply.handle(&offered(0, 2), &mut host), None);
    assert_eq!(
        apply.handle(&offered(1, 2), &mut host),
        Some(Applied::Applied)
    );
    assert_eq!(
        apply.line(Applied::Applied).as_str(),
        "[SET ] boot kb=de mode=1024x768 text=large applied\n"
    );
    // Nothing after the end.
    assert_eq!(apply.handle(&offered(1, 2), &mut host), None);
}

#[test]
fn the_boot_exchange_names_what_was_refused() {
    let mut apply = BootApply::new(german_1024());
    let mut host = Sent::default();
    apply.start(&mut host);
    apply.handle(&welcome(1280, 800), &mut host);
    assert_eq!(
        apply.handle(&refused(OP_SET_KEYBOARD_LAYOUT), &mut host),
        None
    );
    assert_eq!(apply.handle(&refused(OP_SET_DISPLAY_MODE), &mut host), None);
    assert_eq!(
        apply.handle(&refused(OP_LIST_DISPLAY_MODES), &mut host),
        Some(Applied::Refused)
    );
    assert_eq!(
        apply.line(Applied::Refused).as_str(),
        "[SET ] boot kb=de mode=1024x768 text=large refused kb mode\n"
    );
    // A refused Hello ends it at once.
    let mut early = BootApply::new(german_1024());
    early.start(&mut host);
    assert_eq!(
        early.handle(&refused(0x0001), &mut host),
        Some(Applied::Failed)
    );
    assert!(!BootApply::needed(Source::None));
    assert!(!BootApply::needed(Source::Off));
    assert_eq!(
        nothing_line(Source::None).as_str(),
        "[SET ] boot src=none\n"
    );
}

#[test]
fn a_boot_exchange_with_no_answer_times_out_and_ends() {
    let mut apply = BootApply::new(german_1024());
    let mut host = Sent::default();
    apply.start(&mut host);
    apply.handle(&welcome(1280, 800), &mut host);
    // The compositor never answers the list: the binary's bounded wait ends it.
    assert_eq!(apply.expire(), Some(Applied::TimedOut));
    assert_eq!(
        apply.line(Applied::TimedOut).as_str(),
        "[SET ] boot kb=de mode=1024x768 text=large timed-out\n"
    );
    // Once ended, nothing more ends it again.
    assert_eq!(apply.expire(), None);
    assert_eq!(apply.handle(&offered(0, 1), &mut host), None);
}

// ---- console lines ------------------------------------------------------------------------

#[test]
fn every_console_line_fits_one_message() {
    let longest = Settings {
        layout: LayoutId::UK,
        display: Some(size(1920, 1080)),
        text: TextSize::Standard,
    };
    let mut apply = BootApply::new(longest);
    let mut host = Sent::default();
    apply.start(&mut host);
    apply.handle(&welcome(1280, 800), &mut host);
    apply.handle(&refused(OP_SET_KEYBOARD_LAYOUT), &mut host);
    apply.handle(&refused(OP_SET_DISPLAY_MODE), &mut host);
    let lines = [
        state_line(&longest, Source::Restored),
        state_line(&longest, Source::Damaged),
        ready_line("keyboard"),
        apply.line(Applied::Refused),
    ];
    for line in lines {
        assert!(line.as_str().ends_with('\n'), "{line:?} was cut");
        assert!(line.len() <= CONSOLE_LINE_BYTES, "{line:?}");
    }
    let mut summary = String::new();
    use core::fmt::Write;
    write!(summary, "{}", Summary(&longest)).unwrap();
    assert_eq!(summary, "kb=uk mode=1920x1080 text=standard");
}

// ---- reference renders --------------------------------------------------------------------

struct Frame {
    bytes: Vec<u8>,
    layout: BufferLayout,
}

impl Frame {
    fn new() -> Self {
        let layout =
            BufferLayout::packed(WINDOW_SIZE.width, WINDOW_SIZE.height, PixelFormat::Xrgb8888)
                .unwrap();
        Self {
            bytes: vec![0; layout.byte_len()],
            layout,
        }
    }

    fn rgb(&self, p: Point) -> Rgba {
        let [b, g, r, _] = pixel_at(&self.bytes, self.layout, p.x as u32, p.y as u32).unwrap();
        Rgba::rgb(r, g, b)
    }
}

fn render_state(state: State) -> Frame {
    let mut frame = Frame::new();
    let layout = frame.layout;
    let mut canvas = Canvas::new(&mut frame.bytes, layout).unwrap();
    reference::render(&mut canvas, state);
    frame
}

#[test]
fn each_page_renders_as_its_probes_say() {
    let mut crcs = Vec::new();
    for state in State::ALL {
        let frame = render_state(state);
        for probe in reference::probes(state) {
            assert_eq!(
                frame.rgb(probe.at),
                probe.expected,
                "{}: {} at {:?}",
                state.name(),
                probe.name,
                probe.at
            );
        }
        crcs.push(visible_crc32(&frame.bytes, frame.layout).unwrap());
    }
    crcs.sort_unstable();
    crcs.dedup();
    assert_eq!(
        crcs.len(),
        State::ALL.len(),
        "every page renders differently"
    );
}

#[test]
fn the_reference_render_is_the_session_render() {
    let frame = render_state(State::Keyboard);
    let mut other = Frame::new();
    let layout = other.layout;
    let mut canvas = Canvas::new(&mut other.bytes, layout).unwrap();
    render::paint(&mut canvas, &reference::app_for(State::Keyboard));
    assert_eq!(frame.bytes, other.bytes);
}
