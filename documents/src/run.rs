//! The app's life once it is connected to the compositor: its window, then its events and the
//! stop notice (#374) through one work set, until something ends it. Over any [`Syscalls`], so
//! that host tests run it whole.
//!
//! Text not saved yet is saved aside before the app ends, unless the person discarded it: at a
//! stop, and when the window is lost (#823), because the compositor ended or closed the
//! connection, or the app could not draw or wait any more.

use clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS;
use clean_slate_runtime::port::{Deadline, Wait, WorkSet};
use clean_slate_runtime::process::{self, StopNotice};
use clean_slate_runtime::{clock, Error, Syscalls};

use crate::app::{App, STOP_BUSY_TRIES};
use crate::host::{allocate_buffers, Client};
use crate::report::ready_line;
use crate::state::LastOpen;
use crate::store::{SAVE_KEPT, SAVE_UNCONFIRMED};
use crate::{DocStore, ExitReason, Outcome, Session, Store};

/// Work-set bits: the compositor connection, and the stop notice (#374).
pub const COMPOSITOR_BIT: u32 = 0;
pub const STOP_BIT: u32 = 1;
/// A bit nothing is bound to: a rescue's wait for a busy storage queue sleeps on it.
pub const IDLE_BIT: u32 = 2;
/// #665: how long a rescue waits between tries of a save the busy storage queue refused, when its
/// deadline is not known or too near for `DocStore::stop_by`.
const STOP_BUSY_WAIT_NS: u64 = 50_000_000;
// The waits take at most a tenth of the stop grace period init gives the app.
const _: () =
    assert!((STOP_BUSY_TRIES as u64 - 1) * STOP_BUSY_WAIT_NS <= SERVICE_STOP_GRACE_NS / 10);

/// How long the rescue at the loss of the window may take (#823). Only a stop sets the app a time
/// to end by, and a stop's 2 s are too short here. Of rescues of nearly 1 MiB beside a desktop
/// starting again, 1 of 5 was given up with 2 s; with 10 s, 5 of 5 were saved, the slowest in
/// 2.5 s. But the rail starts no new Documents while the old one runs, so it does not try for ever.
pub const LOST_GRACE_NS: u64 = 10_000_000_000;

/// Why the app ended, beyond the session's own outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Session(Outcome),
    NoFolder,
    WaitFailed,
    /// Init asked the app to stop (#374); a dirty buffer was saved aside.
    Stopped,
}

/// Gives `log` the lines the app logged since the last call.
pub fn drain(log: &mut dyn FnMut(&str), session: &mut Session) {
    for line in session.app_mut().take_lines() {
        log(&line);
    }
}

/// Maps the window over `client`, which is connected, and runs the app until it ends. `log`
/// takes each console line. When the window is lost, `client` is closed before text is saved.
pub fn attached<S: Syscalls, L: Store>(
    log: &mut dyn FnMut(&str),
    client: &mut Client<S>,
    store: &mut DocStore<S>,
    last: &mut LastOpen<L>,
    session: &mut Session,
) -> End {
    if allocate_buffers(client).is_err() {
        return End::Session(Outcome::Exit(ExitReason::NoPixels));
    }
    // #823: after the window's own buffers, which the app cannot do without.
    store.use_large_writes();
    let Ok(work) = WorkSet::create(client.sys()) else {
        return End::WaitFailed;
    };
    if client
        .connection()
        .bind_events(client.sys(), work, COMPOSITOR_BIT)
        .is_err()
    {
        return End::WaitFailed;
    }
    let stop = StopNotice::bind(client.sys(), work, STOP_BIT);
    let end = events(log, client, store, last, session, work, stop);
    // #823: the window is lost. Discarded text stays dirty when the close that followed failed:
    // `wants_exit` tells it from text to keep.
    let app = session.app();
    if end != End::Stopped && app.is_dirty() && !app.wants_exit() {
        // The compositor has the connection and its buffers back before the save, which can take
        // a while.
        client.shut_down();
        // The deadline of a stop asked for already, or the app's own until one is.
        let asked = process::stop_requested(client.sys()).ok().flatten();
        let deadline = asked.or_else(|| {
            store.heed_stop();
            let now = clock::monotonic(client.sys()).ok()?;
            Some(now.saturating_add(LOST_GRACE_NS))
        });
        rescue(log, client.sys(), store, session, work, deadline, save_lost);
    }
    end
}

/// Hands the window's events to the session until it ends, the stop notice comes, or the wait
/// fails.
fn events<S: Syscalls, L: Store>(
    log: &mut dyn FnMut(&str),
    client: &mut Client<S>,
    store: &mut DocStore<S>,
    last: &mut LastOpen<L>,
    session: &mut Session,
    work: WorkSet,
    stop: StopNotice,
) -> End {
    let mut outcome = session.start(client);
    let mut announced = false;
    while outcome == Outcome::Continue {
        let ready = match work.wait(
            client.sys(),
            (1 << COMPOSITOR_BIT) | stop.mask(),
            Wait::FOREVER,
        ) {
            Ok(ready) if stop.asked(ready) => {
                let deadline = process::stop_requested(client.sys()).ok().flatten();
                rescue(
                    log,
                    client.sys(),
                    store,
                    session,
                    work,
                    deadline,
                    save_stopped,
                );
                return End::Stopped;
            }
            Ok(ready) => ready,
            Err(_) => return End::WaitFailed,
        };
        if ready & (1 << COMPOSITOR_BIT) != 0 {
            loop {
                match client.next_event(Wait::No) {
                    Ok(event) => {
                        outcome = session.handle(&event, client, store);
                        drain(log, session);
                        last.note(session.app());
                        if outcome != Outcome::Continue {
                            break;
                        }
                    }
                    Err(Error::WouldBlock) => break,
                    Err(error) => {
                        outcome = Outcome::Exit(ExitReason::HostFailed(error));
                        break;
                    }
                }
            }
        }
        // Ready once the window is mapped.
        if !announced && session.is_running() {
            announced = true;
            log(ready_line(session.app().files().len()).as_str());
            let _ = process::report_ready(client.sys(), 0);
        }
    }
    End::Session(outcome)
}

/// The save of a stop: one try.
fn save_stopped<S: Syscalls>(app: &mut App, store: &mut DocStore<S>, wait: &mut dyn FnMut()) {
    app.stop_waiting(store, wait);
}

/// The save at the loss of the window. One that failed is made once more when there is time (see
/// [`crate::stop`]), and only the last failure is logged. A busy queue was waited out already, and
/// a text that was kept, or may have been saved, is not to be written twice.
fn save_lost<S: Syscalls>(app: &mut App, store: &mut DocStore<S>, wait: &mut dyn FnMut()) {
    let mut saved = app.rescue_waiting(store, wait);
    let again = !matches!(
        saved,
        Ok(_) | Err(Error::WouldBlock | SAVE_KEPT | SAVE_UNCONFIRMED)
    );
    if again && store.time_for_another_try() {
        saved = app.rescue_waiting(store, wait);
    }
    if let Err(error) = saved {
        app.log_not_rescued(error);
    }
}

/// Saves text not saved yet aside with `save`, by `deadline` (`None` when that is not known),
/// and logs how it went.
fn rescue<S: Syscalls>(
    log: &mut dyn FnMut(&str),
    sys: &mut S,
    store: &mut DocStore<S>,
    session: &mut Session,
    work: WorkSet,
    deadline: Option<u64>,
    save: fn(&mut App, &mut DocStore<S>, &mut dyn FnMut()),
) {
    // #826: an error owed for an earlier crash of storage is not the rescue's.
    if session.app().is_dirty() {
        store.take_old_refusal(deadline);
    }
    // #823: the store sends a refused request again until shortly before the deadline, and then
    // lets no further try of the save begin.
    let keeps_trying = store.stop_by(deadline, work, IDLE_BIT);
    // #665: without that, a busy storage queue gets a few short waits before the text is given up
    // on (`STOP_BUSY_TRIES`, `STOP_BUSY_WAIT_NS` apart: 200 ms at most).
    let mut wait = || {
        if keeps_trying {
            return;
        }
        if let Ok(now) = clock::monotonic(sys) {
            let deadline = Deadline::after(now, STOP_BUSY_WAIT_NS);
            let _ = work.sleep_until(sys, 1 << IDLE_BIT, deadline);
        }
    };
    save(session.app_mut(), store, &mut wait);
    drain(log, session);
}
