//! The app's life once it is connected to the compositor: its window, then its events and the
//! stop notice (#374) through one work set, until something ends it. Over any [`Syscalls`], so
//! that host tests run it whole.

use clean_slate_runtime::port::{Deadline, Wait, WorkSet};
use clean_slate_runtime::{process, Error, Syscalls};

use crate::app::STOP_BUSY_TRIES;
use crate::host::{allocate_buffers, Client};
use crate::report::ready_line;
use crate::state::LastOpen;
use crate::{DocStore, ExitReason, Outcome, Session, Store};

/// Work-set bits: the compositor connection, and the stop notice (#374).
pub const COMPOSITOR_BIT: u32 = 0;
pub const STOP_BIT: u32 = 1;
/// A bit nothing is bound to: a stop's wait for a busy storage queue sleeps on it.
pub const IDLE_BIT: u32 = 2;
/// #665: how long a stop waits between tries of a save the busy storage queue refused, when the
/// stop's deadline is not known or too near for `DocStore::stop_by`.
const STOP_BUSY_WAIT_NS: u64 = 50_000_000;
// The waits take at most a tenth of the stop grace period init gives the app.
const _: () = assert!(
    (STOP_BUSY_TRIES as u64 - 1) * STOP_BUSY_WAIT_NS
        <= clean_slate_native_abi::service_stop::SERVICE_STOP_GRACE_NS / 10
);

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
/// takes each console line.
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
    let stop = process::StopNotice::bind(client.sys(), work, STOP_BIT);
    let mut outcome = session.start(client);
    let mut announced = false;
    while outcome == Outcome::Continue {
        let ready = match work.wait(
            client.sys(),
            (1 << COMPOSITOR_BIT) | stop.mask(),
            Wait::FOREVER,
        ) {
            Ok(ready) if stop.asked(ready) => {
                // #823: the store sends a refused request again until shortly before the
                // deadline, and then lets no further try of the save begin.
                let deadline = process::stop_requested(client.sys()).ok().flatten();
                // #826: an error owed for an earlier crash of storage is not the rescue's.
                if session.app().is_dirty() {
                    store.take_old_refusal(deadline);
                }
                let keeps_trying = store.stop_by(deadline, work, IDLE_BIT);
                // #665: without that, a busy storage queue gets a few short waits before the
                // text is given up on (`STOP_BUSY_TRIES`, `STOP_BUSY_WAIT_NS` apart: 200 ms at
                // most).
                let mut wait = || {
                    if keeps_trying {
                        return;
                    }
                    if let Ok(now) = clean_slate_runtime::clock::monotonic(client.sys()) {
                        let deadline = Deadline::after(now, STOP_BUSY_WAIT_NS);
                        let _ = work.sleep_until(client.sys(), 1 << IDLE_BIT, deadline);
                    }
                };
                session.app_mut().stop_waiting(store, &mut wait);
                drain(log, session);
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
