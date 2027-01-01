//! #826: changes lost when the storage service crashes.
//!
//! On a v4 disk a save is several requests, and the service keeps them in its memory until one
//! that commits. If it ends in between, the next instance knows nothing of them, and the save's
//! last request would succeed without them. The kernel sees every request and every answer, so it
//! remembers which clients rely on changes that are not durable yet ([`LostChanges`]) and, after
//! a crash, answers their next change with `OBJECT_STATUS_STORE_ERROR` (`EIO`).
//!
//! - **Marks** ([`LostChanges::answered`]). The store has one commit point: a good commit, anyone's,
//!   makes everything durable and clears every mark. While something is not durable, every client
//!   that is given an answer is marked, whatever the answer: it may have been read from a change
//!   that will be lost ("no such file" from a remove that is not durable, for one).
//! - **The crash** ([`LostChanges::service_gone`]). Every marked client has lost something, and has
//!   not been told.
//! - **The refusal** ([`LostChanges::refuses`]), when a request is about to be handed to the
//!   service, so that one that waited or was in service at the crash is refused too. A client not
//!   told yet has its next change refused, whatever it is. From then on only its commits are
//!   refused, until a change of it succeeds: a commit with nothing behind it has nothing to say.
//!   Reads always pass.
//! - **An error given at the crash itself** ([`LostChanges::told`]). A change that must not run
//!   twice and was in service is answered with the same error right away
//!   (`ObjectRequestQueue::fail_unfinished_changes`). That tells a client that lost something.
//!
//! The package loader's requests and v2 requests are never looked at, and an instance that takes
//! session ends (a SlateFS disk: every change is durable, or nothing of it is) never makes a
//! mark.

use clean_slate_capability::HolderId;
use clean_slate_native_abi::object::{
    OBJECT_OP_CREATE_FILE, OBJECT_OP_CREATE_FOLDER, OBJECT_OP_REMOVE, OBJECT_OP_RENAME,
};
use clean_slate_service_fixtures::{
    OBJECT_OP_COMMIT, OBJECT_OP_DELETE, OBJECT_OP_TRUNCATE, OBJECT_OP_WRITE, OBJECT_OP_WRITE_AT,
    OBJECT_STATUS_OK, OBJECT_STATUS_STORE_ERROR,
};

use crate::limits::PROCESS_REGISTRY_CAPACITY;

/// How a v1 request changes the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Change {
    /// It stages, for a later commit.
    Stages,
    /// It commits before it is answered, and with it everything staged.
    Commits,
}

/// What `op` changes; `None` for a read and for a v2 request.
pub(super) const fn change_of(op: u64) -> Option<Change> {
    match op {
        OBJECT_OP_WRITE_AT | OBJECT_OP_TRUNCATE => Some(Change::Stages),
        OBJECT_OP_WRITE
        | OBJECT_OP_DELETE
        | OBJECT_OP_COMMIT
        | OBJECT_OP_CREATE_FILE
        | OBJECT_OP_CREATE_FOLDER
        | OBJECT_OP_RENAME
        | OBJECT_OP_REMOVE => Some(Change::Commits),
        _ => None,
    }
}

/// Whether a client lost changes in a crash, and was told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    No,
    Untold,
    Told,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    client: HolderId,
    /// It was given an answer while something was not durable.
    depends: bool,
    lost: Lost,
}

/// The marks of the module documentation. A client without one relies on nothing that is not
/// durable, and lost nothing it was not told of.
pub(super) struct LostChanges {
    /// The storage-service instance that holds changes that are not durable, if any.
    unsaved_in: Option<HolderId>,
    /// One for each process at most; freed when its client ends ([`Self::client_gone`]).
    marks: [Option<Mark>; PROCESS_REGISTRY_CAPACITY],
}

impl LostChanges {
    pub(super) const fn new() -> Self {
        Self {
            unsaved_in: None,
            marks: [None; PROCESS_REGISTRY_CAPACITY],
        }
    }

    /// The instance `server` answers `client`'s request `op` with `status`: the status the client
    /// gets. Another one only when the client has to be marked and no mark is free, which more
    /// clients than processes would take: a storage error then, never an answer that is not
    /// remembered.
    pub(super) fn answered(
        &mut self,
        server: HolderId,
        client: HolderId,
        op: u64,
        status: u64,
    ) -> u64 {
        let change = change_of(op);
        match (change, status) {
            (Some(Change::Commits), OBJECT_STATUS_OK) => self.all_durable(),
            // A commit that failed leaves its change staged.
            (Some(Change::Stages), OBJECT_STATUS_OK)
            | (Some(Change::Commits), OBJECT_STATUS_STORE_ERROR) => self.unsaved_in = Some(server),
            _ => {}
        }
        if self.unsaved_in.is_some() {
            match self.mark_of(client) {
                Some(mark) => mark.depends = true,
                None => return OBJECT_STATUS_STORE_ERROR,
            }
        }
        if change.is_some() && op != OBJECT_OP_COMMIT && status == OBJECT_STATUS_OK {
            self.update(|mark| {
                if mark.client == client && mark.lost == Lost::Told {
                    mark.lost = Lost::No;
                }
            });
        }
        status
    }

    /// Everything is durable: no client relies on anything that is not.
    fn all_durable(&mut self) {
        self.unsaved_in = None;
        self.update(|mark| mark.depends = false);
    }

    /// `service` committed what it held as it stopped.
    pub(super) fn service_saved(&mut self, service: HolderId) {
        if self.unsaved_in == Some(service) {
            self.all_durable();
        }
    }

    /// The process `holder` ended. If it was the instance that held changes, they are lost: how
    /// many clients relied on them.
    pub(super) fn service_gone(&mut self, holder: HolderId) -> usize {
        if self.unsaved_in != Some(holder) {
            return 0;
        }
        self.unsaved_in = None;
        let mut clients = 0;
        self.update(|mark| {
            if mark.depends {
                mark.depends = false;
                mark.lost = Lost::Untold;
                clients += 1;
                #[cfg(feature = "system-test-hooks")]
                crate::service::system_test_hooks::on_storage_loss(mark.client.0);
            }
        });
        clients
    }

    /// Whether `client`'s request `op` is refused instead of being handed to the service. The
    /// client is told by it.
    pub(super) fn refuses(&mut self, client: HolderId, op: u64) -> bool {
        if change_of(op).is_none() {
            return false;
        }
        let mut refused = false;
        self.update(|mark| {
            if mark.client == client {
                refused = match mark.lost {
                    Lost::No => false,
                    Lost::Untold => true,
                    Lost::Told => op == OBJECT_OP_COMMIT,
                };
                if refused {
                    mark.lost = Lost::Told;
                }
            }
        });
        refused
    }

    /// `client`'s change was answered with a storage error because its service ended: if it lost
    /// something in that crash, it is told by it. [`Self::service_gone`] must have run.
    pub(super) fn told(&mut self, client: HolderId) {
        self.update(|mark| {
            if mark.client == client && mark.lost == Lost::Untold {
                mark.lost = Lost::Told;
            }
        });
    }

    /// `client` ended. `changing`: the living instance that had a change of it in service, which
    /// may be carried out with nobody left to be answered.
    pub(super) fn client_gone(&mut self, client: HolderId, changing: Option<HolderId>) {
        if changing.is_some() {
            self.unsaved_in = changing;
        }
        for entry in &mut self.marks {
            if entry.is_some_and(|mark| mark.client == client) {
                *entry = None;
            }
        }
    }

    /// `client`'s mark, a new one if it has none; `None` when none is free.
    fn mark_of(&mut self, client: HolderId) -> Option<&mut Mark> {
        let at = self
            .marks
            .iter()
            .position(|entry| entry.is_some_and(|mark| mark.client == client))
            .or_else(|| self.marks.iter().position(Option::is_none))?;
        Some(self.marks[at].get_or_insert(Mark {
            client,
            depends: false,
            lost: Lost::No,
        }))
    }

    /// Changes the marks by `change`, and frees those that say nothing any more.
    fn update(&mut self, mut change: impl FnMut(&mut Mark)) {
        for entry in &mut self.marks {
            if let Some(mark) = entry {
                change(mark);
                if !mark.depends && mark.lost == Lost::No {
                    *entry = None;
                }
            }
        }
    }

    /// The marks in use.
    #[cfg(test)]
    pub(super) fn in_use(&self) -> usize {
        self.marks.iter().flatten().count()
    }
}
