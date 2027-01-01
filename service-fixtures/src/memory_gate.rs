//! #550, #719: the private operation of the storage program's labelled build (the store's
//! `memory-gate` feature), between that program and the memory gate's test kernel. The shipped
//! program has none of it and answers such a request as every operation it does not serve, with a
//! store error.
//!
//! A request is an [`ObjectServiceRequest`](crate::ObjectServiceRequest) frame with op
//! [`MEMORY_GATE_OP`], flags 0 and a [`MemoryGateCommand`] as its object ID. Every command is
//! answered with [`MEMORY_GATE_MARKER`] and then [`MemoryGateFigures`].

/// The op; no kernel ever forwards it from a client.
pub const MEMORY_GATE_OP: u64 = 0x4D47_0001;

/// Begins every answer, so the labelled program holds this text and the shipped one must not.
pub const MEMORY_GATE_MARKER: &[u8; 48] = b"clean-slate labelled storage build (memory gate)";

/// Sessions a [`MemoryGateCommand::Group`] runs on.
pub const MEMORY_GATE_GROUP_SESSIONS: usize = 64;

/// What the labelled program is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum MemoryGateCommand {
    /// The figures now.
    Measure = 1,
    /// Reads the probe's whole folder through the coordinator, which fills the page cache. No
    /// request is counted, so no housekeeping step comes due. `listed` is the names read.
    FillCache = 2,
    /// Runs the next 64-member group, on a cache it fills first where the group needs that. The
    /// first one names the run, and the later ones' fields are not read: the frame's payload is
    /// the sessions, its `offset` their next unused sequence and its `epoch` the number of files
    /// the host loaded into the folder.
    Group = 3,
    /// Allocates one byte and never frees it, for the gate's check of itself.
    Leak = 4,
}

impl MemoryGateCommand {
    pub const fn from_u64(raw: u64) -> Option<Self> {
        Some(match raw {
            1 => Self::Measure,
            2 => Self::FillCache,
            3 => Self::Group,
            4 => Self::Leak,
            _ => return None,
        })
    }
}

macro_rules! figures {
    ($($(#[$doc:meta])* $field:ident,)*) => {
        /// The answer to a command. Bytes are requested bytes, unless a field says otherwise.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct MemoryGateFigures {
            $($(#[$doc])* pub $field: u64,)*
        }

        impl MemoryGateFigures {
            const WORDS: usize = [$(stringify!($field)),*].len();
            /// Every field 0, as [`Default`], in a constant.
            pub const NONE: Self = Self { $($field: 0,)* };

            /// The answer's bytes: the marker, then each field, little-endian.
            pub fn encode(&self) -> [u8; MEMORY_GATE_ANSWER_BYTES] {
                let mut bytes = [0; MEMORY_GATE_ANSWER_BYTES];
                let (marker, words) = bytes.split_at_mut(MEMORY_GATE_MARKER.len());
                // `black_box`, or the text may be built from code and be nowhere in the program.
                marker.copy_from_slice(core::hint::black_box(MEMORY_GATE_MARKER));
                for (out, word) in words.chunks_exact_mut(8).zip([$(self.$field),*]) {
                    out.copy_from_slice(&word.to_le_bytes());
                }
                bytes
            }

            /// `None` for anything that is not one whole answer.
            pub fn decode(bytes: &[u8]) -> Option<Self> {
                let words = bytes.strip_prefix(MEMORY_GATE_MARKER)?;
                if bytes.len() != MEMORY_GATE_ANSWER_BYTES {
                    return None;
                }
                let mut words = words.chunks_exact(8);
                Some(Self {
                    $($field: u64::from_le_bytes(words.next()?.try_into().ok()?),)*
                })
            }
        }
    };
}

figures! {
    /// The heap's own counters: allocations, `live_bytes`, `peak_block_bytes`, `high_water`.
    allocations,
    live_bytes,
    peak_block_bytes,
    high_water,
    /// What is allocated, and its parts by owner (the store's `HeapOwned`). The gate's exact leak
    /// figure is `pages + payload + working`.
    requested,
    pages,
    payload,
    working,
    /// Page bytes the cache holds.
    cached,
    /// Sessions in the writer table and in the reader table.
    writers,
    readers,
    /// Ended sessions whose record waits for retirement, and ends still to present.
    retiring_sessions,
    queued_ends,
    /// 1 while retirement or orphan clean-up has work, else 0.
    housekeeping_pending,
    /// Names read by the command's own listing, 0 if it made none.
    listed,
    /// After a group, else 0: 1 one page, 2 straddling, 3 metadata, 4 search, 5 joint; then the
    /// extra truncates of the last two.
    group,
    group_extra,
    /// Its generations, and the members in the first.
    group_generations,
    group_first,
    /// The highest of each figure above what was live at the start: in a group since it began, else
    /// since the command before this one was answered. So a command before a request and one after
    /// it give what the request took.
    high_requested,
    high_pages,
    high_payload,
    high_working,
    /// 1 if another group follows, else 0.
    group_more,
    /// The next unused sequence of the group sessions.
    group_sequence,
    /// 1 once the groups are done and reached the budgets, which their figures mean nothing
    /// without, else 0.
    budgets_reached,
}

/// Bytes of an answer.
pub const MEMORY_GATE_ANSWER_BYTES: usize = MEMORY_GATE_MARKER.len() + 8 * MemoryGateFigures::WORDS;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_round_trips_and_nothing_else_decodes() {
        let figures = MemoryGateFigures {
            allocations: 1,
            cached: 0x0102_0304_0506_0708,
            budgets_reached: u64::MAX,
            ..MemoryGateFigures::default()
        };
        let mut bytes = figures.encode();
        assert_eq!(MemoryGateFigures::decode(&bytes), Some(figures));
        assert_eq!(MemoryGateFigures::decode(&bytes[..bytes.len() - 1]), None);
        bytes[0] ^= 1;
        assert_eq!(MemoryGateFigures::decode(&bytes), None);
    }

    #[test]
    fn commands_round_trip() {
        for raw in 0..6 {
            let command = MemoryGateCommand::from_u64(raw);
            assert_eq!(
                command.map(|command| command as u64),
                (1..5).contains(&raw).then_some(raw)
            );
        }
    }
}
