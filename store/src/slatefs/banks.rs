//! Mirrored selectors (#541, owner ruling on #664): each of the two selector slots is a
//! bank of two independently stored copies, and mount decides from all four what the
//! latest acknowledged state is, or refuses.
//!
//! Copy `c` of slot `s` lives at the start of page `s + 2c` ([`super::selector_page`]):
//! slot 0 on pages 0 and 2, slot 1 on pages 1 and 3, so the two copies of one slot are
//! never adjacent. Each copy records its copy number (offset 49), so a selector written to
//! the other copy's page is detected (`Corruption::CopyMismatch`), as one written to the
//! other slot's is (`Corruption::SlotMismatch`).
//!
//! **Fault model.** A power loss may leave any subset of the unflushed sector writes
//! applied and tear any number of them; the commit flushes after each selector copy, so at
//! most one selector write is ever unflushed. After an acknowledged commit one selector
//! sector may be corrupted or destroyed. Destruction of several selector sectors and
//! whole-disk replay are out of scope, and so is a device that breaks its flush contract
//! (a lying flush may leave a volume that refuses).
//!
//! **Invariant.** No automatic recovery may silently reverse an acknowledged security
//! decision: a normal mount never returns a generation older than the last acknowledged
//! one. If the current state cannot be established, it fails closed.
//!
//! **What a copy is.** Valid (every check passes); damaged (all zero, no magic, or a failed
//! CRC-32C: torn, never written or destroyed; the engine does not care which, and does not
//! rely on the magic); intact but unknown (unknown incompatible features) or malformed
//! (any other rule broken), both carrying the generation they claim; or an unknown format
//! version, which refuses the mount outright.
//!
//! **The rule.** Let N be the highest generation any intact copy (valid, unknown or
//! malformed) claims; with none, there is no volume (`NoValidSelector`). Every copy that
//! claims N must be valid (else the mount refuses with that copy's own error), and the valid
//! copies of N must be the same selector (else `MirrorMismatch`). **Both slots must hold
//! at least one valid copy**, else `LatestStateNotEstablished`. That is the fail-closed
//! case, and it reasons from what each slot must hold, not from the magic: format writes
//! both slots (generations 0 and 1), and every later publication rewrites the copies of one
//! slot one flush at a time, a damaged copy first, while the other slot keeps its own; so
//! within the fault model a slot always keeps a valid copy. A slot without one means that
//! more selector sectors were damaged than the fault model allows, which may have destroyed
//! a newer acknowledged selector; the engine cannot tell, so it refuses. Otherwise N is the
//! latest state: every newer acknowledged generation would have left a valid copy behind.
//! All valid copies must name one volume (UUID, sector size and page count;
//! `VolumeMismatch`); nothing else of an older copy is checked.
//!
//! | Slot of N (both copies) | Other slot (both copies) | Result |
//! |---|---|---|
//! | N, N | N − 1, N − 1 | N, fully redundant |
//! | N, damaged | N − 1, N − 1 | N, degraded (a copy of the newest slot damaged, after the commit or by a crash during its last write) |
//! | N, N | N − 1, damaged | N, degraded (the previous slot) |
//! | N, older valid (N − 2) | N − 1, N − 1 | N, an interrupted publication: a power loss after its second flush; N is unacknowledged, mounted; a read-write mount completes it (writes the other copy, flushes) |
//! | N, damaged or older | N − 1, damaged | N, degraded in both slots |
//! | N, N | stale (older than N − 1) and/or damaged, one valid | N, degraded (left by an earlier interrupted publication or damage) |
//! | any with N | no valid copy (damaged, or only malformed or unknown older copies) | refuse: `LatestStateNotEstablished` |
//! | no valid copy | any | refuse: `LatestStateNotEstablished` (never the other slot's older generation) |
//! | a copy claiming N malformed or unknown | any | refuse with that copy's error |
//! | an unknown format version anywhere | any | refuse: `UnsupportedVersion` |
//! | nothing intact anywhere | nothing intact | refuse: `NoValidSelector` (blank, or a torn first format) |
//!
//! Copies that are intact but malformed or unknown and older than N are ignored (reported,
//! not used). The report ([`SelectorReport`]) says what each copy held, so nothing is
//! called healthy while a copy is damaged.

use super::selector::{Selector, SELECTOR_GENERATION_OFFSET};
use super::{Corruption, SlateError};

/// What a mount found in one selector copy, relative to the generation it mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFinding {
    /// A valid selector of the mounted generation.
    Current,
    /// A valid selector of the generation before it, in the other slot.
    Previous,
    /// A valid selector older than expected: left by an interrupted publication, or not
    /// rewritten since one.
    Stale { generation: u64 },
    /// Not a selector: all zero, no magic or a failed CRC-32C (torn, never written or
    /// destroyed).
    Damaged,
    /// An intact selector of an older generation this reader refuses (malformed, or with
    /// unknown incompatible features): not used.
    Ignored { generation: u64 },
}

impl CopyFinding {
    /// A valid selector, of whatever generation.
    pub const fn is_valid(self) -> bool {
        matches!(self, Self::Current | Self::Previous | Self::Stale { .. })
    }
}

/// What mount found in the four selector copies: `copies[slot][copy]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectorReport {
    /// The generation mounted.
    pub generation: u64,
    pub copies: [[CopyFinding; 2]; 2],
}

impl SelectorReport {
    /// The slot holding the mounted generation.
    pub const fn current_slot(&self) -> usize {
        (self.generation % 2) as usize
    }

    /// Both copies of the mounted generation's slot hold it and both copies of the other
    /// slot hold the generation before. Anything else is degraded.
    pub fn is_fully_redundant(&self) -> bool {
        let current = self.current_slot();
        self.copies[current] == [CopyFinding::Current; 2]
            && self.copies[1 - current] == [CopyFinding::Previous; 2]
    }

    /// The mounted generation is in one copy only and the other copy of its slot holds an
    /// older valid selector: a publication that wrote one copy was interrupted. The mounted
    /// generation was never acknowledged.
    pub fn interrupted_publication(&self) -> bool {
        let current = self.copies[self.current_slot()];
        current.contains(&CopyFinding::Current)
            && current
                .iter()
                .any(|copy| matches!(copy, CopyFinding::Stale { .. }))
    }

    /// Every (slot, copy) not as full redundancy wants it.
    pub fn degraded_copies(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        let current = self.current_slot();
        (0..2).flat_map(move |slot| {
            (0..2).filter_map(move |copy| {
                let want = if slot == current {
                    CopyFinding::Current
                } else {
                    CopyFinding::Previous
                };
                (self.copies[slot][copy] != want).then_some((slot, copy))
            })
        })
    }

    /// The report after a publication of `generation` wrote both copies of its slot.
    pub(crate) fn published(&self, generation: u64) -> Self {
        let mut copies = self.copies;
        let slot = (generation % 2) as usize;
        copies[slot] = [CopyFinding::Current; 2];
        for copy in &mut copies[1 - slot] {
            *copy = match *copy {
                CopyFinding::Current => CopyFinding::Previous,
                CopyFinding::Previous => CopyFinding::Stale {
                    generation: generation.saturating_sub(2),
                },
                other => other,
            };
        }
        Self { generation, copies }
    }
}

/// One selector copy, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SelectorCopy {
    Valid(Selector),
    /// Intact, but unknown incompatible features or another broken rule: `error` says
    /// which.
    Refused {
        generation: u64,
        error: SlateError,
    },
    Damaged,
}

impl SelectorCopy {
    /// Decodes the sector read from copy `copy` of slot `slot`. Only a missing magic, a
    /// failed CRC-32C or a wrong buffer make a copy damaged; an intact selector of a format
    /// version this reader does not know refuses the mount outright.
    pub(crate) fn decode(sector: &[u8], slot: u8, copy: u8) -> Result<Self, SlateError> {
        Ok(match Selector::decode_copy(sector, slot, copy) {
            Ok(selector) => Self::Valid(selector),
            Err(SlateError::Corrupt(Corruption::BadMagic | Corruption::SelectorChecksum))
            | Err(SlateError::InvalidBuffer { .. }) => Self::Damaged,
            Err(error @ SlateError::Corrupt(Corruption::UnsupportedVersion(_))) => {
                return Err(error)
            }
            Err(SlateError::UnknownIncompatibleFeatures {
                generation,
                unknown,
            }) => Self::Refused {
                generation,
                error: SlateError::UnknownIncompatibleFeatures {
                    generation,
                    unknown,
                },
            },
            Err(error) => {
                let mut generation = [0u8; 8];
                generation.copy_from_slice(
                    sector
                        .get(SELECTOR_GENERATION_OFFSET..SELECTOR_GENERATION_OFFSET + 8)
                        .ok_or(Corruption::Truncated)?,
                );
                Self::Refused {
                    generation: u64::from_le_bytes(generation),
                    error,
                }
            }
        })
    }

    const fn generation(&self) -> Option<u64> {
        match self {
            Self::Valid(selector) => Some(selector.generation),
            Self::Refused { generation, .. } => Some(*generation),
            Self::Damaged => None,
        }
    }
}

/// What the four copies establish: the selector to mount, the newest valid selector of
/// the other slot, and the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Established {
    pub(crate) selector: Selector,
    pub(crate) other: Selector,
    pub(crate) report: SelectorReport,
}

/// Applies the rule in the module notes to `copies[slot][copy]`.
pub(crate) fn establish(copies: &[[SelectorCopy; 2]; 2]) -> Result<Established, SlateError> {
    let all = || copies.iter().flatten();
    let newest = all()
        .filter_map(SelectorCopy::generation)
        .max()
        .ok_or(Corruption::NoValidSelector)?;
    let mut selector: Option<Selector> = None;
    for copy in all() {
        match copy {
            SelectorCopy::Refused { generation, error } if *generation == newest => {
                return Err(*error)
            }
            SelectorCopy::Valid(found) if found.generation == newest => match selector {
                Some(other) if other != *found => {
                    return Err(Corruption::MirrorMismatch.into());
                }
                _ => selector = Some(*found),
            },
            _ => {}
        }
    }
    // Both slots need a valid copy, or a newer acknowledged state may have been lost.
    let mut newest_valid = [None, None];
    for (slot, pair) in copies.iter().enumerate() {
        for copy in pair {
            if let SelectorCopy::Valid(found) = copy {
                if newest_valid[slot]
                    .is_none_or(|known: Selector| found.generation > known.generation)
                {
                    newest_valid[slot] = Some(*found);
                }
            }
        }
    }
    let (Some(selector), [Some(_), Some(_)]) = (selector, newest_valid) else {
        return Err(SlateError::LatestStateNotEstablished);
    };
    for copy in all() {
        if let SelectorCopy::Valid(found) = copy {
            if found.volume_uuid != selector.volume_uuid
                || found.page_count != selector.page_count
                || found.sector_size != selector.sector_size
            {
                return Err(Corruption::VolumeMismatch.into());
            }
        }
    }
    let current = (selector.generation % 2) as usize;
    let other = newest_valid[1 - current].ok_or(SlateError::LatestStateNotEstablished)?;
    let mut report = SelectorReport {
        generation: selector.generation,
        copies: [[CopyFinding::Damaged; 2]; 2],
    };
    for (slot, pair) in copies.iter().enumerate() {
        for (index, copy) in pair.iter().enumerate() {
            report.copies[slot][index] = match copy {
                SelectorCopy::Valid(found) if found.generation == selector.generation => {
                    CopyFinding::Current
                }
                SelectorCopy::Valid(found)
                    if slot != current
                        && selector.generation.checked_sub(1) == Some(found.generation) =>
                {
                    CopyFinding::Previous
                }
                SelectorCopy::Valid(found) => CopyFinding::Stale {
                    generation: found.generation,
                },
                SelectorCopy::Refused { generation, .. } => CopyFinding::Ignored {
                    generation: *generation,
                },
                SelectorCopy::Damaged => CopyFinding::Damaged,
            };
        }
    }
    Ok(Established {
        selector,
        other,
        report,
    })
}
