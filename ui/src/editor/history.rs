//! Bounded undo and redo.
//!
//! Each edit is one or more steps (an insert or a delete with its bytes) in a group; undo and
//! redo act on a whole group. Step records and their bytes live in the arena: records in a
//! fixed array, bytes in a linear pool in step order. When either is full, the oldest group
//! is dropped. An edit bigger than the whole pool clears the history: it cannot be undone.

use core::ops::Range;

use super::{read_u32, write_u32, Coalesce, Editor, Source, STEP_BYTES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Insert = 0,
    Delete = 1,
}

#[derive(Clone, Copy, Debug)]
struct Step {
    kind: Kind,
    group: u32,
    serial: u32,
    pos: usize,
    len: usize,
    /// Offset of the step's bytes in the pool.
    offset: usize,
    cursor_before: usize,
    anchor_before: usize,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Editor<S> {
    /// True when [`Editor::undo`] would change the text.
    pub const fn can_undo(&self) -> bool {
        self.history.applied > 0
    }

    /// True when [`Editor::redo`] would change the text.
    pub const fn can_redo(&self) -> bool {
        self.history.applied < self.history.count
    }

    /// Undoes the last edit group and restores the cursor and selection it started from.
    pub fn undo(&mut self) -> bool {
        if !self.can_undo() {
            return false;
        }
        let group = self.step(self.history.applied - 1).group;
        while self.history.applied > 0 {
            let step = self.step(self.history.applied - 1);
            if step.group != group {
                break;
            }
            match step.kind {
                Kind::Insert => self.raw_delete(step.pos..step.pos + step.len),
                Kind::Delete => self.raw_insert(
                    step.pos,
                    Source::Pool {
                        offset: step.offset,
                        len: step.len,
                    },
                ),
            }
            self.cursor = step.cursor_before;
            self.anchor = step.anchor_before;
            self.history.applied -= 1;
        }
        self.state = match self.history.applied {
            0 => self.history.base,
            n => self.step(n - 1).serial,
        };
        self.after_history_move();
        true
    }

    /// Redoes the next undone group; the cursor goes to the end of its last step.
    pub fn redo(&mut self) -> bool {
        if !self.can_redo() {
            return false;
        }
        let group = self.step(self.history.applied).group;
        while self.history.applied < self.history.count {
            let step = self.step(self.history.applied);
            if step.group != group {
                break;
            }
            match step.kind {
                Kind::Insert => {
                    self.raw_insert(
                        step.pos,
                        Source::Pool {
                            offset: step.offset,
                            len: step.len,
                        },
                    );
                    self.cursor = step.pos + step.len;
                }
                Kind::Delete => {
                    self.raw_delete(step.pos..step.pos + step.len);
                    self.cursor = step.pos;
                }
            }
            self.anchor = self.cursor;
            self.state = step.serial;
            self.history.applied += 1;
        }
        self.after_history_move();
        true
    }

    fn after_history_move(&mut self) {
        self.goal = None;
        self.coalesce = None;
        self.revision += 1;
    }

    pub(super) fn new_group(&mut self) -> u32 {
        self.history.next_group = self.history.next_group.wrapping_add(1);
        self.history.next_group
    }

    /// Forgets every step; the text gets a fresh state, so it reads dirty unless saved.
    pub(super) fn clear_history(&mut self) {
        self.history.count = 0;
        self.history.applied = 0;
        self.history.pool_used = 0;
        let fresh = self.next_serial();
        self.history.base = fresh;
        self.state = fresh;
        self.coalesce = None;
    }

    fn next_serial(&mut self) -> u32 {
        let serial = self.history.next_serial;
        self.history.next_serial = serial.wrapping_add(1).max(1);
        serial
    }

    /// Records inserting `bytes` at `pos` (before the insert happens).
    pub(super) fn record_insert(&mut self, pos: usize, bytes: &[u8], group: u32) {
        let Some(offset) = self.reserve(bytes.len()) else {
            return;
        };
        let pool = self.pool_offset();
        self.arena.as_mut()[pool + offset..pool + offset + bytes.len()].copy_from_slice(bytes);
        self.push(Kind::Insert, pos, bytes.len(), offset, group);
    }

    /// Records deleting `range` (before the delete happens).
    pub(super) fn record_delete(&mut self, range: Range<usize>, group: u32) {
        let Some(offset) = self.reserve(range.len()) else {
            return;
        };
        self.copy_text_to_pool(range.clone(), offset);
        self.push(Kind::Delete, range.start, range.len(), offset, group);
    }

    /// Extends the last step with typed `bytes` at `pos`, if it is a typing insert that ends
    /// at `pos` and no word boundary starts here.
    pub(super) fn merge_insert(&mut self, pos: usize, bytes: &[u8]) -> bool {
        let Some(mut last) = self.last_open_step(Kind::Insert) else {
            return false;
        };
        if last.pos + last.len != pos || self.history.pool_used + bytes.len() > self.pool_cap() {
            return false;
        }
        let pool = self.pool_offset();
        let prev = self.arena.as_ref()[pool + last.offset + last.len - 1];
        let next = bytes[0];
        if is_space(prev) && !is_space(next) {
            return false;
        }
        let at = pool + self.history.pool_used;
        self.arena.as_mut()[at..at + bytes.len()].copy_from_slice(bytes);
        self.history.pool_used += bytes.len();
        last.len += bytes.len();
        self.write_step(self.history.count - 1, last);
        true
    }

    /// Extends the last Backspace or Delete step with `range` when it is adjacent.
    pub(super) fn merge_delete(&mut self, range: Range<usize>, kind: Coalesce) -> bool {
        let Some(mut last) = self.last_open_step(Kind::Delete) else {
            return false;
        };
        let n = range.len();
        if self.history.pool_used + n > self.pool_cap() {
            return false;
        }
        let pool = self.pool_offset();
        match kind {
            Coalesce::Backspace if range.end == last.pos => {
                let from = pool + last.offset;
                self.arena
                    .as_mut()
                    .copy_within(from..from + last.len, from + n);
                self.copy_text_to_pool(range.clone(), last.offset);
                last.pos = range.start;
            }
            Coalesce::DeleteForward if range.start == last.pos => {
                self.copy_text_to_pool(range, last.offset + last.len);
            }
            _ => return false,
        }
        self.history.pool_used += n;
        last.len += n;
        self.write_step(self.history.count - 1, last);
        true
    }

    /// The last step, if it is applied, of `kind` and nothing has been undone after it.
    fn last_open_step(&self, kind: Kind) -> Option<Step> {
        let h = &self.history;
        if h.count == 0 || h.applied != h.count {
            return None;
        }
        let last = self.step(h.count - 1);
        (last.kind == kind).then_some(last)
    }

    fn copy_text_to_pool(&mut self, range: Range<usize>, offset: usize) {
        let pool = self.pool_offset();
        let (text, rest) = self.arena.as_mut().split_at_mut(pool);
        rest[offset..offset + range.len()].copy_from_slice(&text[range]);
    }

    fn pool_cap(&self) -> usize {
        self.limits.history_bytes as usize
    }

    fn steps_cap(&self) -> usize {
        self.limits.history_steps as usize
    }

    /// Drops the redo tail, then the oldest groups until a step of `len` bytes fits, and
    /// returns its pool offset. `None` (and the history cleared) when it can never fit.
    fn reserve(&mut self, len: usize) -> Option<usize> {
        self.history.count = self.history.applied;
        self.history.pool_used = match self.history.count {
            0 => 0,
            n => {
                let last = self.step(n - 1);
                last.offset + last.len
            }
        };
        if len > self.pool_cap() {
            self.clear_history();
            return None;
        }
        while self.history.count > 0
            && (self.history.count == self.steps_cap()
                || self.history.pool_used + len > self.pool_cap())
        {
            self.drop_oldest_group();
        }
        Some(self.history.pool_used)
    }

    fn drop_oldest_group(&mut self) {
        let group = self.step(0).group;
        let mut k = 0;
        while k < self.history.count && self.step(k).group == group {
            k += 1;
        }
        self.history.base = self.step(k - 1).serial;
        let dropped_bytes = if k < self.history.count {
            self.step(k).offset
        } else {
            self.history.pool_used
        };
        let steps = self.steps_offset();
        let count = self.history.count;
        self.arena
            .as_mut()
            .copy_within(steps + k * STEP_BYTES..steps + count * STEP_BYTES, steps);
        let pool = self.pool_offset();
        let used = self.history.pool_used;
        self.arena
            .as_mut()
            .copy_within(pool + dropped_bytes..pool + used, pool);
        self.history.count -= k;
        self.history.applied -= k;
        self.history.pool_used -= dropped_bytes;
        for i in 0..self.history.count {
            let mut step = self.step(i);
            step.offset -= dropped_bytes;
            self.write_step(i, step);
        }
    }

    fn push(&mut self, kind: Kind, pos: usize, len: usize, offset: usize, group: u32) {
        let serial = self.next_serial();
        let step = Step {
            kind,
            group,
            serial,
            pos,
            len,
            offset,
            cursor_before: self.cursor,
            anchor_before: self.anchor,
        };
        self.write_step(self.history.count, step);
        self.history.count += 1;
        self.history.applied = self.history.count;
        self.history.pool_used = offset + len;
        self.state = serial;
    }

    fn step(&self, index: usize) -> Step {
        let bytes = self.arena.as_ref();
        let at = self.steps_offset() + index * STEP_BYTES;
        let word = |i: usize| read_u32(bytes, at + i * 4);
        Step {
            kind: if word(0) == Kind::Delete as u32 {
                Kind::Delete
            } else {
                Kind::Insert
            },
            group: word(1),
            serial: word(2),
            pos: word(3) as usize,
            len: word(4) as usize,
            offset: word(5) as usize,
            cursor_before: word(6) as usize,
            anchor_before: word(7) as usize,
        }
    }

    fn write_step(&mut self, index: usize, step: Step) {
        let at = self.steps_offset() + index * STEP_BYTES;
        let words = [
            step.kind as u32,
            step.group,
            step.serial,
            step.pos as u32,
            step.len as u32,
            step.offset as u32,
            step.cursor_before as u32,
            step.anchor_before as u32,
        ];
        let bytes = self.arena.as_mut();
        for (i, w) in words.into_iter().enumerate() {
            write_u32(bytes, at + i * 4, w);
        }
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}
