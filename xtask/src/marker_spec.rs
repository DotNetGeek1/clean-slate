//! Acceptance serial markers: strict order plus unordered groups where logs race.
//!
//! A line the kernel tags [`CONSOLE_LINE_TAG`] is a console-service stream's output (#310):
//! text a client process wrote. No marker can be satisfied by text on such a line, so a client
//! cannot print a gate's marker for it. Only a marker that is itself a console line (it starts
//! with the tag) matches there.
//!
//! A line that starts with [`IPC_CONSOLE_LINE_PREFIX`] is a console-sink message, also a
//! client's words: the kernel starts every line of one that way, so a client cannot start a line
//! of its own (#223). Services' own markers (`[INIT]`, `[SUP ]`, `[ADT ]`, ...) arrive only on
//! such lines and still match there, but a milestone verdict marker (one whose tag is
//! `[M<digit>…]`, such as `[M4  ] PASS`) is the kernel's or xtask's and never does.

pub use clean_slate_native_abi::console::CONSOLE_LINE_TAG;
pub use clean_slate_native_abi::console::IPC_CONSOLE_LINE_PREFIX;

/// The first `marker` in `output` at or after `from` that is not inside a client's line it
/// cannot come from (see the module docs), as an offset into `output`.
pub fn find_marker(output: &str, from: usize, marker: &str) -> Option<usize> {
    search_marker(output, from, marker).ok()
}

/// [`find_marker`], or where the same search resumes once `output` has grown: past the last
/// match it rejected and past everything that cannot start a match split across reads.
fn search_marker(output: &str, from: usize, marker: &str) -> Result<usize, usize> {
    let names_its_line =
        marker.starts_with(CONSOLE_LINE_TAG) || marker.starts_with(IPC_CONSOLE_LINE_PREFIX);
    let verdict = is_milestone_marker(marker);
    let mut resume = from;
    for (at, _) in output[from..].match_indices(marker) {
        let at = from + at;
        let line_start = output[..at].rfind('\n').map_or(0, |newline| newline + 1);
        let line = &output[line_start..];
        let rejected = !names_its_line
            && (line.starts_with(CONSOLE_LINE_TAG)
                || verdict && line.starts_with(IPC_CONSOLE_LINE_PREFIX));
        if !rejected {
            return Ok(at);
        }
        resume = at + marker.len();
    }
    Err(resume.max(rescan_from(output, output.len(), marker.len())))
}

/// A marker whose tag is a milestone's, `[M` and a digit: `[M4  ] PASS`, `[M4.3] kernel
/// evidence`, `[M10.port] FAIL`.
fn is_milestone_marker(marker: &str) -> bool {
    let bytes = marker.trim_start_matches('\n').as_bytes();
    bytes.len() > 2 && bytes[0] == b'[' && bytes[1] == b'M' && bytes[2].is_ascii_digit()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerStep<'a> {
    /// Next occurrence of `text` at or after the search cursor.
    Ordered(&'a str),
    /// All strings appear at or after the cursor (any order); cursor moves past the last match.
    UnorderedGroup(&'a [&'a str]),
    /// All strings appear somewhere in the full output (any order); cursor is max(cursor, last end).
    UnorderedGroupAnywhere(&'a [&'a str]),
    /// Next complete line at or after the cursor that contains `prefix`. Every `(key, value)`
    /// must appear on that line with `value` as the whole token after `key`. Any other value is
    /// a mismatch that fails the lane, so a marker cannot be satisfied by an arbitrary outcome.
    Line {
        prefix: &'a str,
        fields: &'a [(&'a str, &'a str)],
    },
}

#[derive(Debug, Clone, Copy)]
pub enum MarkerSet<'a> {
    Ordered(&'a [&'a str]),
    Steps(&'a [MarkerStep<'a>]),
}

pub struct MarkerTracker<'a> {
    ordered: Option<&'a [&'a str]>,
    steps: Option<&'a [MarkerStep<'a>]>,
    next_step: usize,
    mismatch: Option<String>,
    /// Byte offset in the serial stream after the last matched marker (for split validation).
    pub search_start: usize,
    /// Where the search for each text of the pending step resumes, so the next
    /// [`consume`](Self::consume) searches only what arrived since (#720, #733). Emptied when
    /// the step is matched; see [`next_match`](Self::next_match).
    resume: Vec<usize>,
}

/// Where to resume searching a transcript that only grows for a `needle_len`-byte text, having
/// searched its first `scanned` bytes: far enough back to catch the text split across reads.
///
/// The serial readers hand over a few bytes per read, so a loop that searched the whole
/// transcript on every read did quadratic work. In `test-m9-userspace` (about 95,000 reads,
/// 376 KB) the read loop fell far enough behind QEMU on slow CI runners to reach the deadline
/// with markers it had already read still unmatched (#720).
pub fn rescan_from(output: &str, scanned: usize, needle_len: usize) -> usize {
    let mut from = scanned
        .min(output.len())
        .saturating_sub(needle_len.saturating_sub(1));
    while !output.is_char_boundary(from) {
        from -= 1;
    }
    from
}

impl<'a> MarkerTracker<'a> {
    pub fn from_set(set: MarkerSet<'a>) -> Self {
        match set {
            MarkerSet::Ordered(markers) => Self::from_ordered(markers),
            MarkerSet::Steps(steps) => Self::from_steps(steps),
        }
    }

    pub fn from_ordered(markers: &'a [&'a str]) -> Self {
        Self {
            ordered: Some(markers),
            steps: None,
            next_step: 0,
            mismatch: None,
            search_start: 0,
            resume: Vec::new(),
        }
    }

    pub fn from_steps(steps: &'a [MarkerStep<'a>]) -> Self {
        Self {
            ordered: None,
            steps: Some(steps),
            next_step: 0,
            mismatch: None,
            search_start: 0,
            resume: Vec::new(),
        }
    }

    pub fn next_step_index(&self) -> usize {
        self.next_step
    }

    /// Set once a [`MarkerStep::Line`] found its line with a wrong value; the set can then
    /// never complete.
    pub fn mismatch(&self) -> Option<&str> {
        self.mismatch.as_deref()
    }

    pub fn step_count(&self) -> usize {
        if let Some(markers) = self.ordered {
            markers.len()
        } else if let Some(steps) = self.steps {
            steps.len()
        } else {
            0
        }
    }

    pub fn pending_label(&self) -> String {
        self.step_label(self.next_step)
    }

    /// The marker text of step `index`, or `complete` past the last step.
    pub fn step_label(&self, index: usize) -> String {
        if let Some(markers) = self.ordered {
            return markers
                .get(index)
                .map(|s| (*s).to_owned())
                .unwrap_or_else(|| "complete".to_owned());
        }
        let Some(steps) = self.steps else {
            return "complete".to_owned();
        };
        match steps.get(index) {
            Some(MarkerStep::Ordered(text)) => (*text).to_owned(),
            Some(MarkerStep::UnorderedGroup(texts) | MarkerStep::UnorderedGroupAnywhere(texts)) => {
                format!("unordered group [{}]", texts.join(", "))
            }
            Some(MarkerStep::Line { prefix, fields }) => line_label(prefix, fields),
            None => "complete".to_owned(),
        }
    }

    /// Matches as many steps as `output` allows; true once every step is matched. `output` must
    /// be the same transcript, only grown, on every call.
    pub fn consume(&mut self, output: &str) -> bool {
        let total = self.step_count();
        while self.next_step < total && self.mismatch.is_none() {
            let step = match (self.ordered, self.steps) {
                (Some(markers), _) => MarkerStep::Ordered(markers[self.next_step]),
                (None, Some(steps)) => steps[self.next_step],
                (None, None) => break,
            };
            let start = self.search_start;
            let matched_to = match step {
                MarkerStep::Ordered(marker) => self
                    .next_match(output, start, 0, marker)
                    .map(|at| at + marker.len()),
                MarkerStep::UnorderedGroup(texts) => self.match_group(output, start, texts),
                MarkerStep::UnorderedGroupAnywhere(texts) => self.match_group(output, 0, texts),
                MarkerStep::Line { prefix, fields } => self.match_line(output, prefix, fields),
            };
            let Some(end) = matched_to else {
                break;
            };
            self.search_start = end;
            self.resume.clear();
            self.next_step += 1;
        }
        self.next_step == total
    }

    /// The first match at or after `start` of text `member` of the pending step, searching only
    /// text it was not searched in before.
    ///
    /// Invariant: no match that starts between `start` and `resume[member]` can be accepted,
    /// now or once the transcript has grown, so searching from there finds what searching from
    /// `start` would. It holds because a match [`find_marker`] rejected stays rejected (its
    /// line's tag is already there), and text with no match can only start one in its last
    /// `marker.len() - 1` bytes. After a match the search resumes at the match itself, so while
    /// another text of the step is missing it is judged again on every read, as a search from
    /// `start` would judge it.
    fn next_match(
        &mut self,
        output: &str,
        start: usize,
        member: usize,
        marker: &str,
    ) -> Option<usize> {
        if self.resume.len() <= member {
            self.resume.resize(member + 1, start);
        }
        let found = search_marker(output, self.resume[member], marker);
        self.resume[member] = found.unwrap_or_else(|resume| resume);
        found.ok()
    }

    /// Where the last of `texts` ends (at least `search_start`), once each has a match at or
    /// after `start`.
    fn match_group(&mut self, output: &str, start: usize, texts: &[&str]) -> Option<usize> {
        let mut max_end = self.search_start;
        for (member, text) in texts.iter().enumerate() {
            let at = self.next_match(output, start, member, text)?;
            max_end = max_end.max(at + text.len());
        }
        Some(max_end)
    }

    /// Where the next complete line with `prefix` ends, or `None`, with
    /// [`mismatch`](Self::mismatch) set if the line is there with a wrong field.
    fn match_line(&mut self, output: &str, prefix: &str, fields: &[(&str, &str)]) -> Option<usize> {
        let line_start = self.next_match(output, self.search_start, 0, prefix)?;
        let line_len = output[line_start..].find('\n')?;
        let line = output[line_start..line_start + line_len].trim_end();
        if let Err(reason) = check_line_fields(line, fields) {
            self.mismatch = Some(format!(
                "{}: {reason} in `{line}`",
                line_label(prefix, fields)
            ));
            return None;
        }
        Some(line_start + line_len + 1)
    }
}

impl<'a> MarkerSet<'a> {
    /// Every text the set requires: ordered markers, group members and line prefixes.
    pub fn required_texts(self) -> Vec<&'a str> {
        match self {
            MarkerSet::Ordered(markers) => markers.to_vec(),
            MarkerSet::Steps(steps) => steps
                .iter()
                .flat_map(|step| match step {
                    MarkerStep::Ordered(text) => core::slice::from_ref(text),
                    MarkerStep::UnorderedGroup(texts)
                    | MarkerStep::UnorderedGroupAnywhere(texts) => texts,
                    MarkerStep::Line { prefix, .. } => core::slice::from_ref(prefix),
                })
                .copied()
                .collect(),
        }
    }
}

/// Where the guest failure report on `line` starts, if `line` is one. A failure is either the
/// `[FAIL]` tag anywhere on the line, or a bracketed tag followed by the word `FAIL`
/// (`[DNS ] FAIL reason=…`, `[M10.port] FAIL …`, `[M9.J] FAIL brk`). `FAIL` must end at
/// whitespace or at the end of the line, so `[M7.6] FAIL-CLOSED OK` is not a failure. This is
/// the one rule every lane uses to recognise a guest failure.
pub fn guest_failure_start(line: &str) -> Option<usize> {
    const FAIL_TAG: &str = "[FAIL]";
    const FAIL_WORD: &str = "] FAIL";
    let tagged = line.find(FAIL_TAG);
    let worded = line.match_indices(FAIL_WORD).find_map(|(close, _)| {
        let after = &line[close + FAIL_WORD.len()..];
        if !after.chars().next().is_none_or(char::is_whitespace) {
            return None;
        }
        let open = line[..close].rfind('[')?;
        (!line[open + 1..close].contains(']')).then_some(open)
    });
    match (tagged, worded) {
        (Some(tagged), Some(worded)) => Some(tagged.min(worded)),
        (tagged, worded) => tagged.or(worded),
    }
}

/// The failure report on `line`, from its tag to the end of the line.
pub fn guest_failure(line: &str) -> Option<&str> {
    guest_failure_start(line).map(|start| line[start..].trim_end())
}

/// First guest failure line in `output`. An unterminated last line is checked only with
/// `include_tail`: a partial `[TAG] FAIL` could still turn out to be `[TAG] FAIL-CLOSED`.
pub fn first_guest_failure(output: &str, include_tail: bool) -> Option<&str> {
    complete_lines(output, include_tail)
        .lines()
        .find_map(guest_failure)
}

/// [`first_guest_failure`] over a raw serial transcript.
pub fn first_guest_failure_in_bytes(transcript: &[u8], include_tail: bool) -> Option<String> {
    note_searched(transcript.len());
    let text = String::from_utf8_lossy(transcript);
    first_guest_failure(&text, include_tail).map(str::to_owned)
}

/// [`first_guest_failure_in_bytes`] over a transcript that only grows, rescanning only what
/// arrived since the last call (from the start of the line that was still incomplete then).
///
/// The serial reader hands over whatever one socket read returned, often a byte or two, so a
/// lane that rescanned the whole transcript per read did quadratic work: by the later steps of
/// `test-m10-desktop` under host load it spent most of its time rescanning and read the guest's
/// lines seconds after they were printed (#349).
#[derive(Clone, Debug, Default)]
pub struct GuestFailureScan {
    /// Where the first line not yet known to be complete starts.
    line_start: usize,
    /// How much was searched for line ends.
    scanned: usize,
    /// The next failure line with this text in it was asked for ([`Self::expect_once`]).
    expected: Option<String>,
    /// The lines passed for that.
    passed: Vec<String>,
}

impl GuestFailureScan {
    /// The first complete failure line in `transcript[..]` not reported before. `transcript`
    /// must be the same buffer, only grown, on every call.
    pub fn next_in(&mut self, transcript: &[u8]) -> Option<String> {
        let lines = self.next_lines(transcript);
        note_searched(lines.len());
        let text = String::from_utf8_lossy(&transcript[lines]);
        complete_lines(&text, false).lines().find_map(|line| {
            let failure = guest_failure(line)?;
            if self
                .expected
                .take_if(|text| line.contains(text.as_str()))
                .is_some()
            {
                self.passed.push(line.to_owned());
                return None;
            }
            Some(failure.to_owned())
        })
    }

    /// The first failure line in the whole of `transcript`, its unterminated last line included,
    /// but for those [`Self::next_in`] passed.
    pub fn first_in_all(&self, transcript: &[u8]) -> Option<String> {
        if self.passed.is_empty() {
            return first_guest_failure_in_bytes(transcript, true);
        }
        let mut passed = self.passed.clone();
        let text = String::from_utf8_lossy(transcript);
        complete_lines(&text, true).lines().find_map(|line| {
            let failure = guest_failure(line)?;
            if let Some(at) = passed.iter().position(|passed| passed == line) {
                passed.swap_remove(at);
                return None;
            }
            Some(failure.to_owned())
        })
    }

    /// From now on one failure line with `text` in it is no failure, the first; with `None`,
    /// every one is again.
    pub fn expect_once(&mut self, text: Option<String>) {
        self.expected = text;
    }

    /// [`unexpected_guest_failure`] without the tail, over the complete lines of `output` not
    /// scanned before. `output` must be the same buffer, only grown, on every call.
    pub fn next_unexpected_in(&mut self, output: &str, set: MarkerSet<'_>) -> Option<String> {
        unexpected_guest_failure(&output[self.next_lines(output.as_bytes())], set, false)
    }

    /// How much of the transcript the calls so far covered.
    pub fn scanned(&self) -> usize {
        self.scanned
    }

    /// Where the lines completed since the last call are. An unterminated line is not read again
    /// until it ends, so one that never does costs no more than its length.
    fn next_lines(&mut self, transcript: &[u8]) -> core::ops::Range<usize> {
        let start = self.line_start.min(transcript.len());
        let scanned = self.scanned.min(transcript.len());
        self.scanned = transcript.len();
        note_searched(transcript.len() - scanned);
        if let Some(end) = transcript[scanned..]
            .iter()
            .rposition(|&byte| byte == b'\n')
        {
            self.line_start = scanned + end + 1;
        }
        // Both within the transcript, though it broke the contract and shrank.
        start..self.line_start.clamp(start, transcript.len())
    }
}

#[cfg(test)]
thread_local! {
    /// The bytes [`note_searched`] counted on this thread.
    pub(crate) static SEARCHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Counts, for the tests that bound it, how much text a loop's per-read scans go through: a loop
/// that searches the whole transcript on every read falls behind a guest that keeps printing,
/// and past its deadline it still has to catch up (#733).
pub(crate) fn note_searched(bytes: usize) {
    #[cfg(test)]
    SEARCHED.with(|searched| searched.set(searched.get() + bytes));
    #[cfg(not(test))]
    let _ = bytes;
}

fn complete_lines(output: &str, include_tail: bool) -> &str {
    note_searched(output.len());
    match output.rfind('\n') {
        _ if include_tail => output,
        Some(end) => &output[..=end],
        None => "",
    }
}

/// First guest failure line in `output` that the lane did not ask for (see
/// [`guest_failure_start`]). A failure line is expected only when it contains one of the set's
/// own required texts that is itself a failure line, so each lane's allow-list is exactly the
/// failure markers it requires. An unterminated last line is checked only with `include_tail`,
/// so a required failure marker is not judged before it has fully arrived.
pub fn unexpected_guest_failure(
    output: &str,
    set: MarkerSet<'_>,
    include_tail: bool,
) -> Option<String> {
    let expected: Vec<&str> = set
        .required_texts()
        .into_iter()
        .filter(|text| guest_failure_start(text).is_some())
        .collect();
    complete_lines(output, include_tail)
        .lines()
        .find_map(|line| {
            let failure = guest_failure(line)?;
            if expected.iter().any(|text| line.contains(text)) {
                return None;
            }
            Some(failure.to_owned())
        })
}

fn line_label(prefix: &str, fields: &[(&str, &str)]) -> String {
    let expected: Vec<String> = fields
        .iter()
        .map(|(key, value)| format!("{key}{value}"))
        .collect();
    format!("{prefix} with [{}]", expected.join(" "))
}

/// Token after the first `key` on `line`, ending at whitespace or end of line.
fn field_token<'l>(line: &'l str, key: &str) -> Option<&'l str> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn check_line_fields(line: &str, fields: &[(&str, &str)]) -> Result<(), String> {
    for (key, expected) in fields {
        match field_token(line, key) {
            Some(actual) if actual == *expected => {}
            Some(actual) => return Err(format!("expected {key}{expected}, found {key}{actual}")),
            None => return Err(format!("expected {key}{expected}, found no {key}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_failure_scan_finds_a_line_split_across_reads_once_it_is_complete() {
        let mut scan = GuestFailureScan::default();
        let mut transcript = b"[BOOT] ok\n[STOR".to_vec();
        assert_eq!(scan.next_in(&transcript), None);
        transcript.extend_from_slice(b"] FAI");
        assert_eq!(scan.next_in(&transcript), None);
        transcript.extend_from_slice(b"L disk\n[IDLE ] quiet\n");
        assert_eq!(
            scan.next_in(&transcript).as_deref(),
            Some("[STOR] FAIL disk")
        );
        // Lines already scanned are not reported again.
        transcript.extend_from_slice(b"[IDLE ] quiet\n");
        assert_eq!(scan.next_in(&transcript), None);
    }

    #[test]
    fn the_failure_scan_matches_a_whole_transcript_scan() {
        let transcript = b"[A] ok\n[B] FAIL-CLOSED x\n[C] ok\n[D] FAIL now\n[E] FAIL tail";
        let mut scan = GuestFailureScan::default();
        let mut found = None;
        for end in 0..=transcript.len() {
            if let Some(failure) = scan.next_in(&transcript[..end]) {
                found.get_or_insert(failure);
            }
        }
        assert_eq!(found, first_guest_failure_in_bytes(transcript, false));
        assert_eq!(found.as_deref(), Some("[D] FAIL now"));
    }

    #[test]
    fn unexpected_guest_failure_reports_any_fail_line_the_lane_did_not_require() {
        let set = MarkerSet::Ordered(&["[BOOT] ok", "[M1  ] PASS"]);
        assert_eq!(
            unexpected_guest_failure("[BOOT] ok\n[M1  ] PASS\n", set, true),
            None
        );
        assert_eq!(
            unexpected_guest_failure("[BOOT] ok\nx[FAIL] injected\r\n[M1  ] PASS\n", set, false),
            Some("[FAIL] injected".to_owned())
        );
    }

    #[test]
    fn a_scan_passes_the_one_failure_line_it_was_told_of_once() {
        let line = "console pid=8: [ADT ] FAIL store write status=0x5\n";
        let text = format!("{line}{line}");
        let failed = Some("[ADT ] FAIL store write status=0x5".to_owned());
        let expect = |text: &str| {
            let mut scan = GuestFailureScan::default();
            scan.expect_once(Some(text.to_owned()));
            scan
        };
        let mut scan = expect("pid=8: [ADT ] FAIL store write");
        assert_eq!(scan.next_in(line.as_bytes()), None);
        assert_eq!(scan.first_in_all(line.as_bytes()), None);
        let cut = format!("{line}[X] FAIL");
        assert_eq!(
            scan.first_in_all(cut.as_bytes()).as_deref(),
            Some("[X] FAIL")
        );
        assert_eq!(scan.first_in_all(text.as_bytes()), failed, "the second one");
        assert_eq!(scan.next_in(text.as_bytes()), failed, "the second one");
        let mut scan = expect("pid=9: [ADT ] FAIL store write");
        assert_eq!(scan.next_in(line.as_bytes()), failed, "another process's");
        let mut scan = expect("pid=8: [ADT ] FAIL store write");
        scan.expect_once(None);
        assert_eq!(scan.next_in(line.as_bytes()), failed, "no longer");
    }

    #[test]
    fn every_guest_failure_tag_is_a_failure() {
        for (line, failure) in [
            ("[FAIL] boom", "[FAIL] boom"),
            ("[IPC ] console pid=3: [FAIL] boom\r", "[FAIL] boom"),
            ("[DNS ] FAIL reason=timeout", "[DNS ] FAIL reason=timeout"),
            (
                "[TLS ] FAIL entropy: no RDSEED or RDRAND",
                "[TLS ] FAIL entropy: no RDSEED or RDRAND",
            ),
            ("[VMOD] FAIL Timeout", "[VMOD] FAIL Timeout"),
            (
                "[M10.port] FAIL fixture pid=4 failed_step=9",
                "[M10.port] FAIL fixture pid=4 failed_step=9",
            ),
            ("[M9.J] FAIL brk", "[M9.J] FAIL brk"),
            (
                "[SCHED] FAIL pending wake dropped key=0x5400000000000012: table full\r",
                "[SCHED] FAIL pending wake dropped key=0x5400000000000012: table full",
            ),
            ("x[DNS ] FAIL", "[DNS ] FAIL"),
        ] {
            assert_eq!(guest_failure(line), Some(failure), "{line:?}");
        }
        for line in [
            "[M7.6] FAIL-CLOSED OK",
            "[DNS ] FAILED",
            "[M1  ] PASS",
            "[SVC ] launch service=2 note=FAIL",
            "] FAIL without an opening tag",
        ] {
            assert_eq!(guest_failure(line), None, "{line:?}");
        }
    }

    #[test]
    fn a_partial_worded_failure_waits_for_its_line_to_end() {
        assert_eq!(first_guest_failure("[M7.6] FAIL", false), None);
        assert_eq!(first_guest_failure("[M7.6] FAIL-CLOSED OK\n", false), None);
        assert_eq!(
            first_guest_failure("[DNS ] FAIL", true),
            Some("[DNS ] FAIL")
        );
        assert_eq!(
            first_guest_failure_in_bytes(b"[BOOT] ok\n[VMOD] FAIL Timeout\r\n", false).as_deref(),
            Some("[VMOD] FAIL Timeout")
        );
    }

    #[test]
    fn unexpected_guest_failure_reports_tagged_failures_the_lane_did_not_require() {
        let set = MarkerSet::Ordered(&["[DNS ] virtio ready mac=", "[M7.5] PASS"]);
        assert_eq!(
            unexpected_guest_failure(
                "[DNS ] virtio ready mac=x\n[DNS ] FAIL reason=timeout\n",
                set,
                false
            ),
            Some("[DNS ] FAIL reason=timeout".to_owned())
        );
        let tls = MarkerSet::Ordered(&["[TLS ] peer identity rejected", "[M7.6] FAIL-CLOSED OK"]);
        assert_eq!(
            unexpected_guest_failure(
                "[TLS ] peer identity rejected\n[M7.6] FAIL-CLOSED OK\n",
                tls,
                true
            ),
            None
        );
    }

    #[test]
    fn unexpected_guest_failure_allows_only_required_failure_markers() {
        const STEPS: &[MarkerStep<'static>] = &[
            MarkerStep::Ordered("[M9.G] probe"),
            MarkerStep::UnorderedGroup(&["[FAIL] kernel stack overflow slot=1 ", "[M9.G] PASS"]),
        ];
        let set = MarkerSet::Steps(STEPS);
        assert_eq!(set.required_texts().len(), 3);
        let expected = "[M9.G] probe\n[FAIL] kernel stack overflow slot=1 kind=task\n[M9.G] PASS\n";
        assert_eq!(unexpected_guest_failure(expected, set, true), None);
        assert_eq!(
            unexpected_guest_failure(
                &format!("{expected}[FAIL] kernel stack overflow slot=2\n"),
                set,
                true
            ),
            Some("[FAIL] kernel stack overflow slot=2".to_owned())
        );
    }

    #[test]
    fn unexpected_guest_failure_waits_for_the_line_unless_told_to_include_the_tail() {
        let set = MarkerSet::Ordered(&["[FAIL] kernel stack overflow slot=1 "]);
        assert_eq!(
            unexpected_guest_failure("[FAIL] kernel stack ov", set, false),
            None
        );
        assert_eq!(
            unexpected_guest_failure("[FAIL] kernel stack ov", set, true),
            Some("[FAIL] kernel stack ov".to_owned())
        );
        let line_set = MarkerSet::Steps(&[MarkerStep::Line {
            prefix: "[CRSH] inject",
            fields: &[],
        }]);
        assert_eq!(
            unexpected_guest_failure("[FAIL] boom", line_set, false),
            None
        );
        assert_eq!(
            unexpected_guest_failure("[FAIL] boom", line_set, true),
            Some("[FAIL] boom".to_owned())
        );
    }

    #[test]
    fn a_console_stream_line_cannot_satisfy_a_marker() {
        let forged = "[CON ] pid=7: [M4  ] PASS\n[CON ] pid=7: x [INIT] boot settled running=5\n";
        let markers = ["[M4  ] PASS"];
        assert!(!MarkerTracker::from_ordered(&markers).consume(forged));
        let steps = [MarkerStep::UnorderedGroupAnywhere(&["[INIT] boot settled"])];
        assert!(!MarkerTracker::from_steps(&steps).consume(forged));
        let steps = [MarkerStep::Line {
            prefix: "[INIT] boot settled",
            fields: &[("running=", "5")],
        }];
        assert!(!MarkerTracker::from_steps(&steps).consume(forged));
        // The real line after a forged one still counts, as does a line wrapped by the kernel.
        let real = format!("{forged}[M4  ] PASS\n");
        assert!(MarkerTracker::from_ordered(&markers).consume(&real));
        let wrapped = "[IPC ] console pid=1: [INIT] boot settled running=5\n";
        assert!(MarkerTracker::from_steps(&steps).consume(wrapped));
        // A marker that is itself a console line matches one.
        let greeting = ["[CON ] pid=7: playground: console stream open"];
        assert!(MarkerTracker::from_ordered(&greeting).consume(
            forged
                .replace("[M4  ] PASS", "playground: console stream open")
                .as_str()
        ));
    }

    #[test]
    fn a_console_sink_line_cannot_satisfy_a_milestone_verdict() {
        // A client wrote `"\n[M4  ] PASS"`; the kernel starts both lines with its prefix.
        let forged = "[IPC ] console pid=5: \n[IPC ] console pid=5: [M4  ] PASS\n";
        let markers = ["[M4  ] PASS"];
        assert!(!MarkerTracker::from_ordered(&markers).consume(forged));
        let steps = [MarkerStep::Line {
            prefix: "[M4.3] kernel evidence supervisor",
            fields: &[("console-messages=", "6")],
        }];
        assert!(!MarkerTracker::from_steps(&steps).consume(
            "[IPC ] console pid=1: [M4.3] kernel evidence supervisor pid=1 console-messages=6\n"
        ));
        // The kernel's own line, after the forged one, still counts.
        assert!(MarkerTracker::from_ordered(&markers).consume(&format!("{forged}[M4  ] PASS\n")));
        // A service's own marker still matches on its attributed line, and a marker that
        // spells out the attribution matches the line it names.
        let wrapped = "[IPC ] console pid=1: [SUP ] started pid=1\n";
        assert!(MarkerTracker::from_ordered(&["[SUP ] started pid=1"]).consume(wrapped));
        assert!(
            MarkerTracker::from_ordered(&["[IPC ] console pid=1: [SUP ] started pid=1"])
                .consume(wrapped)
        );
        assert!(is_milestone_marker("[M10.port] PASS"));
        assert!(is_milestone_marker("\n[M4  ] PASS"));
        assert!(!is_milestone_marker(
            "[MEM ] physical allocator initialized"
        ));
        assert!(!is_milestone_marker("[MM  ] scratch page map/unmap OK"));
    }

    #[test]
    fn ordered_markers_must_follow_sequence() {
        let mut tracker = MarkerTracker::from_ordered(&["alpha", "beta", "gamma"]);
        assert!(!tracker.consume("alpha\n"));
        assert!(tracker.consume("alpha\nbeta\ngamma\n"));
    }

    /// #733: a lane that stops at the first failure stops on the same read, for the same line,
    /// with the incremental scan as with one of the whole transcript.
    #[test]
    fn the_failure_scan_reports_on_the_same_read_as_a_whole_transcript_scan() {
        for transcript in [
            &b"[A] ok\r\n[B] FAIL-CLOSED x\r\n\n[C] \xc3\xa9 [D] FAIL now \xff\r\n[E] FAIL y\n"[..],
            b"[TTY ] read \xe2\x80\n[FAIL] boom\n",
            b"\n[X] FAIL",
            b"[X] FA\nIL\n[X] FAIL\n",
        ] {
            let mut scan = GuestFailureScan::default();
            for end in 0..=transcript.len() {
                let whole = first_guest_failure_in_bytes(&transcript[..end], false);
                assert_eq!(scan.next_in(&transcript[..end]), whole, "after {end} bytes");
                if whole.is_some() {
                    break;
                }
            }
        }
    }

    /// Feeds `transcript` one char per read, as the serial readers often do, and returns the
    /// step reached after each read alongside what a fresh tracker reaches on that prefix.
    fn steps_per_read(set: MarkerSet<'_>, transcript: &str) -> Vec<(usize, usize)> {
        let mut tracker = MarkerTracker::from_set(set);
        transcript
            .char_indices()
            .map(|(at, ch)| at + ch.len_utf8())
            .map(|end| {
                tracker.consume(&transcript[..end]);
                let mut fresh = MarkerTracker::from_set(set);
                fresh.consume(&transcript[..end]);
                (tracker.next_step_index(), fresh.next_step_index())
            })
            .collect()
    }

    #[test]
    fn markers_read_a_char_at_a_time_match_as_in_the_whole_transcript() {
        // Markers split across reads, a forged copy on a console line before the real one, a
        // repeated marker, and multi-byte text next to the markers.
        let transcript = "[BOOT] ok \u{2014} é\n[CON ] pid=7: [M9  ] cycle=9\n\
                          [M9  ] cycle=1 \u{fffd}\n[M9  ] cycle=9\n[M9  ] cycle=9\n\
                          [M9  ] busybox intact\n[M9.8] PASS\n";
        let markers = [
            "[BOOT] ok",
            "[M9  ] cycle=9",
            "[M9  ] cycle=9",
            "[M9  ] busybox intact",
            "[M9.8] PASS",
        ];
        let steps = [
            MarkerStep::Ordered("[BOOT] ok"),
            MarkerStep::Ordered("[M9  ] cycle=9"),
            MarkerStep::UnorderedGroup(&["[M9  ] cycle=9"]),
            MarkerStep::Ordered("[M9  ] busybox intact"),
            MarkerStep::Ordered("[M9.8] PASS"),
        ];
        // A line step, an anywhere-group followed by an ordered step, and a milestone verdict
        // forged on a console-sink line after the group's match, so the pending ordered step's
        // incremental search meets it before the real one.
        let mixed = "[BOOT] ok\n[INIT] boot settled running=5\n[NET ] up\n[STOR] ready\n\
                     [IPC ] console pid=5: [M9.8] PASS\n[M9.8] PASS\n";
        let mixed_steps = [
            MarkerStep::Line {
                prefix: "[INIT] boot settled",
                fields: &[("running=", "5")],
            },
            MarkerStep::UnorderedGroupAnywhere(&["[STOR] ready", "[BOOT] ok"]),
            MarkerStep::Ordered("[M9.8] PASS"),
        ];
        let reached = steps_per_read(MarkerSet::Steps(&mixed_steps), mixed);
        for (read, (incremental, whole)) in reached.iter().enumerate() {
            assert_eq!(incremental, whole, "read {read} of the mixed steps");
        }
        assert_eq!(reached.last(), Some(&(3, 3)));
        // Up to the end of the forged line the incremental tracker is still waiting for the
        // verdict.
        let forged_end = mixed.rfind("[M9.8] PASS\n").unwrap();
        let mut tracker = MarkerTracker::from_steps(&mixed_steps);
        for (at, ch) in mixed[..forged_end].char_indices() {
            tracker.consume(&mixed[..at + ch.len_utf8()]);
        }
        assert_eq!(tracker.next_step_index(), 2);

        for set in [MarkerSet::Ordered(&markers), MarkerSet::Steps(&steps)] {
            let reached = steps_per_read(set, transcript);
            for (read, (incremental, whole)) in reached.iter().enumerate() {
                assert_eq!(incremental, whole, "read {read} of {set:?}");
            }
            assert_eq!(reached.last(), Some(&(5, 5)), "{set:?}");
        }
    }

    /// The tracker as it was before #733 made every step's search incremental: each pending step
    /// searched from its start on every read. The reference the incremental one must equal.
    struct WholeTranscriptTracker<'a> {
        steps: &'a [MarkerStep<'a>],
        next_step: usize,
        search_start: usize,
        mismatch: Option<String>,
    }

    impl WholeTranscriptTracker<'_> {
        fn find(output: &str, from: usize, marker: &str) -> Option<usize> {
            if marker.starts_with(CONSOLE_LINE_TAG) || marker.starts_with(IPC_CONSOLE_LINE_PREFIX) {
                return output[from..].find(marker).map(|at| from + at);
            }
            let verdict = is_milestone_marker(marker);
            output[from..]
                .match_indices(marker)
                .map(|(at, _)| from + at)
                .find(|&at| {
                    let line_start = output[..at].rfind('\n').map_or(0, |newline| newline + 1);
                    let line = &output[line_start..];
                    !(line.starts_with(CONSOLE_LINE_TAG)
                        || verdict && line.starts_with(IPC_CONSOLE_LINE_PREFIX))
                })
        }

        fn consume(&mut self, output: &str) {
            while self.next_step < self.steps.len() && self.mismatch.is_none() {
                let group = |from: usize, texts: &[&str]| {
                    texts.iter().try_fold(self.search_start, |end, text| {
                        Self::find(output, from, text).map(|at| end.max(at + text.len()))
                    })
                };
                let end = match self.steps[self.next_step] {
                    MarkerStep::Ordered(marker) => {
                        Self::find(output, self.search_start, marker).map(|at| at + marker.len())
                    }
                    MarkerStep::UnorderedGroup(texts) => group(self.search_start, texts),
                    MarkerStep::UnorderedGroupAnywhere(texts) => group(0, texts),
                    MarkerStep::Line { prefix, fields } => {
                        Self::find(output, self.search_start, prefix).and_then(|start| {
                            let len = output[start..].find('\n')?;
                            let line = output[start..start + len].trim_end();
                            match check_line_fields(line, fields) {
                                Ok(()) => Some(start + len + 1),
                                Err(reason) => {
                                    self.mismatch = Some(format!(
                                        "{}: {reason} in `{line}`",
                                        line_label(prefix, fields)
                                    ));
                                    None
                                }
                            }
                        })
                    }
                };
                let Some(end) = end else { return };
                self.search_start = end;
                self.next_step += 1;
            }
        }
    }

    /// Reads `transcript` one char at a time and requires, after every read, the same step,
    /// cursor and mismatch as [`WholeTranscriptTracker`] and, unless `fresh_differs`, as a
    /// tracker first shown the transcript then. Returns the step reached.
    fn assert_same_as_whole_searches(
        steps: &[MarkerStep<'_>],
        transcript: &str,
        fresh_differs: bool,
    ) -> usize {
        let mut tracker = MarkerTracker::from_steps(steps);
        let mut whole = WholeTranscriptTracker {
            steps,
            next_step: 0,
            search_start: 0,
            mismatch: None,
        };
        for (at, ch) in transcript.char_indices() {
            let read = &transcript[..at + ch.len_utf8()];
            tracker.consume(read);
            whole.consume(read);
            let got = (tracker.next_step, tracker.search_start, tracker.mismatch());
            assert_eq!(
                got,
                (
                    whole.next_step,
                    whole.search_start,
                    whole.mismatch.as_deref()
                ),
                "{steps:?} after {read:?}"
            );
            if !fresh_differs {
                let mut fresh = MarkerTracker::from_steps(steps);
                fresh.consume(read);
                assert_eq!(
                    got,
                    (fresh.next_step, fresh.search_start, fresh.mismatch()),
                    "{steps:?} first shown {read:?}"
                );
            }
        }
        tracker.next_step
    }

    /// #733: every step kind, before and after the others, on transcripts read a char at a time.
    #[test]
    fn every_step_kind_read_a_char_at_a_time_matches_as_a_whole_transcript_search() {
        const TICKS: MarkerStep<'static> =
            MarkerStep::UnorderedGroupAnywhere(&["[TASK] 1 é", "[TASK] 2", "[BOOT] ok"]);
        const SETTLED: MarkerStep<'static> = MarkerStep::Line {
            prefix: "[INIT] settled",
            fields: &[("running=", "5"), ("down=", "0")],
        };
        let cases: &[(&[MarkerStep<'_>], &str, usize)] = &[
            // Anywhere-group members in another order, one of them before the ordered match, and
            // an ordered step that continues from the group's last match.
            (
                &[
                    MarkerStep::Ordered("[LNX ] exit"),
                    TICKS,
                    MarkerStep::Ordered("[M2  ] PASS"),
                ],
                "[BOOT] ok\r\n[TASK] 2 \u{2014}\r\n[LNX ] exit\r\n[M2  ] PASS\r\n\
                 [TASK] 1 é\r\n[M2  ] PASS\r\n",
                3,
            ),
            // An anywhere-group first, complete before the ordered steps' text is over.
            (
                &[TICKS, MarkerStep::Ordered("[BOOT] ok")],
                "[TASK] 1 é[BOOT] ok[TASK] 2\n[BOOT] ok",
                2,
            ),
            // Interleaved members, repeated, and one a prefix of another.
            (
                &[
                    MarkerStep::Ordered("start"),
                    MarkerStep::UnorderedGroup(&["ab", "abc", "ab", "b\n"]),
                    MarkerStep::UnorderedGroup(&["ab"]),
                    MarkerStep::Ordered("abc"),
                ],
                "abc ab b\nstart aab\nxabcab\nab\nabababc",
                4,
            ),
            // Forged copies on console and console-sink lines before each real one.
            (
                &[
                    MarkerStep::UnorderedGroup(&["[M4  ] PASS", "[SUP ] up"]),
                    SETTLED,
                    MarkerStep::UnorderedGroupAnywhere(&["[M4  ] PASS", "[CON ] pid=7: x"]),
                    MarkerStep::Ordered("[M4  ] PASS"),
                ],
                "[CON ] pid=7: x[M4  ] PASS [SUP ] up\n[IPC ] console pid=5: [M4  ] PASS\n\
                 [IPC ] console pid=1: [SUP ] up\n[M4  ] PASS\n\
                 [CON ] pid=7: [INIT] settled running=9 down=9\n\
                 [IPC ] console pid=1: [INIT] settled running=5 down=0 é\r\n\
                 [IPC ] console pid=5: [M4  ] PASS\n[M4  ] PASS",
                4,
            ),
            // A line read up to its end only later, and one that never ends.
            (
                &[SETTLED, SETTLED],
                "[INIT] settled running=5 down=0\r\n[INIT] settled running=5 down=0",
                1,
            ),
            // A wrong value stops the set at that line.
            (
                &[MarkerStep::Ordered("[BOOT] ok"), SETTLED, TICKS],
                "[BOOT] ok\n[INIT] settled running=5 down=1\n[INIT] settled running=5 down=0\n\
                 [TASK] 1 é[TASK] 2",
                1,
            ),
            // A member that never comes.
            (&[TICKS], "[TASK] 1 é\n[TASK] 1 é\n[BOOT] ok\n[TASK]\n2", 0),
        ];
        for (steps, transcript, reached) in cases {
            assert_eq!(
                assert_same_as_whole_searches(steps, transcript, false),
                *reached,
                "{steps:?}"
            );
        }
        // A marker inside a line tag matches until the tag is whole, so a group that is still
        // waiting for another member must judge it again. (A tracker shown only the whole tag
        // never matched it, hence no comparison with one.)
        let inside_a_tag = [
            MarkerStep::Ordered("s"),
            MarkerStep::UnorderedGroup(&["CON", "end"]),
            MarkerStep::UnorderedGroupAnywhere(&["[CO", "tail"]),
        ];
        assert_same_as_whole_searches(&inside_a_tag, "s\n[CON ] a\nxCONend\n[COtail", true);
    }

    /// #733: the same over generated step sets and transcripts, whose texts overlap themselves,
    /// each other, the line tags and the line ends.
    #[test]
    fn generated_step_sets_match_as_whole_transcript_searches() {
        const TEXTS: [&str; 12] = [
            "a",
            "ab",
            "aba",
            "é",
            "bé",
            "[M1] a",
            "[M1] ab",
            "k=1",
            "a\nb",
            "\n[M1] a",
            "[CON ] a",
            "[IPC ] console pid=1: a",
        ];
        const PIECES: [&str; 14] = [
            "a",
            "b",
            "ab",
            "é",
            "\n",
            "\r\n",
            "\n[CON ] ",
            "\n[IPC ] console pid=1: ",
            "[M1] a",
            "[M1] ab",
            " k=1 ",
            " k=12",
            "[CON",
            "\n[M1]",
        ];
        // A linear congruential generator: the same cases on every run and platform.
        let mut state = 733u64;
        let mut pick = |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % bound
        };
        let mut completed = 0;
        for _ in 0..3_000 {
            let texts: Vec<&str> = (0..6).map(|_| TEXTS[pick(TEXTS.len())]).collect();
            let steps: Vec<MarkerStep<'_>> = texts
                .chunks(2)
                .map(|texts| match pick(4) {
                    0 => MarkerStep::Ordered(texts[0]),
                    1 => MarkerStep::UnorderedGroup(texts),
                    2 => MarkerStep::UnorderedGroupAnywhere(texts),
                    _ => MarkerStep::Line {
                        prefix: texts[0],
                        fields: &[("k=", "1")],
                    },
                })
                .collect();
            let transcript: String = (0..40).map(|_| PIECES[pick(PIECES.len())]).collect();
            let reached = assert_same_as_whole_searches(&steps, &transcript, false);
            completed += usize::from(reached == steps.len());
        }
        assert!(completed > 100, "only {completed} sets completed");
    }

    /// Shows `steps` the transcript in reads of `size` chars, the first of `first`, and requires
    /// what a tracker that is shown it whole each time finds.
    fn assert_same_in_reads_of(
        steps: &[MarkerStep<'_>],
        transcript: &str,
        first: usize,
        size: usize,
    ) {
        let ends: Vec<usize> = transcript
            .char_indices()
            .map(|(at, ch)| at + ch.len_utf8())
            .collect();
        let mut tracker = MarkerTracker::from_steps(steps);
        let mut read = first;
        while read < ends.len() + size {
            let shown = &transcript[..ends[read.min(ends.len()) - 1]];
            tracker.consume(shown);
            let mut fresh = MarkerTracker::from_steps(steps);
            fresh.consume(shown);
            assert_eq!(
                (tracker.next_step, tracker.search_start, tracker.mismatch()),
                (fresh.next_step, fresh.search_start, fresh.mismatch()),
                "{steps:?} in reads of {size} after {shown:?}"
            );
            read += size;
        }
    }

    /// #733: a read can hold a rejected match and what follows it, so where the search resumes
    /// after one shows only in reads longer than a char, and only for a marker that can start in
    /// the last bytes of the one before (`\n[M1] a\n`) or that ends its line.
    #[test]
    fn step_sets_match_as_whole_transcript_searches_in_reads_of_any_size() {
        const MARKERS: [&str; 6] = [
            "\n[M1] a\n",
            "[M1] a\n",
            "[M1] a",
            "a\n",
            "\n",
            "[SUP ] up\r\n",
        ];
        const TRANSCRIPT: &str = "[CON ] pid=7: x[M1] a\n[M1] a\n\
             [IPC ] console pid=1: [M1] a\n[M1] a\n[M1] a\né[SUP ] up\r\n\
             [CON ] [SUP ] up\r\n[SUP ] up\r\n[CON ] \n[M1] a\n[M1] a";
        let chars = TRANSCRIPT.chars().count();
        for marker in MARKERS {
            let pair = [marker, "[SUP ] up"];
            for steps in [
                [MarkerStep::Ordered(marker), MarkerStep::Ordered(marker)],
                [
                    MarkerStep::UnorderedGroup(&pair),
                    MarkerStep::UnorderedGroupAnywhere(&pair),
                ],
                [
                    MarkerStep::Line {
                        prefix: marker,
                        fields: &[],
                    },
                    MarkerStep::Ordered(marker),
                ],
            ] {
                for size in 1..=chars {
                    for first in 1..=size.min(8) {
                        assert_same_in_reads_of(&steps, TRANSCRIPT, first, size);
                    }
                }
            }
        }
    }

    /// #733: the scan looks for the line ends in each byte once, and reads (decodes, then
    /// searches) each line once, when it ends, however it is read. It reports a failure on the
    /// read that ends its line.
    #[test]
    fn the_failure_scan_reads_each_byte_once_even_without_line_ends() {
        let transcript = format!("ok\n{}[X] FAIL boom\nafter", "x".repeat(20_000)).into_bytes();
        let line_end = transcript.len() - "after".len();
        let mut scan = GuestFailureScan::default();
        let searched = SEARCHED.get();
        let mut found = Vec::new();
        for end in 1..=transcript.len() {
            if let Some(failure) = scan.next_in(&transcript[..end]) {
                found.push((end, failure));
            }
        }
        assert_eq!(found, [(line_end, "[X] FAIL boom".to_owned())]);
        assert_eq!(SEARCHED.get() - searched, transcript.len() + 2 * line_end);
    }

    /// A buffer that shrank breaks the contract, but is read as far as it goes.
    #[test]
    fn a_failure_scan_of_a_shrunk_transcript_does_not_panic() {
        let mut scan = GuestFailureScan::default();
        assert_eq!(scan.next_in(b"[BOOT] ok\n[KERN] ok\n"), None);
        assert_eq!(scan.next_in(b"[BOOT]"), None);
        assert_eq!(scan.next_unexpected_in("", MarkerSet::Ordered(&[])), None);
        assert_eq!(scan.scanned(), 0);
    }

    #[test]
    fn the_unexpected_failure_scan_matches_a_whole_transcript_scan() {
        let set = MarkerSet::Ordered(&["[BOOT] ok", "[FAIL] kernel stack overflow slot=1"]);
        let transcript = "[BOOT] ok \u{2014}\n[FAIL] kernel stack overflow slot=1 kind=task\n\
                          [B] FAIL-CLOSED x\n[D] FAIL now\n[E] FAIL tail";
        let mut scan = GuestFailureScan::default();
        let mut found = None;
        for (at, ch) in transcript.char_indices() {
            let prefix = &transcript[..at + ch.len_utf8()];
            if let Some(failure) = scan.next_unexpected_in(prefix, set) {
                found.get_or_insert(failure);
            }
        }
        assert_eq!(found, unexpected_guest_failure(transcript, set, false));
        assert_eq!(found.as_deref(), Some("[D] FAIL now"));
    }

    #[test]
    fn a_rescan_starts_on_a_char_boundary_far_enough_back_for_a_split_needle() {
        assert_eq!(rescan_from("abcdef", 6, 3), 4);
        assert_eq!(rescan_from("abcdef", 1, 3), 0);
        assert_eq!(rescan_from("abc", 9, 1), 3);
        // `é` is bytes 1..3: a resume point inside it moves back to its start.
        assert_eq!(rescan_from("aéz", 3, 2), 1);
    }

    #[test]
    fn unordered_group_accepts_either_order_after_cursor() {
        let steps = [
            MarkerStep::Ordered("start"),
            MarkerStep::UnorderedGroup(&["[TASK] task 1 progress=", "[TASK] task 2 progress="]),
            MarkerStep::Ordered("[M2  ] PASS"),
        ];
        let mut tracker = MarkerTracker::from_steps(&steps);
        let a = "start\n[TASK] task 2 progress=1\n[TASK] task 1 progress=1\n[M2  ] PASS\n";
        let b = "start\n[TASK] task 1 progress=1\n[TASK] task 2 progress=1\n[M2  ] PASS\n";
        assert!(tracker.consume(a));
        tracker = MarkerTracker::from_steps(&steps);
        assert!(tracker.consume(b));
    }

    #[test]
    fn unordered_group_fails_when_member_missing() {
        let steps = [
            MarkerStep::Ordered("start"),
            MarkerStep::UnorderedGroup(&["one", "two"]),
            MarkerStep::Ordered("end"),
        ];
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(!tracker.consume("start\none\nend\n"));
        assert_eq!(tracker.next_step_index(), 1);
    }

    #[test]
    fn unordered_group_anywhere_finds_early_lines_before_later_ordered_prefix() {
        let steps = [
            MarkerStep::Ordered("[LNX ] exit pid="),
            MarkerStep::UnorderedGroupAnywhere(&[
                "[TASK] task 1 progress=",
                "[TASK] task 2 progress=",
            ]),
            MarkerStep::Ordered("[M2  ] PASS"),
        ];
        let output = "[TASK] task 1 progress=1\n[TASK] task 2 progress=1\n[LNX ] exit pid=1 status=0\n[M2  ] PASS\n";
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(tracker.consume(output));
    }

    const OUTCOME_STEPS: [MarkerStep<'static>; 2] = [
        MarkerStep::Line {
            prefix: "[CRSH] recovery outcome=",
            fields: &[("outcome=", "previous-commit")],
        },
        MarkerStep::Ordered("[TEST] crash recovery PASS"),
    ];

    #[test]
    fn line_step_accepts_the_required_value() {
        let mut tracker = MarkerTracker::from_steps(&OUTCOME_STEPS);
        assert!(tracker
            .consume("[CRSH] recovery outcome=previous-commit\r\n[TEST] crash recovery PASS\n"));
        assert_eq!(tracker.mismatch(), None);
    }

    #[test]
    fn line_step_rejects_any_other_value_as_a_mismatch() {
        let mut tracker = MarkerTracker::from_steps(&OUTCOME_STEPS);
        assert!(
            !tracker.consume("[CRSH] recovery outcome=new-commit\n[TEST] crash recovery PASS\n")
        );
        let mismatch = tracker.mismatch().expect("wrong outcome is a mismatch");
        assert!(mismatch.contains("expected outcome=previous-commit, found outcome=new-commit"));
        assert!(!tracker.consume(
            "[CRSH] recovery outcome=new-commit\n[CRSH] recovery outcome=previous-commit\n[TEST] crash recovery PASS\n"
        ));
    }

    #[test]
    fn line_step_value_is_the_whole_token_not_a_prefix() {
        let steps = [MarkerStep::Line {
            prefix: "[STOR] recovered generation=",
            fields: &[("generation=", "2")],
        }];
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(!tracker.consume("[STOR] recovered generation=23\n"));
        assert!(tracker.mismatch().is_some());
    }

    #[test]
    fn line_step_waits_for_the_end_of_the_line() {
        let steps = [MarkerStep::Line {
            prefix: "[PROC] teardown pid=",
            fields: &[("resources=", "0")],
        }];
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(!tracker.consume("[PROC] teardown pid=3 resour"));
        assert_eq!(tracker.mismatch(), None);
        assert!(tracker.consume("[PROC] teardown pid=3 resources=0\n"));
    }

    #[test]
    fn line_step_checks_every_field_and_reports_a_missing_key() {
        let steps = [MarkerStep::Line {
            prefix: "[STOR] read object=alpha id=1 ",
            fields: &[("bytes=", "900"), ("match=", "yes")],
        }];
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(tracker.consume("[STOR] read object=alpha id=1 bytes=900 checksum=1 match=yes\n"));
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(!tracker.consume("[STOR] read object=alpha id=1 bytes=900 match=no\n"));
        assert!(tracker.mismatch().unwrap().contains("found match=no"));
        let mut tracker = MarkerTracker::from_steps(&steps);
        assert!(!tracker.consume("[STOR] read object=alpha id=1 bytes=900\n"));
        assert!(tracker.mismatch().unwrap().contains("found no match="));
    }
}
