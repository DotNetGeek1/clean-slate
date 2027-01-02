//! #828, joined host tests on the harness of [`super`]: `cp`, `>`, `>>` and Settings leave a file
//! old or new, never a part of each, whatever request the storage service crashes at and whenever
//! another program commits. The file a replacement is written to first is gone afterwards, or the
//! shell's message names it. A file of the person's that has its name is never changed.

use super::*;

use clean_slate_block::fault_device::FailedFlush;

/// The person's own file, under the first name the shell would take.
const THEIRS: &[u8] = b".nsh-saving";

fn seeded(sys: &mut Process<'_>) {
    with_files(sys);
    with_note(sys);
    seed(sys, HOME, b"small", &bytes(b'o', 2));
    seed(sys, HOME, THEIRS, &bytes(b'p', 10));
    HOME.create_file(sys, b"empty").unwrap();
}

/// The whole of `name` in `folder`.
fn held(sys: &mut Process<'_>, folder: Folder, name: &[u8]) -> String {
    let Ok(record) = folder.lookup(sys, name) else {
        return "no file".to_string();
    };
    let mut out = bytes(0, record.len as usize);
    let read = folder.file(&record).read_at(sys, 0, &mut out).unwrap();
    assert_eq!(read, out.len());
    shape(&out)
}

/// The shell's files for replacing another one that are still there.
fn temps(sys: &mut Process<'_>) -> Vec<String> {
    let mut entries = HOME.entries();
    let mut out = Vec::new();
    while let Some(entry) = entries.next(sys) {
        let name = String::from_utf8(entry.unwrap().name().to_vec()).unwrap();
        if name.starts_with(".nsh-saving") && name.as_bytes() != THEIRS {
            out.push(name);
        }
    }
    out
}

/// One command and the file it changes: `old` is every state that is not new.
struct Case {
    command: String,
    folder: Folder,
    name: &'static [u8],
    old: &'static [&'static str],
    new: String,
}

fn case(
    command: String,
    folder: Folder,
    name: &'static [u8],
    old: &'static [&'static str],
    new: &str,
) -> Case {
    let new = new.to_string();
    Case {
        command,
        folder,
        name,
        old,
        new,
    }
}

fn cases() -> Vec<Case> {
    let (long, short) = ("n".repeat(1300), "n".repeat(300));
    let old = &["700xo"];
    std::vec![
        case("cp source file".into(), HOME, b"file", old, "1300xn"),
        case("cp small file".into(), HOME, b"file", old, "2xo"),
        case("cp empty file".into(), HOME, b"file", old, ""),
        case("cp source empty".into(), HOME, b"empty", &[""], "1300xn"),
        case(
            "cp source made".into(),
            HOME,
            b"made",
            &["no file"],
            "1300xn"
        ),
        case(
            "cp source Documents/note".into(),
            DOCUMENTS_FOLDER,
            b"note",
            old,
            "1300xn"
        ),
        case(
            "cp source Documents/".into(),
            DOCUMENTS_FOLDER,
            b"source",
            &["no file"],
            "1300xn"
        ),
        case(
            format!("echo -n {long} > file"),
            HOME,
            b"file",
            old,
            "1300xn"
        ),
        case(
            format!("echo -n {short} > file"),
            HOME,
            b"file",
            old,
            "300xn"
        ),
        case("echo -n > file".into(), HOME, b"file", old, ""),
        case("echo -n > empty".into(), HOME, b"empty", &[""], ""),
        case("echo -n >> empty".into(), HOME, b"empty", &[""], ""),
        case("echo -n >> file".into(), HOME, b"file", old, "700xo"),
        case(
            format!("echo -n {short} > Documents/note"),
            DOCUMENTS_FOLDER,
            b"note",
            old,
            "300xn"
        ),
        // A file that is not there is made before the command runs.
        case(
            format!("echo -n {long} > made"),
            HOME,
            b"made",
            &["no file", ""],
            "1300xn"
        ),
        case(
            format!("echo -n {short} > empty"),
            HOME,
            b"empty",
            &[""],
            "300xn"
        ),
        case(
            format!("echo -n {short} >> file"),
            HOME,
            b"file",
            old,
            "700xo 300xn"
        ),
        case(
            format!("echo -n {long} >> file"),
            HOME,
            b"file",
            old,
            "700xo 1300xn"
        ),
    ]
}

/// The command, with storage crashing and another program committing; what must hold then.
fn check(case: &Case, disk: &Disk, crashes: &[(usize, When)], other_commits: Option<usize>) {
    let mut machine = Machine::from(disk);
    machine.arm(crashes);
    machine.other_commits = other_commits;
    let told = line(&mut machine.client(), &case.command);
    machine.crashes.clear();
    machine.crash();
    let sys = &mut Process::new(&mut machine, READER);
    let file = held(sys, case.folder, case.name);
    let short: String = case.command.chars().take(30).collect();
    let temps = temps(sys);
    let what = format!("{short} {crashes:?} {other_commits:?}: {told:?} {file} {temps:?}");
    let message = told.as_ref().err().map_or("", String::as_str);
    assert!(
        file == case.new || (told.is_err() && case.old.contains(&file.as_str())),
        "{what}"
    );
    assert!(!message.contains("unchanged"), "{what}");
    for temp in temps {
        assert!(
            message.contains(&format!("({temp} may be left in the home folder")),
            "{what}"
        );
    }
    assert_eq!(held(sys, HOME, THEIRS), "10xp", "{what}");
    assert_eq!(held(sys, HOME, b"source"), "1300xn", "{what}");
}

/// The requests of `case`, which works when nothing goes wrong.
fn requests(case: &Case, disk: &Disk) -> Vec<u64> {
    let mut machine = Machine::from(disk);
    line(&mut machine.client(), &case.command).unwrap();
    let sent = machine.ops.clone();
    assert_eq!(temps(&mut machine.client()), Vec::<String>::new());
    let file = machine.durable(|sys| held(sys, case.folder, case.name));
    assert_eq!(file, case.new);
    sent
}

#[test]
fn the_shell_replaces_a_file_whole_or_keeps_it() {
    let disk = Machine::disk(|machine| seeded(&mut machine.client()));
    for case in cases() {
        let sent = requests(&case, &disk).len();
        for commit in (0..sent).map(Some).chain([None]) {
            check(&case, &disk, &[], commit);
            for at in 0..sent {
                for when in WHENS {
                    check(&case, &disk, &[(at, when)], commit);
                }
            }
        }
    }
}

/// A second crash, at any later request: also while the shell removes what it made. `Idle` ends as
/// `Before` does.
#[test]
fn two_crashes_leave_no_file_the_shell_does_not_name() {
    let disk = Machine::disk(|machine| seeded(&mut machine.client()));
    for case in cases() {
        let sent = requests(&case, &disk).len();
        for first in 0..sent {
            for second in first + 1..sent + 6 {
                for (when, then) in [
                    (When::Before, When::Before),
                    (When::Before, When::After),
                    (When::After, When::Before),
                    (When::After, When::After),
                ] {
                    check(&case, &disk, &[(first, when), (second, then)], None);
                }
            }
        }
    }
}

/// Output too long for one request goes beside the file, for `>>` with the old bytes copied first.
/// Storage crashes at one request, in each of the three ways, right after another program's commit
/// before that request: for `>>` at every request; for `>`, whose writes are all alike, at every
/// request that is no `WRITE_AT` and at the first, the middle and the last `WRITE_AT`.
#[test]
fn a_long_append_is_whole_or_says_so() {
    const LONG: usize = 131_072 + 1;
    let setup = |machine: &mut Machine| seeded(&mut machine.client());
    let disk = Machine::with_blocks(4096).left_by(setup);
    let text = "n".repeat(LONG);
    for (sign, new) in [
        (">>", format!("700xo {LONG}xn")),
        (">", format!("{LONG}xn")),
    ] {
        let command = format!("echo -n {text} {sign} file");
        let case = Case {
            command,
            folder: HOME,
            name: b"file",
            old: &["700xo"],
            new,
        };
        let sent = requests(&case, &disk);
        let writes: Vec<usize> = (0..sent.len())
            .filter(|at| sent[*at] == OBJECT_OP_WRITE_AT)
            .collect();
        assert!(writes.len() > LONG / 512);
        let some = [0, writes.len() / 2, writes.len() - 1].map(|n| writes[n]);
        for at in 0..sent.len() {
            if sign == ">" && writes.contains(&at) && !some.contains(&at) {
                continue;
            }
            for when in WHENS {
                check(&case, &disk, &[(at, when)], Some(at));
            }
        }
    }
    // Another shell adds to the file while the old bytes are copied: its output stays.
    let mut machine = Machine::from(&disk);
    machine.other_line = Some((20, "echo -n xxx >> file".to_string()));
    assert_eq!(
        line(&mut machine.client(), &format!("echo -n {text} >> file")),
        Err("nsh: file: the file was changed meanwhile".to_string())
    );
    assert_eq!(temps(&mut machine.client()), Vec::<String>::new());
    let file = machine.durable(|sys| held(sys, HOME, b"file"));
    assert_eq!(file, "700xo 3xx");
    // One byte less goes in one request.
    let mut machine = Machine::from(&disk);
    line(
        &mut machine.client(),
        &format!("echo -n {} >> file", &text[1..]),
    )
    .unwrap();
    assert_eq!(
        machine
            .ops
            .iter()
            .filter(|op| **op == OBJECT_OP_WRITE_AT)
            .count(),
        1
    );
    let file = machine.durable(|sys| held(sys, HOME, b"file"));
    assert_eq!(file, format!("700xo {}xn", LONG - 1));
}

#[test]
fn settings_replaces_its_record_whole_or_keeps_it() {
    let disk = Machine::disk(|machine| {
        let sys = &mut machine.client();
        STATE.ensure(sys).unwrap();
        told(StateDir::new(sys, STATE).write(&bytes(b'o', 40))).unwrap();
    });
    let run = |crash: Option<(usize, When)>, commit| {
        let mut machine = Machine::from(&disk);
        machine.arm(crash.as_slice());
        machine.other_commits = commit;
        let told = save_settings(&mut machine.client(), 30);
        (told, machine.ops.len(), machine.durable(settings))
    };
    let (_, sent, _) = run(None, None);
    for commit in (0..sent).map(Some).chain([None]) {
        for at in 0..sent {
            for when in WHENS {
                let (told, _, record) = run(Some((at, when)), commit);
                assert!(
                    record == "len 30 30xn" || (told.is_err() && record == "len 40 40xo"),
                    "{commit:?} {at} {when:?}: {told:?} {record}"
                );
            }
        }
    }
}

/// Another shell changes the same file before any request of this one's command. Each row: the
/// two commands, every state the file can end in, and whether each of them is met.
#[test]
fn two_shells_that_change_one_file_lose_no_old_bytes() {
    let long = "x".repeat(900);
    let text = "n".repeat(300);
    let rows: [(String, String, &[u8], &[&str]); 6] = [
        (
            "cp source file".into(),
            format!("echo -n {long} > file"),
            b"file",
            &["1300xn"],
        ),
        (
            format!("echo -n {text} > file"),
            "cp source file".into(),
            b"file",
            &["1300xn", "300xn"],
        ),
        (
            format!("echo -n {text} > file"),
            format!("echo -n {long} > file"),
            b"file",
            &["900xx", "300xn"],
        ),
        // Two outputs to a file that was empty: the one mix there is, of new bytes only.
        (
            format!("echo -n {text} > empty"),
            format!("echo -n {long} > empty"),
            b"empty",
            &["300xn", "900xx", "300xn 600xx"],
        ),
        (
            format!("echo -n {text} >> file"),
            format!("echo -n {long} >> file"),
            b"file",
            &[
                "700xo 900xx 300xn",
                "700xo 300xn 600xx",
                "700xo 300xn 900xx",
            ],
        ),
        (
            format!("echo -n {text} >> file"),
            format!("echo -n {long} > file"),
            b"file",
            &["900xx", "900xx 300xn"],
        ),
    ];
    let disk = Machine::disk(|machine| seeded(&mut machine.client()));
    for (ours, theirs, name, states) in rows {
        let sent = {
            let mut machine = Machine::from(&disk);
            line(&mut machine.client(), &ours).unwrap();
            machine.ops.len()
        };
        let mut met: Vec<String> = Vec::new();
        for at in 0..sent {
            let mut machine = Machine::from(&disk);
            machine.other_line = Some((at, theirs.clone()));
            let told = line(&mut machine.client(), &ours);
            assert_eq!(temps(&mut machine.client()), Vec::<String>::new());
            let file = machine.durable(|sys| held(sys, HOME, name));
            let what = format!("{at}: {told:?} {file}");
            assert!(states.contains(&file.as_str()), "{what}");
            // Told of an error, this shell wrote nothing.
            assert!(
                told.is_ok() || file == "900xx" || file == "1300xn",
                "{what}"
            );
            // The mix is made only by a write between the last look-up and the request after it.
            if file == "300xn 600xx" {
                assert_eq!(at, sent - 2, "{what}");
            }
            met.push(file);
        }
        for state in states {
            assert!(met.iter().any(|file| file == state), "{state}: {met:?}");
        }
    }
}

/// Home holds as many files as it may: nothing can be made beside the old file, which is kept. One
/// file less, and there is room.
#[test]
fn without_room_for_one_more_file_the_old_one_is_kept() {
    let disk = Machine::disk(|machine| {
        let sys = &mut machine.client();
        with_files(sys);
        let mut count = 0;
        while HOME
            .create_file(sys, format!("fill-{count}").as_bytes())
            .is_ok()
        {
            count += 1;
        }
    });
    let refused = "not enough free space to replace file safely; it is unchanged";
    for (command, message) in [
        ("cp source file", format!("nsh: cp: source: {refused}")),
        ("echo n > file", format!("nsh: file: {refused}")),
        (
            "cp source made",
            "nsh: cp: source: no space left in storage".to_string(),
        ),
    ] {
        let mut machine = Machine::from(&disk);
        assert_eq!(line(&mut machine.client(), command), Err(message));
        assert_eq!(temps(&mut machine.client()), Vec::<String>::new());
        let files = machine.durable(file_and_source);
        assert_eq!(files, "700xo; 1300xn", "{command}");
        let mut machine = Machine::from(&disk);
        line(&mut machine.client(), "rm fill-0").unwrap();
        assert_eq!(line(&mut machine.client(), command), Ok(()), "{command}");
    }
}

/// A command that writes nothing says that the file is as it is: also when another program has
/// only staged that, and storage crashes right after the command.
#[test]
fn empty_output_makes_what_the_file_holds_durable() {
    let disk = Machine::disk(|machine| seeded(&mut machine.client()));
    for command in ["echo -n > file", "echo -n >> file"] {
        let mut machine = Machine::from(&disk);
        let sys = &mut machine.other();
        let file = HOME.lookup(sys, b"file").unwrap();
        HOME.file(&file).truncate(sys, 0).unwrap();
        assert_eq!(line(&mut machine.client(), command), Ok(()));
        let file = machine.durable(|sys| held(sys, HOME, b"file"));
        assert_eq!(file, "", "{command}");
    }
}

/// The rename of a `cp` is carried out and its commit fails. One commit more makes it durable, and
/// the copy is done; when that fails too, the message says that the outcome is not known. Storage
/// crashes right after the command, so what was only staged is lost.
#[test]
fn a_rename_whose_commit_fails_is_committed_again() {
    /// The flushes of one commit: the data, and then the block that names it.
    const FLUSHES: u64 = 2;
    let disk = Machine::disk(|machine| seeded(&mut machine.client()));
    let run = |failed: &[u64]| {
        let mut machine = Machine::from(&disk);
        let store = machine.store.take().unwrap().into_inner();
        let (device, faults) = (store.fault_device(), store.controller());
        machine.store = Some(ObjectStore::mount(store).unwrap());
        // The copy commits twice: the create, and the rename.
        let rename = faults.flush_count() + FLUSHES;
        device.configure(|config| {
            config.failed_flushes = failed
                .iter()
                .map(|after| FailedFlush {
                    flush: usize::try_from(rename + after).unwrap(),
                    error: BlockIoError::Transport(BlockTransportError::ResetRequired),
                })
                .collect();
        });
        let told = line(&mut machine.client(), "cp source file");
        let last = machine.ops[machine.ops.len() - 2..].to_vec();
        let flushes = faults.flush_count() - rename;
        machine.crash();
        let sys = &mut Process::new(&mut machine, READER);
        (told, last, flushes, held(sys, HOME, b"file"), temps(sys))
    };
    let (told, last, flushes, file, _) = run(&[]);
    assert_eq!((told, flushes, file.as_str()), (Ok(()), FLUSHES, "1300xn"));
    assert_eq!(last, [OBJECT_OP_LOOKUP, OBJECT_OP_RENAME]);

    let (told, last, _, file, left) = run(&[0]);
    assert_eq!((told, file.as_str()), (Ok(()), "1300xn"));
    assert_eq!(last, [OBJECT_OP_LOOKUP, OBJECT_OP_COMMIT]);
    assert_eq!(left, Vec::<String>::new());

    let (told, _, _, file, left) = run(&[0, 1]);
    let message = told.unwrap_err();
    assert!(message.contains("it is not known which"), "{message}");
    assert_eq!(file, "700xo", "the crash undid the rename");
    assert_eq!(left, [".nsh-saving-2"]);
    assert!(
        message.contains("(.nsh-saving-2 may be left in the home folder"),
        "{message}"
    );
}

/// Another program moves a file of its own over the target while `>` writes the new one: that file
/// stays. Before each request from the making of the new file to the look-up before the rename.
#[test]
fn a_file_moved_over_the_target_meanwhile_is_not_replaced() {
    let disk = Machine::disk(|machine| {
        let sys = &mut machine.client();
        seeded(sys);
        seed(sys, HOME, b"letter", &bytes(b'l', 50));
    });
    let command = format!("echo -n {} > file", "n".repeat(1300));
    let ops = {
        let mut machine = Machine::from(&disk);
        line(&mut machine.client(), &command).unwrap();
        machine.ops.clone()
    };
    let made = ops.iter().position(|op| *op == OBJECT_OP_CREATE_FILE);
    let looked_up = ops.len() - 2;
    assert_eq!(ops[looked_up..], [OBJECT_OP_LOOKUP, OBJECT_OP_RENAME]);
    for at in made.unwrap()..=looked_up {
        let mut machine = Machine::from(&disk);
        machine.other_line = Some((at, "mv letter file".to_string()));
        let told = line(&mut machine.client(), &command);
        let refused = "nsh: file: another file has this name now".to_string();
        assert_eq!(told, Err(refused), "{at}");
        assert_eq!(temps(&mut machine.client()), Vec::<String>::new(), "{at}");
        let file = machine.durable(|sys| held(sys, HOME, b"file"));
        assert_eq!(file, "50xl", "{at}");
    }
}
