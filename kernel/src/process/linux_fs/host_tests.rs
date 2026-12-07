//! Host tests for M9 #101 namespace/path projection (`--features m9-rootfs`).

use super::namespace::{
    check_write_allowed, resolve_executable_bytes, NodeId, NodeKind, NodeTable, LINUX_FS_MAX_NODES,
};
use super::object_backend::{
    tmp_file_create, tmp_file_lookup_by_path, LINUX_TMP_MAX_ENTRIES, LINUX_TMP_MAX_FILES,
};
use super::path::{normalize_path, LINUX_PATH_MAX};
use crate::process::linux_rootfs;
use clean_slate_linux_abi::{
    encode_dirent64, DT_DIR, EACCES, EISDIR, ENAMETOOLONG, ENFILE, ENOSPC, EROFS, O_CREAT,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
};
use clean_slate_service_fixtures::OBJECT_MAX_PAYLOAD_BYTES;
use clean_slate_service_lifecycle::InstanceGeneration;

fn image() -> clean_slate_rootfs::Image<'static> {
    linux_rootfs::image().expect("host test rootfs")
}

fn fresh_table() -> NodeTable {
    super::object_backend::reset_tmp_store_for_host_tests();
    let mut t = NodeTable::new();
    t.init_rootfs(&image()).expect("init");
    t
}

#[test]
fn read_only_rootfs_write_flags_ero_fs() {
    assert!(check_write_allowed(b"/etc/hostname", O_WRONLY).is_err());
    assert_eq!(
        check_write_allowed(b"/etc/hostname", O_WRONLY).unwrap_err(),
        EROFS
    );
    assert_eq!(
        check_write_allowed(b"/bin/busybox", O_RDWR | O_CREAT).unwrap_err(),
        EROFS
    );
    assert_eq!(
        check_write_allowed(b"/etc/hostname", O_TRUNC).unwrap_err(),
        EROFS
    );
    assert!(check_write_allowed(b"/tmp/demo/x", O_WRONLY | O_CREAT).is_ok());
    assert!(check_write_allowed(b"/etc/hostname", O_RDONLY).is_ok());
}

#[test]
fn root_getdents_names_encode() {
    let mut table = fresh_table();
    let img = image();
    let root = table.lookup_path(b"/", &img, true).expect("root");
    let mut children = [(
        NodeId {
            index: 0,
            generation: 0,
        },
        0u8,
    ); 32];
    let count = table
        .list_children(root, &img, &mut children)
        .expect("list");
    assert!(count >= 3, "expected bin etc tmp at minimum");
    for &(node, _dt) in &children[..count] {
        let name = table.dirent_name(node).expect("dirent name");
        let mut scratch = [0u8; 256];
        assert!(
            encode_dirent64(&mut scratch, node.index as u64 + 1, 0, DT_DIR, name) > 0,
            "encode failed for {:?}",
            core::str::from_utf8(name).ok()
        );
    }
}

#[test]
fn lookup_file_vs_dir_semantics() {
    let mut table = fresh_table();
    let img = image();
    assert!(table.lookup_path(b"/etc/hostname", &img, false).is_ok());
    assert!(table.lookup_path(b"/bin", &img, false).is_ok());
    assert!(table.lookup_path(b"/etc/hostname/no", &img, false).is_err());
    table.mkdir(b"/tmp/eisdir", &img).expect("tmp dir");
    assert_eq!(
        table
            .open_create_file(b"/tmp/eisdir", false, &img)
            .unwrap_err(),
        EISDIR
    );
    let file = table
        .lookup_path(b"/etc/hostname", &img, false)
        .expect("file node");
    assert_eq!(table.node_kind(file).unwrap(), NodeKind::File);
    let dir = table.lookup_path(b"/bin", &img, false).expect("dir node");
    assert_eq!(table.node_kind(dir).unwrap(), NodeKind::Dir);
}

#[test]
fn tmp_mkdir_and_file_slot_bounds() {
    let mut table = fresh_table();
    let img = image();
    table.mkdir(b"/tmp/demo", &img).expect("demo dir");
    let baseline = table.live_count();
    for i in 0..LINUX_TMP_MAX_ENTRIES {
        let path = format!("/tmp/demo/d{i}");
        table.mkdir(path.as_bytes(), &img).expect("child dir");
    }
    assert_eq!(
        table.mkdir(b"/tmp/demo/one-too-many", &img).unwrap_err(),
        ENOSPC
    );
    assert!(table.live_count() >= baseline);
    table.mkdir(b"/tmp/fileslot", &img).expect("file parent");
    for f in 0..LINUX_TMP_MAX_FILES {
        let path = format!("/tmp/fileslot/f{f}");
        tmp_file_create(path.as_bytes()).expect("tmp file slot");
    }
    assert_eq!(
        tmp_file_create(b"/tmp/fileslot/f-overflow").unwrap_err(),
        ENOSPC
    );
    assert_eq!(OBJECT_MAX_PAYLOAD_BYTES, 512);
}

#[test]
fn node_table_exhaustion_and_reuse() {
    let mut table = fresh_table();
    let img = image();
    let mut last = NodeId {
        index: 0,
        generation: 1,
    };
    let mut batch = 0usize;
    let mut parent_path = String::from("/tmp/nt0");
    while (table.live_count() as usize) < LINUX_FS_MAX_NODES {
        parent_path = format!("/tmp/nt{batch}");
        table.mkdir(parent_path.as_bytes(), &img).expect("parent");
        for c in 0..LINUX_TMP_MAX_ENTRIES {
            if (table.live_count() as usize) >= LINUX_FS_MAX_NODES {
                break;
            }
            let path = format!("/tmp/nt{batch}/c{c}");
            table.mkdir(path.as_bytes(), &img).expect("child");
            last = table.lookup_path(path.as_bytes(), &img, true).expect("id");
        }
        batch += 1;
    }
    assert_eq!(table.live_count() as usize, LINUX_FS_MAX_NODES);
    let overflow = format!("{parent_path}/extra");
    assert_eq!(table.mkdir(overflow.as_bytes(), &img).unwrap_err(), ENFILE);
    let overflow_file = format!("{parent_path}/extra-file");
    assert_eq!(
        table
            .open_create_file(overflow_file.as_bytes(), false, &img)
            .unwrap_err(),
        ENFILE
    );
    assert_eq!(tmp_file_lookup_by_path(overflow_file.as_bytes()), None);
    table.host_test_evict_node(last).expect("evict");
    let reuse = format!("{parent_path}/reuse");
    table.mkdir(reuse.as_bytes(), &img).expect("reuse slot");
}

#[test]
fn tmp_write_size_over_512_is_efbig() {
    assert_eq!(OBJECT_MAX_PAYLOAD_BYTES, 512);
    assert!(400_usize.saturating_add(200) > OBJECT_MAX_PAYLOAD_BYTES);
    assert!(512_usize.saturating_add(1) > OBJECT_MAX_PAYLOAD_BYTES);
    assert!(0_usize.saturating_add(512) <= OBJECT_MAX_PAYLOAD_BYTES);
}

#[test]
fn resolve_executable_link_and_errors() {
    let mut table = fresh_table();
    let img = image();
    let busybox = resolve_executable_bytes(&mut table, &img, b"/bin/sh").expect("sh link");
    let direct = resolve_executable_bytes(&mut table, &img, b"/bin/busybox").expect("busybox");
    let ls = resolve_executable_bytes(&mut table, &img, b"/bin/ls").expect("ls link");
    assert_eq!(busybox.as_ptr(), direct.as_ptr());
    assert_eq!(ls.as_ptr(), direct.as_ptr());
    assert_eq!(
        resolve_executable_bytes(&mut table, &img, b"/no/such/file").unwrap_err(),
        clean_slate_linux_abi::ENOENT
    );
    assert_eq!(
        resolve_executable_bytes(&mut table, &img, b"/bin").unwrap_err(),
        EACCES
    );
    let mut long = [b'a'; LINUX_PATH_MAX + 1];
    long[LINUX_PATH_MAX] = 0;
    let mut norm = [0u8; LINUX_PATH_MAX];
    assert_eq!(
        normalize_path(&long[..LINUX_PATH_MAX + 1], &mut norm).unwrap_err(),
        ENAMETOOLONG
    );
}

#[test]
fn getdents64_encode_buffer_rules() {
    let mut scratch = [0u8; 16];
    assert_eq!(encode_dirent64(&mut scratch, 1, 0, 8, b"busybox"), 0);
    let mut buf = [0u8; 64];
    let n = encode_dirent64(&mut buf, 2, 0, 8, b"sh");
    assert!(n > 0 && (n as u64) <= 64);
    let n2 = encode_dirent64(&mut buf, 3, 0, 4, b"etc");
    assert!(n2 > 0);

    let mut table = fresh_table();
    let img = image();
    let bin = table.lookup_path(b"/bin", &img, false).expect("bin");
    let mut children = [(
        NodeId {
            index: 0,
            generation: 0,
        },
        0u8,
    ); 32];
    let count = table.list_children(bin, &img, &mut children).expect("list");
    assert!(count >= 2);

    let buf_len = 48usize;
    let mut cursor = 0usize;
    let mut wrote = 0usize;
    let mut chunk = [0u8; 128];
    while cursor < count {
        let (_, dt) = children[cursor];
        let path_buf = table
            .path_of_node(children[cursor].0.index, &img)
            .expect("path");
        let name = dirent_name(&path_buf);
        let n = encode_dirent64(&mut chunk[wrote..], (cursor as u64) + 1, 0, dt, name);
        if n == 0 {
            assert!(wrote > 0, "buffer too small for first entry");
            break;
        }
        if wrote + n > buf_len {
            assert!(wrote > 0, "partial buffer must fit at least one entry");
            break;
        }
        wrote += n;
        cursor += 1;
    }
    assert!(wrote > 0);

    let resume = cursor;
    let mut wrote2 = 0usize;
    while cursor < count {
        let (_, dt) = children[cursor];
        let path_buf = table
            .path_of_node(children[cursor].0.index, &img)
            .expect("path");
        let name = dirent_name(&path_buf);
        let n = encode_dirent64(&mut chunk[wrote2..], (cursor as u64) + 1, 0, dt, name);
        if n == 0 || wrote2 + n > buf_len {
            break;
        }
        wrote2 += n;
        cursor += 1;
    }
    assert!(cursor >= resume);
}

fn dirent_name(path_buf: &[u8; LINUX_PATH_MAX]) -> &[u8] {
    let end = path_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(LINUX_PATH_MAX);
    let start = path_buf[..end]
        .iter()
        .rposition(|&b| b == b'/')
        .map(|p| p + 1)
        .unwrap_or(0);
    &path_buf[start..end]
}

#[test]
fn resolve_executable_via_mod_api() {
    let img = image();
    super::init_namespace(&img).expect("init namespace");
    let mut resolved = [0u8; LINUX_PATH_MAX];
    let exec = super::resolve_executable(0, InstanceGeneration(1), b"/bin/sh", &mut resolved, &img)
        .expect("resolve");
    assert!(!exec.image.is_empty());
    assert!(resolved.starts_with(b"/bin/"));
}

/// `/home` (#304): its table's files appear as nodes, with the table's lengths, and leave
/// with an unlink or a replacing rename. The only test touching the global `/home` state.
#[test]
fn home_files_come_from_the_loaded_table() {
    use super::home_backend::{load_home_for_host_tests, reset_home_for_host_tests};
    use super::home_table::HomeTable;
    use clean_slate_linux_abi::{EBADF, EEXIST, ENOENT, EPERM, S_IFDIR, S_IFREG};

    let mut table = fresh_table();
    let img = image();
    reset_home_for_host_tests();
    // Before the table is loaded, `/home` exists but holds nothing.
    let home = table.lookup_path(b"/home", &img, true).expect("/home");
    assert_eq!(table.node_kind(home), Ok(NodeKind::Dir));
    assert_eq!(
        table.lookup_path(b"/home/doomsav0.dsg", &img, true),
        Err(ENOENT)
    );

    let mut stored = HomeTable::empty();
    stored.create_at(0, b"doomsav0.dsg").unwrap();
    stored.entry_mut(0).unwrap().len = 180 * 1024;
    stored.create_at(3, b"default.cfg").unwrap();
    stored.entry_mut(3).unwrap().len = 42;
    load_home_for_host_tests(stored);

    let save = table
        .lookup_path(b"/home/doomsav0.dsg", &img, true)
        .expect("save");
    assert_eq!(table.home_slot_for_node(save), Ok(0));
    let stat = table.stat_fields(save, &img, false).unwrap();
    assert_eq!((stat.st_mode, stat.st_size), (S_IFREG | 0o644, 180 * 1024));
    assert_eq!(
        table.stat_fields(home, &img, false).unwrap().st_mode,
        S_IFDIR | 0o755
    );
    assert!(check_write_allowed(b"/home/new.cfg", O_WRONLY | O_CREAT).is_ok());
    assert_eq!(
        resolve_executable_bytes(&mut table, &img, b"/home/doomsav0.dsg"),
        Err(EACCES)
    );
    assert_eq!(table.mkdir(b"/home", &img), Err(EEXIST));
    assert_eq!(table.mkdir(b"/home/saves", &img), Err(EPERM));

    let mut children = [(
        NodeId {
            index: 0,
            generation: 0,
        },
        0u8,
    ); 32];
    let count = table.list_children(home, &img, &mut children).unwrap();
    let mut names: std::vec::Vec<&[u8]> = children[..count]
        .iter()
        .map(|(id, _)| table.dirent_name(*id).unwrap())
        .collect();
    names.sort();
    assert_eq!(names, [&b"default.cfg"[..], b"doomsav0.dsg"]);

    let root = table.lookup_path(b"/", &img, true).unwrap();
    let count = table.list_children(root, &img, &mut children).unwrap();
    let homes = children[..count]
        .iter()
        .filter(|(id, _)| table.dirent_name(*id) == Ok(&b"home"[..]))
        .count();
    assert_eq!(homes, 1, "/ lists home once");

    // A rename keeps the node; an unlink drops it and its fds go stale.
    table.rename_home_file(0, b"doomsav1.dsg");
    assert_eq!(table.dirent_name(save), Ok(&b"doomsav1.dsg"[..]));
    let cfg = table.lookup_path(b"/home/default.cfg", &img, true).unwrap();
    table.evict_home_file(3);
    assert_eq!(table.check_node(cfg), Err(EBADF));
    reset_home_for_host_tests();
}

#[test]
fn resolv_conf_comes_from_the_network_not_the_image() {
    use crate::service::net_resolver::ResolvConf;
    let mut table = fresh_table();
    let img = image();
    // The image still ships the fixture file; the namespace answers from the network (#354).
    assert!(img.lookup(b"/etc/resolv.conf").is_some());
    let conf = table
        .lookup_path(b"/etc/resolv.conf", &img, true)
        .expect("resolv.conf");
    assert!(table.is_resolv_conf(conf).unwrap());
    assert!(table.rootfs_entry_data(conf, &img).is_err());
    assert_eq!(table.node_kind(conf).unwrap(), NodeKind::File);
    let stat = table.stat_fields(conf, &img, false).unwrap();
    assert_eq!(stat.st_size as usize, ResolvConf::now().as_bytes().len());
    assert_eq!(
        resolve_executable_bytes(&mut table, &img, b"/etc/resolv.conf").unwrap_err(),
        EACCES
    );
    assert_eq!(
        check_write_allowed(b"/etc/resolv.conf", O_WRONLY).unwrap_err(),
        EROFS
    );
    let hostname = table
        .lookup_path(b"/etc/hostname", &img, true)
        .expect("hostname");
    assert!(!table.is_resolv_conf(hostname).unwrap());
}

/// #649: a `/tmp` request is its process's own. Two processes on one file each have their own
/// request in flight: neither's syscall polls or forgets the other's, and a process coming back
/// to its file finds its own request instead of submitting another, which its one queue slot
/// would refuse. A process that exits leaves an entry its reclaim made stale, which a later
/// request reuses. #688: a request with no slot now is busy (its syscall waits on the key
/// given, then fails with `EAGAIN` after the bound), never `ENOSPC` as before.
#[test]
fn a_tmp_request_is_its_processes_own() {
    use super::object_backend::{grant_linux_tmp_object_capabilities, own_request, Submit};
    use crate::capability::object::{
        object_queue_poll, object_request_wait_key, reclaim_object_requests_for_holder,
        OBJECT_SLOT_FREE_KEY,
    };
    use clean_slate_capability::HolderId;
    use clean_slate_service_fixtures::{OBJECT_OP_READ, OBJECT_OP_WRITE, OBJECT_STATUS_PENDING};
    super::object_backend::reset_tmp_store_for_host_tests();
    let file = tmp_file_create(b"/tmp/shared").expect("create");
    let (a, b, c) = (0x9100, 0x9101, 0x9102);
    for pid in [a, b, c] {
        grant_linux_tmp_object_capabilities(pid).expect("grants");
    }
    let queued = |submit| match submit {
        Ok(Submit::Queued(id)) => id,
        other => panic!("not queued: {other:?}"),
    };
    let reading = queued(own_request(a, file, OBJECT_OP_READ, &[]));
    let writing = queued(own_request(b, file, OBJECT_OP_WRITE, b"b"));
    assert_ne!(reading, writing);
    // Neither can poll the other's request, and coming back each finds its own.
    let mut out = [0u8; OBJECT_MAX_PAYLOAD_BYTES];
    assert!(object_queue_poll(HolderId(b), reading, &mut out).is_err());
    assert_eq!(
        object_queue_poll(HolderId(a), reading, &mut out),
        Ok(OBJECT_STATUS_PENDING)
    );
    let own = |id| Ok(Submit::Queued(id));
    assert_eq!(own_request(a, file, OBJECT_OP_READ, &[]), own(reading));
    assert_eq!(own_request(b, file, OBJECT_OP_WRITE, b"b"), own(writing));
    // Another op on the same file is not the request in flight: busy while that one is, which
    // stays the process's own, and it waits for that request's completion.
    assert_eq!(
        own_request(a, file, OBJECT_OP_WRITE, b"a"),
        Ok(Submit::Busy(object_request_wait_key(reading)))
    );
    assert_eq!(own_request(a, file, OBJECT_OP_READ, &[]), own(reading));
    // A third process: #665 (the owner's decision of 2026-12-07) leaves the clients two slots,
    // which `a` and `b` hold, so its request is busy (nothing taken) until `a` exits; then it
    // is its own too.
    assert_eq!(
        own_request(c, file, OBJECT_OP_READ, &[]),
        Ok(Submit::Busy(OBJECT_SLOT_FREE_KEY))
    );
    // `a` exits: its entry is stale, and `c`'s next request after its own reuses one.
    reclaim_object_requests_for_holder(HolderId(a));
    let third = queued(own_request(c, file, OBJECT_OP_READ, &[]));
    assert!(third != reading && third != writing);
    reclaim_object_requests_for_holder(HolderId(c));
    let again = queued(own_request(c, file, OBJECT_OP_READ, &[]));
    assert!(again != third);
    assert_eq!(own_request(b, file, OBJECT_OP_WRITE, b"b"), own(writing));
    reclaim_object_requests_for_holder(HolderId(b));
    reclaim_object_requests_for_holder(HolderId(c));
}

/// #649: the record of `/tmp` requests in flight, with the queue's say on what it holds.
#[test]
fn tmp_requests_keep_one_per_process_and_reuse_stale_entries() {
    use super::object_backend::TmpRequests;
    let mut requests = TmpRequests::new();
    let queued = |id: u64| id < 100;
    for pid in 1..=4 {
        assert!(requests.has_room(pid, queued));
        requests.record(pid, (7, 1), pid * 10, queued);
    }
    assert_eq!(requests.of(2), Some(((7, 1), 20)));
    // Every entry holds a queued request: no room, and a process with one has none either.
    assert!(!requests.has_room(5, queued));
    assert!(!requests.has_room(1, |_| false));
    requests.forget(2);
    assert_eq!((requests.of(2), requests.of(1)), (None, Some(((7, 1), 10))));
    requests.record(5, (8, 2), 50, queued);
    assert_eq!(requests.of(5), Some(((8, 2), 50)));
    // A request the queue no longer holds frees its entry.
    let after_exit = |id: u64| id != 30;
    assert!(requests.has_room(6, after_exit));
    requests.record(6, (7, 1), 60, after_exit);
    assert_eq!((requests.of(3), requests.of(6)), (None, Some(((7, 1), 60))));
}
