//! Granular ports of the `live-sftp` suite cases the parity ledger
//! (`docs/upstream-parity.json`, suite `engine-sftp`) cites, plus the
//! change-guards proving where this build diverges from the upstream case
//! until the gap is closed. Each upstream-mirroring test carries the
//! upstream case of the same name; tests carrying that name are what the
//! ledger cites as evidence. Everything runs against the shared in-memory
//! mock SSH/SFTP server — the same one the `proto-ssh` suite uses — driving
//! the script interpreter end to end.
//!
//! Unguarded SFTP uploads stay refused by design ("Unguarded SFTP/FTP
//! uploads are disabled; ..."). Scripts that must overwrite on the server
//! opt into the explicitly acknowledged staged publish
//! (`option sftpriskypublish on`): a fresh copy is staged under a
//! name this client created exclusively and published onto the destination
//! by rename (atomic where the server has `posix-rename`). The destination
//! is never unlinked first. The acknowledged mode covers `put`,
//! `synchronize` and `keepuptodate`; it does not cover `-append` or
//! `-resume`, which remain refused, and it is never the default. The
//! change-guard tests pinning the refusal stay: they prove the default
//! posture.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use filetime::FileTime;
use sshboss_engine::filemask::mode_from_permissions_str;
use sshboss_engine::text_mode::EolStyle;
use sshboss_engine::script::{BatchMode, ScriptInterpreter, ScriptRunConfig};
use sshboss_engine::url_and_raw::ParsedSiteSpec;
use sshboss_engine::xml_log::SessionLogger;
use sshboss_proto::sftp::SftpClientSession;
use sshboss_proto::ssh::SshConnectConfig;
use sshboss_proto::{download_bytes, upload_bytes, RemoteSession, TransferRequest};
use sshboss_test_support::{generate_ed25519_ssh_key, start_mock_ssh_server_with};
use sshboss_types::ProtocolScheme;
use zeroize::Zeroizing;

fn test_config(config_dir: &Path) -> ScriptRunConfig {
    ScriptRunConfig {
        config_dir: config_dir.to_path_buf(),
        batch_mode: BatchMode::Abort,
        confirm: false,
        echo: false,
        log_level: 0,
        ..ScriptRunConfig::default()
    }
}

fn in_memory_logger() -> SessionLogger {
    SessionLogger::open(None, 0, false, None, None, false, "sshboss-test")
        .expect("an in-memory logger opens")
}

/// Connects to a fresh mock SSH/SFTP server (seeded with caller-chosen host
/// and key seeds) and returns the session plus the pinned host fingerprint.
async fn connect_mock(host_seed: u8, key_seed: u8) -> (Arc<SftpClientSession>, String) {
    connect_mock_with(host_seed, key_seed, true).await
}

/// Like `connect_mock`, with the `copy_data` extension optionally refused
/// so the streamed-fallback copy path can be exercised.
async fn connect_mock_with(
    host_seed: u8,
    key_seed: u8,
    copy_data: bool,
) -> (Arc<SftpClientSession>, String) {
    let user_key = generate_ed25519_ssh_key(key_seed, "tester@sshboss");
    let (port, host_sha256, _md5, _fs) = start_mock_ssh_server_with(
        host_seed,
        user_key.private_key.public_key().clone(),
        false,
        /* check_file_name */ true,
        copy_data,
    )
    .await;
    let cfg = SshConnectConfig {
        tab_id: 1,
        role: "destination".to_string(),
        host: "127.0.0.1".to_string(),
        port,
        username: "tester".to_string(),
        password: Some(Zeroizing::new("correct-horse-battery".to_string())),
        pinned_host_key: Some(host_sha256.clone()),
        ..Default::default()
    };
    let sftp = SftpClientSession::connect(ProtocolScheme::Sftp, &cfg, None, 0)
        .await
        .expect("connect to the mock SSH server");
    (Arc::new(sftp), host_sha256)
}

/// Adopts the session in a script interpreter rooted at `local_dir`.
fn adopt(interp: &mut ScriptInterpreter, sftp: Arc<SftpClientSession>, local_dir: &Path) {
    interp.adopt_session(
        ParsedSiteSpec::default(),
        sftp as Arc<dyn RemoteSession>,
        "/home/tester".to_string(),
        local_dir.to_path_buf(),
    );
}

/// Splits a line on unquoted semicolons, matching how `-command=...`
/// separates commands. Quote-aware, like the script tokenizer.
fn split_semicolons(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in line.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
            }
            ';' if !in_single && !in_double => out.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    out.push(cur);
    out
}

/// Runs a multi-line script against the adopted session, honouring the
/// batch-abort semantics of a real run: a failed command stops the rest of
/// the script. Returns (every command succeeded, captured console text).
async fn run_script(interp: &mut ScriptInterpreter, script: &str) -> (bool, String) {
    let seen = interp.capture_console();
    let mut ok = true;
    'outer: for raw in script.lines() {
        for part in split_semicolons(raw) {
            let part = part.trim();
            if part.is_empty() || part.starts_with('#') {
                continue;
            }
            if !interp.execute_line(part).await {
                ok = false;
                break 'outer;
            }
            if interp.should_exit() {
                break 'outer;
            }
        }
    }
    let (stdout, stderr) = ScriptInterpreter::collected_console(&seen);
    (ok, format!("{stdout}{stderr}"))
}

/// Runs one line (which may hold several `;`-separated commands) and returns
/// (success, captured text).
async fn run_line_captured(interp: &mut ScriptInterpreter, line: &str) -> (bool, String) {
    run_script(interp, line).await
}

/// Writes `data` to the remote path and pins its mtime when asked.
async fn seed_remote(sftp: &SftpClientSession, path: &str, data: &[u8], mtime: Option<i64>) {
    upload_bytes(sftp, path, data, TransferRequest::default())
        .await
        .expect("seed the remote file");
    if let Some(stamp) = mtime {
        sftp.set_mtime(path, stamp).await.expect("pin the remote mtime");
    }
}


/// A recursive symbolic mode applies to every directory and file below the
/// requested path, not just the top-level entry: `chmod -recursive g+w`
/// widens group write on the root, the nested directory and the nested file
/// alike. Symbolic links are skipped, and a mode the parser refuses is a
/// failure rather than a partial run.
#[tokio::test]
async fn test_chmod_symbolic_mode_recurses_over_directories_and_files() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let (sftp, _fp) = connect_mock(0x51, 0x52).await;
    sftp.mkdir("/home/tester/modedir").await.expect("create the root dir");
    sftp.mkdir("/home/tester/modedir/nested").await.expect("create the nested dir");
    seed_remote(&sftp, "/home/tester/modedir/nested/data.txt", b"mode test\n", None)
        .await;
    // A symlink must be skipped by the recursive walk.
    sftp.symlink("data.txt", "/home/tester/modedir/nested/current.txt")
        .await
        .expect("create the symlink");

    // Reset the tree to the upstream fixture modes.
    sftp.chmod("/home/tester/modedir/nested/data.txt", 0o640).await.unwrap();
    sftp.chmod("/home/tester/modedir/nested", 0o750).await.unwrap();
    sftp.chmod("/home/tester/modedir", 0o755).await.unwrap();
    let link_before = sftp
        .stat("/home/tester/modedir/nested/current.txt")
        .await
        .unwrap()
        .expect("link stat");
    assert!(link_before.is_symlink, "the fixture link is a symlink");

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, out) = run_line_captured(
        &mut interp,
        "chmod -recursive g+w /home/tester/modedir",
    )
    .await;
    assert!(ok, "chmod -recursive reports success: {out}");

    let mode_of = |e: &sshboss_types::FileEntry| mode_from_permissions_str(&e.permissions);
    let root = sftp.stat("/home/tester/modedir").await.unwrap().expect("root stat");
    assert_eq!(mode_of(&root) & 0o777, 0o775, "the root gained group write");
    let nested = sftp.stat("/home/tester/modedir/nested").await.unwrap().expect("nested stat");
    assert_eq!(mode_of(&nested) & 0o777, 0o770, "the nested directory gained group write");
    let data = sftp.stat("/home/tester/modedir/nested/data.txt").await.unwrap().expect("data stat");
    assert_eq!(mode_of(&data) & 0o777, 0o660, "the nested file gained group write");
    let link = sftp
        .stat("/home/tester/modedir/nested/current.txt")
        .await
        .unwrap()
        .expect("link stat");
    assert_eq!(mode_of(&link) & 0o7777, mode_of(&link_before) & 0o7777, "the symlink kept its mode");

    // A mode the parser refuses is reported as a failure and changes nothing.
    let (ok, out) = run_line_captured(
        &mut interp,
        "chmod -recursive bogus-mode /home/tester/modedir",
    )
    .await;
    assert!(!ok, "the bogus mode is refused: {out}");
    let root = sftp.stat("/home/tester/modedir").await.unwrap().expect("root stat");
    assert_eq!(mode_of(&root) & 0o777, 0o775, "the refusal did not widen anything");

    sftp.close().await.unwrap();
}

/// `ln` and `symlink` create symbolic links on the server, and the
/// recursive `chmod` below it applies both a symbolic mode list (`u+x,go+r`)
/// and an octal mode (`-r 750`) to directories and files alike, leaving the
/// links alone.
#[tokio::test]
async fn test_ln_symlink_and_recursive_chmod() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let (sftp, _fp) = connect_mock(0x53, 0x54).await;
    seed_remote(&sftp, "/home/tester/target.txt", b"symlink-payload\n", None).await;
    sftp.mkdir("/home/tester/chmod-tree").await.expect("tree dir");
    sftp.mkdir("/home/tester/chmod-tree/nested").await.expect("nested dir");
    seed_remote(&sftp, "/home/tester/chmod-tree/nested/script.sh", b"#!/bin/sh\necho hi\n", None)
        .await;
    sftp.chmod("/home/tester/chmod-tree/nested/script.sh", 0o600).await.unwrap();

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, out) = run_line_captured(
        &mut interp,
        "ln /home/tester/target.txt /home/tester/link1.txt ; symlink /home/tester/target.txt /home/tester/link2.txt ; chmod u+x,go+r /home/tester/chmod-tree/nested/script.sh ; chmod -r 750 /home/tester/chmod-tree ; exit",
    )
    .await;
    assert!(ok, "the ln/chmod script runs: {out}");

    let listing = sftp.list_dir("/home/tester").await.unwrap();
    for name in ["link1.txt", "link2.txt"] {
        let link = listing
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("{name} is in the listing"));
        assert!(link.is_symlink, "{name} is a symlink");
    }
    let read1 = sftp.readlink("/home/tester/link1.txt").await.expect("readlink works");
    assert!(read1.ends_with("/target.txt"), "link1 points at the target: {read1}");
    let read2 = sftp.readlink("/home/tester/link2.txt").await.expect("readlink works");
    assert!(read2.ends_with("/target.txt"), "link2 points at the target: {read2}");

    let mode_of = |e: &sshboss_types::FileEntry| mode_from_permissions_str(&e.permissions);
    let tree = sftp.stat("/home/tester/chmod-tree").await.unwrap().expect("tree stat");
    assert_eq!(mode_of(&tree) & 0o777, 0o750, "the tree root is 750");
    let nested = sftp.stat("/home/tester/chmod-tree/nested").await.unwrap().expect("nested stat");
    assert_eq!(mode_of(&nested) & 0o777, 0o750, "the nested directory is 750");
    let script = sftp.stat("/home/tester/chmod-tree/nested/script.sh").await.unwrap().expect("script stat");
    assert_eq!(mode_of(&script) & 0o777, 0o750, "the octal recursive chmod reached the file");

    sftp.close().await.unwrap();
}

/// The `copy-data` extension is optional: multi-source copies and a whole
/// tree copy must still work through the streamed fallback when the server
/// does not offer it. The mock here refuses `copy-data`, so the fallback is
/// what runs, and the console says so by name.
#[tokio::test]
async fn test_cp_multiple_sources_and_recursive_tree() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let first: Vec<u8> = (0..8193u32).map(|i| (i * 31 % 251) as u8).collect();
    let second: Vec<u8> = (0..12291u32).map(|i| (i * 17 % 241) as u8).collect();
    let nested: Vec<u8> = (0..4097u32).map(|i| (i * 13 % 253) as u8).collect();

    let (sftp, _fp) = connect_mock_with(0x61, 0x62, /* copy_data */ false).await;
    sftp.mkdir("/copy-input").await.expect("input root");
    sftp.mkdir("/copy-input/sub").await.expect("input subdir");
    seed_remote(&sftp, "/copy-input/first.bin", &first, None).await;
    seed_remote(&sftp, "/copy-input/second.bin", &second, None).await;
    seed_remote(&sftp, "/copy-input/sub/nested.bin", &nested, None).await;

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let cp = format!(
        "option confirm off ; mkdir /many ; \
         cp /copy-input/first.bin /copy-input/second.bin /many ; \
         cp /copy-input /whole-copy ; \
         get /many/first.bin {0}/first-copy.bin ; \
         get /many/second.bin {0}/second-copy.bin ; \
         get /whole-copy/sub/nested.bin {0}/nested-copy.bin",
        tmp.path().display()
    );
    let (ok, out) = run_line_captured(&mut interp, &cp).await;
    assert!(ok, "the multi-source and tree copy runs: {out}");
    assert!(
        out.contains("copying through this client"),
        "the streamed fallback announces itself: {out}"
    );
    assert_eq!(fs::read(tmp.path().join("first-copy.bin")).unwrap(), first);
    assert_eq!(fs::read(tmp.path().join("second-copy.bin")).unwrap(), second);
    assert_eq!(fs::read(tmp.path().join("nested-copy.bin")).unwrap(), nested);

    sftp.close().await.unwrap();
}

/// `-preservetime` means the server time and the local time agree after a
/// transfer, whichever way the bytes went. The download half runs in the
/// default posture; the upload half goes through the acknowledged staged
/// publish, which the script turns on first.
#[tokio::test]
async fn test_timestamps_survive_in_both_directions() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let when = 1_234_567_890i64;
    let remote_payload = b"stamp payload\n".to_vec();
    let local_payload = b"payload\n".to_vec();

    let (sftp, _fp) = connect_mock(0x63, 0x64).await;
    seed_remote(&sftp, "/stamp.txt", &remote_payload, Some(when)).await;

    let local_up = tmp.path().join("up.txt");
    fs::write(&local_up, &local_payload).unwrap();
    filetime::set_file_mtime(&local_up, FileTime::from_unix_time(when, 0)).unwrap();

    let local_stamp = tmp.path().join("stamp.txt");
    let script = format!(
        "get -preservetime /stamp.txt {} ; option sftpriskypublish on ; put -preservetime {} /up.txt",
        local_stamp.display(),
        local_up.display()
    );
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, out) = run_line_captured(&mut interp, &script).await;
    assert!(ok, "both halves run: {out}");
    let downloaded = fs::metadata(&local_stamp).unwrap();
    assert_eq!(
        FileTime::from_last_modification_time(&downloaded).unix_seconds(),
        when,
        "the download keeps the remote stamp"
    );
    let remote = sftp.stat("/up.txt").await.unwrap().expect("the upload landed");
    assert_eq!(remote.mtime, when, "the upload keeps the local stamp");
    let landed = download_bytes(&*sftp, "/up.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(landed, local_payload);

    sftp.close().await.unwrap();
}

/// `-speed=` throttles, `-append` appends on download, and
/// `-preservetime=all` preserves directory modification times as well as
/// file times, in both directions. The `put -append` half of the upstream
/// case stays refused even with the acknowledgment — the staged publish
/// replaces atomically, it does not extend end-of-file — and the refusal
/// is pinned here.
#[tokio::test]
async fn test_transfer_speed_append_and_preservetime_all() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let fixed_mtime = 1_650_000_000i64;

    let (sftp, _fp) = connect_mock(0x65, 0x66).await;
    // Download-append fixture: a local head to extend with the remote tail.
    seed_remote(&sftp, "/remote-tail.txt", b"remote-tail\n", None).await;
    let local_log = tmp.path().join("local-log.txt");
    fs::write(&local_log, b"local-head\n").unwrap();
    // put -append fixture: refused by design, pinned below.
    seed_remote(&sftp, "/remote-log.txt", b"head\n", None).await;
    let tail = tmp.path().join("tail.txt");
    fs::write(&tail, b"tail\n").unwrap();
    // -preservetime=all tree fixture.
    let src_dir = tmp.path().join("dated-dir");
    fs::create_dir_all(&src_dir).unwrap();
    let src_file = src_dir.join("item.txt");
    fs::write(&src_file, b"dated\n").unwrap();
    filetime::set_file_mtime(&src_file, FileTime::from_unix_time(fixed_mtime, 0)).unwrap();
    filetime::set_file_mtime(&src_dir, FileTime::from_unix_time(fixed_mtime, 0)).unwrap();
    let dated_out = tmp.path().join("dated-out");

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let script = format!(
        "option sftpriskypublish on\n\
         get -append -speed=1024 /remote-tail.txt {}\n\
         put -r -preservetime=all {} /dated-dir\n\
         get -r -preservetime=all /dated-dir {}",
        local_log.display(),
        src_dir.display(),
        dated_out.display()
    );
    let (ok, out) = run_script(&mut interp, &script).await;
    assert!(ok, "the download halves and the tree round-trip run: {out}");
    assert_eq!(fs::read(&local_log).unwrap(), b"local-head\nremote-tail\n");
    let remote_dir = sftp.stat("/dated-dir").await.unwrap().expect("the tree landed");
    assert_eq!(remote_dir.mtime, fixed_mtime, "the remote directory keeps its stamp");
    assert_eq!(fs::read(dated_out.join("item.txt")).unwrap(), b"dated\n");
    let out_dir_meta = fs::metadata(&dated_out).unwrap();
    assert_eq!(
        FileTime::from_last_modification_time(&out_dir_meta).unix_seconds(),
        fixed_mtime,
        "the downloaded tree keeps its directory stamp"
    );

    // The upstream `put -append` is not offered: the acknowledged staged
    // publish replaces atomically, it does not extend end-of-file.
    let (ok, out) = run_line_captured(
        &mut interp,
        &format!("put -append -speed=1024 {} /remote-log.txt", tail.display()),
    )
    .await;
    assert!(!ok, "put -append is refused even with the acknowledgment: {out}");
    assert!(out.contains("fresh copy"), "the refusal says why: {out}");
    let remote_log = download_bytes(&*sftp, "/remote-log.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(remote_log, b"head\n", "the refused append left the remote alone");

    sftp.close().await.unwrap();
}

/// The ASCII mode converts the line endings on the way down and the binary
/// mode leaves the bytes alone; the automatic mode converts the files its
/// mask names and leaves the others alone.
///
/// The target is the local native end of line, so the expectation is spelled
/// out rather than assumed: a build that runs on Linux ends the lines with
/// LF, one that runs on Windows with CRLF.
#[tokio::test]
async fn test_ascii_and_automatic_downloads_convert_line_endings() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let (sftp, _fp) = connect_mock(0x6b, 0x6c).await;
    seed_remote(&sftp, "/crlf.txt", b"a\r\nb\r\n", None).await;
    seed_remote(&sftp, "/payload.dat", b"a\r\nb\r\n", None).await;

    let expected = match EolStyle::local_native() {
        EolStyle::Lf => b"a\nb\n".to_vec(),
        EolStyle::Crlf => b"a\r\nb\r\n".to_vec(),
        EolStyle::Cr => b"a\rb\r".to_vec(),
    };

    let ascii_out = tmp.path().join("ascii.txt");
    let binary_out = tmp.path().join("binary.out");
    let automatic_out = tmp.path().join("automatic.txt");
    let automatic_other_out = tmp.path().join("automatic.out");

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let script = format!(
        "get -transfer=ascii /crlf.txt {}\n\
         get -transfer=binary /crlf.txt {}\n\
         get -transfer=automatic /crlf.txt {}\n\
         get -transfer=automatic /payload.dat {}",
        ascii_out.display(),
        binary_out.display(),
        automatic_out.display(),
        automatic_other_out.display()
    );
    let (ok, out) = run_script(&mut interp, &script).await;
    assert!(ok, "the downloads run: {out}");

    assert_eq!(
        fs::read(&ascii_out).unwrap(),
        expected,
        "the ASCII download converts the line endings"
    );
    assert_eq!(
        fs::read(&binary_out).unwrap(),
        b"a\r\nb\r\n",
        "the binary download keeps the bytes as they are"
    );
    assert_eq!(
        fs::read(&automatic_out).unwrap(),
        expected,
        "the automatic mode converts a file its mask names"
    );
    assert_eq!(
        fs::read(&automatic_other_out).unwrap(),
        b"a\r\nb\r\n",
        "the automatic mode leaves a file its mask does not name alone"
    );

    sftp.close().await.unwrap();
}

/// An interrupted transfer leaves its bytes in a `.filepart` staging file
/// beside the destination, and the resumed transfer continues that staging
/// file rather than the old destination: the destination that was there
/// before is never spliced into the result.
///
/// The state an interruption leaves behind is the state the test builds:
/// the bytes received so far in `<name>.filepart`, the destination not yet
/// written. The resumed transfer has to finish the file from there.
#[tokio::test]
async fn test_staged_resume_continues_the_staging_file_not_the_old_final() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let (sftp, _fp) = connect_mock(0x6d, 0x6e).await;
    let payload = b"0123456789".to_vec();
    seed_remote(&sftp, "/staged.bin", &payload, None).await;

    let dest = tmp.path().join("staged.bin");
    let stage = tmp.path().join("staged.bin.filepart");
    // The staging file holds the bytes received before the interruption.
    fs::write(&stage, b"01234").expect("write the staged bytes");
    // The destination still holds an older, shorter file. The resume must
    // not splice that one in.
    fs::write(&dest, b"old").expect("write the old destination");

    let flags = sshboss_engine::transfer::TransferFlags {
        resume: true, allow_best_effort_resume: true,
        resume_support: sshboss_engine::presets::ResumeSupportMode::On,
        ..Default::default()
    };
    let result = sshboss_engine::transfer::download_single_file(&*sftp, "/staged.bin", None, &dest, &flags, &mut in_memory_logger(), None).await;
    assert!(result.unwrap(), "the acknowledged resumed download runs");

    assert_eq!(
        fs::read(&dest).unwrap(),
        payload,
        "the download continues the staging file and replaces the old destination"
    );
    assert!(
        fs::read(&stage).unwrap() == b"01234",
        "the original checkpoint remains unchanged"
    );

    sftp.close().await.unwrap();
}

/// A fresh download that stages its bytes writes them to the `.filepart`
/// file first and publishes them onto the destination only when the whole
/// file has arrived, so a failed transfer never leaves a half-written
/// destination behind.
#[tokio::test]
async fn test_a_staged_download_publishes_only_the_whole_file() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let (sftp, _fp) = connect_mock(0x6f, 0x70).await;
    let payload = b"the whole payload".to_vec();
    seed_remote(&sftp, "/whole.bin", &payload, None).await;

    let dest = tmp.path().join("whole.bin");
    let stage = tmp.path().join("whole.bin.filepart");

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, out) = run_script(
        &mut interp,
        &format!("get -resumesupport=on /whole.bin {}", dest.display()),
    )
    .await;
    assert!(ok, "the download runs: {out}");
    assert_eq!(
        fs::read(&dest).unwrap(),
        payload,
        "the destination holds the whole file"
    );
    assert!(
        !stage.exists(),
        "the staging file is published onto the destination"
    );

    sftp.close().await.unwrap();
}

/// The interpreter's resume-support setting must reach the actual download,
/// not just the option display. An unrelated `.filepart` makes staging
/// observable without interrupting a network operation: direct downloads leave
/// it untouched; staged downloads must refuse it rather than clobber it.
#[tokio::test]
async fn sftp_resume_support_off_and_size_threshold_control_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let (sftp, _) = connect_mock(0x86, 0x87).await;
    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());
    let sentinel = b"someone else's partial";
    for (name, size, option, expect_direct) in [
        ("off.bin", 2048, "option resume off; get", true),
        ("override.bin", 2048, "option resume on; get -resumesupport=off", true),
        ("below.bin", 1023, "get -resumesupport=1", true),
        ("boundary.bin", 1024, "get -resumesupport=1", false),
        ("forced.bin", 32, "get -resumesupport=on", false),
    ] {
        let data = vec![b'x'; size];
        let remote = format!("/{name}");
        seed_remote(&sftp, &remote, &data, None).await;
        let dest = tmp.path().join(name);
        let stage = tmp.path().join(format!("{name}.filepart"));
        fs::write(&stage, sentinel).unwrap();
        let command = format!("{option} {remote} \"{}\"", dest.display());
        let (ok, output) = run_script(&mut interp, &command).await;
        assert_eq!(ok, expect_direct, "{name}: {output}");
        assert_eq!(fs::read(&stage).unwrap(), sentinel, "existing checkpoint must remain untouched for {name}");
        if expect_direct {
            assert_eq!(fs::read(&dest).unwrap(), data);
        } else {
            assert!(!dest.exists(), "staging refusal must not publish a destination for {name}");
        }
    }
    sftp.close().await.unwrap();
}

/// `-filemask=|skip/` prunes the excluded subtree in both the transfer and
/// the delete phases: the preview lists the surviving file and neither of
/// the excluded ones. Without the acknowledgment the run aborts naming the
/// refusal and uploads nothing; with `option sftpriskypublish on` the full
/// upstream flow runs: `keep.txt` lands on the server and the excluded
/// remote file survives `-delete`.
#[tokio::test]
async fn test_synchronize_filemask_prunes_excluded_subtrees() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let root = tmp.path();
    let local = root.join("sync-exclusion");
    fs::create_dir_all(local.join("skip")).unwrap();
    let keep = b"included by synchronization\n";
    let excluded = b"excluded source\n";
    fs::write(local.join("keep.txt"), keep).unwrap();
    fs::write(local.join("skip").join("new.txt"), excluded).unwrap();

    let (sftp, _fp) = connect_mock(0x55, 0x56).await;
    sftp.mkdir("/home/tester/sync-exclusion").await.expect("remote root");
    sftp.mkdir("/home/tester/sync-exclusion/skip").await.expect("remote skip dir");
    seed_remote(&sftp, "/home/tester/sync-exclusion/skip/old.txt", b"must survive -delete\n", None)
        .await;

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, preview) = run_line_captured(
        &mut interp,
        "synchronize remote -filemask=|skip/ -delete -preview ./sync-exclusion /home/tester/sync-exclusion",
    )
    .await;
    assert!(ok, "the preview runs: {preview}");
    assert!(preview.contains("keep.txt"), "the preview lists the surviving file: {preview}");
    assert!(!preview.contains("new.txt"), "the preview prunes the excluded source: {preview}");
    assert!(!preview.contains("old.txt"), "the excluded remote delete is not planned: {preview}");

    // Without the acknowledgment the run aborts at the upload naming the
    // refusal; the excluded subtree is untouched either way.
    let (ok, out) = run_script(
        &mut interp,
        "option confirm off ; synchronize remote -filemask=|skip/ -delete ./sync-exclusion /home/tester/sync-exclusion ; exit",
    )
    .await;
    assert!(!ok, "the sync aborts naming the refused upload: {out}");
    assert!(
        out.contains("Unguarded SFTP/FTP uploads are disabled"),
        "the refusal names itself: {out}"
    );
    let old = sftp.stat("/home/tester/sync-exclusion/skip/old.txt").await.unwrap();
    assert!(old.is_some(), "the excluded remote file survives");
    let new_remote = sftp.stat("/home/tester/sync-exclusion/skip/new.txt").await.unwrap();
    assert!(new_remote.is_none(), "the excluded source was never uploaded");
    let keep_remote = sftp.stat("/home/tester/sync-exclusion/keep.txt").await.unwrap();
    assert!(keep_remote.is_none(), "the refused upload never landed");

    // With the acknowledgment the full upstream flow runs: keep.txt lands,
    // the excluded source stays local and the excluded remote file survives
    // the delete phase.
    let (ok, out) = run_script(
        &mut interp,
        "option sftpriskypublish on ; option confirm off ; synchronize remote -filemask=|skip/ -delete ./sync-exclusion /home/tester/sync-exclusion ; exit",
    )
    .await;
    assert!(ok, "the acknowledged run completes: {out}");
    let keep_remote = sftp
        .stat("/home/tester/sync-exclusion/keep.txt")
        .await
        .unwrap()
        .expect("keep.txt landed");
    assert!(!keep_remote.is_dir, "keep.txt is a file");
    let keep_bytes = download_bytes(&*sftp, "/home/tester/sync-exclusion/keep.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(keep_bytes, keep, "keep.txt landed with its bytes");
    let old = sftp.stat("/home/tester/sync-exclusion/skip/old.txt").await.unwrap();
    assert!(old.is_some(), "the excluded remote file survives -delete");
    let new_remote = sftp.stat("/home/tester/sync-exclusion/skip/new.txt").await.unwrap();
    assert!(new_remote.is_none(), "the excluded source was never uploaded");

    sftp.close().await.unwrap();
}

/// A remote file whose contents changed without its size or its timestamp
/// changing is invisible to `-criteria=time` and visible to
/// `-criteria=checksum`: the preview says which comparison found it, the run
/// with `-criteria=time,size,checksum` brings the local copy back in line,
/// and afterwards the checksum preview has nothing left to do.
#[tokio::test]
async fn test_synchronize_by_checksum_sees_what_the_timestamp_hides() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let hidden = tmp.path().join("hidden");
    fs::create_dir_all(&hidden).unwrap();

    let payload = vec![0xABu8; 8 << 10];
    let stamp = 1_700_000_000i64;

    let (sftp, _fp) = connect_mock(0x57, 0x58).await;
    sftp.mkdir("/home/tester/hidden").await.expect("remote hidden dir");
    seed_remote(&sftp, "/home/tester/hidden/data.bin", &payload, Some(stamp)).await;

    let local_copy = hidden.join("data.bin");
    fs::write(&local_copy, &payload).unwrap();
    // Same size and same timestamp, different leading bytes: exactly what a
    // time or size comparison cannot see.
    fs::write(&local_copy, {
        let mut divergent = payload.clone();
        for byte in divergent.iter_mut().take(32) {
            *byte = 0;
        }
        divergent
    })
    .unwrap();
    filetime::set_file_mtime(&local_copy, FileTime::from_unix_time(stamp, 0)).unwrap();

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, out) = run_line_captured(
        &mut interp,
        "synchronize local -criteria=time -preview ./hidden /home/tester/hidden",
    )
    .await;
    assert!(ok, "the preview runs: {out}");
    assert!(out.contains("criteria=time"), "the preview names the criteria: {out}");
    assert!(!out.contains("download\tdata.bin"), "time criteria sees nothing: {out}");

    let (ok, out) = run_line_captured(
        &mut interp,
        "synchronize local -criteria=checksum -preview ./hidden /home/tester/hidden",
    )
    .await;
    assert!(ok, "the preview runs: {out}");
    assert!(out.contains("criteria=checksum"), "the preview names the criteria: {out}");
    assert!(out.contains("download\tdata.bin"), "the checksum sees the file: {out}");
    assert!(out.contains("contents differ"), "the preview says why: {out}");

    let (ok, out) = run_line_captured(
        &mut interp,
        "synchronize local -criteria=time,size,checksum ./hidden /home/tester/hidden",
    )
    .await;
    assert!(ok, "the real run converges: {out}");
    assert_eq!(fs::read(&local_copy).unwrap(), payload, "the local copy is whole again");

    let (ok, out) = run_line_captured(
        &mut interp,
        "synchronize local -criteria=checksum -preview ./hidden /home/tester/hidden",
    )
    .await;
    assert!(ok, "the preview runs: {out}");
    assert!(!out.contains("download\tdata.bin"), "nothing is left to download: {out}");

    sftp.close().await.unwrap();
}

/// `synchronize both` records its state under `<config_dir>/sync/`, refuses a
/// conflicted pair in the default policy (skip) and applies `-conflict=newer`
/// resolving in favour of the newer side — in both directions, the upload
/// side going through the acknowledged staged publish. `keepuptodate
/// -count=1 -delete` then mirrors the local watch directory: `fresh.txt` is
/// uploaded through the same acknowledged mode and the stale remote file is
/// deleted.
#[tokio::test]
async fn test_synchronize_conflict_policy_and_keepuptodate() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let local = tmp.path().join("local");
    fs::create_dir_all(&local).unwrap();

    let stamp = |path: &Path, secs: i64| {
        filetime::set_file_mtime(path, FileTime::from_unix_time(secs, 0)).unwrap();
    };

    let (sftp, _fp) = connect_mock(0x5b, 0x5c).await;
    sftp.mkdir("/home/tester/sync-both").await.expect("sync root");
    seed_remote(&sftp, "/home/tester/sync-both/doc.txt", b"v1\n", Some(1_700_000_000)).await;
    let local_doc = local.join("doc.txt");
    fs::write(&local_doc, b"v1\n").unwrap();
    stamp(&local_doc, 1_700_000_000);

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    // Baseline bidirectional sync records the state file. The acknowledgment
    // is on for the whole run: it is what the upload halves below go through.
    let (baseline_ok, baseline) = run_script(
        &mut interp,
        "option sftpriskypublish on ; synchronize both ./local /home/tester/sync-both",
    )
    .await;
    assert!(baseline_ok, "the baseline runs: {baseline}");
    assert!(!baseline.to_lowercase().contains("conflict"), "the baseline is clean: {baseline}");

    // Diverge both sides: different bytes, sizes and mtimes.
    fs::write(&local_doc, b"local-v2\n").unwrap();
    stamp(&local_doc, 1_700_000_100);
    seed_remote(&sftp, "/home/tester/sync-both/doc.txt", b"remote-v2-longer\n", Some(1_700_000_200)).await;

    // The default policy (skip) reports the conflict and the script fails.
    let (conflict_ok, conflict) = run_script(
        &mut interp,
        "synchronize both ./local /home/tester/sync-both",
    )
    .await;
    assert!(!conflict_ok, "the conflicted pair aborts the script: {conflict}");
    assert!(conflict.to_lowercase().contains("conflict"), "the conflict is reported: {conflict}");
    let after = download_bytes(&*sftp, "/home/tester/sync-both/doc.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(after, b"remote-v2-longer\n", "the remote file was left unchanged");
    assert_eq!(fs::read(&local_doc).unwrap(), b"local-v2\n", "the local file was left unchanged");

    // -conflict=newer resolves in favour of the newer remote side.
    let (resolved_ok, resolved) = run_script(
        &mut interp,
        "synchronize both -conflict=newer ./local /home/tester/sync-both",
    )
    .await;
    assert!(resolved_ok, "the newer-side resolution applies: {resolved}");
    assert_eq!(fs::read(&local_doc).unwrap(), b"remote-v2-longer\n", "the newer remote side won");

    // And the other direction: both sides change again, this time local is
    // newer, so the newer-side resolution publishes the local file through
    // the acknowledged staged publish.
    fs::write(&local_doc, b"local-v3-longer-than-remote\n").unwrap();
    stamp(&local_doc, 1_800_000_300);
    seed_remote(&sftp, "/home/tester/sync-both/doc.txt", b"remote-v3\n", Some(1_800_000_250)).await;
    let (upload_ok, upload_out) = run_script(
        &mut interp,
        "synchronize both -conflict=newer ./local /home/tester/sync-both",
    )
    .await;
    assert!(upload_ok, "the newer local side is published: {upload_out}");
    let remote_now = download_bytes(&*sftp, "/home/tester/sync-both/doc.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(remote_now, b"local-v3-longer-than-remote\n", "the local side won the upload resolution");

    // keepuptodate -count=1 -delete mirrors the local watch directory:
    // fresh.txt is uploaded through the same acknowledged mode and the
    // stale remote file is deleted.
    let watch = tmp.path().join("watch");
    fs::create_dir_all(&watch).unwrap();
    fs::write(watch.join("fresh.txt"), b"watched\n").unwrap();
    sftp.mkdir("/home/tester/watch").await.expect("watch root");
    seed_remote(&sftp, "/home/tester/watch/stale.txt", b"remove-me\n", None).await;
    let (kept_ok, kept) = run_script(
        &mut interp,
        "option confirm off ; keepuptodate -count=1 -delete ./watch /home/tester/watch ; exit",
    )
    .await;
    assert!(kept_ok, "keepuptodate completes with the acknowledgment: {kept}");
    let fresh = download_bytes(&*sftp, "/home/tester/watch/fresh.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(fresh, b"watched\n");
    let stale = sftp.stat("/home/tester/watch/stale.txt").await.unwrap();
    assert!(stale.is_none(), "the stale remote file is deleted");

    sftp.close().await.unwrap();
}

/// The upstream case name is `test_keepuptodate_wakes_on_a_local_change`:
/// a file that arrives in the watched tree wakes the watcher, so the next
/// pass runs straight away instead of waiting for the rescan interval.
///
/// The interval is set far longer than the test may take, so only the
/// watcher can end the wait: the new file is published well before the
/// interval would have expired.
#[tokio::test]
async fn test_keepuptodate_wakes_on_a_local_change() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let watch = tmp.path().join("watch");
    fs::create_dir_all(&watch).unwrap();

    let (sftp, _fp) = connect_mock(0x71, 0x72).await;
    sftp.mkdir("/home/tester/woken").await.expect("watch root");

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());
    let seen = interp.capture_console();

    let script = format!(
        "option confirm off ; option sftpriskypublish on ; \
         keepuptodate -count=2 -interval=120 {} /home/tester/woken ; exit",
        watch.display()
    );
    let handle = tokio::spawn(async move { interp.run_command_string(&script, false).await });

    // The change is made after the first pass, so the watcher has to see it.
    let first_pass = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (out, _) = ScriptInterpreter::collected_console(&seen);
        if out.contains("Pass 1") {
            break;
        }
        assert!(
            std::time::Instant::now() < first_pass,
            "the first pass ran: {out}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let arrived = std::time::Instant::now();
    fs::write(watch.join("arrived.txt"), b"arrived\n").expect("write the arrival");

    // The second pass publishes it. The wait ends long before the interval
    // would have expired.
    let published = arrived + std::time::Duration::from_secs(45);
    loop {
        if sftp
            .stat("/home/tester/woken/arrived.txt")
            .await
            .expect("the remote side answers")
            .is_some()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < published,
            "the arrival woke the watcher"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        arrived.elapsed() < std::time::Duration::from_secs(30),
        "the arrival woke the watcher before the interval expired"
    );

    let _ = handle.await;
    sftp.close().await.unwrap();
}

/// The default posture stays refused: without the acknowledgment
/// `keepuptodate` fails closed naming the refusal instead of mirroring the
/// watch directory. This pins the refusal by name as a change-guard; with
/// `option sftpriskypublish on` the full upstream case runs (see
/// `test_synchronize_conflict_policy_and_keepuptodate`).
#[tokio::test]
async fn test_keepuptodate_reports_the_unguarded_sftp_upload_by_name() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let watch = tmp.path().join("watch");
    fs::create_dir_all(&watch).unwrap();
    fs::write(watch.join("fresh.txt"), b"watched\n").unwrap();

    let (sftp, _fp) = connect_mock(0x5f, 0x60).await;
    sftp.mkdir("/home/tester/keepuptodate").await.expect("watch root");
    seed_remote(&sftp, "/home/tester/keepuptodate/stale.txt", b"remove-me\n", None).await;

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (ok, out) = run_script(
        &mut interp,
        "option confirm off ; keepuptodate -count=1 -delete ./watch /home/tester/keepuptodate ; exit",
    )
    .await;
    assert!(!ok, "keepuptodate refuses the unguarded SFTP upload: {out}");
    assert!(
        out.contains("Unguarded SFTP/FTP uploads are disabled"),
        "the refusal names itself: {out}"
    );
    let stale = sftp.stat("/home/tester/keepuptodate/stale.txt").await.unwrap();
    assert!(stale.is_some(), "the refusal aborts before any delete");
    let fresh = sftp.stat("/home/tester/keepuptodate/fresh.txt").await.unwrap();
    assert!(fresh.is_none(), "the refused upload never landed");

    sftp.close().await.unwrap();
}

/// `etag <path> -get` on a protocol with no entity tags says so by name and
/// succeeds; `-match`, `-nomatch` and `-clear` are refused by name and
/// record nothing, so a later upload is not gated on a version that will
/// never come.
#[tokio::test]
async fn test_etag_names_a_protocol_that_has_no_etags() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let (sftp, _fp) = connect_mock(0x5d, 0x5e).await;
    seed_remote(&sftp, "/home/tester/config.ini", b"[global]\n", None).await;

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    let (asked_ok, asked) = run_script(&mut interp, "etag /config.ini -get ; echo ASKED").await;
    assert!(asked_ok, "the -get action succeeds: {asked}");
    assert!(asked.contains("ETag not available"), "the answer names the protocol: {asked}");
    assert!(asked.contains("ASKED"), "the script kept running: {asked}");

    for switch in ["-match=\"abc\"", "-nomatch=abc", "-clear"] {
        let (refused_ok, refused) = run_script(
            &mut interp,
            &format!("etag /config.ini {switch} ; echo SHOULD_NOT_RUN"),
        )
        .await;
        assert!(!refused_ok, "{switch} stops the script: {refused}");
        assert!(refused.contains("ETag not available"), "{switch} is refused by name: {refused}");
        assert!(!refused.contains("SHOULD_NOT_RUN"), "{switch} stopped the script: {refused}");
    }

    // Nothing was recorded on the way, so a plain remote copy of the path
    // succeeds exactly as it would have before the refusals: no precondition
    // is waiting for a version that will never come.
    let (cp_ok, cp_out) = run_line_captured(&mut interp, "cp /home/tester/config.ini /home/tester/config-copy.ini").await;
    assert!(cp_ok, "the copy after the refusals runs: {cp_out}");
    let copied = download_bytes(&*sftp, "/home/tester/config-copy.ini", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(copied, b"[global]\n");

    // And the upstream case's trailing 'put' runs too: the bytes land
    // unchanged, through the acknowledged staged publish.
    let source = tmp.path().join("etag-refused.txt");
    fs::write(&source, b"written with no precondition\n").unwrap();
    let (put_ok, put_out) = run_script(
        &mut interp,
        &format!(
            "option sftpriskypublish on ; option confirm off ; put {} /etag-refused.txt ; echo WROTE",
            source.display()
        ),
    )
    .await;
    assert!(put_ok, "the put after the refusals runs: {put_out}");
    assert!(put_out.contains("WROTE"), "the script kept running: {put_out}");
    let landed = download_bytes(&*sftp, "/etag-refused.txt", TransferRequest::default())
        .await
        .unwrap();
    assert_eq!(landed, b"written with no precondition\n");

    sftp.close().await.unwrap();
}

#[tokio::test]
async fn test_synchronize_preserves_masked_files_in_deleted_dirs_and_skips_symlinks() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let local_a = tmp.path().join("sync-mask-local");
    fs::create_dir_all(local_a.join("local_only_sub")).unwrap();
    fs::write(local_a.join("local_only_sub").join("secret.env"), b"LOCAL_KEY=1\n").unwrap();
    fs::write(local_a.join("local_only_sub").join("obsolete.txt"), b"remove me\n").unwrap();
    fs::write(local_a.join("root.txt"), b"shared root\n").unwrap();

    let local_b = tmp.path().join("sync-mask-remote");
    fs::create_dir_all(&local_b).unwrap();
    fs::write(local_b.join("root.txt"), b"shared root\n").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(".", local_a.join("self_loop")).unwrap();
        std::os::unix::fs::symlink("/nonexistent-sshboss-target", local_a.join("broken_link")).unwrap();
        std::os::unix::fs::symlink(".", local_b.join("self_loop")).unwrap();
        std::os::unix::fs::symlink("/nonexistent-sshboss-target", local_b.join("broken_link")).unwrap();
    }

    let (sftp, _fp) = connect_mock(0x5f, 0x60).await;
    sftp.mkdir("/home/tester/sync-mask-local").await.unwrap();
    seed_remote(&sftp, "/home/tester/sync-mask-local/root.txt", b"shared root\n", None).await;
    sftp.symlink(".", "/home/tester/sync-mask-local/remote_loop")
        .await
        .unwrap();
    sftp.symlink(
        "/missing-remote-target",
        "/home/tester/sync-mask-local/remote_broken",
    )
    .await
    .unwrap();

    sftp.mkdir("/home/tester/sync-mask-remote").await.unwrap();
    sftp.mkdir("/home/tester/sync-mask-remote/remote_only_sub").await.unwrap();
    seed_remote(
        &sftp,
        "/home/tester/sync-mask-remote/remote_only_sub/secret.env",
        b"REMOTE_KEY=2\n",
        None,
    )
    .await;
    seed_remote(
        &sftp,
        "/home/tester/sync-mask-remote/remote_only_sub/stale.txt",
        b"delete remotely\n",
        None,
    )
    .await;
    seed_remote(&sftp, "/home/tester/sync-mask-remote/root.txt", b"shared root\n", None).await;
    sftp.symlink(".", "/home/tester/sync-mask-remote/remote_loop")
        .await
        .unwrap();
    sftp.symlink(
        "/missing-remote-target",
        "/home/tester/sync-mask-remote/remote_broken",
    )
    .await
    .unwrap();

    let mut interp = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp, Arc::clone(&sftp), tmp.path());

    // 1. `synchronize local -filemask=|*.env -delete`: deletes `local_only_sub/obsolete.txt`
    //    without wiping `local_only_sub/secret.env` or looping on symlinks.
    let (ok_loc, out_loc) = run_script(
        &mut interp,
        "option confirm off ; synchronize local -filemask=|*.env -delete ./sync-mask-local /home/tester/sync-mask-local ; exit",
    )
    .await;
    assert!(ok_loc, "synchronize local with masked child succeeds: {out_loc}");
    assert!(
        !local_a.join("local_only_sub").join("obsolete.txt").exists(),
        "included obsolete local file is deleted"
    );
    assert_eq!(
        fs::read(local_a.join("local_only_sub").join("secret.env")).unwrap(),
        b"LOCAL_KEY=1\n",
        "excluded local .env file inside obsolete directory MUST survive -delete"
    );

    // 2. `synchronize remote -filemask=|*.env -delete`: deletes `remote_only_sub/stale.txt`
    //    without attempting `rmdir` on `remote_only_sub` (which still holds `secret.env`).
    let mut interp2 = ScriptInterpreter::new(test_config(tmp.path()), in_memory_logger());
    adopt(&mut interp2, Arc::clone(&sftp), tmp.path());
    let (ok_rem, out_rem) = run_script(
        &mut interp2,
        "option sftpriskypublish on ; option confirm off ; synchronize remote -filemask=|*.env -delete ./sync-mask-remote /home/tester/sync-mask-remote ; exit",
    )
    .await;
    assert!(ok_rem, "synchronize remote with masked child succeeds: {out_rem}");
    assert!(
        sftp.stat("/home/tester/sync-mask-remote/remote_only_sub/stale.txt")
            .await
            .unwrap()
            .is_none(),
        "included stale remote file is deleted"
    );
    assert_eq!(
        download_bytes(
            &*sftp,
            "/home/tester/sync-mask-remote/remote_only_sub/secret.env",
            TransferRequest::default()
        )
        .await
        .unwrap(),
        b"REMOTE_KEY=2\n",
        "excluded remote .env file survives -delete"
    );

    sftp.close().await.unwrap();
}


/// A no-overwrite upload can convert text without weakening the server-side
/// exclusive-create guarantee. Automatic mode must leave non-text files alone.
#[tokio::test]
async fn test_exclusive_ascii_and_automatic_uploads() {
    use sshboss_engine::transfer::{upload_single_file, TransferFlags};
    use sshboss_types::TransferMode;

    let tmp = tempfile::tempdir().unwrap();
    let (sftp, _) = connect_mock(0x79, 0x7a).await;
    let text = tmp.path().join("lines.txt");
    let binary = tmp.path().join("payload.dat");
    fs::write(&text, b"one\ntwo\rthree\r\n").unwrap();
    fs::write(&binary, b"one\r\ntwo\r\n").unwrap();
    let mut logger = in_memory_logger();
    let mut flags = TransferFlags { no_clobber: true, transfer_mode: TransferMode::Ascii, ..Default::default() };
    upload_single_file(&*sftp, &text, "/ascii-upload.txt", &flags, &mut logger, None).await.unwrap();
    assert_eq!(download_bytes(&*sftp, "/ascii-upload.txt", TransferRequest::default()).await.unwrap(), b"one\r\ntwo\r\nthree\r\n");

    // A second creation must fail without changing the existing file or
    // deleting the source, even when delete-after-transfer was requested.
    flags.delete_source = true;
    assert!(upload_single_file(&*sftp, &text, "/ascii-upload.txt", &flags, &mut logger, None).await.is_err());
    assert!(text.exists());
    assert_eq!(download_bytes(&*sftp, "/ascii-upload.txt", TransferRequest::default()).await.unwrap(), b"one\r\ntwo\r\nthree\r\n");

    flags.delete_source = false;
    flags.transfer_mode = TransferMode::Automatic;
    flags.eol_override = Some(EolStyle::Lf);
    upload_single_file(&*sftp, &text, "/auto-upload.txt", &flags, &mut logger, None).await.unwrap();
    assert_eq!(download_bytes(&*sftp, "/auto-upload.txt", TransferRequest::default()).await.unwrap(), b"one\ntwo\nthree\n");
    upload_single_file(&*sftp, &binary, "/auto-upload.dat", &flags, &mut logger, None).await.unwrap();
    assert_eq!(download_bytes(&*sftp, "/auto-upload.dat", TransferRequest::default()).await.unwrap(), b"one\r\ntwo\r\n");

    flags.resume = true;
    assert!(upload_single_file(&*sftp, &text, "/resume-refused.txt", &flags, &mut logger, None).await.is_err());
    assert!(sftp.stat("/resume-refused.txt").await.unwrap().is_none());

    // SFTP cannot enforce an ETag condition. It must fail closed rather than
    // silently retrying an unconditional upload.
    flags.resume = false;
    flags.no_clobber = false;
    flags.overwrite_etag = Some("\"approved\"".to_string());
    assert!(upload_single_file(&*sftp, &text, "/ascii-upload.txt", &flags, &mut logger, None).await.is_err());
    assert_eq!(download_bytes(&*sftp, "/ascii-upload.txt", TransferRequest::default()).await.unwrap(), b"one\r\ntwo\r\nthree\r\n");
    sftp.close().await.unwrap();
}

/// An acknowledged staged text upload must publish the converted bytes while
/// keeping the same destination guards as a staged binary upload.
#[tokio::test]
async fn test_staged_ascii_upload_converts_before_publish() {
    use sshboss_engine::transfer::{upload_single_file, TransferFlags};
    use sshboss_types::TransferMode;
    use std::sync::atomic::{AtomicU64, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let (sftp, _) = connect_mock(0x7b, 0x7c).await;
    let source = tmp.path().join("source.txt");
    fs::write(&source, b"one\ntwo\rthree\r\n").unwrap();
    seed_remote(&sftp, "/publish.txt", b"old", None).await;
    let mut flags = TransferFlags {
        transfer_mode: TransferMode::Ascii,
        sftp_risky_publish: true,
        preserve_time: false,
        ..Default::default()
    };
    let mut logger = in_memory_logger();
    let progress = Arc::new(AtomicU64::new(0));
    let total = Arc::new(AtomicU64::new(0));
    let progress_for_callback = Arc::clone(&progress);
    let total_for_callback = Arc::clone(&total);
    let callback = move |done: u64, size: u64| {
        progress_for_callback.store(done, Ordering::SeqCst);
        total_for_callback.store(size, Ordering::SeqCst);
    };
    upload_single_file(&*sftp, &source, "/publish.txt", &flags, &mut logger, Some(&callback)).await.unwrap();
    let expected = b"one\r\ntwo\r\nthree\r\n";
    assert_eq!(download_bytes(&*sftp, "/publish.txt", TransferRequest::default()).await.unwrap(), expected);
    assert_eq!(progress.load(Ordering::SeqCst), expected.len() as u64);
    assert_eq!(total.load(Ordering::SeqCst), expected.len() as u64);
    assert_eq!(fs::read(&source).unwrap(), b"one\ntwo\rthree\r\n");

    flags.eol_override = Some(EolStyle::Lf);
    upload_single_file(&*sftp, &source, "/publish.txt", &flags, &mut logger, None).await.unwrap();
    assert_eq!(download_bytes(&*sftp, "/publish.txt", TransferRequest::default()).await.unwrap(), b"one\ntwo\nthree\n");

    // Neither a conflicting destination guard nor an append can be silently
    // weakened by the conversion path.
    flags.overwrite_etag = Some("\"v1\"".into());
    assert!(upload_single_file(&*sftp, &source, "/publish.txt", &flags, &mut logger, None).await.is_err());
    flags.overwrite_etag = None;
    flags.no_clobber = true;
    assert!(upload_single_file(&*sftp, &source, "/publish.txt", &flags, &mut logger, None).await.is_err());
    flags.no_clobber = false;
    flags.append = true;
    assert!(upload_single_file(&*sftp, &source, "/publish.txt", &flags, &mut logger, None).await.is_err());
    assert_eq!(download_bytes(&*sftp, "/publish.txt", TransferRequest::default()).await.unwrap(), b"one\ntwo\nthree\n");
    sftp.close().await.unwrap();
}

/// Interrupt a running download after a real SFTP chunk has arrived, then
/// continue the exact staging file. The old destination must not be published
/// over until the resumed download completes.
#[tokio::test]
async fn test_interrupted_staged_download_resumes_its_partial() {
    use sshboss_engine::presets::ResumeSupportMode;
    use sshboss_engine::transfer::{download_single_file, TransferFlags};
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let (sftp, _) = connect_mock(0x7d, 0x7e).await;
    let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    seed_remote(&sftp, "/interrupt.bin", &payload, None).await;
    let destination = tmp.path().join("interrupt.bin");
    let stage = tmp.path().join("interrupt.bin.filepart");
    fs::write(&destination, b"old destination").unwrap();

    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_on_progress = Arc::clone(&cancelled);
    let callback = move |done: u64, _total: u64| {
        if done > 0 { cancel_on_progress.store(true, Ordering::SeqCst); }
    };
    let mut flags = TransferFlags {
        resume_support: ResumeSupportMode::On,
        cancel_flag: Some(Arc::clone(&cancelled)),
        preserve_time: false,
        ..Default::default()
    };
    let mut logger = in_memory_logger();
    let result = download_single_file(&*sftp, "/interrupt.bin", None, &destination, &flags, &mut logger, Some(&callback)).await;
    assert!(result.is_err(), "the in-flight cancellation must fail the download");
    assert_eq!(fs::read(&destination).unwrap(), b"old destination");
    let partial = fs::read(&stage).expect("interruption retains the staging file");
    assert!(!partial.is_empty() && partial.len() < payload.len());
    assert_eq!(partial, payload[..partial.len()]);

    cancelled.store(false, Ordering::SeqCst);
    flags.resume = true;
    flags.allow_best_effort_resume = true;
    assert!(download_single_file(&*sftp, "/interrupt.bin", None, &destination, &flags, &mut logger, None).await.unwrap());
    assert_eq!(fs::read(&destination).unwrap(), payload);
    assert_eq!(fs::read(&stage).unwrap(), partial, "the original checkpoint remains unchanged");
    sftp.close().await.unwrap();
}

/// The GUI's verified-resume path compares every saved byte with the remote
/// file before publishing. A stale checkpoint must never become a mixed file,
/// even when the replacement has the same length and timestamp.
#[tokio::test]
async fn test_verified_resume_refuses_a_changed_sftp_prefix() {
    use sshboss_engine::transfer::{download_verified_resume, TransferFlags};

    let tmp = tempfile::tempdir().unwrap();
    let (sftp, _) = connect_mock(0x7f, 0x80).await;
    let original = b"0123456789abcdef";
    seed_remote(&sftp, "/verified.bin", original, Some(1_700_000_000)).await;
    let destination = tmp.path().join("verified.bin");
    let checkpoint = tmp.path().join("verified.bin.filepart");
    fs::write(&checkpoint, &original[..8]).unwrap();
    let info = sftp.stat("/verified.bin").await.unwrap().unwrap();
    let flags = TransferFlags {
        no_clobber: true,
        resume: true,
        allow_best_effort_resume: true,
        source_etag: Some(format!("\"sftp:{}:{}\"", info.size, info.mtime)),
        preserve_time: false,
        ..Default::default()
    };
    let mut logger = in_memory_logger();
    let mut refused_flags = flags.clone();
    refused_flags.allow_best_effort_resume = false;
    let error = download_verified_resume(&*sftp, "/verified.bin", &info, &destination, &refused_flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("explicit best-effort"), "{error}");
    assert!(!destination.exists());
    assert_eq!(fs::read(&checkpoint).unwrap(), &original[..8]);
    download_verified_resume(&*sftp, "/verified.bin", &info, &destination, &flags, &mut logger, None).await.unwrap();
    assert_eq!(fs::read(&destination).unwrap(), original);
    assert_eq!(fs::read(&checkpoint).unwrap(), &original[..8], "the checkpoint is never changed");

    // The same-length replacement deliberately has the same SFTP timestamp;
    // metadata alone would not distinguish it from the original.
    let changed = b"XXXXXXXX89abcdef";
    seed_remote(&sftp, "/verified.bin", changed, Some(info.mtime)).await;
    let changed_destination = tmp.path().join("changed.bin");
    let changed_checkpoint = tmp.path().join("changed.bin.filepart");
    fs::write(&changed_checkpoint, &original[..8]).unwrap();
    let result = download_verified_resume(&*sftp, "/verified.bin", &info, &changed_destination, &flags, &mut logger, None).await;
    assert!(result.is_err(), "a mismatched prefix must fail");
    assert!(!changed_destination.exists(), "a mixed destination was not published");
    assert_eq!(fs::read(&changed_checkpoint).unwrap(), &original[..8]);

    // The no-replace publication guard must also leave a concurrently
    // existing destination and the original checkpoint intact.
    let existing = tmp.path().join("existing.bin");
    let existing_checkpoint = tmp.path().join("existing.bin.filepart");
    fs::write(&existing, b"local data").unwrap();
    fs::write(&existing_checkpoint, &changed[..8]).unwrap();
    assert!(download_verified_resume(&*sftp, "/verified.bin", &info, &existing, &flags, &mut logger, None).await.is_err());
    assert_eq!(fs::read(&existing).unwrap(), b"local data");
    assert_eq!(fs::read(&existing_checkpoint).unwrap(), &changed[..8]);
    sftp.close().await.unwrap();
}

/// Legacy SFTP resume must compare a local prefix before modifying a stage
/// or adopting a partial destination, even when remote metadata matches.
#[tokio::test]
async fn test_ordinary_sftp_resume_refuses_stale_local_prefixes() {
    use sshboss_engine::presets::ResumeSupportMode;
    use sshboss_engine::transfer::{download_single_file, TransferFlags};

    let tmp = tempfile::tempdir().unwrap();
    let (sftp, _) = connect_mock(0x81, 0x82).await;
    seed_remote(&sftp, "/changed.bin", b"new-data-1234567", Some(1_700_000_000)).await;
    let mut logger = in_memory_logger();
    let flags = TransferFlags { resume: true, allow_best_effort_resume: true, resume_support: ResumeSupportMode::On, preserve_time: false, ..Default::default() };

    let dest = tmp.path().join("staged.bin");
    let stage = tmp.path().join("staged.bin.filepart");
    fs::write(&dest, b"old final").unwrap();
    fs::write(&stage, b"old-data").unwrap();
    let error = download_single_file(&*sftp, "/changed.bin", None, &dest, &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("do not match"), "{error}");
    assert_eq!(fs::read(&dest).unwrap(), b"old final");
    assert_eq!(fs::read(&stage).unwrap(), b"old-data");

    // When no stage exists, the legacy path may adopt the destination as a
    // partial. A mismatch must be detected before it is renamed or changed.
    let adopted = tmp.path().join("adopted.bin");
    let adopted_stage = tmp.path().join("adopted.bin.filepart");
    fs::write(&adopted, b"old-data").unwrap();
    assert!(download_single_file(&*sftp, "/changed.bin", None, &adopted, &flags, &mut logger, None).await.is_err());
    assert_eq!(fs::read(&adopted).unwrap(), b"old-data");
    assert!(!adopted_stage.exists());

    // A complete or oversized pre-existing stage is not ours to delete.
    fs::write(&stage, b"a staging file larger than the remote").unwrap();
    assert!(download_single_file(&*sftp, "/changed.bin", None, &dest, &flags, &mut logger, None).await.is_err());
    assert_eq!(fs::read(&stage).unwrap(), b"a staging file larger than the remote");
    assert_eq!(fs::read(&dest).unwrap(), b"old final");
    sftp.close().await.unwrap();
}

#[tokio::test]
async fn sftp_resume_prefix_verification_obeys_speed_limit() {
    use std::time::{Duration, Instant};
    let (sftp, _) = connect_mock(0x83, 0x84).await;
    let payload = vec![73u8; 16 * 1024];
    seed_remote(&sftp, "/limited.bin", &payload, None).await;
    let info = sftp.stat("/limited.bin").await.unwrap().unwrap();
    let token = format!("\"sftp:{}:{}\"", info.size, info.mtime);
    let mut prefix = payload.as_slice();
    let start = Instant::now();
    sftp.verify_prefix_if_match("/limited.bin", &token, info.size, info.size, &mut prefix, None, 64).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(220), "SFTP prefix verification ignored speed limit");
    assert!(prefix.is_empty());
    sftp.close().await.unwrap();
}
