//! Remote file editing workflow (`edit [-force] [-keep] [-binary] [-editor=CMD]
//! [-eol=preserve|lf|crlf] [-encoding=NAME] [-monitor[=PASSES]] <remotefile>`).

use std::path::{Path, PathBuf};

use sshboss_platform::create_private_dir;
use sshboss_platform::terminal::{
    clear_interrupted, install_cli_signal_handlers, is_interrupted, resolve_default_editor,
    restore_default_signal_handlers, spawn_editor_process,
};
use sshboss_proto::RemoteSession;

use crate::text_mode::{
    EolStyle, convert_eol_bytes, decode_to_utf8_strict, encode_from_utf8_strict, looks_like_text,
    uses_pure_crlf,
};
use crate::transfer::{TransferFlags, download_single_file, upload_single_file};
use crate::xml_log::SessionLogger;

#[derive(Debug, Clone)]
pub struct EditOptions {
    pub editor: String,
    pub max_size: u64,
    pub force: bool,
    pub keep_temp_file: bool,
    pub allow_binary: bool,
    /// `"preserve"` (default), `"lf"`, or `"crlf"`.
    pub eol: String,
    /// Optional legacy character encoding (`""` / `"utf-8"` default, or e.g. `"iso-8859-1"`).
    pub encoding: String,
    pub monitor: bool,
    pub monitor_passes: u32,
    pub monitor_interval_ms: u64,
    pub confirm_upload: bool,
}

impl Default for EditOptions {
    fn default() -> Self {
        Self {
            editor: String::new(),
            max_size: 16 * 1024 * 1024,
            force: false,
            keep_temp_file: false,
            allow_binary: false,
            eol: "preserve".to_string(),
            encoding: String::new(),
            monitor: false,
            monitor_passes: 0,
            monitor_interval_ms: 50,
            confirm_upload: false,
        }
    }
}

fn sanitize_for_temp_name(remote_path: &str) -> String {
    let mut out = String::new();
    for c in remote_path.chars() {
        let safe = c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
        out.push(if safe { c } else { '_' });
    }
    if out.len() > 64 {
        out = out[out.len() - 64..].to_string();
    }
    if out.is_empty() || out == "." || out == ".." {
        "file".to_string()
    } else {
        out
    }
}

/// The bytes an edited file uploads with, before any of them leave the machine.
///
/// `-eol=lf|crlf` names the line endings; anything else - `preserve`, an
/// unrecognized value - keeps the endings the remote file arrived with, which is
/// why the caller passes what it downloaded rather than guessing again. A BOM the
/// remote file carried is put back on bytes the editor saved without one, and
/// `-encoding=` re-encodes from UTF-8 into the named legacy encoding. This is the
/// whole pre-upload policy, and it needs no editor, no shell and no server, so it
/// is the part of `edit` every platform can cite: the end-to-end case beside it
/// spawns a real editor and is `#[cfg(unix)]`.
fn encode_edited_bytes(
    raw_local: &[u8],
    eol: &str,
    encoding: &str,
    original_was_crlf: bool,
    had_utf8_bom: bool,
) -> Result<Vec<u8>, String> {
    let target_eol = match eol {
        "lf" => Some(EolStyle::Lf),
        "crlf" => Some(EolStyle::Crlf),
        _ => {
            if original_was_crlf {
                Some(EolStyle::Crlf)
            } else {
                None
            }
        }
    };
    let eol_adjusted = if let Some(style) = target_eol {
        convert_eol_bytes(raw_local, style)
    } else {
        raw_local.to_vec()
    };
    if !encoding.trim().is_empty() {
        let utf8_str = std::str::from_utf8(&eol_adjusted)
            .map_err(|e| format!("Edited file is not valid UTF-8 for re-encoding: {e}"))?;
        encode_from_utf8_strict(utf8_str, encoding.trim(), had_utf8_bom)
    } else if had_utf8_bom && !eol_adjusted.starts_with(b"\xEF\xBB\xBF") {
        let mut with_bom = Vec::with_capacity(3 + eol_adjusted.len());
        with_bom.extend_from_slice(b"\xEF\xBB\xBF");
        with_bom.extend_from_slice(&eol_adjusted);
        Ok(with_bom)
    } else {
        Ok(eol_adjusted)
    }
}

/// Runs the `edit` workflow on `remote_path`, printing status messages via `on_status`.
pub async fn edit_remote_file<F>(
    session: &dyn RemoteSession,
    remote_path: &str,
    opts: &EditOptions,
    logger: &mut SessionLogger,
    mut on_status: F,
) -> Result<(), String>
where
    F: FnMut(&str),
{
    let editor_cmd = resolve_default_editor(&opts.editor)?;
    let info = session
        .stat(remote_path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Remote file '{remote_path}' does not exist."))?;
    if info.is_dir {
        return Err(format!("'{remote_path}' is a directory and cannot be edited."));
    }
    if !opts.force && opts.max_size > 0 && info.size > opts.max_size {
        return Err(format!(
            "'{remote_path}' is {} bytes, which exceeds 'editmaxsize' ({} bytes); pass '-force' to edit anyway.",
            info.size, opts.max_size
        ));
    }

    let work_dir = std::env::temp_dir().join(format!(
        "sshboss-edit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    create_private_dir(&work_dir).map_err(|e| format!("Cannot create temporary edit dir: {e}"))?;
    let temp_path: PathBuf = work_dir.join(sanitize_for_temp_name(remote_path));

    let dl_flags = TransferFlags {
        preserve_time: false,
        ..TransferFlags::default()
    };
    download_single_file(
        session,
        remote_path,
        Some(&info),
        &temp_path,
        &dl_flags,
        logger,
        None,
    )
    .await?;

    let original_wire_bytes = std::fs::read(&temp_path).map_err(|e| {
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
        format!("Cannot read downloaded file '{}': {e}", temp_path.display())
    })?;

    if !opts.allow_binary && !looks_like_text(&original_wire_bytes) {
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
        return Err(format!(
            "'{remote_path}' appears to be a binary file (contains NUL bytes); pass '-binary' to edit anyway."
        ));
    }

    let original_was_crlf = uses_pure_crlf(&original_wire_bytes);
    let mut had_utf8_bom = false;
    let editor_initial_bytes = if !opts.encoding.trim().is_empty() || !opts.allow_binary {
        let enc_label = if opts.encoding.trim().is_empty() {
            ""
        } else {
            opts.encoding.trim()
        };
        if !enc_label.is_empty() {
            let (utf8_text, bom) = decode_to_utf8_strict(&original_wire_bytes, enc_label)
                .inspect_err(|_| cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file))?;
            had_utf8_bom = bom;
            convert_eol_bytes(utf8_text.as_bytes(), EolStyle::Lf)
        } else {
            let body = if let Some(rest) = original_wire_bytes.strip_prefix(b"\xEF\xBB\xBF") {
                had_utf8_bom = true;
                rest
            } else {
                original_wire_bytes.as_slice()
            };
            if original_was_crlf {
                convert_eol_bytes(body, EolStyle::Lf)
            } else {
                body.to_vec()
            }
        }
    } else {
        original_wire_bytes.clone()
    };

    if editor_initial_bytes != original_wire_bytes {
        std::fs::write(&temp_path, &editor_initial_bytes)
            .map_err(|e| format!("Cannot prepare editor file '{}': {e}", temp_path.display()))?;
    }

    let mut expected_remote_mtime = info.mtime;
    let mut last_uploaded_wire = original_wire_bytes;

    let mut child = spawn_editor_process(&editor_cmd, &temp_path).inspect_err(|_| {
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
    })?;

    if !opts.monitor {
        let status = child
            .wait()
            .map_err(|e| format!("Waiting for editor failed: {e}"))?;
        if !status.success() {
            cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
            return Err(format!(
                "Editor '{editor_cmd}' exited with status {}.",
                status.code().unwrap_or(1)
            ));
        }
    } else {
        // In `-monitor` mode, wait briefly if editor is a one-shot script or poll while running
        let _ = child.try_wait();
    }

    let encode_edited = |raw_local: &[u8]| {
        encode_edited_bytes(
            raw_local,
            &opts.eol,
            &opts.encoding,
            original_was_crlf,
            had_utf8_bom,
        )
    };

    let first_uploaded = upload_edited_if_changed(
        session,
        remote_path,
        &temp_path,
        &work_dir,
        opts.force,
        &encode_edited,
        &mut last_uploaded_wire,
        &mut expected_remote_mtime,
        logger,
    )
    .await?;
    if first_uploaded {
        on_status(&format!("Uploaded '{remote_path}'."));
    }

    if !opts.monitor {
        if !first_uploaded {
            on_status(&format!("No changes to upload; '{remote_path}' is unchanged."));
        }
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
        return Ok(());
    }

    struct MonitorSignalGuard;
    impl Drop for MonitorSignalGuard {
        fn drop(&mut self) {
            clear_interrupted();
            // The status channel belongs to the monitor loop that has just
            // ended; a disposition left installed outlives it and would swallow
            // Ctrl+C for the next command in this process.
            for problem in restore_default_signal_handlers() {
                eprintln!("Warning: {problem}");
            }
        }
    }
    // Without a handler the monitor loop polls a flag nothing ever sets, which
    // looks identical to a working monitor until the user presses Ctrl+C.
    for problem in install_cli_signal_handlers() {
        on_status(&format!("Warning: {problem}"));
    }
    clear_interrupted();
    let _sig_guard = MonitorSignalGuard;
    let target_passes = opts.monitor_passes.max(1);
    let mut completed_passes = u32::from(first_uploaded);
    let mut idle_polls = 0u32;
    on_status(&format!("Monitoring '{}' for local saves...", temp_path.display()));

    let mut monitor_err: Option<String> = None;
    while !is_interrupted() && completed_passes < target_passes {
        tokio::time::sleep(std::time::Duration::from_millis(
            opts.monitor_interval_ms.max(25),
        ))
        .await;
        match upload_edited_if_changed(
            session,
            remote_path,
            &temp_path,
            &work_dir,
            opts.force,
            &encode_edited,
            &mut last_uploaded_wire,
            &mut expected_remote_mtime,
            logger,
        )
        .await
        {
            Ok(true) => {
                on_status(&format!("Uploaded '{remote_path}'."));
                completed_passes += 1;
                idle_polls = 0;
            }
            Ok(false) => {
                idle_polls += 1;
                // If editor process already exited and no new saves arrive within ~10s, exit cleanly
                if child.try_wait().ok().flatten().is_some() && idle_polls > 200 {
                    break;
                }
            }
            Err(e) => {
                monitor_err = Some(e);
                break;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    if let Some(e) = monitor_err {
        return Err(e);
    }
    cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload_edited_if_changed<E>(
    session: &dyn RemoteSession,
    remote_path: &str,
    temp_path: &Path,
    work_dir: &Path,
    force: bool,
    encode_edited: &E,
    last_wire: &mut Vec<u8>,
    exp_mtime: &mut i64,
    logger: &mut SessionLogger,
) -> Result<bool, String>
where
    E: Fn(&[u8]) -> Result<Vec<u8>, String>,
{
    let cur_local = std::fs::read(temp_path)
        .map_err(|e| format!("Cannot read edited file '{}': {e}", temp_path.display()))?;
    let cur_wire = encode_edited(&cur_local)?;
    if cur_wire == *last_wire {
        return Ok(false);
    }

    let now_stat = session
        .stat(remote_path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "'{remote_path}' no longer exists; the edited copy is kept at '{}'.",
                temp_path.display()
            )
        })?;
    if !force && *exp_mtime != 0 && now_stat.mtime != 0 && now_stat.mtime != *exp_mtime {
        return Err(format!(
            "'{remote_path}' changed on the server while it was being edited, so it was not overwritten. Your copy is kept at '{}'.",
            temp_path.display()
        ));
    }

    let upload_stage_file = work_dir.join(".sshboss-upload-wire.tmp");
    std::fs::write(&upload_stage_file, &cur_wire)
        .map_err(|e| format!("Cannot stage encoded upload: {e}"))?;
    let up_flags = TransferFlags {
        preserve_time: false,
        ..TransferFlags::default()
    };
    upload_single_file(
        session,
        &upload_stage_file,
        remote_path,
        &up_flags,
        logger,
        None,
    )
    .await?;
    let _ = std::fs::remove_file(&upload_stage_file);
    if let Ok(Some(updated)) = session.stat(remote_path).await {
        if updated.mtime != 0 {
            *exp_mtime = updated.mtime;
        }
    }
    *last_wire = cur_wire;
    Ok(true)
}

fn cleanup_temp(temp_path: &PathBuf, work_dir: &PathBuf, keep: bool) {
    if !keep {
        let _ = std::fs::remove_file(temp_path);
        let _ = std::fs::remove_dir_all(work_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_planner::LocalSyncSession;
    use sshboss_platform::NativeLocalFs;
    use std::sync::Arc;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshboss-edit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir.canonicalize().expect("canonical scratch directory")
    }

    /// The remote side of the editor tests is a directory on disk that the
    /// engine's own local session serves. The file's timestamp is fixed, so
    /// "the server changed the file while it was being edited" is a fact the
    /// test creates rather than a race it hopes for.
    fn remote_file(root: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = root.join(name);
        std::fs::write(&path, content).expect("remote file");
        filetime::set_file_mtime(&path, filetime::FileTime::from_unix_time(1_600_000_000, 0))
            .expect("fixed timestamp");
        path
    }

    fn session(root: &Path) -> LocalSyncSession {
        LocalSyncSession::new(
            root.to_string_lossy().into_owned(),
            Arc::new(NativeLocalFs::new()),
        )
    }

    fn logger() -> SessionLogger {
        SessionLogger::open(None, 0, false, None, None, false, "").expect("session logger")
    }

    /// The pre-upload line-ending policy on its own: no editor is spawned, no
    /// shell is needed and no server is involved, so this runs on Windows and in
    /// the Android job's Linux host step as well as on Linux, and the end-to-end
    /// case above stays the one that drives a real editor round trip.
    #[test]
    fn edit_applies_the_line_ending_policy_before_the_upload() {
        let crlf = b"a\r\nb\r\n";
        let lf = b"a\nb\n";

        // `-eol=` names the endings, whichever way the file arrived.
        assert_eq!(
            encode_edited_bytes(crlf, "lf", "", false, false).expect("lf applies"),
            lf.to_vec(),
            "a file that came with CRLF goes back with LF"
        );
        assert_eq!(
            encode_edited_bytes(lf, "crlf", "", false, false).expect("crlf applies"),
            crlf.to_vec(),
            "a file that came with LF goes back with CRLF"
        );

        // Anything that is not a named style keeps what the remote file arrived
        // with: `preserve`, and an unrecognized value, are the same branch rather
        // than a guess, and a conversion into the style a file already has leaves
        // its bytes alone.
        assert_eq!(
            encode_edited_bytes(crlf, "preserve", "", true, false).expect("preserve keeps crlf"),
            crlf.to_vec(),
            "preserve keeps the CRLF the file arrived with"
        );
        assert_eq!(
            encode_edited_bytes(lf, "preserve", "", false, false).expect("preserve keeps lf"),
            lf.to_vec(),
            "preserve keeps the LF the file arrived with"
        );
        assert_eq!(
            encode_edited_bytes(lf, "nonsense", "", false, false).expect("an unknown style keeps the bytes"),
            lf.to_vec(),
            "an unrecognized -eol= is the preserve branch, not a conversion"
        );
        assert_eq!(
            encode_edited_bytes(crlf, "crlf", "", true, false).expect("crlf is idempotent"),
            crlf.to_vec(),
            "converting into the style a file already has does not double it"
        );

        // A BOM the remote file carried is put back on bytes that lost it, and is
        // not invented for a file that never had one.
        let restored = encode_edited_bytes(lf, "lf", "", false, true).expect("the bom is restored");
        assert!(
            restored.starts_with(b"\xEF\xBB\xBF"),
            "the bom the remote file carried is back: {restored:?}"
        );
        assert_eq!(&restored[3..], &lf[..], "the text after the bom is the converted text");
        let plain = encode_edited_bytes(lf, "lf", "", false, false).expect("no bom is added");
        assert!(
            !plain.starts_with(b"\xEF\xBB\xBF"),
            "a file that carried no bom gets none: {plain:?}"
        );
    }

    /// The line endings are normalized before the upload: a file that came
    /// with CRLF line endings goes back with the ones `-eol=` names, and a
    /// file that came with LF keeps them. A file in a legacy encoding goes
    /// back in that encoding, byte for byte.
    #[cfg(unix)]
    #[tokio::test]
    async fn edit_normalizes_the_line_endings_before_the_upload() {
        let root = scratch("eol-normalize");
        let crlf = remote_file(&root, "crlf.txt", b"a\r\nb\r\n");
        let lf = remote_file(&root, "lf.txt", b"a\nb\n");
        let latin1 = remote_file(&root, "latin1.txt", b"caf\xe9\n");

        // The editor appends a byte, so the upload is a real change and the
        // bytes that come back are the ones the engine built.
        let editor = "sh -c 'printf x >> \"$1\"' editor";

        let mut messages: Vec<String> = Vec::new();
        let opts = EditOptions {
            editor: editor.to_string(),
            eol: "lf".to_string(),
            ..EditOptions::default()
        };
        let result = edit_remote_file(
            &session(&root),
            "/crlf.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read(&crlf).unwrap(),
            b"a\nb\nx",
            "the upload carries the line endings the switch named"
        );

        let mut messages: Vec<String> = Vec::new();
        let opts = EditOptions {
            editor: editor.to_string(),
            eol: "crlf".to_string(),
            ..EditOptions::default()
        };
        let result = edit_remote_file(
            &session(&root),
            "/lf.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read(&lf).unwrap(),
            b"a\r\nb\r\nx",
            "the upload carries the line endings the switch named"
        );

        let mut messages: Vec<String> = Vec::new();
        let opts = EditOptions {
            editor: editor.to_string(),
            encoding: "iso-8859-1".to_string(),
            ..EditOptions::default()
        };
        let result = edit_remote_file(
            &session(&root),
            "/latin1.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read(&latin1).unwrap(),
            b"caf\xe9\nx",
            "the upload carries the bytes of the encoding the switch named"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    /// `-monitor` watches the temporary copy while the editor is open and
    /// uploads every save. A save made after the editor started is uploaded,
    /// and the upload is reported.
    #[cfg(unix)]
    #[tokio::test]
    async fn edit_monitor_uploads_a_save_made_while_the_editor_is_open() {
        let root = scratch("monitor-upload");
        let remote = remote_file(&root, "note.txt", b"original\n");
        let opts = EditOptions {
            // The editor writes the copy a moment after it starts and then
            // stays open, so the save can only be seen by the monitor. The
            // write goes through a rename, so the monitor never reads a
            // half-written copy.
            editor: "sh -c 'sleep 0.3; printf edited > \"$1.part\"; mv \"$1.part\" \"$1\"; sleep 5' editor"
                .to_string(),
            monitor: true,
            monitor_passes: 1,
            monitor_interval_ms: 25,
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let result = edit_remote_file(
            &session(&root),
            "/note.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read_to_string(&remote).unwrap_or_default(),
            "edited",
            "the monitored save reached the remote file"
        );
        assert!(
            messages.iter().any(|m| m.contains("Uploaded")),
            "the upload was reported: {messages:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// A file that changed on the server while it was being edited is never
    /// overwritten: the local copy is kept and the refusal names the file.
    #[cfg(unix)]
    #[tokio::test]
    async fn edit_monitor_refuses_to_overwrite_a_file_that_changed_on_the_server() {
        let root = scratch("monitor-conflict");
        let remote = remote_file(&root, "note.txt", b"original\n");
        // The server changes the file first and the editor saves afterwards,
        // so the monitor cannot see the save before the change: the order
        // is what makes the refusal a fact rather than a race. Both writes
        // go through a rename, so neither is ever read half-written.
        let editor = format!(
            "sh -c 'printf concurrent > \"{}.part\"; mv \"{}.part\" \"{}\"; sleep 0.3; \
             printf edited > \"$1.part\"; mv \"$1.part\" \"$1\"; sleep 5' editor",
            remote.to_string_lossy(),
            remote.to_string_lossy(),
            remote.to_string_lossy()
        );
        let opts = EditOptions {
            editor,
            monitor: true,
            monitor_passes: 1,
            monitor_interval_ms: 25,
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let result = edit_remote_file(
            &session(&root),
            "/note.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        let error = result.expect_err("the concurrent change must be refused");
        assert!(
            error.contains("changed on the server"),
            "the refusal names the concurrent change: {error}"
        );
        assert_eq!(
            std::fs::read_to_string(&remote).unwrap_or_default(),
            "concurrent",
            "the remote file kept the content the server gave it"
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
