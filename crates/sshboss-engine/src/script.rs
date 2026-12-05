//! Full SSHBoss script interpreter, interactive REPL, `-server` automation loop
//! (`SSHBOSS-SERVER 1 ready` / `SSHBOSS-RESULT 0|1`), and interactive SSH PTY `-shell`
//! runner (`xterm-256color`, `SIGWINCH`, strict `EOF` + `exit-status` check).

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sshboss_i18n::{CatalogDomain, translate, translate_with};
use sshboss_platform::SecretVault;
use sshboss_platform::terminal::{
    RawTerminalGuard, expand_tilde, launch_desktop_ssh_terminal, read_stdin_chunk,
    stat_local_path, stdin_is_terminal, take_window_resized, terminal_size,
};
use sshboss_proto::{ProgressCallback, RemoteSession, TransferRequest};
use sshboss_proto::ssh::{ChannelMsg, SshConnection, extract_openssh_public_key_line};
use sshboss_proto::webdav::{DavEtagPrecondition, dav_entity_tag};
use sshboss_types::{FileEntry, ProtocolScheme, TransferMode};

use crate::editor::{EditOptions, edit_remote_file};
use crate::filemask::{
    FileMask, format_file_clock, format_file_date, format_ls_time, format_permissions_10,
    format_sync_time, has_wildcard, join_remote_path, matches_wildcard,
    mode_from_permissions_str, parse_permissions_expr, remote_parent_and_name,
    resolve_remote_path,
};
use crate::keepuptodate::{KeepUpToDateOptions, run_keep_up_to_date};
use crate::presets::{PresetPermissions, ResumeSupportMode, TransferPreset, TransferPresetStore};
use crate::script_params::{
    PrefixMatch, expand_script_parameters, resolve_prefixed_name, tokenize_script_line,
};
use crate::backup::{export_backup_to_file, import_backup_from_file_transactional};
use crate::session_store::SessionStore;
use crate::sync_planner::{
    SyncAction, SyncConflictPolicy, SyncCriteria, SyncMode, SyncOptions, SyncState,
    apply_sync_plan, plan_synchronization,
};
use crate::text_mode::{EolStyle, parse_transfer_mode, transfer_mode_name};
use crate::transfer::{
    TransferFlags, download_directory_recursive, download_single_file, safe_tree_name,
    upload_directory_recursive, upload_single_file,
};
use crate::url_and_raw::{
    DefaultOsVault, ParsedSiteSpec, apply_env_credential_fallbacks, apply_raw_settings,
    connect_site_spec_with_vault, connect_ssh_for_shell_with_vault, is_desktop_scheme, is_ssh_scheme,
    is_webdav_scheme, parse_site_url, prompt_yes_no_tty, site_spec_from_stored,
    site_spec_from_stored_for_resave, stored_site_from_spec, validate_session_settings,
};
use crate::xml_log::SessionLogger;

/// Resolves the active CLI locale from environment variables following
/// `SSHBOSS_LANGUAGE` > `LC_ALL` > `LC_MESSAGES` > `LANG` (empty values fall
/// through; `C`/`POSIX` keep English).
pub fn select_cli_locale_from_env() -> String {
    for var in ["SSHBOSS_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                if val == "C" || val == "POSIX" {
                    return "en".to_string();
                }
                return val;
            }
        }
    }
    "en".to_string()
}

pub const COMMAND_NAMES: &[&str] = &[
    "!",
    "ascii",
    "attr",
    "binary",
    "bye",
    "call",
    "cd",
    "checksum",
    "chmod",
    "close",
    "copyid",
    "cp",
    "del",
    "delsession",
    "dir",
    "echo",
    "edit",
    "end",
    "etag",
    "exit",
    "find",
    "get",
    "help",
    "keepuptodate",
    "lcd",
    "lls",
    "lmkdir",
    "ln",
    "lock",
    "lpwd",
    "ls",
    "man",
    "md",
    "mkdir",
    "mget",
    "mput",
    "mv",
    "open",
    "option",
    "presets",
    "property",
    "pwd",
    "put",
    "quit",
    "recv",
    "rename",
    "rm",
    "rmdir",
    "rmsession",
    "rmspreset",
    "send",
    "session",
    "sessions",
    "stat",
    "savepreset",
    "savesession",
    "show",
    "symlink",
    "sync",
    "synchronize",
    "terminal",
    "backup",
    "unlock",
    "versions",
    "?",
];

/// Exact English help keys matching `locales/*.json` (`cli` catalog).
const SCRIPT_COMMAND_HELPS: &[(&str, &str)] = &[
    (
        "ascii",
        "ascii\n  Transfers files in ASCII mode: line endings are converted\n  (CRLF to LF when downloading, LF to CRLF when uploading).",
    ),
    (
        "attr",
        "attr <file>\n  Prints path, size, permissions, modification time and owner\n  of a remote file, one key/value line each.",
    ),
    (
        "binary",
        "binary\n  Transfers files in binary mode (no conversion).",
    ),
    ("bye", "bye\n  Ends the session and exits."),
    (
        "call",
        "call <command>\n  Executes a command on the server through the SSH 'exec'\n  channel and prints its output. '! <command>' is the same.",
    ),
    (
        "cd",
        "cd [ <directory> ]\n  Changes the remote working directory; without an argument\n  it goes to the home directory.",
    ),
    (
        "checksum",
        "checksum <algorithm> <file>\n  Calculates a checksum (sha-256, sha-1, md5 or crc32) of a\n  remote file, on the server when it can, locally otherwise.",
    ),
    (
        "chmod",
        "chmod <mode> <file> [ <file>... ] [ -recursive ]\n  Changes permissions of remote files. <mode> is octal\n  (644, 0700) or symbolic (u+x, go-w, a=r,go-w, u+s); with\n  -recursive everything below a directory is changed too,\n  symbolic links excepted.",
    ),
    (
        "close",
        "close [ <index> ]\n  Closes the open session, or the session at the 1-based\n  <index> (only one connection is open at a time).",
    ),
    (
        "copyid",
        "copyid [ <keyfile> ]\n  Installs the public key of the private key in use (or of\n  <keyfile>) into ~/.ssh/authorized_keys on the server, so\n  that later connections need no password. Requires a SFTP\n  or SCP session and a key this build can read.",
    ),
    (
        "cp",
        "cp <source> [ <source>... ] <target>\n  Copies files on the server, server-side when it can,\n  streamed through this client otherwise.",
    ),
    ("echo", "echo <message>\n  Prints the message."),
    (
        "edit",
        "edit <file>\n  Downloads the file, opens it in the configured editor and\n  uploads it back when it changed.",
    ),
    ("exit", "exit\n  Ends the session and exits."),
    (
        "find",
        "find [ -local ] [ <directory> ] [ <mask> ]\n  Recursively searches for files matching <mask> (default *)\n  under <directory>, on the server or locally with -local.",
    ),
    (
        "get",
        "get [ <switches> ] <file> [ <file>... ] [ <target> ]\n  Downloads files. Switches: -delete, -resume, -append,\n  -resumesupport=on|off|<KB>, -speed=<KB/s>, -neweronly,\n  -noneweronly, -latest, -preservetime, -preservetime=all,\n  -nopreservetime, -r, -transfer=binary|ascii|automatic,\n  -permissions[=<mode>], -nopermissions, -versionid=<ID>,\n  -rawtransfersettings[=<count>], -filemask=<mask>.\n  -latest transfers only the newest file the command named,\n  by the source's modification time.\n  For S3, -versionid downloads that exact object version; it\n  stages separately per version so resumes never mix versions.\n  Without a value, -permissions gives the downloaded file\n  the permissions of the remote one.",
    ),
    (
        "help",
        "help [ <command> ]\n  Prints the list of commands, or the help of one command.",
    ),
    (
        "keepuptodate",
        "keepuptodate [ <localdir> [ <remotedir> ] ]\n  Reflects local changes on the remote side, watching the local\n  tree with inotify. -interval=<seconds>, -count=<passes>,\n  -delete, -continue, -filemask=, -transfer=.",
    ),
    (
        "lcd",
        "lcd <directory>\n  Changes the local working directory.",
    ),
    (
        "lls",
        "lls [ <directory>[/<mask>] ]\n  Lists the local working directory.",
    ),
    (
        "lmkdir",
        "lmkdir [ -parents ] <directory> [ <directory>... ]\n  Creates local directories; with -parents (or -p) missing\n  parent directories are created as well.",
    ),
    (
        "ln",
        "ln <target> <link>\n  Creates a symbolic link on the server.",
    ),
    ("lpwd", "lpwd\n  Prints the local working directory."),
    (
        "ls",
        "ls [ <directory>[/<mask>] ]\n  Lists the remote directory (switches: -l, -a, -1).",
    ),
    ("man", "man [ <command> ]\n  Same as 'help'."),
    (
        "mkdir",
        "mkdir [-parents] <directory>\n  Creates a remote directory. -parents creates missing parents\n  and accepts an existing directory (a SSHBoss extension).",
    ),
    (
        "mv",
        "mv <source> [ <source>... ] <target>\n  Moves or renames remote files; with several sources the\n  target must be an existing directory.",
    ),
    (
        "open",
        "open <site> [-hostkey=KEY] [-password=PWD] [-username=NAME]\n        [-privatekey=FILE] [-passphrase=PHR] [-clientcert=FILE]\n        [-timeout=SEC] [-implicit[=on|off]] [-explicit[=on|off]]\n        [-passive[=on|off]] [-sessionname=NAME]\n        [-rawsettings NAME=VALUE...]\n  Connects to a site given as a URL or a stored session name;\n  the switches apply to a stored site as well as to a URL.\n  -timeout is the server response timeout in seconds.\n  -implicit and -explicit choose the TLS mode of an FTP\n  session (implicit TLS uses port 990 when the URL names no\n  port); -passive turns the FTP data connection policy on or\n  off; -clientcert is the TLS client certificate file;\n  -sessionname is the name this connection is logged under.\n  -rawsettings sets session settings by upstream's names. This\n  build applies the proxy ones (ProxyMethod=None|SOCKS4|SOCKS5|\n  HTTP|Telnet|Cmd, ProxyHost, ProxyPort, ProxyUsername,\n  ProxyPassword, ProxyTelnetCommand, ProxyLocalCommand,\n  ProxyDNS=0|1|2, ProxyLocalhost=0|1, ProxyExcludeList), the FTP\n  engine's policy (FtpPasvMode=0|1, FtpForcePasvIp=0|1|2,\n  FtpUseMlsd=0|1|2, FtpAccount) and the TLS policy (Ftps=0|1|2|3,\n  MinTlsVersion, MaxTlsVersion, TlsCertificateFile,\n  TlsCertificateKeyFile, CaCertificateFile, CaCertificateDir,\n  PinnedPublicKey); any other setting is refused rather than\n  dropped.",
    ),
    (
        "option",
        "option [ <name> [ <value> ] ]\n  Shows or changes a setting: echo, batch, confirm, resume,\n  transfer, include, exclude, failonnomatch, synchdelete,\n  sftpriskypublish, reconnecttime, editor, editmaxsize, preset. Without a name it\n  prints every setting; a name or a value may be abbreviated\n  as long as the abbreviation is unambiguous.",
    ),
    (
        "presets",
        "presets\n  Lists the transfer presets from the user configuration.\n  A preset is stored with 'savepreset <name> <setting>...'\n  (transfer=binary|ascii|automatic, preservetime=on|off|all,\n  neweronly, speed=<KB/s>, resumesupport=on|off|<KB>,\n  permissions=<octal>|off|fromfile, host=, user=, remotedir=,\n  localdir=, mask=); 'rmspreset <name>' removes one.\n  'option preset <name>' makes a preset the default for the\n  following transfer commands, 'option preset off' disables\n  presets for this session (even matching rules); a stored\n  site loads its own when it is opened.",
    ),
    (
        "put",
        "put [ <switches> ] <file> [ <file>... ] [ <target> ]\n  Uploads files; the switches of 'get' (on uploads,\n  -permissions without a value keeps the local file's own\n  mode on the server); -append adds to the remote file\n  instead of replacing it (native SFTP only, and not\n  together with -resume); -latest uploads only the newest\n  local file the command named.",
    ),
    ("pwd", "pwd\n  Prints the remote working directory."),
    (
        "rm",
        "rm [ -onlyfile ] [ -versionid=ID ] <file> [ <file>... ]\n  Deletes remote files (masks allowed); -onlyfile skips\n  directories. On S3, -versionid deletes just that version\n  (including a delete marker) instead of the current object.",
    ),
    (
        "rmdir",
        "rmdir <directory> [ <directory>... ]\n  Deletes empty remote directories.",
    ),
    (
        "rmsession",
        "rmsession <name>\n  Removes the stored session <name>.",
    ),
    (
        "rmspreset",
        "rmspreset <name>\n  Removes the transfer preset <name>; if it was active,\n  transfers go back to their own settings.",
    ),
    (
        "savepreset",
        "savepreset <name> <setting>[=<value>]...\n  Stores or updates a transfer preset; settings without a\n  value (neweronly) are switches. See 'help presets'.",
    ),
    (
        "savesession",
        "savesession <name> [ options ]\n  Stores the current session, or the one the options\n  describe, under <name>; -preset=NAME also stores the\n  transfer preset the site should load (-preset= clears it),\n  and -rawsettings NAME=VALUE... stores session settings with\n  it (the ones 'open -rawsettings' applies: proxy, FTP engine\n  and TLS policy; a proxy password is encrypted like a session\n  password).",
    ),
    (
        "show",
        "show\n  Not available in this build: the connection runs the SFTP\n  subsystem, so remote shell commands cannot be shown.",
    ),
    (
        "session",
        "session [ <index> ]\n  Lists the open sessions and prints which one is active;\n  with a 1-based <index> it switches to that session.",
    ),
    (
        "sessions",
        "sessions [ NAME | list | export <file> | import <file> ]\n  Lists the stored sites, opens one by name, or exports and\n  imports the whole list.",
    ),
    (
        "backup",
        "backup export <file> | import <file>\n  Encrypts portable backups with the independent password in\n  SSHBOSS_BACKUP_PASSWORD (6 or more bytes). Keep the password safe.\n  Existing plaintext backup files are not imported by this command.",
    ),
    (
        "etag",
        "etag <file> -match=ETAG | -nomatch=ETAG | -get | -clear\n  Records an ETag precondition for one WebDAV path with this\n  session: an upload, a delete or a move of that path then\n  sends it in the If header next to any lock token, so the\n  server refuses (412) a write over a version this client has\n  not seen instead of accepting it. '-get' prints the ETag the\n  server reports now and says so when the path is not there,\n  '-clear' forgets the precondition. Give exactly one of the\n  four. A protocol with no ETags is refused rather than left\n  believing a write is conditional.",
    ),
    (
        "lock",
        "lock <file> [-timeout=SECONDS]\n  Takes an exclusive WebDAV write lock on one file and\n  remembers its token: uploads, deletes and moves of that\n  path then carry it, so the server refuses a write the lock\n  should prevent instead of accepting it.",
    ),
    (
        "property",
        "property <file> -get=NAME | property <file> -set=NAME=VALUE\n  Reads or writes one WebDAV dead property of a file, in this\n  client's own namespace. '-get' prints 'NAME is not set' when\n  the server says the property does not exist.",
    ),
    (
        "stat",
        "stat <file>\n  Prints the listing line of a remote path, as ls -l shows\n  it. The key/value breakdown of attr stays available there.",
    ),
    (
        "synchronize",
        "synchronize local|remote|both [ <localdir> [ <remotedir> ] ]\n  [ -delete ] [-nodelete] [-mirror] [-preview]\n  [-criteria=time|size|checksum|either|both|none] [-filemask=<mask>]\n  [-transfer=binary|ascii|automatic] [-nonrecursive]\n  The criteria say what counts as a change: 'time' (the\n  default) copies a file the source has newer, 'size' one of\n  a different size, 'checksum' one whose contents differ and\n  'none' every file. 'either' and its synonym 'both' compare\n  the time and the size, and the three comparisons may also\n  be listed, as in -criteria=time,checksum. In the 'both'\n  direction the record of the previous synchronization\n  decides, so 'checksum' and 'none' are refused there.",
    ),
    (
        "symlink",
        "symlink <target> <link>\n  Same as 'ln'.",
    ),
    (
        "terminal",
        "terminal\n  Opens an interactive shell terminal on the server.",
    ),
    (
        "unlock",
        "unlock <file>\n  Releases the lock 'lock <file>' took in this session.",
    ),
    (
        "versions",
        "versions [ <object-or-prefix> ]\n  Lists S3 object versions and delete markers. An object path\n  lists that exact key; a bucket or trailing-slash prefix\n  lists every matching key. Results are paginated.",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchMode {
    Off,
    On,
    Abort,
    Continue,
}

impl BatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Abort => "abort",
            Self::Continue => "continue",
        }
    }

    pub fn aborts_script(self) -> bool {
        matches!(self, Self::On | Self::Abort)
    }

    pub fn is_non_interactive(self) -> bool {
        !matches!(self, Self::Off)
    }
}

struct ConnectedSlot {
    spec: ParsedSiteSpec,
    /// Shared so a slot can hold the very session a tab is already using: the
    /// GUI's console panel runs a command on the connection the user picked,
    /// instead of opening a second one to the same server.
    session: Arc<dyn RemoteSession>,
    remote_cwd: String,
}

/// Session defaults passed on the top-level CLI (`-hostkey=`, `-privatekey=`,
/// `-timeout=`, `-rawsettings`, etc.) that apply to every `open` in `-script` /
/// `-command` / `-server` unless overridden by `open`'s own arguments.
#[derive(Debug, Clone, Default)]
pub struct CliSessionDefaults {
    pub hostkey: Option<String>,
    pub password: Option<String>,
    pub privatekey: Option<String>,
    pub passphrase: Option<String>,
    pub username: Option<String>,
    pub port: Option<u16>,
    pub timeout_secs: Option<u64>,
    pub clientcert: Option<String>,
    pub sessionname: Option<String>,
    pub ftps_mode: Option<u8>,
    pub ftp_pasv_mode: Option<bool>,
    pub raw_pairs: Vec<String>,
}

pub struct ScriptRunConfig {
    pub config_dir: PathBuf,
    pub locale: String,
    pub batch_mode: BatchMode,
    pub confirm: bool,
    pub echo: bool,
    pub log_level: i32,
    pub server_mode: bool,
    pub parameters: Vec<String>,
    pub cli_defaults: CliSessionDefaults,
}

impl Default for ScriptRunConfig {
    fn default() -> Self {
        Self {
            config_dir: sshboss_platform::default_config_dir(),
            locale: select_cli_locale_from_env(),
            batch_mode: BatchMode::Off,
            confirm: true,
            echo: false,
            log_level: 0,
            server_mode: false,
            parameters: Vec::new(),
            cli_defaults: CliSessionDefaults::default(),
        }
    }
}

/// Where an embedded interpreter's messages go. The console client prints to
/// the process's own streams; the GUI shows what a command wrote in its output
/// panel, so it installs a sink instead of reading the terminal's stdout.
pub type ScriptConsoleSink = Arc<dyn Fn(&str, bool) + Send + Sync>;

pub struct ScriptInterpreter {
    cfg: ScriptRunConfig,
    logger: SessionLogger,
    secret_vault: Option<Arc<dyn SecretVault>>,
    console: Option<ScriptConsoleSink>,
    /// The slot this interpreter adopted from a tab the user already opened,
    /// so `ls` on the active tab lists that tab's directory, not the
    /// interpreter's own (empty) working directory.
    adopted_slot: Option<usize>,
    local_cwd: PathBuf,
    slots: Vec<ConnectedSlot>,
    active_slot: usize,

    transfer_mode: TransferMode,
    resume_support: ResumeSupportMode,
    option_mask: FileMask,
    option_mask_used: bool,
    fail_on_nomatch: bool,
    synch_delete: bool,
    sftp_risky_publish: bool,
    reconnect_time_secs: u64,
    editor_cmd: String,
    edit_max_size: u64,
    active_preset_name: Option<String>,
    presets_disabled: bool,

    errors: usize,
    should_exit: bool,
}

impl ScriptInterpreter {
    pub fn new(cfg: ScriptRunConfig, logger: SessionLogger) -> Self {
        let local_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            cfg,
            logger,
            secret_vault: None,
            console: None,
            adopted_slot: None,
            local_cwd,
            slots: Vec::new(),
            active_slot: 0,
            transfer_mode: TransferMode::Binary,
            resume_support: ResumeSupportMode::Smart(100 * 1024),
            option_mask: FileMask::default(),
            option_mask_used: false,
            fail_on_nomatch: false,
            synch_delete: false,
            sftp_risky_publish: false,
            reconnect_time_secs: 120,
            editor_cmd: String::new(),
            edit_max_size: 16 * 1024 * 1024,
            active_preset_name: None,
            presets_disabled: false,
            errors: 0,
            should_exit: false,
        }
    }

    /// Uses the Commander process's already-unlocked vault for saved-session
    /// commands instead of attempting to read the password-wrapped key with
    /// the standalone OS vault implementation.
    pub fn set_secret_vault(&mut self, vault: Arc<dyn SecretVault>) {
        self.secret_vault = Some(vault);
    }

    pub fn set_console(&mut self, sink: ScriptConsoleSink) {
        self.console = Some(sink);
    }

    /// Keeps the output the sink is given, so a caller can read what a command
    /// printed instead of only streaming it. The GUI's command panel needs
    /// both: the stream while it runs, the collected text to answer with.
    /// Runs a line and hands back what it printed on each channel.
    ///
    /// A GUI command panel cannot read a terminal and cannot answer a prompt,
    /// so the line runs with a collector attached and the caller gets the text
    /// as well as the output. Returns whether the line succeeded.
    pub async fn run_captured(&mut self, raw_line: &str) -> (bool, String, String) {
        let output = self.capture_console();
        let ok = Box::pin(self.execute_line(raw_line)).await;
        let (stdout, stderr) = Self::collected_console(&output);
        (ok, stdout, stderr)
    }

    pub fn capture_console(&mut self) -> Arc<Mutex<Vec<(String, bool)>>> {
        let seen: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_seen = Arc::clone(&seen);
        self.set_console(Arc::new(move |text: &str, is_error: bool| {
            sink_seen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((text.to_string(), is_error));
        }));
        seen
    }

    /// The lines the console has been given so far, joined into one string
    /// per channel: what a command printed and what it reported as errors.
    pub fn collected_console(output: &Arc<Mutex<Vec<(String, bool)>>>) -> (String, String) {
        let seen = output.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut stdout = String::new();
        let mut stderr = String::new();
        for (text, is_error) in seen.iter() {
            if *is_error { stderr.push_str(text); } else { stdout.push_str(text); }
        }
        (stdout, stderr)
    }

    /// Adds the active tab's live session and working directories as the
    /// interpreter's first slot, so a GUI command acts on the connection the
    /// user is looking at.
    pub fn adopt_session(&mut self, spec: ParsedSiteSpec, session: Arc<dyn RemoteSession>, remote_cwd: String, local_cwd: PathBuf) {
        self.local_cwd = local_cwd;
        self.slots = vec![ConnectedSlot { spec, session, remote_cwd }];
        self.active_slot = 0;
        self.adopted_slot = Some(0);
    }

    /// Sets the local working directory without opening a session, so `lpwd`
    /// and `lcd` start in the panel the user is looking at.
    pub fn set_local_dir(&mut self, local_cwd: PathBuf) {
        self.local_cwd = local_cwd;
    }

    /// Returns the interpreter's current local working directory, even when no
    /// remote session slot is open.
    pub fn local_dir(&self) -> &Path {
        &self.local_cwd
    }

    /// The working directories after a command ran, so the panes follow `cd`
    /// and `lcd` exactly as they do in the console client.
    pub fn working_directories(&self) -> Option<(PathBuf, String)> {
        let slot = self.slots.get(self.active_slot)?;
        Some((self.local_cwd.clone(), slot.remote_cwd.clone()))
    }

    pub fn error_count(&self) -> usize {
        self.errors
    }

    pub fn should_exit(&self) -> bool {
        self.should_exit
    }

    fn tr<'a>(&self, msg: &'a str) -> &'a str {
        translate(CatalogDomain::Cli, &self.cfg.locale, msg)
    }

    fn trp(&self, msg: &str, values: &[(&str, &str)]) -> String {
        translate_with(CatalogDomain::Cli, &self.cfg.locale, msg, values)
    }

    fn wrong_args(&self, cmd: &str, hint: &str) -> String {
        self.trp(
            "Wrong arguments of '{command}' command. {hint}",
            &[("command", cmd), ("hint", hint)],
        )
    }

    fn remote_error(&self, operation: &str, path: &str, reason: &str) -> String {
        let op_tr = self.tr(operation);
        self.trp(
            "Cannot {operation} '{path}'. {reason}",
            &[("operation", op_tr), ("path", path), ("reason", reason)],
        )
    }

    fn transfer_failed(&self, name: &str, reason: &str) -> String {
        self.trp(
            "Transfer of '{name}' failed. {reason}",
            &[("name", name), ("reason", reason)],
        )
    }

    pub async fn shutdown(&mut self) {
        // An adopted session belongs to the caller (a GUI tab), which keeps
        // using it after this interpreter is done; it must not be closed here.
        let adopted = self.adopted_slot;
        for (index, slot) in self.slots.drain(..).enumerate() {
            if Some(index) == adopted {
                continue;
            }
            let _ = slot.session.close().await;
        }
        self.logger.finish();
        // The interpreter is finished, so this is the last moment a reason for a
        // dropped log record can reach anyone; after it the logger is only
        // dropped. Not `emit_error`, because the commands succeeded or failed on
        // their own merits and `self.errors` counts those. Not `emit_status`
        // either: a user who asked for a log with `-log=` and did not get it has
        // to be told whatever the log level says.
        if let Some(reason) = self.logger.write_failure() {
            let warning = format!("Warning: {reason}\n");
            if let Some(console) = self.console.clone() {
                console(&warning, true);
            } else {
                eprint!("{warning}");
            }
        }
    }

    fn emit_error(&mut self, msg: &str) {
        if let Some(console) = self.console.clone() {
            console(&format!("{msg}\n"), true);
            self.logger.record_group_failure(msg);
            self.errors += 1;
            return;
        }
        let _ = writeln!(std::io::stderr(), "{msg}");
        let _ = std::io::stderr().flush();
        self.logger.record_group_failure(msg);
        self.errors += 1;
    }

    fn emit_status(&self, msg: &str) {
        if let Some(console) = self.console.as_ref() {
            if self.cfg.log_level >= 0 {
                console(&format!("{msg}\n"), false);
            }
            return;
        }
        if self.cfg.log_level >= 0 {
            println!("{msg}");
            let _ = std::io::stdout().flush();
        }
    }

    /// Writes a command's normal output to whoever consumes it: the GUI's
    /// output panel when one is attached, otherwise stdout as before.
    fn out(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(&format!("{message}\n"), false),
            None => println!("{message}"),
        }
    }

    /// Writes an error line the same way, keeping it on the error channel.
    fn err(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(&format!("{message}\n"), true),
            None => eprintln!("{message}"),
        }
    }

    /// A status line from a callback that runs while the interpreter's logger
    /// is borrowed: the same routing as `out`, without needing `&self`.
    fn status_to(console: Option<&ScriptConsoleSink>, message: &str) {
        match console {
            Some(console) => console(&format!("{message}\n"), false),
            None => {
                println!("{message}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Progress output for a transfer: the panel when one is attached, and
    /// the terminal's own progress meter when not. A free function because
    /// the progress callback runs inside a `move` closure that must not hold
    /// the whole interpreter.
    fn progress_to(console: Option<&ScriptConsoleSink>, message: &str) {
        match console {
            Some(console) => console(message, false),
            None => {
                print!("{message}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Writes part of a line (progress bars, prompts) with no trailing newline.
    fn out_raw(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(message, false),
            None => {
                print!("{message}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Writes part of a line to the error channel.
    fn err_raw(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(message, true),
            None => {
                eprint!("{message}");
                let _ = std::io::stderr().flush();
            }
        }
    }

    fn is_interactive_confirm(&self) -> bool {
        !self.cfg.server_mode
            && !self.cfg.batch_mode.is_non_interactive()
            && self.cfg.confirm
            && stdin_is_terminal()
    }

    fn is_interactive_auth(&self) -> bool {
        !self.cfg.server_mode
            && !self.cfg.batch_mode.is_non_interactive()
            && stdin_is_terminal()
    }

    fn apply_cli_defaults(&self, spec: &mut ParsedSiteSpec) -> Result<(), String> {
        let d = &self.cfg.cli_defaults;
        if let Some(hk) = d.hostkey.as_deref().filter(|s| !s.is_empty()) {
            if spec.session.hostkey.is_empty() {
                spec.session.hostkey = hk.to_string();
            }
        }
        if let Some(ref pw) = d.password {
            if spec.session.password.is_none() {
                spec.session.password = Some(pw.clone());
            }
        }
        if let Some(ref pk) = d.privatekey {
            if spec.session.keyfile.is_none() {
                spec.session.keyfile = Some(expand_tilde(pk));
            }
        }
        if let Some(ref pp) = d.passphrase {
            if spec.passphrase.is_none() {
                spec.passphrase = Some(pp.clone());
            }
        }
        if let Some(ref u) = d.username {
            if spec.session.username.is_empty() {
                spec.session.username = u.clone();
            }
        }
        if let Some(p) = d.port {
            if !spec.explicit_port {
                spec.session.port = p;
                spec.explicit_port = true;
            }
        }
        if let Some(t) = d.timeout_secs {
            spec.timeout_secs = t;
        }
        if let Some(ref cc) = d.clientcert {
            spec.raw_fields
                .entry("tls_certificate_file".to_string())
                .or_insert_with(|| expand_tilde(cc));
        }
        if let Some(ftps) = d.ftps_mode {
            spec.raw_fields
                .entry("ftps".to_string())
                .or_insert_with(|| ftps.to_string());
        }
        if let Some(pasv) = d.ftp_pasv_mode {
            spec.raw_fields
                .entry("ftp_pasv_mode".to_string())
                .or_insert_with(|| (if pasv { "1" } else { "0" }).to_string());
        }
        if let Some(ref sn) = d.sessionname {
            if !sn.is_empty() && spec.explicit_session_name.is_none() {
                spec.session_label = sn.clone();
                spec.explicit_session_name = Some(sn.clone());
            }
        }
        if !d.raw_pairs.is_empty() {
            apply_raw_settings(spec, &d.raw_pairs)?;
        }
        Ok(())
    }

    pub async fn connect_initial_site(&mut self, mut spec: ParsedSiteSpec) -> Result<(), String> {
        apply_env_credential_fallbacks(&mut spec);
        let log_res = self.open_slot_from_spec(spec).await;
        if let Err(ref e) = log_res {
            self.emit_error(e);
        }
        log_res
    }

    async fn open_slot_from_spec(&mut self, mut spec: ParsedSiteSpec) -> Result<(), String> {
        if !spec.session.local_dir.is_empty() {
            let expanded = PathBuf::from(expand_tilde(&spec.session.local_dir));
            if expanded.is_dir() {
                self.local_cwd = expanded;
            }
        }
        if !spec.preset_name.is_empty() {
            self.active_preset_name = Some(spec.preset_name.clone());
            self.presets_disabled = false;
        }

        // Remote desktop schemes do not open a file tree — they produce a viewer
        // ticket (xfreerdp / vncviewer / remote-viewer / waypipe)
        // or a .rdp/.vv file when no viewer is installed / in headless mode.
        if is_desktop_scheme(spec.session.protocol) {
            return self.open_desktop_slot_from_spec(spec).await;
        }

        let collected_events: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&collected_events);
        let ssh_sink: sshboss_proto::ssh::SshEventLogger = Arc::new(move |msg: &str| {
            sink_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(msg.to_string());
        });

        // Keep the stored spec unchanged; temporary plaintext paths exist only
        // until the connection attempt completes, including on error.
        let mut dial_spec = spec.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut dial_spec, &self.cfg.config_dir, vault)?;
        let connect_res = connect_site_spec_with_vault(
            &dial_spec,
            &self.cfg.config_dir,
            self.is_interactive_confirm(),
            self.is_interactive_auth(),
            &self.cfg.locale,
            self.cfg.log_level,
            Some(ssh_sink),
            self.secret_vault.clone(),
        )
        .await;

        for ev in collected_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            self.logger.log_event(&ev);
        }

        let session = connect_res.map_err(|err| {
            self.trp(
                "Cannot open session to {host}: {reason}",
                &[("host", &spec.session.host), ("reason", &err)],
            )
        })?;

        let remote_cwd = if !spec.session.initial_dir.is_empty() {
            let want = resolve_remote_path("/", &spec.session.initial_dir);
            if is_ssh_scheme(session.scheme()) {
                if want != "/" {
                    match session.stat(&want).await {
                        Ok(Some(info)) if !info.is_dir && !info.is_symlink => {
                            let _ = session.close().await;
                            let reason = format!("'{want}' is not a directory.");
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                        Ok(None) => {
                            let _ = session.close().await;
                            let reason = format!(
                                "Initial remote directory '{want}' does not exist: {}",
                                self.tr("There is no such file or directory.")
                            );
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                        Err(e) => {
                            let _ = session.close().await;
                            let reason = e.to_string();
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                        Ok(Some(_)) => {}
                    }
                }
                session.realpath(&want).await.unwrap_or(want)
            } else {
                want
            }
        } else {
            session.pwd().await.unwrap_or_else(|_| "/".to_string())
        };
        let display_name = slot_display_name_from_spec(&spec);
        let xml_name = xml_session_name(&spec);
        self.logger.set_session_name(&xml_name);
        spec.timeout_secs = self.reconnect_time_secs.max(spec.timeout_secs);
        self.slots.push(ConnectedSlot {
            spec,
            session: Arc::from(session),
            remote_cwd: remote_cwd.clone(),
        });
        self.active_slot = self.slots.len() - 1;
        self.emit_status(&self.trp("Session '{host}' opened.", &[("host", &display_name)]));
        self.emit_status(&self.trp(
            "Connected, the remote directory is {path}",
            &[("path", &remote_cwd)],
        ));
        Ok(())
    }

    async fn open_desktop_slot_from_spec(&mut self, spec: ParsedSiteSpec) -> Result<(), String> {
        use sshboss_platform::desktop::{launch_remote_desktop, DesktopTicket};
        use sshboss_proto::remote_desktop::{DesktopOptions, RemoteDesktopConnectConfig, RemoteDesktopKind, ticket_from_config};

        let collected_events: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&collected_events);
        let ssh_sink: sshboss_proto::ssh::SshEventLogger = Arc::new(move |msg: &str| {
            sink_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(msg.to_string());
        });

        // Keep the stored spec unchanged; temporary plaintext paths exist only
        // until the connection attempt completes, including on error.
        let mut dial_spec = spec.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut dial_spec, &self.cfg.config_dir, vault)?;
        let connect_res = connect_site_spec_with_vault(
            &dial_spec,
            &self.cfg.config_dir,
            self.is_interactive_confirm(),
            self.is_interactive_auth(),
            &self.cfg.locale,
            self.cfg.log_level,
            Some(ssh_sink),
            self.secret_vault.clone(),
        )
        .await;

        for ev in collected_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            self.logger.log_event(&ev);
        }

        let session = connect_res.map_err(|err| {
            self.trp(
                "Cannot open session to {host}: {reason}",
                &[("host", &spec.session.host), ("reason", &err)],
            )
        })?;

        let kind = RemoteDesktopKind::from_scheme(spec.session.protocol)
            .unwrap_or(RemoteDesktopKind::Rdp);
        let port = if spec.session.port == 0 {
            spec.session.protocol.default_port()
        } else {
            spec.session.port
        };
        let target = format!("{}:{}", spec.session.host, port);
        let desktop_opts = DesktopOptions::from_raw_fields(&spec.raw_fields);
        let tunneled = spec
            .session
            .tunnel
            .as_ref()
            .map(|t| t.enabled && !t.host.trim().is_empty())
            .unwrap_or(false);
        // Timeout and proxy/tls are already validated by connect_site_spec; reuse defaults for ticket.
        let cfg = RemoteDesktopConnectConfig {
            scheme: spec.session.protocol,
            kind,
            host: spec.session.host.clone(),
            port,
            username: if spec.session.username.is_empty() {
                None
            } else {
                Some(spec.session.username.clone())
            },
            password: spec.session.password.clone().map(zeroize::Zeroizing::new),
            domain: desktop_opts.domain.clone(),
            desktop_opts: desktop_opts.clone(),
            tls: sshboss_proto::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(spec.timeout_secs.max(1)),
        };

        // If we are already SSH-connected to the same host, probe whether the
        // requested desktop server is actually installed there. When it is not
        // available we prompt (interactive) to cancel or install via a
        // compatible distro-detecting script executed over that SSH session.
        // This satisfies: "if we are connected by ssh to a server and we press
        // the button to connect by remote desktop, if the appropriate remote
        // desktop connection is not available on the server we should be
        // prompted that it is not available and given the option of cancelling
        // or installing via a script that will be compatible."
        let ssh_probe_idx = self.slots.iter().position(|s| {
            s.spec.session.host.eq_ignore_ascii_case(&spec.session.host)
                && matches!(
                    s.spec.session.protocol,
                    ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh
                )
                && !s.session.scheme().is_remote_desktop()
        });
        if let Some(ssh_idx) = ssh_probe_idx {
            let probe = sshboss_proto::remote_desktop::probe_command_for_kind(kind);
            let probe_available = {
                let sess = &self.slots[ssh_idx].session;
                match sess.exec_command(probe).await {
                    Ok(out) => out.exit_code == Some(0),
                    Err(_) => false,
                }
            };
            let available = probe_available;
            if !available {
                let pkg = sshboss_proto::remote_desktop::server_package_name(kind);
                let descr = sshboss_proto::remote_desktop::server_description(kind);
                let prefs = crate::PreferencesStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                let install_script = crate::resolve_install_script(&prefs, kind.as_str())
                    .map(|(eff, _, _)| eff)
                    .unwrap_or_else(|| sshboss_proto::remote_desktop::install_script_for_kind(kind));
                let msg = self.trp(
                    "Remote desktop ({kind}) is not available on server '{host}': {descr} ({pkg}) not found. Install it now?",
                    &[
                        ("kind", kind.as_str()),
                        ("host", &spec.session.host),
                        ("descr", descr),
                        ("pkg", pkg),
                    ],
                );
                // In batch / non-interactive mode we must not block, but we
                // still surface the script so the user can run it manually.
                if !self.is_interactive_confirm() {
                    // Emit a machine-readable hint plus the install script to stderr/log
                    let hint = format!(
                        "{msg} Run this script on the server via SSH:\n{install_script}\nOr press cancel and install manually."
                    );
                    self.emit_error(&hint);
                    self.logger.log_event(&hint);
                    let reason = format!(
                        "{} not available on {} — install script: see log or run via SSH",
                        kind.as_str(),
                        spec.session.host
                    );
                    let _ = session.close().await;
                    return Err(self.trp(
                        "Cannot open session to {host}: {reason}",
                        &[("host", &spec.session.host), ("reason", &reason)],
                    ));
                }
                // Interactive prompt: cancel or install via compatible script.
                eprintln!("\n{msg}");
                eprintln!(
                    "The following compatible installer will be run on the server over SSH:\n---\n{install_script}\n---"
                );
                let prompt = self.trp("Install {pkg} on {host} now?", &[("pkg", pkg), ("host", &spec.session.host)]);
                let do_install = prompt_yes_no_tty(&format!("{prompt} [y/N]: "), &self.cfg.locale);
                if do_install {
                    self.emit_status(&self.trp(
                        "Installing {pkg} on {host} via SSH...",
                        &[("pkg", pkg), ("host", &spec.session.host)],
                    ));
                    self.logger.log_event(&format!("Installing {} on {} via SSH", pkg, spec.session.host));
                    // Execute the installer via the same SSH session. The script is
                    // idempotent and detects the remote OS (apt/dnf/yum/pacman/zypper).
                    let install_res = {
                        let sess = &self.slots[ssh_idx].session;
                        sess.exec_command(&install_script).await
                    };
                    match install_res {
                        Ok(out) => {
                            let stdout = String::from_utf8_lossy(&out.stdout);
                            let stderr = String::from_utf8_lossy(&out.stderr);
                            if !stdout.is_empty() {
                                self.emit_status(&stdout.to_string());
                            }
                            if !stderr.is_empty() {
                                eprintln!("{stderr}");
                            }
                            self.logger.log_event(&format!(
                                "Install exit={:?} stdout={} stderr={}",
                                out.exit_code,
                                stdout.chars().take(400).collect::<String>(),
                                stderr.chars().take(400).collect::<String>()
                            ));
                            if out.exit_code != Some(0) {
                                let reason = format!(
                                    "Installer for {pkg} failed (exit {:?}): {}",
                                    out.exit_code,
                                    if stderr.is_empty() { stdout.to_string() } else { stderr.to_string() }
                                );
                                let _ = session.close().await;
                                return Err(self.trp(
                                    "Cannot open session to {host}: {reason}",
                                    &[("host", &spec.session.host), ("reason", &reason)],
                                ));
                            }
                            // Re-probe after install
                            let reprobe = {
                                let sess = &self.slots[ssh_idx].session;
                                sess.exec_command(probe).await
                            };
                            let now_available = reprobe.map(|o| o.exit_code == Some(0)).unwrap_or(false);
                            if !now_available {
                                let reason = format!("{pkg} still not available after install — check log");
                                let _ = session.close().await;
                                return Err(self.trp(
                                    "Cannot open session to {host}: {reason}",
                                    &[("host", &spec.session.host), ("reason", &reason)],
                                ));
                            }
                            self.emit_status(&self.trp(
                                "{pkg} installed successfully on {host}.",
                                &[("pkg", pkg), ("host", &spec.session.host)],
                            ));
                        }
                        Err(e) => {
                            let reason = format!("SSH install failed: {e}");
                            let _ = session.close().await;
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                    }
                } else {
                    let reason = format!(
                        "{} not available on {} — cancelled (run installer manually to enable {})",
                        kind.as_str(),
                        spec.session.host,
                        descr
                    );
                    let _ = session.close().await;
                    return Err(self.trp(
                        "Cannot open session to {host}: {reason}",
                        &[("host", &spec.session.host), ("reason", &reason)],
                    ));
                }
            }
        } else {
            // No SSH session to probe — fall back to lightweight TCP probe when direct
            // (non-tunneled) RDP/VNC/SPICE. If the port is not listening we treat it as
            // "not available" and surface the installer script for manual use.
            if !tunneled
                && matches!(
                    kind,
                    sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp
                        | sshboss_proto::remote_desktop::RemoteDesktopKind::Vnc
                        | sshboss_proto::remote_desktop::RemoteDesktopKind::Spice
                )
            {
                let tcp_available = sshboss_proto::remote_desktop::check_tcp_availability(&spec.session.host, port).await;
                if !tcp_available {
                    let pkg = sshboss_proto::remote_desktop::server_package_name(kind);
                    let descr = sshboss_proto::remote_desktop::server_description(kind);
                    let prefs =
                        crate::PreferencesStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                    let install_script = crate::resolve_install_script(&prefs, kind.as_str())
                        .map(|(eff, _, _)| eff)
                        .unwrap_or_else(|| {
                            sshboss_proto::remote_desktop::install_script_for_kind(kind)
                        });
                    // Only prompt if interactive; otherwise just log and continue to ticket
                    // (the viewer will fail with connection refused, but we have already warned).
                    if self.is_interactive_confirm() {
                        let msg = self.trp(
                            "Remote desktop ({kind}) does not appear to be listening on {host}:{port} ({descr}, {pkg}). Install it on the server?",
                            &[
                                ("kind", kind.as_str()),
                                ("host", &spec.session.host),
                                ("port", &port.to_string()),
                                ("descr", descr),
                                ("pkg", pkg),
                            ],
                        );
                        eprintln!("\n{msg}");
                        eprintln!("If you have SSH access, run this compatible installer on the server:\n---\n{install_script}\n---");
                        let prompt = self.trp("Continue to launch viewer anyway?", &[("pkg", pkg)]);
                        let cont = prompt_yes_no_tty(&format!("{prompt} [y/N]: "), &self.cfg.locale);
                        if !cont {
                            let reason = format!("{} not listening on {}:{} — cancelled", kind.as_str(), spec.session.host, port);
                            let _ = session.close().await;
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                    } else {
                        let hint = format!(
                            "Note: {} not listening on {}:{} ({}) — server package {} not detected. Installer:\n{}",
                            kind.as_str(),
                            spec.session.host,
                            port,
                            descr,
                            pkg,
                            install_script
                        );
                        self.logger.log_event(&hint);
                        // In batch mode we do not block, just continue to produce a ticket/gateway
                        // so headless HTTP can still download the .rdp file.
                    }
                }
            }
        }

        let proto_ticket = ticket_from_config(&cfg, kind, &target, tunneled, None);

        let ticket = DesktopTicket {
            kind: proto_ticket.kind.clone(),
            target: proto_ticket.target.clone(),
            viewer: proto_ticket.viewer.clone(),
            argv: proto_ticket.argv.clone(),
            file_content: proto_ticket.file_content.clone(),
            file_extension: proto_ticket.file_extension.clone(),
            tunneled: proto_ticket.tunneled,
            local_endpoint: proto_ticket.local_endpoint.clone(),
        };

        // A server-mode run has no client to show a viewer, so it asks for a file
        // ticket and keeps working when no viewer exists. Interactive runs let the
        // platform decide: it is the only layer that knows whether *this* host can
        // start a GUI process. Guessing here from `DISPLAY`/`WAYLAND_DISPLAY` is
        // what made every Windows `open rdp://…` write a file instead of starting
        // `mstsc.exe`.
        let force_file_ticket = self.cfg.server_mode;
        let launch = launch_remote_desktop(&ticket, &self.cfg.config_dir, force_file_ticket)
            .map_err(|e| {
                self.trp(
                    "Cannot open session to {host}: {reason}",
                    &[("host", &spec.session.host), ("reason", &e)],
                )
            })?;

        // Close the probe session — the viewer (or file) is the artifact.
        let _ = session.close().await;

        let display_name = slot_display_name_from_spec(&spec);
        match launch {
            sshboss_platform::desktop::DesktopLaunchResult::Spawned { pid, viewer, .. } => {
                self.emit_status(&self.trp(
                    "Desktop '{host}' opened via {viewer} (pid {pid}).",
                    &[
                        ("host", &display_name),
                        ("viewer", &viewer.display().to_string()),
                        ("pid", &pid.to_string()),
                    ],
                ));
            }
            sshboss_platform::desktop::DesktopLaunchResult::FileTicket { path, viewer_hint } => {
                self.emit_status(&self.trp(
                    "Desktop '{host}' ticket written to {path} (viewer hint: {viewer}).",
                    &[
                        ("host", &display_name),
                        ("path", &path.display().to_string()),
                        ("viewer", &viewer_hint),
                    ],
                ));
                // Also emit a machine-readable line for the HTTP bridge.
                println!("DESKTOP_TICKET {} {}", proto_ticket.kind, path.display());
            }
            sshboss_platform::desktop::DesktopLaunchResult::BrowserGateway { url_hint } => {
                self.emit_status(&self.trp(
                    "Desktop '{host}' ready: {hint}.",
                    &[("host", &display_name), ("hint", &url_hint)],
                ));
                println!("DESKTOP_GATEWAY {} {}", proto_ticket.kind, url_hint);
            }
        }
        Ok(())
    }

    fn active_slot(&self) -> Result<&ConnectedSlot, String> {
        self.slots.get(self.active_slot).ok_or_else(|| {
            self.tr("Not connected. Use 'open' to connect to a site first.")
                .to_string()
        })
    }

    /// Executes `-command=...` splitting unquoted `;` into individual commands.
    pub async fn run_command_string(&mut self, command_text: &str, literal: bool) -> i32 {
        let parts = split_semicolon_commands(command_text);
        for part in parts {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, literal).await;
            if self.should_exit {
                break;
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                break;
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Streams and executes a script line-by-line from any `BufRead` (`-script=FILE`
    /// including `/dev/stdin` / `-`).
    pub async fn run_reader<R: BufRead>(&mut self, mut reader: R) -> i32 {
        let mut raw = String::new();
        loop {
            raw.clear();
            let n = match reader.read_line(&mut raw) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let trimmed = raw.trim_end_matches(['\r', '\n']).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, false).await;
            if self.should_exit {
                return if self.errors == 0 { 0 } else { 1 };
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                return if self.errors == 0 { 0 } else { 1 };
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Executes a script file's lines (`-script=...`).
    pub async fn run_lines(&mut self, lines: &[String]) -> i32 {
        for raw in lines {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, false).await;
            if self.should_exit {
                return if self.errors == 0 { 0 } else { 1 };
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                return if self.errors == 0 { 0 } else { 1 };
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Runs the interactive `sftp> ` prompt loop on stdin.
    pub async fn run_interactive_repl(&mut self) -> i32 {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        loop {
            if stdin_is_terminal() {
                print!("sftp> ");
                let _ = std::io::stdout().flush();
            }
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, false).await;
            if self.should_exit {
                break;
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                break;
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Runs the `-server` automation protocol (`SSHBOSS-SERVER 1 ready` -> `SSHBOSS-RESULT 0|1`).
    pub async fn run_server_loop(&mut self) -> i32 {
        println!("SSHBOSS-SERVER 1 ready");
        let _ = std::io::stdout().flush();

        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        let mut any_failed = self.errors > 0;

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            let trimmed = line.trim_end_matches(['\r', '\n']).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                println!("SSHBOSS-RESULT 0");
                let _ = std::io::stdout().flush();
                continue;
            }
            let errs_before = self.errors;
            let ok = self.execute_line_with_mode(trimmed, true).await;
            let cmd_failed = !ok || self.errors > errs_before;
            if cmd_failed {
                any_failed = true;
            }
            let _ = std::io::stderr().flush();
            println!("SSHBOSS-RESULT {}", if cmd_failed { 1 } else { 0 });
            let _ = std::io::stdout().flush();
            if self.should_exit {
                break;
            }
        }
        if any_failed { 1 } else { 0 }
    }

    pub async fn execute_line(&mut self, raw_line: &str) -> bool {
        let literal = self.cfg.server_mode;
        self.execute_line_with_mode(raw_line, literal).await
    }

    async fn execute_line_with_mode(&mut self, raw_line: &str, literal: bool) -> bool {
        let effective_line = if literal || self.cfg.server_mode {
            raw_line.to_string()
        } else {
            match expand_script_parameters(raw_line, &self.cfg.parameters) {
                Ok(s) => s,
                Err(err) => {
                    self.logger.begin_command_group(raw_line);
                    self.emit_error(&err);
                    self.logger.end_command_group();
                    return false;
                }
            }
        };

        if self.cfg.echo && !self.cfg.server_mode {
            self.out(&crate::script_params::censored_for_log(&effective_line));
            let _ = std::io::stdout().flush();
        }

        let tokens = if let Some(rest) = effective_line.trim_start().strip_prefix('!') {
            let cmd_body = rest.trim();
            if cmd_body.is_empty() {
                vec!["!".to_string()]
            } else {
                vec!["!".to_string(), cmd_body.to_string()]
            }
        } else {
            match tokenize_script_line(&effective_line) {
                Ok(t) => t,
                Err(err) => {
                    self.logger.begin_command_group(&effective_line);
                    self.emit_error(&err);
                    self.logger.end_command_group();
                    return false;
                }
            }
        };

        if tokens.is_empty() {
            return true;
        }

        self.logger.begin_command_group(&effective_line);
        let cmd_raw = &tokens[0];
        let args = &tokens[1..];

        let canonical = match resolve_prefixed_name(COMMAND_NAMES, cmd_raw) {
            PrefixMatch::ExactOrUnique(name) => canonical_alias(name),
            PrefixMatch::Ambiguous(candidates) => {
                let msg = format!("Command '{cmd_raw}' is ambiguous (matches: {candidates}).");
                self.emit_error(&msg);
                self.logger.end_command_group();
                return false;
            }
            PrefixMatch::None => {
                let msg = self.trp(
                    "Unknown command '{command}'. Type 'help' for a list of commands.",
                    &[("command", cmd_raw)],
                );
                self.emit_error(&msg);
                self.logger.end_command_group();
                return false;
            }
        };

        let res = match canonical {
            "exit" => {
                self.should_exit = true;
                Ok(())
            }
            "help" => self.cmd_help(args),
            "echo" => {
                self.out(&args.join(" "));
                let _ = std::io::stdout().flush();
                Ok(())
            }
            "ascii" => {
                self.transfer_mode = TransferMode::Ascii;
                self.out(&self.trp("{name} = {value}", &[("name", "transfer"), ("value", "ascii")]));
                Ok(())
            }
            "binary" => {
                self.transfer_mode = TransferMode::Binary;
                self.out(&self.trp("{name} = {value}", &[("name", "transfer"), ("value", "binary")]));
                Ok(())
            }
            "option" => self.cmd_option(args),
            "lpwd" => {
                self.out(&self.local_cwd.display().to_string());
                Ok(())
            }
            "lcd" => self.cmd_lcd(args),
            "lls" => self.cmd_lls(args),
            "lmkdir" => self.cmd_lmkdir(args),
            "find" => self.cmd_find(args).await,
            "presets" => self.cmd_presets(args),
            "savepreset" => self.cmd_savepreset(args),
            "rmspreset" => self.cmd_rmspreset(args),
            "sessions" => self.cmd_sessions(args).await,
            "backup" => self.cmd_backup(args).await,
            "savesession" => self.cmd_savesession(args),
            "rmsession" => self.cmd_rmsession(args),
            "session" => self.cmd_session(args),
            "open" => self.cmd_open(args).await,
            "close" => self.cmd_close(args).await,
            "pwd" => self.cmd_pwd(args),
            "cd" => self.cmd_cd(args).await,
            "ls" => self.cmd_ls(args).await,
            "stat" => self.cmd_stat(args).await,
            "attr" => self.cmd_attr(args).await,
            "mkdir" => self.cmd_mkdir(args).await,
            "rmdir" => self.cmd_rmdir(args).await,
            "rm" => self.cmd_rm(args).await,
            "mv" => self.cmd_mv_or_cp(args, false).await,
            "cp" => self.cmd_mv_or_cp(args, true).await,
            "chmod" => self.cmd_chmod(args).await,
            "ln" => self.cmd_ln(args).await,
            "checksum" => self.cmd_checksum(args).await,
            "call" => self.cmd_call(&effective_line, args).await,
            "copyid" => self.cmd_copyid(args).await,
            "get" => self.cmd_get(args).await,
            "put" => self.cmd_put(args).await,
            "synchronize" => self.cmd_synchronize(args).await,
            "keepuptodate" => self.cmd_keepuptodate(args).await,
            "edit" => self.cmd_edit(args).await,
            "etag" => self.cmd_etag(args).await,
            "lock" => self.cmd_lock(args).await,
            "unlock" => self.cmd_unlock(args).await,
            "property" => self.cmd_property(args).await,
            "versions" => self.cmd_versions(args).await,
            "terminal" => self.cmd_terminal(args).await,
            "show" => Err(self
                .tr("Not available in this build: the connection runs the SFTP subsystem, so remote shell commands cannot be shown.")
                .to_string()),
            _ => Err(format!("Unsupported command '{canonical}'.")),
        };

        let ok = match res {
            Ok(()) => true,
            Err(err) => {
                self.emit_error(&err);
                false
            }
        };
        self.logger.end_command_group();
        ok
    }

    fn cmd_help(&mut self, args: &[String]) -> Result<(), String> {
        if !args.is_empty() {
            let mut had_err = false;
            for name in args {
                let lower = name.to_ascii_lowercase();
                let target = SCRIPT_COMMAND_HELPS
                    .iter()
                    .find(|(k, _)| *k == lower)
                    .or_else(|| {
                        let c = canonical_alias(&lower);
                        SCRIPT_COMMAND_HELPS.iter().find(|(k, _)| *k == c)
                    });
                if let Some((_, help_key)) = target {
                    self.out(&format!("{}", self.tr(help_key)));
                } else {
                    let msg = self.trp(
                        "Unknown command '{command}'. Type 'help' for a list of commands.",
                        &[("command", name)],
                    );
                    self.emit_error(&msg);
                    had_err = true;
                }
            }
            if had_err {
                // Already recorded via emit_error; return Ok so we don't double-count
                return Ok(());
            }
            return Ok(());
        }

        let mut output = String::new();
        for (name, help_key) in SCRIPT_COMMAND_HELPS {
            let translated = self.tr(help_key);
            if let Some(nl) = translated.find('\n') {
                let summary = translated[nl + 1..].trim_start_matches([' ', '\t']);
                if !summary.is_empty() {
                    output.push_str(&format!("{name:<8} {summary}\n"));
                }
            }
        }
        self.out(&format!("{output}"));
        Ok(())
    }

    fn print_option_value(&self, name: &str) {
        let val = match name {
            "echo" => (if self.cfg.echo { "on" } else { "off" }).to_string(),
            "batch" => self.cfg.batch_mode.as_str().to_string(),
            "confirm" => (if self.cfg.confirm { "on" } else { "off" }).to_string(),
            "resume" => match self.resume_support {
                ResumeSupportMode::On => "on".to_string(),
                ResumeSupportMode::Off => "off".to_string(),
                ResumeSupportMode::Smart(_) => "automatic".to_string(),
            },
            "transfer" => transfer_mode_name(self.transfer_mode).to_string(),
            "preset" => self
                .active_preset_name
                .clone()
                .unwrap_or_else(|| "off".to_string()),
            "include" => {
                if self.option_mask.include.is_empty() {
                    "(none)".to_string()
                } else {
                    self.option_mask
                        .include
                        .iter()
                        .map(|r| r.text.as_str())
                        .collect::<Vec<_>>()
                        .join(";")
                }
            }
            "exclude" => {
                if self.option_mask.exclude.is_empty() {
                    "(none)".to_string()
                } else {
                    self.option_mask
                        .exclude
                        .iter()
                        .map(|r| r.text.as_str())
                        .collect::<Vec<_>>()
                        .join(";")
                }
            }
            "failonnomatch" => (if self.fail_on_nomatch { "on" } else { "off" }).to_string(),
            "synchdelete" => (if self.synch_delete { "on" } else { "off" }).to_string(),
            "sftpriskypublish" => (if self.sftp_risky_publish { "on" } else { "off" }).to_string(),
            "reconnecttime" => {
                if self.reconnect_time_secs > 0 {
                    self.reconnect_time_secs.to_string()
                } else {
                    "off".to_string()
                }
            }
            "editor" => {
                if self.editor_cmd.is_empty() {
                    "(from SSHBOSS_EDITOR, VISUAL or EDITOR)".to_string()
                } else {
                    self.editor_cmd.clone()
                }
            }
            "editmaxsize" => self.edit_max_size.to_string(),
            _ => String::new(),
        };
        self.out(&format!("{}",
            self.trp("{name} = {value}", &[("name", name), ("value", &val)])));
    }

    fn cmd_option(&mut self, args: &[String]) -> Result<(), String> {
        const OPTIONS: &[&str] = &[
            "echo",
            "batch",
            "confirm",
            "resume",
            "transfer",
            "include",
            "exclude",
            "failonnomatch",
            "synchdelete",
            "sftpriskypublish",
            "reconnecttime",
            "editor",
            "editmaxsize",
            "preset",
        ];
        if args.is_empty() {
            for &opt in OPTIONS {
                self.print_option_value(opt);
            }
            return Ok(());
        }

        if args[0].starts_with('-') {
            let supported = self.tr("supported: echo, batch, confirm, resume, transfer, include, exclude, failonnomatch, synchdelete, sftpriskypublish, reconnecttime, editor, editmaxsize, preset");
            let hint = self.trp(
                "Syntax: option [<name> [<value>]] ({options})",
                &[("options", supported)],
            );
            return Err(self.wrong_args("option", &hint));
        }

        let opt_name = match resolve_prefixed_name(OPTIONS, &args[0]) {
            PrefixMatch::ExactOrUnique(n) => n,
            PrefixMatch::Ambiguous(m) => {
                return Err(format!("Option '{}' is ambiguous (matches: {m}).", args[0]));
            }
            PrefixMatch::None => {
                let hint = self.trp(
                    "The option '{name}' is not supported by this build.",
                    &[("name", &args[0])],
                );
                return Err(self.wrong_args("option", &hint));
            }
        };

        if args.len() == 1 {
            self.print_option_value(opt_name);
            return Ok(());
        }
        if args.len() > 2 && opt_name != "editor" {
            let supported = self.tr("supported: echo, batch, confirm, resume, transfer, include, exclude, failonnomatch, synchdelete, sftpriskypublish, reconnecttime, editor, editmaxsize, preset");
            let hint = self.trp(
                "Syntax: option [<name> [<value>]] ({options})",
                &[("options", supported)],
            );
            return Err(self.wrong_args("option", &hint));
        }
        let val = &args[1];

        match opt_name {
            "echo" => {
                self.cfg.echo = parse_option_on_off(val, "echo")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "confirm" => {
                self.cfg.confirm = parse_option_on_off(val, "confirm")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "batch" => {
                const BATCH_VALS: &[&str] = &["on", "off", "abort", "continue"];
                match resolve_prefixed_name(BATCH_VALS, val) {
                    PrefixMatch::ExactOrUnique("on") => self.cfg.batch_mode = BatchMode::On,
                    PrefixMatch::ExactOrUnique("off") => self.cfg.batch_mode = BatchMode::Off,
                    PrefixMatch::ExactOrUnique("abort") => self.cfg.batch_mode = BatchMode::Abort,
                    PrefixMatch::ExactOrUnique("continue") => {
                        self.cfg.batch_mode = BatchMode::Continue;
                    }
                    _ => {
                        let hint =
                            self.tr("The value of 'batch' must be 'on', 'off', 'abort' or 'continue'.");
                        return Err(self.wrong_args("option", hint));
                    }
                }
            }
            "transfer" => {
                const TMODES: &[&str] = &["binary", "ascii", "automatic"];
                match resolve_prefixed_name(TMODES, val) {
                    PrefixMatch::ExactOrUnique(m) => {
                        self.transfer_mode = parse_transfer_mode(m).unwrap_or(TransferMode::Binary);
                    }
                    _ => {
                        let hint = self.tr("The value of 'transfer' must be binary, ascii or automatic.");
                        return Err(self.wrong_args("option", hint));
                    }
                }
            }
            "resume" => {
                const RMODES: &[&str] = &["on", "off", "automatic"];
                match resolve_prefixed_name(RMODES, val) {
                    PrefixMatch::ExactOrUnique("on") => self.resume_support = ResumeSupportMode::On,
                    PrefixMatch::ExactOrUnique("off") => {
                        self.resume_support = ResumeSupportMode::Off;
                    }
                    PrefixMatch::ExactOrUnique("automatic") => {
                        self.resume_support = ResumeSupportMode::Smart(100 * 1024);
                    }
                    _ => {
                        if let Ok(kb) = val.parse::<u64>() {
                            self.resume_support =
                                ResumeSupportMode::Smart(kb.saturating_mul(1024));
                        } else {
                            let hint =
                                self.tr("The value of 'resume' must be on, off or automatic.");
                            return Err(self.wrong_args("option", hint));
                        }
                    }
                }
            }
            "include" | "exclude" => {
                if val.eq_ignore_ascii_case("clear") {
                    self.option_mask = FileMask::default();
                    self.option_mask_used = false;
                } else {
                    let parsed =
                        FileMask::parse(val).map_err(|e| self.wrong_args("option", &e))?;
                    if (!parsed.include.is_empty() && !parsed.exclude.is_empty())
                        || val.contains('|')
                    {
                        return Err(self.wrong_args(
                            "option",
                            &format!(
                                "Do not use '|' in 'option {opt_name}'; set 'include' or 'exclude' separately."
                            ),
                        ));
                    }
                    let mut combined = FileMask::default();
                    if opt_name == "include" {
                        combined.include = parsed.include;
                    } else {
                        combined.exclude = if !parsed.exclude.is_empty() {
                            parsed.exclude
                        } else {
                            parsed.include
                        };
                    }
                    self.option_mask = combined;
                    self.option_mask_used = true;
                }
            }
            "failonnomatch" => {
                self.fail_on_nomatch = parse_option_on_off(val, "failonnomatch")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "synchdelete" => {
                self.synch_delete = parse_option_on_off(val, "synchdelete")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "sftpriskypublish" => {
                self.sftp_risky_publish = parse_option_on_off(val, "sftpriskypublish")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "reconnecttime" => {
                if val.eq_ignore_ascii_case("off") {
                    self.reconnect_time_secs = 0;
                } else {
                    let secs: u64 = val
                        .parse()
                        .ok()
                        .filter(|&s| (1..=3600).contains(&s))
                        .ok_or_else(|| {
                            let h = self.tr("The value of 'reconnecttime' must be a number of seconds from 1 to 3600, or 'off'.");
                            self.wrong_args("option", h)
                        })?;
                    self.reconnect_time_secs = secs;
                }
            }
            "editor" => {
                self.editor_cmd = args[1..].join(" ");
            }
            "editmaxsize" => {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    let h = self.tr("The value of 'editmaxsize' must be a number of bytes.");
                    return Err(self.wrong_args("option", h));
                }
                let bytes: u64 = val.parse().map_err(|_| {
                    let h = self.tr("The value of 'editmaxsize' must be a number of bytes.");
                    self.wrong_args("option", h)
                })?;
                if bytes == 0 {
                    let h =
                        self.tr("The value of 'editmaxsize' must be a positive number of bytes.");
                    return Err(self.wrong_args("option", h));
                }
                if bytes > (1u64 << 40) {
                    return Err(self.wrong_args(
                        "option",
                        "The value of 'editmaxsize' exceeds the maximum supported size (1 TiB).",
                    ));
                }
                self.edit_max_size = bytes;
            }
            "preset" => {
                if val.eq_ignore_ascii_case("off") {
                    self.presets_disabled = true;
                    self.active_preset_name = None;
                } else if val.eq_ignore_ascii_case("auto") {
                    self.presets_disabled = false;
                    self.active_preset_name = None;
                } else {
                    let store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                    let Some(found) = store.find(val) else {
                        let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
                        let p_str = p.display().to_string();
                        let h = self.trp(
                            "There is no transfer preset named '{name}' in '{path}'; create it with 'savepreset'.",
                            &[("name", val), ("path", &p_str)],
                        );
                        return Err(self.wrong_args("option", &h));
                    };
                    self.presets_disabled = false;
                    self.active_preset_name = Some(found.name.clone());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn cmd_lcd(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            let h = self.tr("Syntax: lcd <directory>");
            return Err(self.wrong_args("lcd", h));
        }
        let expanded = expand_tilde(&args[0]);
        let candidate = if Path::new(&expanded).is_absolute() {
            PathBuf::from(expanded)
        } else {
            self.local_cwd.join(expanded)
        };
        let canon = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("Cannot change local directory to '{}': {e}", args[0]))?;
        if !canon.is_dir() {
            return Err(format!("'{}' is not a directory.", args[0]));
        }
        self.local_cwd = canon;
        self.out(&format!("{}", self.local_cwd.display()));
        Ok(())
    }

    fn cmd_lmkdir(&mut self, args: &[String]) -> Result<(), String> {
        let mut parents = false;
        let mut dirs: Vec<String> = Vec::new();
        for a in args {
            if a.eq_ignore_ascii_case("-parents") || a.eq_ignore_ascii_case("-p") {
                parents = true;
            } else if a.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("lmkdir", &h));
            } else {
                dirs.push(a.clone());
            }
        }
        if dirs.is_empty() {
            return Err("Syntax: lmkdir [-parents] <directory>...".to_string());
        }
        for raw in dirs {
            let expanded = expand_tilde(&raw);
            let target = resolve_local_against(&self.local_cwd, &expanded);
            let res = if parents {
                std::fs::create_dir_all(&target)
            } else {
                std::fs::create_dir(&target)
            };
            if let Err(e) = res {
                return Err(format!(
                    "Cannot create local directory '{}': {e}",
                    target.display()
                ));
            }
            self.out(&format!("{}", target.display()));
        }
        Ok(())
    }

    async fn cmd_find(&mut self, args: &[String]) -> Result<(), String> {
        const MAX_FIND_RESULTS: usize = 1000;
        const MAX_FIND_DIRS: usize = 512;
        let mut local = false;
        let mut explicit_mask: Option<String> = None;
        let mut positional: Vec<String> = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-local" {
                local = true;
            } else if low.starts_with("-name=") {
                explicit_mask = Some(a["-name=".len()..].to_string());
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("find", &h));
            } else {
                positional.push(a.clone());
            }
        }
        if positional.len() > 2 || (explicit_mask.is_some() && positional.len() > 1) {
            return Err("Syntax: find [-local] [<directory>] [<mask>]".to_string());
        }
        if local {
            let (start_dir, mask) = match positional.len() {
                0 => (
                    self.local_cwd.clone(),
                    explicit_mask.unwrap_or_else(|| "*".to_string()),
                ),
                1 => {
                    let raw = expand_tilde(&positional[0]);
                    if let Some(m) = explicit_mask {
                        (resolve_local_against(&self.local_cwd, &raw), m)
                    } else if has_wildcard(&raw) {
                        let resolved = resolve_local_against(&self.local_cwd, &raw);
                        let parent = resolved
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| self.local_cwd.clone());
                        let leaf = resolved
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "*".to_string());
                        (parent, leaf)
                    } else {
                        let resolved = resolve_local_against(&self.local_cwd, &raw);
                        if resolved.is_dir() {
                            (resolved, "*".to_string())
                        } else {
                            (self.local_cwd.clone(), positional[0].clone())
                        }
                    }
                }
                _ => {
                    let raw = expand_tilde(&positional[0]);
                    (
                        resolve_local_against(&self.local_cwd, &raw),
                        positional[1].clone(),
                    )
                }
            };
            if !start_dir.is_dir() {
                return Err(format!("'{}' is not a directory.", start_dir.display()));
            }
            let mut queue = std::collections::VecDeque::new();
            queue.push_back(start_dir);
            let mut visited_dirs = 0usize;
            let mut matches_found: Vec<String> = Vec::new();
            while let Some(dir) = queue.pop_front() {
                if visited_dirs >= MAX_FIND_DIRS || matches_found.len() >= MAX_FIND_RESULTS {
                    break;
                }
                visited_dirs += 1;
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                let mut items: Vec<(String, PathBuf, bool, bool)> = Vec::new();
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == "." || name == ".." {
                        continue;
                    }
                    let p = entry.path();
                    let (is_dir, is_symlink) = match std::fs::symlink_metadata(&p) {
                        Ok(meta) => (meta.is_dir(), meta.file_type().is_symlink()),
                        Err(_) => (false, false),
                    };
                    items.push((name, p, is_dir, is_symlink));
                }
                items.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, p, is_dir, is_symlink) in items {
                    if matches_wildcard(&mask, &name) {
                        matches_found.push(p.display().to_string());
                        if matches_found.len() >= MAX_FIND_RESULTS {
                            break;
                        }
                    }
                    if is_dir && !is_symlink && queue.len() + visited_dirs < MAX_FIND_DIRS {
                        queue.push_back(p);
                    }
                }
            }
            if matches_found.is_empty() {
                return self.emit_no_match(&mask, "");
            }
            for m in &matches_found {
                self.out(m);
            }
            return Ok(());
        }

        let cwd = self.active_slot()?.remote_cwd.clone();
        let (start_dir, mask) = match positional.len() {
            0 => (cwd, explicit_mask.unwrap_or_else(|| "*".to_string())),
            1 => {
                let raw = &positional[0];
                if let Some(m) = explicit_mask {
                    (resolve_remote_path(&cwd, raw), m)
                } else if has_wildcard(raw) {
                    if raw.contains('/') {
                        let resolved = resolve_remote_path(&cwd, raw);
                        let (p, m) = remote_parent_and_name(&resolved);
                        (p, m)
                    } else {
                        (cwd, raw.clone())
                    }
                } else {
                    let resolved = resolve_remote_path(&cwd, raw);
                    let is_dir = matches!(
                        self.slots[self.active_slot].session.stat(&resolved).await,
                        Ok(Some(ref entry)) if entry.is_dir
                    );
                    if is_dir {
                        (resolved, "*".to_string())
                    } else {
                        (cwd, raw.clone())
                    }
                }
            }
            _ => (
                resolve_remote_path(&cwd, &positional[0]),
                positional[1].clone(),
            ),
        };
        let first_entries = match self.slots[self.active_slot].session.list_dir(&start_dir).await {
            Ok(v) => v,
            Err(e) => return Err(self.remote_error("read directory", &start_dir, &e.to_string())),
        };
        let mut queue: std::collections::VecDeque<(String, Option<Vec<FileEntry>>)> =
            std::collections::VecDeque::new();
        queue.push_back((start_dir, Some(first_entries)));
        let mut visited_dirs = 0usize;
        let mut matches_found: Vec<String> = Vec::new();
        while let Some((dir_path, preloaded)) = queue.pop_front() {
            if visited_dirs >= MAX_FIND_DIRS || matches_found.len() >= MAX_FIND_RESULTS {
                break;
            }
            visited_dirs += 1;
            let mut entries = match preloaded {
                Some(v) => v,
                None => match self.slots[self.active_slot].session.list_dir(&dir_path).await {
                    Ok(v) => v,
                    Err(_) => continue,
                },
            };
            entries.retain(|e| e.name != "." && e.name != "..");
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for entry in entries {
                let full = join_remote_path(&dir_path, &entry.name);
                if matches_wildcard(&mask, &entry.name) {
                    matches_found.push(full.clone());
                    if matches_found.len() >= MAX_FIND_RESULTS {
                        break;
                    }
                }
                if entry.is_dir && !entry.is_symlink && queue.len() + visited_dirs < MAX_FIND_DIRS {
                    queue.push_back((full, None));
                }
            }
        }
        if matches_found.is_empty() {
            return self.emit_no_match(&mask, "");
        }
        for m in &matches_found {
            self.out(m);
        }
        Ok(())
    }

    fn emit_no_match(&self, mask: &str, detail: &str) -> Result<(), String> {
        let mut msg = format!("No files found matching '{mask}'.");
        if !detail.is_empty() {
            msg.push(' ');
            msg.push_str(detail);
        }
        if self.fail_on_nomatch {
            Err(msg)
        } else {
            self.out(&format!("{msg}"));
            Ok(())
        }
    }

    fn cmd_lls(&self, args: &[String]) -> Result<(), String> {
        if args.len() > 1 {
            let h = self.tr("Syntax: lls [<directory>[/<mask>]]");
            return Err(self.wrong_args("lls", h));
        }
        if let Some(first) = args.first() {
            if first.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored. Prefix a filename beginning with '-' with './'.",
                    &[("switch", first)],
                );
                return Err(self.wrong_args("lls", &h));
            }
        }

        let raw_arg = args.first().map(|s| expand_tilde(s));
        let path = match &raw_arg {
            Some(expanded) => resolve_local_against(&self.local_cwd, expanded),
            None => self.local_cwd.clone(),
        };
        let mut message_mask = "*.*".to_string();
        if raw_arg.is_some() {
            if let Some(leaf) = path.file_name().map(|s| s.to_string_lossy().into_owned()) {
                if has_wildcard(&leaf) {
                    message_mask = leaf;
                }
            }
        }

        let mut matched_paths: Vec<PathBuf> = Vec::new();
        let top_info = stat_local_path(&path);
        if top_info.exists && top_info.is_dir && !has_wildcard(&path.display().to_string()) {
            let rd = match std::fs::read_dir(&path) {
                Ok(rd) => rd,
                Err(e) => return self.emit_no_match(&message_mask, &e.to_string()),
            };
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if name != "." && name != ".." {
                    matched_paths.push(item.path());
                }
            }
        } else if has_wildcard(&path.display().to_string()) {
            let dir = path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(&self.local_cwd);
            let leaf_pat = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let rd = match std::fs::read_dir(dir) {
                Ok(rd) => rd,
                Err(e) => return self.emit_no_match(&message_mask, &e.to_string()),
            };
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if name != "." && name != ".." && matches_wildcard(&leaf_pat, &name) {
                    matched_paths.push(item.path());
                }
            }
        } else if top_info.exists {
            matched_paths.push(path);
        } else {
            return self.emit_no_match(&message_mask, "No such file or directory.");
        }

        matched_paths.sort();

        struct LlsRow {
            date: String,
            time: String,
            size: String,
            name: String,
        }

        let mut rows = Vec::with_capacity(matched_paths.len());
        let mut date_len = 0usize;
        let mut time_len = 0usize;
        for entry_path in matched_paths {
            let name = entry_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry_path.display().to_string());
            if name == "." {
                continue;
            }
            let info = stat_local_path(&entry_path);
            let date = format_file_date(info.mtime);
            let time = format_file_clock(info.mtime);
            let size = if info.is_dir {
                format!("{:<14}", "<DIR>")
            } else {
                format!("{:>14}", info.size)
            };
            date_len = date_len.max(date.len());
            time_len = time_len.max(time.len());
            rows.push(LlsRow {
                date,
                time,
                size,
                name,
            });
        }

        if rows.is_empty() {
            return self.emit_no_match(&message_mask, "");
        }

        for r in rows {
            self.out(&format!("{:<dw$}  {:<tw$}    {} {}",
                r.date,
                r.time,
                r.size,
                r.name,
                dw = date_len,
                tw = time_len));
        }
        Ok(())
    }

    fn cmd_presets(&self, args: &[String]) -> Result<(), String> {
        if !args.is_empty() {
            return Err("Syntax: presets".to_string());
        }
        let store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        if store.presets().is_empty() {
            let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
            let p_str = p.display().to_string();
            self.out(&format!("{}",
                self.trp(
                    "There are no transfer presets in '{path}' (create one with 'savepreset').",
                    &[("path", &p_str)],
                )));
            return Ok(());
        }
        for p in store.presets() {
            let active = !self.presets_disabled
                && self
                    .active_preset_name
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&p.name));
            let mark = if active { "* " } else { "  " };
            self.out(&format!("{mark}{}: {}", p.name, p.describe()));
        }
        Ok(())
    }

    fn cmd_savepreset(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() < 2 {
            return Err("Syntax: savepreset <name> <setting>[=<value>]...".to_string());
        }
        let mut store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        let mut preset = store.find(&args[0]).cloned().unwrap_or(TransferPreset {
            name: args[0].clone(),
            ..TransferPreset::default()
        });
        preset.name = args[0].clone();
        for item in &args[1..] {
            if let Some((k, v)) = item.split_once('=') {
                let k_clean = k.strip_prefix('-').unwrap_or(k);
                preset.parse_setting(k_clean, v)?;
            } else {
                let item_clean = item.strip_prefix('-').unwrap_or(item);
                preset.parse_setting(item_clean, "")?;
            }
        }
        store.add_or_update(preset)?;
        store.save_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        self.out(&format!("{}",
            self.trp("Preset '{name}' saved.", &[("name", &args[0])])));
        Ok(())
    }

    fn cmd_rmspreset(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            return Err("Syntax: rmspreset <name>".to_string());
        }
        let mut store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        store.remove(&args[0]).map_err(|_| {
            let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
            let p_str = p.display().to_string();
            self.trp(
                "There is no transfer preset named '{name}' in '{path}'.",
                &[("name", &args[0]), ("path", &p_str)],
            )
        })?;
        store.save_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        if self
            .active_preset_name
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(&args[0]))
        {
            self.active_preset_name = None;
        }
        self.out(&format!("Removed transfer preset '{}'.", args[0]));
        Ok(())
    }

    async fn cmd_sessions(&mut self, args: &[String]) -> Result<(), String> {
        let vault_override = self.secret_vault.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        let mut store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;
        if args.is_empty() || (args.len() == 1 && args[0].eq_ignore_ascii_case("list")) {
            if store.sites().is_empty() {
                self.out(&format!("{}",
                    self.tr("There are no stored sessions. Use 'savesession <name>' to store the current connection.")));
                return Ok(());
            }
            for s in store.sites() {
                let port = if s.port == 0 {
                    s.protocol.default_port()
                } else {
                    s.port
                };
                let user_prefix = if s.username.is_empty() {
                    String::new()
                } else {
                    format!("{}@", s.username)
                };
                let preset_suffix = if s.preset.is_empty() {
                    String::new()
                } else {
                    format!(" (preset {})", s.preset)
                };
                self.out(&format!("{}  {}://{}{}:{}{}",
                    s.name,
                    s.protocol.as_str(),
                    user_prefix,
                    s.host,
                    port,
                    preset_suffix));
            }
            return Ok(());
        }

        if args.len() == 2 && args[0].eq_ignore_ascii_case("export") {
            let dest = PathBuf::from(expand_tilde(&args[1]));
            let mut portable = SessionStore::new();
            for s in store.sites() {
                let mut copy = s.clone();
                copy.password = None;
                copy.password_raw = None;
                copy.proxy_password = None;
                copy.proxy_password_raw = None;
                copy.tunnel.password = None;
                copy.tunnel_password_raw = None;
                copy.tunnel_passphrase = None;
                copy.tunnel_passphrase_raw = None;
                portable.upsert(copy);
            }
            let text = portable.serialize_ini(None)?;
            sshboss_platform::write_private_file_atomic(&dest, text.as_bytes())
                .map_err(|e| e.to_string())?;
            self.out(&format!("Exported {} session(s) to '{}'.",
                store.sites().len(),
                dest.display()));
            return Ok(());
        }

        if args.len() == 2 && args[0].eq_ignore_ascii_case("import") {
            let src = PathBuf::from(expand_tilde(&args[1]));
            let text = std::fs::read_to_string(&src)
                .map_err(|e| format!("Cannot read '{}': {e}", src.display()))?;
            let imported = SessionStore::parse_ini(&text, None)?;
            let count = imported.sites().len();
            for s in imported.sites() {
                store.upsert(s.clone());
            }
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            self.out(&format!("Imported {count} session(s) from '{}'.", src.display()));
            return Ok(());
        }

        if args.len() == 1 && args[0].eq_ignore_ascii_case("folders") {
            let folders = store.folders();
            if folders.is_empty() {
                self.out(&format!("{}", self.tr("There are no session folders.")));
                return Ok(());
            }
            for f in folders {
                self.out(&format!("  {f}/"));
            }
            return Ok(());
        }

        if args.len() == 1
            && (args[0].to_ascii_lowercase().starts_with("-folder=")
                || (args[0].len() > 1 && args[0].ends_with('/')))
        {
            let raw_folder = if args[0].to_ascii_lowercase().starts_with("-folder=") {
                &args[0]["-folder=".len()..]
            } else {
                &args[0]
            };
            let folder_clean = raw_folder.trim_end_matches('/');
            let prefix = format!("{folder_clean}/");
            let matched: Vec<&str> = store
                .sites()
                .iter()
                .filter(|s| !folder_clean.is_empty() && s.name.starts_with(&prefix))
                .map(|s| s.name.as_str())
                .collect();
            if matched.is_empty() {
                return Err(self.trp(
                    "There are no stored sessions in folder '{folder}'.",
                    &[("folder", raw_folder)],
                ));
            }
            for m in matched {
                self.out(&format!("  {m}"));
            }
            return Ok(());
        }

        if args.len() == 1 {
            let Some(site) = store.find(&args[0]).cloned() else {
                return Err(self.trp(
                    "There is no stored session named '{name}'.",
                    &[("name", &args[0])],
                ));
            };
            let mut spec = site_spec_from_stored(&site)?;
            self.apply_cli_defaults(&mut spec)?;
            apply_env_credential_fallbacks(&mut spec);
            validate_session_settings(&spec)?;
            return self.open_slot_from_spec(spec).await;
        }

        Err(self.wrong_args(
            "session",
            self.tr("Syntax: sessions [NAME|list|export <file>|import <file>]."),
        ))
    }

    async fn cmd_backup(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 2 {
            return Err(self.tr("Syntax: backup export <file> | import <file>.").to_string());
        }
        let sub = args[0].to_ascii_lowercase();
        if !matches!(sub.as_str(), "export" | "import") {
            return Err(self.tr("Syntax: backup export <file> | import <file>.").to_string());
        }
        let path = std::path::PathBuf::from(expand_tilde(&args[1]));
        // Keep passphrases out of command text, history, and status messages.
        let password = zeroize::Zeroizing::new(std::env::var("SSHBOSS_BACKUP_PASSWORD")
            .map_err(|_| "Set SSHBOSS_BACKUP_PASSWORD to an independent backup password (6 or more bytes).".to_string())?);
        let vault_override = self.secret_vault.clone();
        let default_vault = sshboss_platform::NativeSecretVault::new();
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        match sub.as_str() {
            "export" => {
                export_backup_to_file(&self.cfg.config_dir, &path, vault, &password)
                    .map_err(|e| self.trp("Cannot export backup to '{file}': {error}", &[("file", &args[1]), ("error", &e)]))?;
                self.out(&format!("{}", self.trp("Full backup exported to '{file}'.", &[("file", &args[1])])));
                Ok(())
            }
            "import" => {
                if !self.slots.is_empty() {
                    return Err("Close open sessions before restoring a full backup.".to_string());
                }
                let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&self.cfg.config_dir)
                    .map_err(|_| "Close any open SSHBoss window or other configuration process before restoring a full backup.".to_string())?;
                import_backup_from_file_transactional(&self.cfg.config_dir, &path, vault, &password, &lock)
                    .map_err(|e| format!("Cannot restore backup from '{}': {e}", args[1]))?;
                self.active_preset_name = None;
                self.out(&format!("Full backup restored from '{}'.", args[1]));
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn cmd_savesession(&mut self, args: &[String]) -> Result<(), String> {
        if args.is_empty() {
            return Err(self.wrong_args(
                "savesession",
                "Syntax: savesession <name> [ <site-url> ] [ options ]",
            ));
        }
        let name = args[0].trim();
        if name.is_empty()
            || name.starts_with('/')
            || name.ends_with('/')
            || name.contains("//")
            || name.chars().any(|c| c.is_control())
        {
            let h = self.trp("The session name '{name}' is not valid.", &[("name", name)]);
            return Err(self.wrong_args("savesession", &h));
        }

        let vault_override = self.secret_vault.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        let mut store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;

        let connected = !self.slots.is_empty();
        let mut rest_idx = 1usize;
        let mut url_had_password = false;
        let mut spec = if args.get(1).is_some_and(|a| !a.starts_with('-')) {
            rest_idx = 2;
            let parsed =
                parse_site_url(&args[1]).map_err(|e| self.wrong_args("savesession", &e))?;
            url_had_password = parsed.session.password.is_some();
            parsed
        } else if connected {
            self.slots[self.active_slot].spec.clone()
        } else if let Some(existing) = store.find(name) {
            site_spec_from_stored_for_resave(existing)
        } else {
            let mut blank = ParsedSiteSpec::default();
            blank.session.host.clear();
            blank.session.initial_dir.clear();
            blank
        };

        let mut save_password = url_had_password;
        let mut explicit_password: Option<String> = None;
        let mut save_passphrase = false;
        let mut explicit_passphrase: Option<String> = None;
        let mut port_given = false;
        let mut protocol_given = false;
        let mut switch_tokens: Vec<String> = Vec::new();
        let tail = &args[rest_idx..];
        let mut i = 0usize;
        while i < tail.len() {
            let a = &tail[i];
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            if low == "-rawsettings" || low.starts_with("-rawsettings=") {
                let explicit_count = if let Some(cs) = low.strip_prefix("-rawsettings=") {
                    let cnt: usize = cs.parse().ok().filter(|&c| c > 0).ok_or_else(|| {
                        self.wrong_args(
                            "savesession",
                            &format!("Invalid '{a}' count (expected positive integer)."),
                        )
                    })?;
                    Some(cnt)
                } else {
                    None
                };
                let mut pairs = Vec::new();
                while i + 1 < tail.len() && explicit_count.is_none_or(|c| pairs.len() < c) {
                    let next_s = &tail[i + 1];
                    if next_s.is_empty() || next_s.starts_with('-') || !next_s.contains('=') {
                        break;
                    }
                    pairs.push(next_s.clone());
                    i += 1;
                }
                if pairs.is_empty() || explicit_count.is_some_and(|c| pairs.len() != c) {
                    return Err(self.wrong_args(
                        "savesession",
                        &format!("'{a}' requires matching NAME=VALUE arguments."),
                    ));
                }
                apply_raw_settings(&mut spec, &pairs)
                    .map_err(|e| self.wrong_args("savesession", &e))?;
            } else if low.starts_with("-host=") {
                spec.session.host = norm["-host=".len()..].to_string();
            } else if low.starts_with("-port=") {
                let val = &norm["-port=".len()..];
                let p: u16 = val.parse().ok().filter(|&p| p >= 1).ok_or_else(|| {
                    let h = self.trp(
                        "Invalid port number '{value}' (expected 1 through 65535).",
                        &[("value", val)],
                    );
                    self.wrong_args("savesession", &h)
                })?;
                spec.session.port = p;
                spec.explicit_port = true;
                port_given = true;
            } else if low.starts_with("-username=") {
                spec.session.username = norm["-username=".len()..].to_string();
            } else if low.starts_with("-protocol=") {
                let val = norm["-protocol=".len()..].trim().to_ascii_lowercase();
                let proto = match val.as_str() {
                    "sftp" => ProtocolScheme::Sftp,
                    "ssh" => ProtocolScheme::Ssh,
                    "scp" => ProtocolScheme::Scp,
                    "ftp" => ProtocolScheme::Ftp,
                    "ftps" => {
                        spec.raw_fields.insert("ftps".to_string(), "1".to_string());
                        ProtocolScheme::Ftps
                    }
                    "ftpes" => {
                        spec.raw_fields.insert("ftps".to_string(), "3".to_string());
                        ProtocolScheme::Ftpes
                    }
                    "dav" | "http" => ProtocolScheme::Dav,
                    "webdav" | "https" => ProtocolScheme::Webdav,
                    "davs" => ProtocolScheme::Davs,
                    "webdavs" => ProtocolScheme::Webdavs,
                    "s3" => {
                        spec.raw_fields
                            .insert("s3_protocol".to_string(), "1".to_string());
                        ProtocolScheme::S3
                    }
                    _ => {
                        let h = self.trp(
                            "Unsupported protocol '{protocol}'.",
                            &[("protocol", &val)],
                        );
                        return Err(self.wrong_args("savesession", &h));
                    }
                };
                spec.session.protocol = proto;
                protocol_given = true;
            } else if low.starts_with("-remotedir=") {
                spec.session.initial_dir = norm["-remotedir=".len()..].to_string();
            } else if low.starts_with("-localdir=") {
                spec.session.local_dir = expand_tilde(&norm["-localdir=".len()..]);
            } else if low == "-password" {
                save_password = true;
            } else if low.starts_with("-password=") {
                save_password = true;
                explicit_password = Some(norm["-password=".len()..].to_string());
            } else if low == "-passphrase" {
                // Like -password: persist the passphrase only when the caller
                // asks, never because a connection merely used it.
                save_passphrase = true;
            } else if low.starts_with("-passphrase=") {
                save_passphrase = true;
                explicit_passphrase = Some(norm["-passphrase=".len()..].to_string());
            } else {
                switch_tokens.push(a.clone());
            }
            i += 1;
        }

        if !switch_tokens.is_empty() {
            apply_open_switches(&mut spec, &switch_tokens, true, &self.cfg.locale)
                .map_err(|e| self.wrong_args("savesession", &e))?;
        }

        if spec.session.host.trim().is_empty() {
            return Err(self.wrong_args(
                "savesession",
                "Savesession requires a host name (connect first, pass a site URL, or pass -host=HOST).",
            ));
        }

        if !port_given {
            if !connected && !spec.explicit_port {
                if let Some(cli_p) = self.cfg.cli_defaults.port {
                    spec.session.port = cli_p;
                    spec.explicit_port = true;
                }
            }
            if (!connected && !spec.explicit_port) || (protocol_given && self.cfg.cli_defaults.port.is_none()) {
                let default_p = if matches!(
                    spec.session.protocol,
                    ProtocolScheme::Ftp | ProtocolScheme::Ftps
                ) && spec.raw_fields.get("ftps").map(String::as_str) == Some("1")
                {
                    990
                } else {
                    spec.session.protocol.default_port()
                };
                spec.session.port = default_p;
            }
        }

        if save_password {
            let pw = explicit_password
                .or_else(|| spec.session.password.clone())
                .or_else(|| self.cfg.cli_defaults.password.clone())
                .or_else(|| std::env::var("SSHBOSS_PASSWORD").ok().filter(|s| !s.is_empty()));
            let Some(secret) = pw.filter(|s| !s.is_empty()) else {
                return Err(self.wrong_args(
                    "savesession",
                    self.tr("The password of this connection is not known (it was typed or taken from a key or an agent), so it cannot be stored."),
                ));
            };
            spec.session.password = Some(secret);
        } else if !url_had_password {
            spec.session.password = None;
        }
        // Mirror the password rule for the key password: a passphrase used
        // by the connection is only persisted when asked for with -passphrase;
        // the ciphertext of an unreadable stored one is preserved by the store.
        if save_passphrase {
            let pp = explicit_passphrase.or_else(|| spec.passphrase.clone());
            let Some(secret) = pp.filter(|s| !s.is_empty()) else {
                return Err(self.wrong_args(
                    "savesession",
                    self.tr("The key password of this connection is not known (it was taken from an agent or an unencrypted key), so it cannot be stored."),
                ));
            };
            spec.passphrase = Some(secret);
        } else {
            spec.passphrase = None;
        }

        validate_session_settings(&spec).map_err(|e| self.wrong_args("savesession", &e))?;
        if !spec.preset_name.is_empty() {
            let preset_store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))
                .map_err(|e| self.wrong_args("savesession", &e))?;
            if preset_store.find(&spec.preset_name).is_none() {
                let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
                let p_str = p.display().to_string();
                let h = self.trp(
                    "There is no transfer preset named '{name}' in '{path}'.",
                    &[("name", &spec.preset_name), ("path", &p_str)],
                );
                return Err(self.wrong_args("savesession", &h));
            }
        }

        let stored_non_empty_pw = spec
            .session
            .password
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let mut site = stored_site_from_spec(name, &spec);
        let site_proto = site.protocol.as_str().to_string();
        let site_user = site.username.clone();
        let site_host = site.host.clone();
        let mut staged_keys = Vec::new();
        let mut staged_tls = Vec::new();
        let transactional = vault.supports_session_material_transactions();
        if transactional {
            crate::vault_staging::stage_session_ssh_keys(&mut site, &mut staged_keys)?;
            crate::vault_staging::stage_session_tls_material(&mut site, &mut staged_tls)?;
        }
        store.upsert(site);
        if transactional {
            let mut imports: Vec<_> = staged_keys.iter().map(crate::vault_staging::StagedSessionKey::as_import).collect();
            imports.extend(staged_tls.iter().map(crate::vault_staging::StagedTlsMaterial::as_import));
            store.save_with_materials(&self.cfg.config_dir, vault, &imports)?;
        } else { store.save_to_dir(&self.cfg.config_dir, vault)?; }
        let sessions_path = self.cfg.config_dir.join("sessions.ini");
        let sessions_loc = format!(" in {}", sessions_path.display());
        self.emit_status(&self.trp(
            "Stored session '{name}' for {protocol}://{user}@{host}{location}.",
            &[
                ("name", name),
                ("protocol", &site_proto),
                ("user", &site_user),
                ("host", &site_host),
                ("location", &sessions_loc),
            ],
        ));
        if stored_non_empty_pw {
            let key_path = self.cfg.config_dir.join("sessions.key");
            let loc = format!(" under '{}'", key_path.display());
            self.emit_status(&self.trp(
                "Warning: the password was stored encrypted in the session file{location}. It is readable by this account only; remove it with 'savesession {name}' after connecting with a key or an agent.",
                &[("location", &loc), ("name", name)],
            ));
        }
        Ok(())
    }

    fn cmd_rmsession(&mut self, args: &[String]) -> Result<(), String> {
        let vault_override = self.secret_vault.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        let mut store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;
        if args.len() == 2 && args[0].eq_ignore_ascii_case("-folder") {
            let folder_clean = args[1].trim_end_matches('/');
            let removed = store.remove_folder(folder_clean);
            if removed == 0 {
                return Err(self.trp(
                    "There are no stored sessions in folder '{folder}'.",
                    &[("folder", &args[1])],
                ));
            }
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            let count_s = removed.to_string();
            self.emit_status(&self.trp(
                "Removed {count} stored session(s) in folder '{folder}'.",
                &[("count", &count_s), ("folder", &args[1])],
            ));
            return Ok(());
        }
        if args.len() != 1 {
            return Err(self.wrong_args(
                "rmsession",
                self.tr("Syntax: rmsession [-folder] <name>."),
            ));
        }
        if args[0].len() > 1 && args[0].ends_with('/') {
            let folder_clean = args[0].trim_end_matches('/');
            let removed = store.remove_folder(folder_clean);
            if removed == 0 {
                return Err(self.trp(
                    "There are no stored sessions in folder '{folder}'.",
                    &[("folder", &args[0])],
                ));
            }
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            let count_s = removed.to_string();
            self.emit_status(&self.trp(
                "Removed {count} stored session(s) in folder '{folder}'.",
                &[("count", &count_s), ("folder", &args[0])],
            ));
            return Ok(());
        }
        if store.remove(&args[0]) {
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            self.emit_status(&self.trp(
                "Removed the stored session '{name}'.",
                &[("name", &args[0])],
            ));
            return Ok(());
        }
        Err(self.trp(
            "There is no stored session named '{name}'.",
            &[("name", &args[0])],
        ))
    }

    fn cmd_session(&mut self, args: &[String]) -> Result<(), String> {
        if self.slots.is_empty() {
            return Err(self
                .tr("Not connected. Use 'open' to connect to a site first.")
                .to_string());
        }
        if args.len() > 1 {
            return Err(
                self.wrong_args("session", self.tr("Syntax: session [<index>]."))
            );
        }
        if !args.is_empty() {
            let idx_1: usize = args[0]
                .parse()
                .ok()
                .filter(|&n| n >= 1 && n <= self.slots.len())
                .ok_or_else(|| {
                    self.trp("Invalid session index '{index}'.", &[("index", &args[0])])
                })?;
            self.active_slot = idx_1 - 1;
            let xml_name = xml_session_name(&self.slots[self.active_slot].spec);
            self.logger.set_session_name(&xml_name);
        } else {
            // Collect first: `out` borrows the interpreter, which the
            // session list is borrowed from while it is being walked.
            let listing: Vec<String> = self
                .slots
                .iter()
                .enumerate()
                .map(|(idx, slot)| {
                    format!("{:3}  {}", idx + 1, slot_display_name_from_spec(&slot.spec))
                })
                .collect();
            for line in listing {
                self.out(&line);
            }
        }
        let active_idx_s = (self.active_slot + 1).to_string();
        let active_name = slot_display_name_from_spec(&self.slots[self.active_slot].spec);
        self.out(&format!("{}",
            self.trp(
                "Active session: {index} ({name})",
                &[("index", &active_idx_s), ("name", &active_name)],
            )));
        Ok(())
    }

    async fn cmd_open(&mut self, args: &[String]) -> Result<(), String> {
        let mut positional = Vec::new();
        let mut switch_tokens = Vec::new();
        let mut raw_remaining: Option<usize> = None;
        let mut in_unbounded_raw = false;
        for tok in args {
            if let Some(rem) = raw_remaining {
                if rem > 0 {
                    switch_tokens.push(tok.clone());
                    raw_remaining = Some(rem - 1);
                    continue;
                }
                raw_remaining = None;
            }
            if in_unbounded_raw {
                switch_tokens.push(tok.clone());
                continue;
            }
            let norm = normalize_switch_prefix(tok);
            let low = norm.to_ascii_lowercase();
            if low == "-rawsettings" {
                in_unbounded_raw = true;
                switch_tokens.push(tok.clone());
            } else if let Some(cs) = low.strip_prefix("-rawsettings=") {
                switch_tokens.push(tok.clone());
                if let Ok(cnt) = cs.parse::<usize>() {
                    raw_remaining = Some(cnt);
                } else {
                    in_unbounded_raw = true;
                }
            } else if tok.starts_with('-') || is_slash_switch(tok) {
                switch_tokens.push(tok.clone());
            } else {
                positional.push(tok.clone());
            }
        }
        if positional.len() != 1 {
            return Err(self.wrong_args(
                "open",
                "Syntax: open <site-url-or-stored-name> [ options ]",
            ));
        }
        let target = &positional[0];
        let mut spec = if target.contains("://") {
            parse_site_url(target)?
        } else {
            let mut probe = ParsedSiteSpec::default();
            apply_open_switches(&mut probe, &switch_tokens, false, &self.cfg.locale)?;
            let vault_override = self.secret_vault.clone();
            let default_vault = DefaultOsVault;
            let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
            let store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;
            let Some(site) = store.find(target) else {
                return Err(format!(
                    "'{target}' is neither a session URL (scheme://host) nor a stored session."
                ));
            };
            site_spec_from_stored(site)?
        };
        self.apply_cli_defaults(&mut spec)?;
        apply_open_switches(&mut spec, &switch_tokens, false, &self.cfg.locale)?;
        apply_env_credential_fallbacks(&mut spec);
        validate_session_settings(&spec)?;
        self.open_slot_from_spec(spec).await?;
        Ok(())
    }

    async fn cmd_close(&mut self, args: &[String]) -> Result<(), String> {
        if self.slots.is_empty() {
            return Err(self
                .tr("Not connected. Use 'open' to connect to a site first.")
                .to_string());
        }
        if args.len() > 1 {
            return Err(self.wrong_args("close", self.tr("Syntax: close [<index>].")));
        }
        let idx = if args.is_empty() {
            self.active_slot
        } else {
            let n: usize = args[0]
                .parse()
                .ok()
                .filter(|&n| n >= 1 && n <= self.slots.len())
                .ok_or_else(|| {
                    self.trp("Invalid session index '{index}'.", &[("index", &args[0])])
                })?;
            n - 1
        };
        if self.adopted_slot == Some(idx) {
            // The panel's own connection is the tab's; closing it here would
            // disconnect the window the user is typing in. Closing the tab
            // is what closes this session.
            return Err(self
                .tr("The panel's session is closed by closing its tab.")
                .to_string());
        }
        let removed = self.slots.remove(idx);
        let _ = removed.session.close().await;
        if let Some(adopted) = self.adopted_slot.filter(|&adopted| idx < adopted) {
            self.adopted_slot = Some(adopted - 1);
        }
        if self.active_slot >= self.slots.len() && !self.slots.is_empty() {
            self.active_slot = self.slots.len() - 1;
        }
        if !self.slots.is_empty() {
            let xml_name = xml_session_name(&self.slots[self.active_slot].spec);
            self.logger.set_session_name(&xml_name);
        }
        let closed_name = slot_display_name_from_spec(&removed.spec);
        self.out(&format!("{}",
            self.trp("Session '{name}' closed.", &[("name", &closed_name)])));
        Ok(())
    }

    fn cmd_pwd(&mut self, args: &[String]) -> Result<(), String> {
        if !args.is_empty() {
            return Err("Syntax: pwd".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        self.out(&format!("{cwd}"));
        self.logger.record_cwd(&cwd, Ok(()));
        Ok(())
    }

    async fn cmd_cd(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() > 1 {
            return Err("Syntax: cd [ <directory> ]".to_string());
        }
        let (remote_cwd, scheme) = {
            let slot = self.active_slot()?;
            (slot.remote_cwd.clone(), slot.session.scheme())
        };
        let next = if args.is_empty() {
            self.slots[self.active_slot]
                .session
                .pwd()
                .await
                .map_err(|e| self.remote_error("change directory to", "~", &e.to_string()))?
        } else {
            let candidate = if args[0] == "~" || args[0].starts_with("~/") {
                let home = self.slots[self.active_slot]
                    .session
                    .pwd()
                    .await
                    .unwrap_or_else(|_| "/".to_string());
                if args[0] == "~" {
                    home
                } else {
                    resolve_remote_path(&home, &args[0][2..])
                }
            } else {
                resolve_remote_path(&remote_cwd, &args[0])
            };
            if candidate != "/" {
                let st_opt = match self.slots[self.active_slot].session.stat(&candidate).await {
                    Ok(v) => v,
                    Err(e) => {
                        let msg =
                            self.remote_error("change directory to", &candidate, &e.to_string());
                        self.logger.record_cwd(&candidate, Err(&msg));
                        return Err(msg);
                    }
                };
                if let Some(info) = st_opt {
                    if !info.is_dir && !info.is_symlink {
                        let msg = self.remote_error(
                            "change directory to",
                            &candidate,
                            "Not a directory.",
                        );
                        self.logger.record_cwd(&candidate, Err(&msg));
                        return Err(msg);
                    }
                } else if scheme != ProtocolScheme::S3 {
                    let msg = self.remote_error(
                        "change directory to",
                        &candidate,
                        self.tr("There is no such file or directory."),
                    );
                    self.logger.record_cwd(&candidate, Err(&msg));
                    return Err(msg);
                }
            }
            self.slots[self.active_slot]
                .session
                .realpath(&candidate)
                .await
                .unwrap_or(candidate)
        };
        self.slots[self.active_slot].remote_cwd = next.clone();
        self.out(&format!("{next}"));
        self.logger.record_cwd(&next, Ok(()));
        Ok(())
    }

    async fn cmd_ls(&mut self, args: &[String]) -> Result<(), String> {
        let mut show_all = false;
        let mut names_only = false;
        let mut target_arg: Option<String> = None;
        for a in args {
            match a.as_str() {
                "-a" => show_all = true,
                "-1" => names_only = true,
                "-l" | "-la" | "-al" => {
                    if a.contains('a') {
                        show_all = true;
                    }
                }
                s if s.starts_with('-') => {
                    let h = self.trp("Unknown switch '{switch}'.", &[("switch", s)]);
                    return Err(self.wrong_args("ls", &h));
                }
                other => {
                    if target_arg.is_some() {
                        return Err(
                            "Syntax: ls [-l] [-a] [-1] [ <directory>[/<mask>] ]".to_string(),
                        );
                    }
                    target_arg = Some(other.to_string());
                }
            }
        }

        let cwd = self.active_slot()?.remote_cwd.clone();
        let (dir_path, mask_opt) = if let Some(ref raw) = target_arg {
            let resolved = resolve_remote_path(&cwd, raw);
            if has_wildcard(raw) {
                let (p, m) = remote_parent_and_name(&resolved);
                (p, Some(m))
            } else {
                (resolved, None)
            }
        } else {
            (cwd, None)
        };

        self.emit_status(&self.trp("Reading directory {path}...", &[("path", &dir_path)]));

        let raw_entries = match self.slots[self.active_slot]
            .session
            .list_dir(&dir_path)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                let msg = self.remote_error("read directory", &dir_path, &e.to_string());
                self.logger.record_ls(&dir_path, None, Err(&msg));
                return Err(msg);
            }
        };

        let _ = show_all;
        let mut filtered: Vec<FileEntry> = raw_entries
            .into_iter()
            .filter(|e| {
                if e.name == "." || e.name == ".." {
                    return false;
                }
                if let Some(ref m) = mask_opt {
                    if !matches_wildcard(m, &e.name) {
                        return false;
                    }
                }
                true
            })
            .collect();
        filtered.sort_by(|a, b| a.name.cmp(&b.name));

        for entry in &filtered {
            if names_only {
                self.out(&format!("{}", entry.name));
            } else {
                let link_target = if entry.is_symlink {
                    let full = join_remote_path(&dir_path, &entry.name);
                    self.slots[self.active_slot].session.readlink(&full).await.ok()
                } else {
                    None
                };
                self.out(&format!("{}", format_listing_line(entry, link_target.as_deref())));
            }
        }
        self.logger.record_ls(&dir_path, Some(&filtered), Ok(()));
        if let Some(ref m) = mask_opt {
            if filtered.is_empty() {
                let msg = format!("No files found matching '{m}'.");
                if self.fail_on_nomatch {
                    return Err(msg);
                }
                self.out(&format!("{msg}"));
            }
        }
        let count_str = filtered.len().to_string();
        let summary_key = if filtered.len() == 1 {
            "{count} entry"
        } else {
            "{count} entries"
        };
        self.emit_status(&self.trp(summary_key, &[("count", &count_str)]));
        Ok(())
    }

    async fn cmd_stat(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            return Err("Syntax: stat <file>".to_string());
        }
        let (cwd, scheme) = {
            let slot = self.active_slot()?;
            (slot.remote_cwd.clone(), slot.session.scheme())
        };
        let path = resolve_remote_path(&cwd, &args[0]);
        match self.slots[self.active_slot].session.stat(&path).await {
            Ok(Some(entry)) => {
                let link_target = if entry.is_symlink {
                    self.slots[self.active_slot].session.readlink(&path).await.ok()
                } else {
                    None
                };
                self.out(&format!("{}", format_listing_line(&entry, link_target.as_deref())));
                self.logger.record_stat(&path, Some(&entry), Ok(()));
                Ok(())
            }
            Ok(None) => {
                let detail = if is_webdav_scheme(scheme) {
                    "No such file or directory."
                } else {
                    self.tr("There is no such file or directory.")
                };
                let msg = self.remote_error("read the attributes of", &path, detail);
                self.logger.record_stat(&path, None, Err(&msg));
                Err(msg)
            }
            Err(e) => {
                let msg = self.remote_error("read the attributes of", &path, &e.to_string());
                self.logger.record_stat(&path, None, Err(&msg));
                Err(msg)
            }
        }
    }

    async fn cmd_attr(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            return Err("Syntax: attr <file>".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let path = resolve_remote_path(&cwd, &args[0]);
        let Some(entry) = self.slots[self.active_slot]
            .session
            .stat(&path)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Err(format!(
                "Cannot read the attributes of '{path}': {}",
                self.tr("There is no such file or directory.")
            ));
        };
        let perms = if entry.permissions.is_empty() {
            format_permissions_10(
                if entry.is_dir { 0o755 } else { 0o644 },
                entry.is_dir,
                entry.is_symlink,
            )
        } else {
            entry.permissions.clone()
        };
        let sz_str = entry.size.to_string();
        let mod_str = format_ls_time(entry.mtime);
        self.out(&format!("{}", self.trp("Path:        {path}", &[("path", &path)])));
        self.out(&format!("{}", self.trp("Size:        {size}", &[("size", &sz_str)])));
        self.out(&format!("{}",
            self.trp("Permissions: {permissions}", &[("permissions", &perms)])));
        self.out(&format!("{}", self.trp("Modified:    {time}", &[("time", &mod_str)])));
        self.out(&format!("{}", self.trp("SizeBytes:   {size}", &[("size", &sz_str)])));
        if entry.mtime > 0 {
            let epoch = entry.mtime.to_string();
            self.out(&format!("{}",
                self.trp("ModifiedEpoch: {time}", &[("time", &epoch)])));
            self.out(&format!("{}",
                self.trp("AccessedEpoch: {time}", &[("time", &epoch)])));
        }
        let owner = match (&entry.owner, &entry.group) {
            (Some(o), Some(g)) if !o.is_empty() && !g.is_empty() => format!("{o}:{g}"),
            (Some(o), _) if !o.is_empty() => o.clone(),
            _ => "unknown".to_string(),
        };
        self.out(&format!("{}", self.trp("Owner:       {owner}", &[("owner", &owner)])));
        Ok(())
    }

    async fn cmd_mkdir(&mut self, args: &[String]) -> Result<(), String> {
        let mut parents = false;
        let mut dirs = Vec::new();
        for a in args {
            if a.eq_ignore_ascii_case("-parents") || a.eq_ignore_ascii_case("-p") {
                parents = true;
            } else if a.starts_with('-') {
                let h = self.trp("Unsupported switch '{switch}'; it will not be ignored.", &[("switch", a)]);
                return Err(self.wrong_args("mkdir", &h));
            } else {
                dirs.push(a.clone());
            }
        }
        if dirs.is_empty() {
            return Err("Syntax: mkdir [-parents] <directory>...".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        for raw in dirs {
            let path = resolve_remote_path(&cwd, &raw);
            if parents {
                let mut cur = String::new();
                for seg in path.split('/').filter(|s| !s.is_empty()) {
                    cur.push('/');
                    cur.push_str(seg);
                    match self.slots[self.active_slot]
                        .session
                        .stat(&cur)
                        .await
                        .map_err(|e| e.to_string())?
                    {
                        Some(existing) if existing.is_dir => {}
                        Some(_) => {
                            let msg = format!(
                                "Cannot create the directory '{cur}': exists and is not a directory."
                            );
                            self.logger.record_mkdir(&cur, Err(&msg));
                            return Err(msg);
                        }
                        None => {
                            if let Err(e) = self.slots[self.active_slot].session.mkdir(&cur).await {
                                let msg = e.to_string();
                                self.logger.record_mkdir(&cur, Err(&msg));
                                return Err(msg);
                            }
                            self.logger.record_mkdir(&cur, Ok(()));
                        }
                    }
                }
            } else {
                if let Err(e) = self.slots[self.active_slot].session.mkdir(&path).await {
                    let msg = e.to_string();
                    self.logger.record_mkdir(&path, Err(&msg));
                    return Err(msg);
                }
                self.logger.record_mkdir(&path, Ok(()));
            }
        }
        Ok(())
    }

    async fn cmd_rmdir(&mut self, args: &[String]) -> Result<(), String> {
        if args.is_empty() || args.iter().any(|a| a.starts_with('-')) {
            return Err("Syntax: rmdir <directory> [ <directory>... ]".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        for raw in args {
            let path = resolve_remote_path(&cwd, raw);
            if let Err(e) = self.slots[self.active_slot].session.remove_dir(&path).await {
                let msg = self.remote_error("remove the directory", &path, &e.to_string());
                self.logger.record_rm(&path, false, Err(&msg));
                return Err(msg);
            }
            self.logger.record_rm(&path, false, Ok(()));
        }
        Ok(())
    }

    async fn cmd_rm(&mut self, args: &[String]) -> Result<(), String> {
        let mut only_file = false;
        let mut recursive = false;
        let mut version_id: Option<String> = None;
        let mut patterns = Vec::new();

        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-onlyfile" {
                only_file = true;
            } else if low == "-r" || low == "-recursive" {
                recursive = true;
            } else if low.starts_with("-versionid=") {
                if version_id.is_some() {
                    return Err(self.wrong_args("rm", self.tr("Give '-versionid' only once.")));
                }
                let vid = &a["-versionid=".len()..];
                if vid.is_empty() {
                    return Err(
                        self.wrong_args("rm", self.tr("The value of '-versionid' cannot be empty."))
                    );
                }
                version_id = Some(vid.to_string());
            } else if a.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("rm", &h));
            } else {
                patterns.push(a.clone());
            }
        }
        if patterns.is_empty() {
            return Err("Syntax: rm [-onlyfile] [-r] [-versionid=ID] <file>...".to_string());
        }

        let scheme = self.active_slot()?.session.scheme();
        if version_id.is_some() && scheme != ProtocolScheme::S3 {
            return Err(self.wrong_args(
                "rm",
                self.tr("'-versionid' is available only for S3 object versions."),
            ));
        }

        let cwd = self.active_slot()?.remote_cwd.clone();
        for pat in patterns {
            let resolved = resolve_remote_path(&cwd, &pat);
            if let Some(ref vid) = version_id {
                if let Err(e) = self.slots[self.active_slot]
                    .session
                    .s3_remove_version(&resolved, vid)
                    .await
                {
                    let msg = e.to_string();
                    self.logger.record_rm(&resolved, false, Err(&msg));
                    return Err(msg);
                }
                self.logger.record_rm(&resolved, false, Ok(()));
                continue;
            }

            let targets = self.expand_remote_pattern(&resolved).await?;
            if targets.is_empty() {
                if self.fail_on_nomatch {
                    let msg = format!("No file matching '{pat}' found.");
                    self.logger.record_rm(&resolved, recursive, Err(&msg));
                    return Err(msg);
                }
                continue;
            }
            for (path, entry) in targets {
                if entry.is_dir {
                    if only_file {
                        continue;
                    }
                    self.remove_remote_tree(&path).await?;
                    self.logger.record_rm(&path, true, Ok(()));
                } else {
                    if let Err(e) = self.slots[self.active_slot].session.remove_file(&path).await {
                        let msg = e.to_string();
                        self.logger.record_rm(&path, false, Err(&msg));
                        return Err(msg);
                    }
                    self.logger.record_rm(&path, false, Ok(()));
                }
            }
        }
        Ok(())
    }

    async fn remove_remote_tree(&mut self, dir_path: &str) -> Result<(), String> {
        let entries = self.slots[self.active_slot]
            .session
            .list_dir(dir_path)
            .await
            .map_err(|e| e.to_string())?;
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child = join_remote_path(dir_path, &e.name);
            if e.is_dir && !e.is_symlink {
                Box::pin(self.remove_remote_tree(&child)).await?;
            } else {
                self.slots[self.active_slot]
                    .session
                    .remove_file(&child)
                    .await
                    .map_err(|err| err.to_string())?;
            }
        }
        self.slots[self.active_slot]
            .session
            .remove_dir(dir_path)
            .await
            .map_err(|e| e.to_string())
    }

    async fn confirm_overwrite_remote(&self, dest_path: &str) -> Result<bool, String> {
        if !self.cfg.confirm || self.cfg.server_mode {
            return Ok(true);
        }
        let exists = self.slots[self.active_slot]
            .session
            .stat(dest_path)
            .await
            .map_err(|e| self.remote_error("inspect target", dest_path, &e.to_string()))?
            .is_some();
        if !exists {
            return Ok(true);
        }
        if !self.is_interactive_confirm() {
            return Err(self
                .tr("Cannot confirm this action without a terminal; run interactively or use 'option confirm off' in a trusted script.")
                .to_string());
        }
        let q = self.trp(
            "Overwrite remote file '{path}'?",
            &[("path", dest_path)],
        );
        let yn = self.tr(" [y/N]: ");
        if prompt_yes_no_tty(&format!("{q}{yn}"), &self.cfg.locale) {
            Ok(true)
        } else {
            self.emit_status(self.tr("Cancelled."));
            Ok(false)
        }
    }

    async fn copy_remote_one_file(
        &mut self,
        src_path: &str,
        src_entry: &FileEntry,
        dest_path: &str,
    ) -> Result<(), String> {
        if !self.confirm_overwrite_remote(dest_path).await? {
            return Ok(());
        }
        match self.slots[self.active_slot]
            .session
            .copy_file(src_path, dest_path)
            .await
        {
            Ok(()) => {
                self.logger
                    .record_mv_or_cp(true, src_path, dest_path, Ok(()));
                self.emit_status(&self.trp(
                    "Copied '{from}' to '{to}' on the server.",
                    &[("from", src_path), ("to", dest_path)],
                ));
                Ok(())
            }
            Err(sshboss_proto::ProtoError::UnsupportedCapability(..)) => {
                self.emit_status(
                    self.tr("The server cannot copy files by itself; copying through this client."),
                );
                match self.stream_remote_copy(src_path, src_entry, dest_path).await {
                    Ok(()) => {
                        self.logger
                            .record_mv_or_cp(true, src_path, dest_path, Ok(()));
                        self.emit_status(&self.trp(
                            "Copied '{from}' to '{to}'.",
                            &[("from", src_path), ("to", dest_path)],
                        ));
                        Ok(())
                    }
                    Err(msg) => {
                        let full = self.remote_error("copy", src_path, &msg);
                        self.logger
                            .record_mv_or_cp(true, src_path, dest_path, Err(&full));
                        Err(full)
                    }
                }
            }
            Err(e) => {
                let full = self.remote_error("copy", src_path, &e.to_string());
                self.logger
                    .record_mv_or_cp(true, src_path, dest_path, Err(&full));
                Err(full)
            }
        }
    }

    async fn ensure_remote_dir_recursive(&mut self, dir_path: &str) -> Result<(), String> {
        let mut cur = String::new();
        for seg in dir_path.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            match self.slots[self.active_slot]
                .session
                .stat(&cur)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(e) if e.is_dir => {}
                Some(_) => {
                    return Err(format!(
                        "Cannot create the directory '{cur}': that name already exists."
                    ));
                }
                None => {
                    self.slots[self.active_slot]
                        .session
                        .mkdir(&cur)
                        .await
                        .map_err(|e| e.to_string())?;
                    self.logger.record_mkdir(&cur, Ok(()));
                }
            }
        }
        Ok(())
    }

    async fn copy_remote_tree(
        &mut self,
        src_path: &str,
        src_entry: &FileEntry,
        dest_path: &str,
    ) -> Result<(), String> {
        if !src_entry.is_dir {
            return self.copy_remote_one_file(src_path, src_entry, dest_path).await;
        }
        self.ensure_remote_dir_recursive(dest_path)
            .await
            .map_err(|e| self.remote_error("create the directory", dest_path, &e))?;
        let mut entries = self.slots[self.active_slot]
            .session
            .list_dir(src_path)
            .await
            .map_err(|e| self.remote_error("read directory", src_path, &e.to_string()))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for child in entries {
            if child.name == "." || child.name == ".." {
                continue;
            }
            let csrc = join_remote_path(src_path, &child.name);
            let cdst = join_remote_path(dest_path, &child.name);
            Box::pin(self.copy_remote_tree(&csrc, &child, &cdst)).await?;
        }
        Ok(())
    }

    async fn cmd_mv_or_cp(&mut self, args: &[String], is_copy: bool) -> Result<(), String> {
        let name = if is_copy { "cp" } else { "mv" };
        if args.len() < 2 || args.iter().any(|a| a.starts_with('-')) {
            return Err(self.wrong_args(name, &format!("Syntax: {name} <source>... <target>")));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let raw_target = &args[args.len() - 1];
        let target_ends_slash = raw_target.ends_with('/');
        let target_resolved = resolve_remote_path(&cwd, raw_target);
        let target_stat = self.slots[self.active_slot]
            .session
            .stat(&target_resolved)
            .await
            .ok()
            .flatten();
        let target_exists = target_stat.is_some();
        let mut target_is_dir =
            target_ends_slash || target_stat.as_ref().is_some_and(|e| e.is_dir);

        let mut expanded_sources = Vec::new();
        for src in &args[..args.len() - 1] {
            let resolved_src = resolve_remote_path(&cwd, src);
            let matches = self.expand_remote_pattern(&resolved_src).await?;
            if matches.is_empty() {
                let msg = self.remote_error("find", src, "No matching files.");
                self.logger
                    .record_mv_or_cp(is_copy, &resolved_src, &target_resolved, Err(&msg));
                return Err(msg);
            }
            expanded_sources.extend(matches);
        }

        if expanded_sources.len() > 1 {
            if target_exists && !target_is_dir {
                return Err(self.remote_error(
                    if is_copy { "copy to" } else { "move to" },
                    &target_resolved,
                    "A directory is required for multiple source files.",
                ));
            }
            if is_copy && !target_exists {
                self.ensure_remote_dir_recursive(&target_resolved)
                    .await
                    .map_err(|e| self.remote_error("create the directory", &target_resolved, &e))?;
                target_is_dir = true;
            } else if !target_is_dir {
                return Err(format!(
                    "Target '{raw_target}' must be an existing directory when moving multiple sources."
                ));
            }
        }

        for (src_path, src_entry) in expanded_sources {
            let dest_path = if target_is_dir && (!src_entry.is_dir || target_exists || args.len() > 2) {
                join_remote_path(&target_resolved, &src_entry.name)
            } else {
                target_resolved.clone()
            };
            if is_copy {
                self.copy_remote_tree(&src_path, &src_entry, &dest_path).await?;
            } else {
                if !self.confirm_overwrite_remote(&dest_path).await? {
                    continue;
                }
                match self.slots[self.active_slot]
                    .session
                    .rename(&src_path, &dest_path)
                    .await
                {
                    Ok(()) => self
                        .logger
                        .record_mv_or_cp(false, &src_path, &dest_path, Ok(())),
                    Err(e) => {
                        let msg = self.remote_error("move", &src_path, &e.to_string());
                        self.logger
                            .record_mv_or_cp(false, &src_path, &dest_path, Err(&msg));
                        return Err(msg);
                    }
                }
            }
        }
        Ok(())
    }

    async fn stream_remote_copy(
        &mut self,
        src_path: &str,
        src_entry: &FileEntry,
        dest_path: &str,
    ) -> Result<(), String> {
        let tmp_dir = std::env::temp_dir().join(format!(
            "sshboss-cp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        sshboss_platform::create_private_dir(&tmp_dir).map_err(|e| e.to_string())?;
        let tmp_file = tmp_dir.join("copy.bin");
        let res = async {
            let mut sink = tokio::fs::File::create(&tmp_file)
                .await
                .map_err(|e| format!("Cannot create temporary copy file: {e}"))?;
            self.slots[self.active_slot]
                .session
                .download(src_path, sshboss_proto::TransferRequest::default(), &mut sink, None)
                .await
                .map_err(|e| e.to_string())?;
            tokio::io::AsyncWriteExt::flush(&mut sink)
                .await
                .map_err(|e| format!("Flushing temporary copy failed: {e}"))?;
            drop(sink);
            let sz = std::fs::metadata(&tmp_file)
                .map(|m| m.len())
                .unwrap_or(src_entry.size);
            let mut src_f = tokio::fs::File::open(&tmp_file)
                .await
                .map_err(|e| format!("Opening temporary copy failed: {e}"))?;
            let req = sshboss_proto::TransferRequest {
                preserve_time: src_entry.mtime > 0,
                mtime: (src_entry.mtime > 0).then_some(src_entry.mtime),
                permissions: {
                    let m = mode_from_permissions_str(&src_entry.permissions);
                    (m != 0).then_some(m)
                },
                ..sshboss_proto::TransferRequest::default()
            };
            self.slots[self.active_slot]
                .session
                .upload(dest_path, req, &mut src_f, Some(sz), None)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        }
        .await;
        let _ = std::fs::remove_file(&tmp_file);
        let _ = std::fs::remove_dir(&tmp_dir);
        res
    }

    async fn cmd_chmod(&mut self, args: &[String]) -> Result<(), String> {
        let mut recursive = false;
        let mut positional = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-r" || low == "-recursive" {
                recursive = true;
            } else if a.starts_with('-') && positional.is_empty() {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("chmod", &h));
            } else {
                positional.push(a.clone());
            }
        }
        if positional.len() < 2 {
            return Err(self.wrong_args(
                "chmod",
                "Syntax: chmod <mode> <file>... [-recursive]",
            ));
        }
        let mode_expr = &positional[0];
        parse_permissions_expr(mode_expr, 0o644, false)
            .map_err(|e| self.wrong_args("chmod", &e))?;
        let cwd = self.active_slot()?.remote_cwd.clone();
        let mut changed = 0usize;

        for raw in &positional[1..] {
            let resolved = resolve_remote_path(&cwd, raw);
            let matches = self.expand_remote_pattern(&resolved).await?;
            if matches.is_empty() {
                return Err(format!("Cannot find '{raw}': No matching files."));
            }
            for (path, entry) in matches {
                self.apply_chmod_entry(&path, &entry, mode_expr, recursive, &mut changed)
                    .await?;
            }
        }
        if recursive {
            self.out(&format!("{changed} {}.",
                if changed == 1 {
                    "file changed"
                } else {
                    "files changed"
                }));
        }
        Ok(())
    }

    async fn apply_chmod_entry(
        &mut self,
        path: &str,
        entry: &FileEntry,
        mode_expr: &str,
        recursive: bool,
        changed: &mut usize,
    ) -> Result<(), String> {
        if entry.is_symlink {
            return Ok(());
        }
        let cur_mode = mode_from_permissions_str(&entry.permissions);
        let new_mode = parse_permissions_expr(mode_expr, cur_mode, entry.is_dir)?;
        if let Err(e) = self.slots[self.active_slot]
            .session
            .chmod(path, new_mode)
            .await
        {
            let msg = e.to_string();
            self.logger
                .record_chmod(path, new_mode, recursive, Err(&msg));
            return Err(msg);
        }
        self.logger.record_chmod(path, new_mode, recursive, Ok(()));
        *changed += 1;

        if recursive && entry.is_dir {
            let children = self.slots[self.active_slot]
                .session
                .list_dir(path)
                .await
                .map_err(|e| e.to_string())?;
            for c in children {
                if c.name == "." || c.name == ".." || c.is_symlink {
                    continue;
                }
                let child_path = join_remote_path(path, &c.name);
                Box::pin(self.apply_chmod_entry(&child_path, &c, mode_expr, true, changed)).await?;
            }
        }
        Ok(())
    }

    async fn cmd_ln(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 2 {
            return Err("Syntax: ln <target> <link>".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let target = resolve_remote_path(&cwd, &args[0]);
        let link = resolve_remote_path(&cwd, &args[1]);
        self.slots[self.active_slot]
            .session
            .symlink(&target, &link)
            .await
            .map_err(|e| self.remote_error("create the symbolic link", &link, &e.to_string()))?;
        self.emit_status(&self.trp(
            "Created '{link}' pointing at '{target}'.",
            &[("link", &link), ("target", &target)],
        ));
        Ok(())
    }

    async fn cmd_checksum(&mut self, args: &[String]) -> Result<(), String> {
        let slot = self.active_slot()?;
        if args.len() != 2 {
            let h = self.tr("Syntax: checksum <algorithm> <file> (algorithm: sha-256, sha-1, md5 or crc32)");
            return Err(self.wrong_args("checksum", h));
        }
        let alg = &args[0];
        let cwd = slot.remote_cwd.clone();
        let scheme = slot.session.scheme();
        let path = resolve_remote_path(&cwd, &args[1]);

        let st = match self.slots[self.active_slot].session.stat(&path).await {
            Ok(Some(e)) => e,
            Ok(None) => {
                let msg = self.remote_error(
                    "read the attributes of",
                    &path,
                    self.tr("There is no such file or directory."),
                );
                self.logger.record_checksum(&path, alg, None, Err(&msg));
                return Err(msg);
            }
            Err(e) => {
                let msg = self.remote_error("read the attributes of", &path, &e.to_string());
                self.logger.record_checksum(&path, alg, None, Err(&msg));
                return Err(msg);
            }
        };
        if st.is_dir {
            let h = self.trp("'{path}' is a directory, not a file.", &[("path", &path)]);
            return Err(self.wrong_args("checksum", &h));
        }

        if sshboss_crypto::digests::DigestAlgorithm::parse(alg).is_none() {
            let h = format!(
                "Unsupported checksum algorithm '{alg}' (expected sha-256, sha-384, sha-512, sha-1, md5 or crc32)."
            );
            return Err(self.wrong_args("checksum", &h));
        }

        let srv_res = self.slots[self.active_slot]
            .session
            .checksum_server_only(alg, &path)
            .await;

        let (hex, note) = match srv_res {
            Ok(Some(h)) => (h, None),
            Ok(None) => {
                let note_msg = if alg.eq_ignore_ascii_case("crc32") {
                    format!(
                        "'{alg}' is not a server-side algorithm; it is computed from the downloaded file."
                    )
                } else if matches!(scheme, ProtocolScheme::Sftp) {
                    format!(
                        "The server cannot calculate checksums; '{alg}' is computed from the downloaded file."
                    )
                } else {
                    format!(
                        "The '{}' backend cannot run a server-side checksum; '{alg}' is computed from the downloaded file.",
                        scheme.as_str()
                    )
                };
                match self.slots[self.active_slot]
                    .session
                    .checksum(alg, &path)
                    .await
                {
                    Ok(h) => (h, Some(note_msg)),
                    Err(e) => {
                        let msg = self.transfer_failed(&path, &e.to_string());
                        self.logger.record_checksum(&path, alg, None, Err(&msg));
                        return Err(msg);
                    }
                }
            }
            Err(e) => {
                let msg =
                    self.remote_error("calculate the checksum of", &path, &e.to_string());
                self.logger.record_checksum(&path, alg, None, Err(&msg));
                return Err(msg);
            }
        };

        if let Some(n) = note {
            self.emit_status(&n);
        }
        self.out(&format!("{hex} {path}"));
        self.logger
            .record_checksum(&path, alg, Some(&hex), Ok(()));
        Ok(())
    }

    async fn cmd_call(&mut self, raw_line: &str, args: &[String]) -> Result<(), String> {
        if args.is_empty() {
            return Err("Syntax: call <command>".to_string());
        }
        let trimmed = raw_line.trim_start();
        let command_str = if let Some(rest) = trimmed.strip_prefix('!') {
            rest.trim().to_string()
        } else if let Some(idx) = trimmed.find(char::is_whitespace) {
            trimmed[idx..].trim().to_string()
        } else {
            args.join(" ")
        };

        let cwd = self.active_slot()?.remote_cwd.clone();
        let exec_cmd = if cwd != "/" && !cwd.is_empty() {
            format!("cd -- '{}' && {}", cwd.replace('\'', "'\\''"), command_str)
        } else {
            command_str.clone()
        };

        let out = match self.slots[self.active_slot]
            .session
            .exec_command(&exec_cmd)
            .await
        {
            Ok(o) => o,
            Err(e) => {
                let msg = e.to_string();
                self.logger
                    .record_call(&command_str, &cwd, "", &msg, -1, Err(&msg));
                return Err(msg);
            }
        };

        let stdout_txt = String::from_utf8_lossy(&out.stdout);
        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        if !stdout_txt.is_empty() {
            self.out_raw(&format!("{stdout_txt}"));
            if !stdout_txt.ends_with('\n') {
                self.out("");
            }
            let _ = std::io::stdout().flush();
        }
        if !stderr_txt.is_empty() {
            self.err_raw(&format!("{stderr_txt}"));
            if !stderr_txt.ends_with('\n') {
                self.err("");
            }
            let _ = std::io::stderr().flush();
        }
        let code = out.exit_code.map(|c| c as i32).unwrap_or(0);
        if code == 0 {
            self.logger
                .record_call(&command_str, &cwd, &stdout_txt, &stderr_txt, 0, Ok(()));
            Ok(())
        } else {
            let msg = format!("Command '{command_str}' failed with return code {code}.");
            self.logger.record_call(
                &command_str,
                &cwd,
                &stdout_txt,
                &stderr_txt,
                code,
                Err(&msg),
            );
            Err(msg)
        }
    }

    async fn cmd_copyid(&mut self, args: &[String]) -> Result<(), String> {
        let mut explicit_passphrase: Option<String> = None;
        let mut positional = Vec::new();
        for a in args {
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            if low.starts_with("-passphrase=") {
                explicit_passphrase = Some(norm["-passphrase=".len()..].to_string());
            } else if a.starts_with('-') || is_slash_switch(a) {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("copyid", &h));
            } else {
                positional.push(a.clone());
            }
        }
        if positional.len() > 1 {
            return Err(self.wrong_args(
                "copyid",
                "Syntax: copyid [ <keyfile> ] [-passphrase=<passphrase>]",
            ));
        }

        let (key_path, session_passphrase) = {
            let slot = self.active_slot()?;
            if !is_ssh_scheme(slot.session.scheme()) {
                return Err("'copyid' requires an SFTP or SCP session.".to_string());
            }
            let kp = if let Some(explicit) = positional.first() {
                expand_tilde(explicit)
            } else if let Some(ref cfg_kp) = slot.spec.session.keyfile {
                cfg_kp.clone()
            } else {
                return Err(self.wrong_args(
                    "copyid",
                    "No private key file is configured; pass 'copyid <keyfile>'.",
                ));
            };
            (kp, slot.spec.passphrase.clone())
        };

        let eff_passphrase = explicit_passphrase
            .as_deref()
            .or(session_passphrase.as_deref());

        let mut materialized = ParsedSiteSpec::default();
        materialized.session.keyfile = Some(key_path.clone());
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut materialized, &self.cfg.config_dir, vault)?;
        let key_path = materialized.session.keyfile.as_deref().ok_or("No SSH key is configured")?;
        let raw_key = zeroize::Zeroizing::new(std::fs::read_to_string(key_path)
            .map_err(|e| self.wrong_args("copyid", &format!("Cannot read key: {e}")))?);
        let trimmed_key = raw_key.trim_start_matches('\u{feff}').trim_start();
        let pub_line = if !trimmed_key.starts_with("-----BEGIN ")
            && !trimmed_key.starts_with("PuTTY-User-Key-File-")
        {
            let first_line = trimmed_key
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .ok_or_else(|| self.wrong_args("copyid", &format!("'{key_path}' is empty.")))?;
            let _ = extract_openssh_public_key_line(first_line, None)
                .map_err(|e| self.wrong_args("copyid", &e.to_string()))?;
            first_line.to_string()
        } else {
            match extract_openssh_public_key_line(&raw_key, eff_passphrase) {
                Ok(derived) => derived,
                Err(decode_err) => {
                    let pub_sibling = format!("{key_path}.pub");
                    if eff_passphrase.is_none() && Path::new(&pub_sibling).is_file() {
                        let sib = std::fs::read_to_string(&pub_sibling)
                            .map_err(|e| format!("Cannot read '{pub_sibling}': {e}"))?;
                        let first = sib
                            .lines()
                            .map(str::trim)
                            .find(|l| !l.is_empty() && !l.starts_with('#'))
                            .ok_or_else(|| format!("'{pub_sibling}' is empty."))?;
                        let _ = extract_openssh_public_key_line(first, None)
                            .map_err(|e| self.wrong_args("copyid", &e.to_string()))?;
                        first.to_string()
                    } else {
                        return Err(self.wrong_args(
                            "copyid",
                            &format!("Cannot decode private key '{key_path}': {decode_err}"),
                        ));
                    }
                }
            }
        };

        let home_dir = self.slots[self.active_slot]
            .session
            .pwd()
            .await
            .map_err(|e| self.wrong_args("copyid", &e.to_string()))?;
        if home_dir.is_empty() {
            return Err(self.wrong_args(
                "copyid",
                self.tr("The home directory of the session is not known, so ~/.ssh/authorized_keys cannot be located."),
            ));
        }

        let ssh_dir = join_remote_path(&home_dir, ".ssh");
        let auth_keys = join_remote_path(&ssh_dir, "authorized_keys");

        if self.slots[self.active_slot]
            .session
            .stat(&ssh_dir)
            .await
            .map_err(|e| e.to_string())?
            .is_none()
        {
            self.slots[self.active_slot]
                .session
                .mkdir(&ssh_dir)
                .await
                .map_err(|e| {
                    self.trp(
                        "Cannot create '{path}': {reason}",
                        &[("path", &ssh_dir), ("reason", &e.to_string())],
                    )
                })?;
            let _ = self.slots[self.active_slot]
                .session
                .chmod(&ssh_dir, 0o700)
                .await;
            self.emit_status(&self.trp("Created '{path}'.", &[("path", &ssh_dir)]));
        }

        let target_id = ssh_key_identity(&pub_line);
        let mut kept: Vec<String> = Vec::new();
        let mut already_installed = false;
        if self.slots[self.active_slot]
            .session
            .stat(&auth_keys)
            .await
            .map_err(|e| e.to_string())?
            .is_some()
        {
            let mut existing_bytes: Vec<u8> = Vec::new();
            self.slots[self.active_slot]
                .session
                .download(&auth_keys, TransferRequest::default(), &mut existing_bytes, None)
                .await
                .map_err(|e| {
                    self.trp(
                        "Cannot read '{path}': {reason}",
                        &[("path", &auth_keys), ("reason", &e.to_string())],
                    )
                })?;
            let existing_text = String::from_utf8_lossy(&existing_bytes);
            for raw_l in existing_text.lines() {
                let line = raw_l.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                if !target_id.is_empty() && ssh_key_identity(line) == target_id {
                    already_installed = true;
                }
                kept.push(line.to_string());
            }
        }

        if already_installed {
            self.emit_status(&self.trp(
                "The key is already installed in '{path}'.",
                &[("path", &auth_keys)],
            ));
            return Ok(());
        }

        let mut payload = String::new();
        for l in &kept {
            payload.push_str(l);
            payload.push('\n');
        }
        payload.push_str(&pub_line);
        payload.push('\n');
        let bytes = payload.into_bytes();
        let mut reader: &[u8] = &bytes;
        self.slots[self.active_slot]
            .session
            .upload(
                &auth_keys,
                TransferRequest {
                    permissions: Some(0o600),
                    ..TransferRequest::default()
                },
                &mut reader,
                Some(bytes.len() as u64),
                None,
            )
            .await
            .map_err(|e| self.transfer_failed(&auth_keys, &e.to_string()))?;
        let _ = self.slots[self.active_slot]
            .session
            .chmod(&auth_keys, 0o600)
            .await;

        self.emit_status(&self.trp(
            "Installed the public key of '{key}' in '{path}'.",
            &[("key", &key_path), ("path", &auth_keys)],
        ));
        Ok(())
    }

    fn base_transfer_flags(&self, sample_filename: Option<&str>) -> Result<TransferFlags, String> {
        let resume_forced = matches!(self.resume_support, ResumeSupportMode::On);
        let mut flags = TransferFlags {
            transfer_mode: if resume_forced {
                TransferMode::Binary
            } else {
                self.transfer_mode
            },
            resume: resume_forced,
            resume_support: self.resume_support,
            sftp_risky_publish: self.sftp_risky_publish,
            ..TransferFlags::default()
        };

        if !self.presets_disabled {
            if let Ok(store) = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault)) {
                if let Some(ref explicit_name) = self.active_preset_name {
                    if let Some(p) = store.find(explicit_name) {
                        flags.apply_preset(p);
                    }
                } else if let Ok(slot) = self.active_slot() {
                    let hostport = format!("{}:{}", slot.spec.session.host, slot.spec.session.port);
                    if let Some(p) = store.match_session(
                        &hostport,
                        &slot.spec.session.username,
                        &slot.remote_cwd,
                        &self.local_cwd.display().to_string(),
                    ) {
                        flags.apply_preset(p);
                    }
                    if let Some(fname) = sample_filename {
                        if let Some(mp) = store.match_mask(fname) {
                            flags.apply_preset(mp);
                        }
                    }
                }
            }
        }

        if self.option_mask_used {
            flags.file_mask = self.option_mask.clone();
        }
        Ok(flags)
    }

    async fn cmd_get(&mut self, args: &[String]) -> Result<(), String> {
        // Parse & validate switches BEFORE RequireConnection so syntax/switch errors report even offline
        let (mut flags, paths) = self.parse_transfer_command_args("get", args, false)?;
        if paths.is_empty() {
            return Err(self.wrong_args(
                "get",
                "Syntax: get [ <switches> ] <file>... [ <local-target> ]",
            ));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        if flags.version_id.is_some() && self.active_slot()?.session.scheme() != ProtocolScheme::S3
        {
            return Err(self.wrong_args(
                "get",
                self.tr("'-versionid' is available only for S3 downloads."),
            ));
        }

        let (sources, explicit_local_target) = if paths.len() >= 2 {
            let last = &paths[paths.len() - 1];
            (
                &paths[..paths.len() - 1],
                Some(if last == "-" {
                    PathBuf::from("-")
                } else {
                    resolve_local_against(&self.local_cwd, last)
                }),
            )
        } else {
            (&paths[..], None)
        };

        let mut matched_items: Vec<(String, FileEntry)> = Vec::new();
        for src in sources {
            let resolved = resolve_remote_path(&cwd, src);
            if flags.version_id.is_some() {
                let vid = flags.version_id.as_deref().unwrap_or("");
                let Some(entry) = self.slots[self.active_slot]
                    .session
                    .s3_stat_version(&resolved, vid)
                    .await
                    .map_err(|e| e.to_string())?
                else {
                    return Err(format!(
                        "Remote object version '{resolved}' (version '{vid}') does not exist."
                    ));
                };
                matched_items.push((resolved, entry));
            } else {
                let found = self.expand_remote_pattern(&resolved).await?;
                if found.is_empty() && self.fail_on_nomatch {
                    let msg = format!("No file matching '{src}' found.");
                    self.logger
                        .record_transfer(false, &resolved, "", None, Err(&msg));
                    return Err(msg);
                }
                matched_items.extend(found);
            }
        }

        if flags.latest_only && matched_items.len() > 1 {
            if let Some(newest) = matched_items.iter().max_by_key(|(_, e)| e.mtime).cloned() {
                matched_items = vec![newest];
            }
        }

        let target_must_be_dir = matched_items.len() > 1
            || explicit_local_target
                .as_ref()
                .is_some_and(|p| p != Path::new("-") && p.is_dir());

        let show_tty_progress = !self.cfg.server_mode
            && self.cfg.batch_mode == BatchMode::Off
            && std::io::stdout().is_terminal();

        for (rpath, rentry) in matched_items {
            if !flags.file_mask.accepts(
                &rentry.name,
                rentry.is_dir,
                rentry.size,
                rentry.mtime.max(0) as u64,
                &rentry.name,
            ) {
                continue;
            }
            if !self.presets_disabled && self.active_preset_name.is_none() {
                if let Ok(store) = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault)) {
                    if let Some(mp) = store.match_mask(&rentry.name) {
                        flags.apply_preset(mp);
                    }
                }
            }
            // A matched listing name is the server's own text. When it decides the
            // local destination it must be a single file name, or `../escape` and
            // absolute names would place the download outside the target directory.
            let to_stdout = matches!(&explicit_local_target, Some(p) if p == Path::new("-"));
            let name_decides_destination = !to_stdout
                && (target_must_be_dir || explicit_local_target.is_none());
            if name_decides_destination {
                safe_tree_name(&rentry.name)
                    .map_err(|_| {
                        format!(
                            "The server listed '{}', which is not a single file name, so it cannot decide a local destination.",
                            rentry.name
                        )
                    })
                    .map_err(|reason| self.transfer_failed(&rpath, &reason))?;
            }
            let local_dest = match &explicit_local_target {
                Some(p) if p == Path::new("-") => PathBuf::from("-"),
                Some(p) if target_must_be_dir => p.join(&rentry.name),
                Some(p) => p.clone(),
                None => self.local_cwd.join(&rentry.name),
            };
            if rentry.is_dir {
                download_directory_recursive(
                    self.slots[self.active_slot].session.as_ref(),
                    &rpath,
                    &local_dest,
                    "",
                    &flags,
                    &mut self.logger,
                    None,
                )
                .await
                .map_err(|e| self.transfer_failed(&rpath, &e))?;
            } else {
                let is_synthetic_missing = rentry.permissions.is_empty() && rentry.date.is_empty();
                let entry_ref = if is_synthetic_missing {
                    None
                } else {
                    Some(&rentry)
                };
                let draw_prog = show_tty_progress && local_dest != Path::new("-");
                if draw_prog && !is_synthetic_missing {
                    self.out_raw(&format!("{}", rentry.name));
                    if rentry.size > 0 {
                        let pad = 24usize.saturating_sub(rentry.name.len()).max(1);
                        self.out_raw(&format!("{:pad$}|          0.0%", "", pad = pad));
                    }
                    let _ = std::io::stdout().flush();
                }
                let last_permille = Arc::new(std::sync::atomic::AtomicU64::new(0));
                // The callback cannot borrow the interpreter: it is held by the
                // transfer. A console handle is all the progress output needs.
                let progress_console = self.console.clone();
                let prog_fn = move |done: u64, tot: u64| {
                    if !draw_prog || tot == 0 {
                        return;
                    }
                    let permille = ((done.saturating_mul(1000)) / tot).min(1000);
                    let prev = last_permille.swap(permille, std::sync::atomic::Ordering::Relaxed);
                    if permille != prev {
                        Self::progress_to(progress_console.as_ref(), &format!("\r|  {:3}.{}%    ", permille / 10, permille % 10));
                        let _ = std::io::stdout().flush();
                    }
                };
                let prog_ref: Option<&ProgressCallback> = if draw_prog {
                    Some(&prog_fn as &ProgressCallback)
                } else {
                    None
                };
                let dl_res = download_single_file(
                    self.slots[self.active_slot].session.as_ref(),
                    &rpath,
                    entry_ref,
                    &local_dest,
                    &flags,
                    &mut self.logger,
                    prog_ref,
                )
                .await;
                if draw_prog && !is_synthetic_missing {
                    if dl_res.is_ok() {
                        self.out_raw(&format!("\r|  100.0%    \n"));
                    } else {
                        self.out("");
                    }
                    let _ = std::io::stdout().flush();
                }
                let downloaded = dl_res.map_err(|e| self.transfer_failed(&rpath, &e))?;
                if downloaded && !self.cfg.server_mode && local_dest != Path::new("-") {
                    let dst_disp = local_dest.display().to_string();
                    let sz = stat_local_path(&local_dest).size;
                    let suffix = self.trp(" [{size} bytes]", &[("size", &sz.to_string())]);
                    self.emit_status(&format!("{dst_disp}{suffix}"));
                }
            }
        }
        Ok(())
    }

    async fn cmd_put(&mut self, args: &[String]) -> Result<(), String> {
        let (mut flags, paths) = self.parse_transfer_command_args("put", args, true)?;
        if paths.is_empty() {
            return Err(self.wrong_args(
                "put",
                "Syntax: put [ <switches> ] <file>... [ <remote-target> ]",
            ));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();

        let (sources, explicit_remote_target, target_trailing_slash) = if paths.len() >= 2 {
            let last = &paths[paths.len() - 1];
            (
                &paths[..paths.len() - 1],
                Some(resolve_remote_path(&cwd, last)),
                last.ends_with('/'),
            )
        } else {
            (&paths[..], None, false)
        };

        let mut local_items: Vec<(PathBuf, String, i64, bool, u64)> = Vec::new();
        for src in sources {
            if src == "-" {
                local_items.push((PathBuf::from("-"), "stdin".to_string(), 0, false, 0));
                continue;
            }
            let expanded = expand_tilde(src);
            if has_wildcard(&expanded) {
                let full_pat = resolve_local_against(&self.local_cwd, &expanded);
                let dir = full_pat
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .unwrap_or(&self.local_cwd);
                let leaf_pat = full_pat
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mut hit = 0usize;
                if let Ok(rd) = std::fs::read_dir(dir) {
                    let mut names: Vec<_> = rd.flatten().collect();
                    names.sort_by_key(|d| d.file_name());
                    for de in names {
                        let name = de.file_name().to_string_lossy().into_owned();
                        if matches_wildcard(&leaf_pat, &name) {
                            let st = stat_local_path(&de.path());
                            local_items.push((de.path(), name, st.mtime, st.is_dir, st.size));
                            hit += 1;
                        }
                    }
                }
                if hit == 0 && self.fail_on_nomatch {
                    return Err(format!("No local file matching '{src}' found."));
                }
            } else {
                let p = resolve_local_against(&self.local_cwd, &expanded);
                let st = stat_local_path(&p);
                if !st.exists {
                    let msg = format!("Local file '{src}' does not exist.");
                    self.logger.record_transfer(true, src, "", None, Err(&msg));
                    return Err(msg);
                }
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".to_string());
                local_items.push((p, name, st.mtime, st.is_dir, st.size));
            }
        }

        if flags.latest_only && local_items.len() > 1 {
            if let Some(newest) = local_items.iter().max_by_key(|t| t.2).cloned() {
                local_items = vec![newest];
            }
        }

        let existing_remote_is_dir = if let Some(ref rt) = explicit_remote_target {
            self.slots[self.active_slot]
                .session
                .stat(rt)
                .await
                .ok()
                .flatten()
                .is_some_and(|e| e.is_dir)
        } else {
            true
        };
        let multi_source = local_items.len() > 1 || sources.len() > 1;
        let show_tty_progress = !self.cfg.server_mode
            && self.cfg.batch_mode == BatchMode::Off
            && std::io::stdout().is_terminal();

        for (lpath, lname, _, is_dir, sz) in local_items {
            if lpath != Path::new("-") && !flags.file_mask.accepts(&lname, is_dir, sz, 0, &lname) {
                continue;
            }
            if !self.presets_disabled && self.active_preset_name.is_none() {
                if let Ok(store) = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault)) {
                    if let Some(mp) = store.match_mask(&lname) {
                        flags.apply_preset(mp);
                    }
                }
            }
            let item_target_is_dir = existing_remote_is_dir
                || multi_source
                || (!is_dir && target_trailing_slash);
            let rdest = match &explicit_remote_target {
                Some(rt) if item_target_is_dir => join_remote_path(rt, &lname),
                Some(rt) => rt.clone(),
                None => join_remote_path(&cwd, &lname),
            };
            let src_disp = lpath.display().to_string();
            if is_dir {
                upload_directory_recursive(
                    self.slots[self.active_slot].session.as_ref(),
                    &lpath,
                    &rdest,
                    "",
                    &flags,
                    &mut self.logger,
                    None,
                )
                .await
                .map_err(|e| self.transfer_failed(&src_disp, &e))?;
            } else {
                let draw_prog = show_tty_progress && lpath != Path::new("-");
                if draw_prog {
                    self.out_raw(&format!("{lname}"));
                    if sz > 0 {
                        let pad = 24usize.saturating_sub(lname.len()).max(1);
                        self.out_raw(&format!("{:pad$}|          0.0%", "", pad = pad));
                    }
                    let _ = std::io::stdout().flush();
                }
                let last_permille = Arc::new(std::sync::atomic::AtomicU64::new(0));
                // The callback cannot borrow the interpreter: it is held by the
                // transfer. A console handle is all the progress output needs.
                let progress_console = self.console.clone();
                let prog_fn = move |done: u64, tot: u64| {
                    if !draw_prog || tot == 0 {
                        return;
                    }
                    let permille = ((done.saturating_mul(1000)) / tot).min(1000);
                    let prev = last_permille.swap(permille, std::sync::atomic::Ordering::Relaxed);
                    if permille != prev {
                        Self::progress_to(progress_console.as_ref(), &format!("\r|  {:3}.{}%    ", permille / 10, permille % 10));
                        let _ = std::io::stdout().flush();
                    }
                };
                let prog_ref: Option<&ProgressCallback> = if draw_prog {
                    Some(&prog_fn as &ProgressCallback)
                } else {
                    None
                };
                let up_res = upload_single_file(
                    self.slots[self.active_slot].session.as_ref(),
                    &lpath,
                    &rdest,
                    &flags,
                    &mut self.logger,
                    prog_ref,
                )
                .await;
                if draw_prog {
                    if up_res.is_ok() {
                        self.out_raw(&format!("\r|  100.0%    \n"));
                    } else {
                        self.out("");
                    }
                    let _ = std::io::stdout().flush();
                }
                let uploaded = up_res.map_err(|e| self.transfer_failed(&src_disp, &e))?;
                if uploaded && !self.cfg.server_mode {
                    let suffix = self.trp(" [{size} bytes]", &[("size", &sz.to_string())]);
                    self.emit_status(&format!("{rdest}{suffix}"));
                }
            }
        }
        Ok(())
    }

    fn parse_transfer_command_args(
        &self,
        cmd_name: &str,
        args: &[String],
        is_upload: bool,
    ) -> Result<(TransferFlags, Vec<String>), String> {
        let mut flags = self
            .base_transfer_flags(None)
            .map_err(|e| self.wrong_args(cmd_name, &e))?;
        let mut resume_forced = flags.resume;
        let mut explicit_resume = false;
        let mut paths = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                paths.extend_from_slice(&args[i + 1..]);
                break;
            }
            if a == "-" || (!a.starts_with('-') && !is_slash_switch(a)) {
                paths.push(a.clone());
                i += 1;
                continue;
            }
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            match low.as_str() {
                "-delete" => flags.delete_source = true,
                "-resume" => {
                    flags.resume = true;
                    resume_forced = true;
                    explicit_resume = true;
                }
                "-append" => flags.append = true,
                "-neweronly" => flags.newer_only = true,
                "-noneweronly" => flags.newer_only = false,
                "-latest" => flags.latest_only = true,
                "-preservetime" => {
                    flags.preserve_time = true;
                    flags.preserve_time_dirs = false;
                }
                "-preservetime=all" => {
                    flags.preserve_time = true;
                    flags.preserve_time_dirs = true;
                }
                "-nopreservetime" => {
                    flags.preserve_time = false;
                    flags.preserve_time_dirs = false;
                }
                "-r" => flags.recursive = true,
                "-permissions" => {
                    flags.permissions = PresetPermissions::FromFile;
                }
                "-nopermissions" => {
                    flags.permissions = PresetPermissions::Off;
                }
                _ if low.starts_with("-permissions=") => {
                    let v = &norm["-permissions=".len()..];
                    if v.eq_ignore_ascii_case("off") {
                        flags.permissions = PresetPermissions::Off;
                    } else if v.eq_ignore_ascii_case("fromfile") {
                        flags.permissions = PresetPermissions::FromFile;
                    } else {
                        let mode = parse_permissions_expr(v, 0o644, false)
                            .map_err(|e| self.wrong_args(cmd_name, &e))?;
                        flags.permissions = PresetPermissions::Mode(mode);
                    }
                }
                _ if low.starts_with("-transfer=") => {
                    let v = &norm["-transfer=".len()..];
                    flags.transfer_mode = parse_transfer_mode(v).ok_or_else(|| {
                        self.wrong_args(
                            cmd_name,
                            &format!(
                                "Invalid '-transfer' mode '{v}' (expected binary, ascii or automatic)."
                            ),
                        )
                    })?;
                }
                _ if low.starts_with("-eol=") => {
                    let v = &norm["-eol=".len()..];
                    flags.eol_override = Some(EolStyle::parse(v).ok_or_else(|| {
                        self.wrong_args(
                            cmd_name,
                            &format!("Invalid '-eol' style '{v}' (expected lf, crlf or cr)."),
                        )
                    })?);
                }
                _ if low.starts_with("-speed=") => {
                    let v = &norm["-speed=".len()..];
                    let kb: u64 = v.parse().map_err(|_| {
                        self.wrong_args(
                            cmd_name,
                            &format!("Invalid '-speed' value '{v}' (expected KB/s)."),
                        )
                    })?;
                    flags.speed_kbytes_per_sec = if kb == 0 { None } else { Some(kb) };
                }
                _ if low.starts_with("-resumesupport=") => {
                    flags.explicit_resume_support = true;
                    let v = &norm["-resumesupport=".len()..];
                    match v.to_ascii_lowercase().as_str() {
                        "on" => {
                            flags.resume_support = ResumeSupportMode::On;
                            resume_forced = true;
                        }
                        "off" => {
                            flags.resume_support = ResumeSupportMode::Off;
                            if !explicit_resume {
                                resume_forced = false;
                                flags.resume = false;
                            }
                        }
                        "default" => {
                            flags.resume_support = ResumeSupportMode::Smart(100 * 1024);
                            if !explicit_resume {
                                resume_forced = false;
                                flags.resume = false;
                            }
                        }
                        _ => {
                            let kb: u64 = v.parse().map_err(|_| {
                                self.wrong_args(
                                    cmd_name,
                                    &format!(
                                        "Invalid '-resumesupport' value '{v}' (expected on, off, default or KB)."
                                    ),
                                )
                            })?;
                            flags.resume_support =
                                ResumeSupportMode::Smart(kb.saturating_mul(1024));
                            if !explicit_resume {
                                resume_forced = false;
                                flags.resume = false;
                            }
                        }
                    }
                }
                _ if low.starts_with("-filemask=") => {
                    let v = &norm["-filemask=".len()..];
                    if v.trim().is_empty() {
                        return Err(self.wrong_args(
                            cmd_name,
                            "The value of '-filemask' cannot be empty.",
                        ));
                    }
                    flags.file_mask =
                        FileMask::parse(v).map_err(|e| self.wrong_args(cmd_name, &e))?;
                }
                _ if low.starts_with("-versionid=") => {
                    if is_upload {
                        return Err(self.wrong_args(
                            cmd_name,
                            self.tr("'-versionid' is available only for S3 downloads."),
                        ));
                    }
                    if flags.version_id.is_some() {
                        return Err(self.wrong_args(
                            cmd_name,
                            self.tr("Give '-versionid' only once."),
                        ));
                    }
                    let v = &norm["-versionid=".len()..];
                    if v.is_empty() {
                        return Err(self.wrong_args(
                            cmd_name,
                            self.tr("The value of '-versionid' cannot be empty."),
                        ));
                    }
                    flags.version_id = Some(v.to_string());
                }
                _ if low.starts_with("-preset=") => {
                    let v = &norm["-preset=".len()..];
                    let store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                    let Some(p) = store.find(v) else {
                        return Err(format!("There is no transfer preset named '{v}'."));
                    };
                    flags.apply_preset(p);
                }
                _ if low == "-rawtransfersettings" || low.starts_with("-rawtransfersettings=") => {
                    let explicit_count = if let Some(c) = low.strip_prefix("-rawtransfersettings=")
                    {
                        let parsed = c
                            .parse::<i32>()
                            .ok()
                            .filter(|&n| n >= 0)
                            .ok_or_else(|| {
                                self.wrong_args(
                                    cmd_name,
                                    self.tr("The value of '-rawtransfersettings' is the number of settings that follow it, as in '-rawtransfersettings=2'."),
                                )
                            })? as usize;
                        Some(parsed)
                    } else {
                        None
                    };
                    let mut taken = 0usize;
                    while i + 1 < args.len() && explicit_count.is_none_or(|cap| taken < cap) {
                        let next_arg = &args[i + 1];
                        if next_arg.is_empty()
                            || next_arg.starts_with('-')
                            || !next_arg.contains('=')
                        {
                            if explicit_count.is_none() {
                                break;
                            }
                            let h = self.trp(
                                "'{name}' is not a 'key=value' raw transfer setting.",
                                &[("name", next_arg)],
                            );
                            return Err(self.wrong_args(cmd_name, &h));
                        }
                        apply_raw_transfer_pair(&mut flags, next_arg)
                            .map_err(|e| self.wrong_args(cmd_name, &e))?;
                        i += 1;
                        taken += 1;
                    }
                    if let Some(cap) = explicit_count {
                        if taken < cap {
                            let cap_s = cap.to_string();
                            let taken_s = taken.to_string();
                            let h = self.trp(
                                "'-rawtransfersettings={count}' was given, but only {taken} setting parameter(s) follow.",
                                &[("count", &cap_s), ("taken", &taken_s)],
                            );
                            return Err(self.wrong_args(cmd_name, &h));
                        }
                    }
                }
                _ => {
                    let h = self.trp(
                        "Unsupported switch '{switch}'; it will not be ignored. Prefix a filename beginning with '-' with './'.",
                        &[("switch", a)],
                    );
                    return Err(self.wrong_args(cmd_name, &h));
                }
            }
            i += 1;
        }
        if flags.append && explicit_resume {
            return Err(self.wrong_args(
                cmd_name,
                self.tr("'-append' and '-resume' cannot be used together: one continues at the end of the destination, the other at a shared offset in it."),
            ));
        }
        if resume_forced && flags.transfer_mode != TransferMode::Binary {
            return Err(self.wrong_args(
                cmd_name,
                self.tr("Resuming a transfer is binary only: an ASCII transfer converts line endings, so byte offsets do not survive."),
            ));
        }
        if flags.version_id.is_some() {
            if flags.delete_source || flags.append {
                return Err(self.wrong_args(
                    cmd_name,
                    self.tr("'-versionid' cannot be combined with '-delete' or '-append'."),
                ));
            }
            if flags.latest_only {
                return Err(self.wrong_args(
                    cmd_name,
                    self.tr("'-latest' cannot be combined with '-versionid': one names the newest object, the other one exact version."),
                ));
            }
        }
        Ok((flags, paths))
    }

    async fn cmd_synchronize(&mut self, args: &[String]) -> Result<(), String> {
        let base_tflags = self.base_transfer_flags(None)?;
        let mut opts = SyncOptions {
            delete_obsolete: self.synch_delete,
            transfer_mode: base_tflags.transfer_mode,
            preserve_time: base_tflags.preserve_time,
            permissions: base_tflags.permissions,
            speed_kbytes_per_sec: base_tflags.speed_kbytes_per_sec,
            file_mask: base_tflags.file_mask,
            sftp_risky_publish: self.sftp_risky_publish,
            ..SyncOptions::default()
        };

        let mut positional = Vec::new();
        for a in args {
            if !a.starts_with('-') && !is_slash_switch(a) {
                positional.push(a.clone());
                continue;
            }
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            match low.as_str() {
                "-delete" => opts.delete_obsolete = true,
                "-nodelete" => opts.delete_obsolete = false,
                "-mirror" => opts.mirror = true,
                "-preview" => opts.preview_only = true,
                "-nonrecursive" => opts.recursive = false,
                "-preservetime" => opts.preserve_time = true,
                "-nopreservetime" => opts.preserve_time = false,
                "-permissions" => opts.permissions = PresetPermissions::FromFile,
                "-nopermissions" => opts.permissions = PresetPermissions::Off,
                _ if low.starts_with("-permissions=") => {
                    let mode = parse_permissions_expr(&norm["-permissions=".len()..], 0o644, false)
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                    opts.permissions = PresetPermissions::Mode(mode);
                }
                _ if low.starts_with("-criteria=") => {
                    opts.criteria = SyncCriteria::parse(&norm["-criteria=".len()..])
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                }
                _ if low.starts_with("-conflict=") => {
                    opts.conflict_policy = SyncConflictPolicy::parse(&norm["-conflict=".len()..])
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                }
                _ if low.starts_with("-filemask=") => {
                    opts.file_mask = FileMask::parse(&norm["-filemask=".len()..])
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                }
                _ if low.starts_with("-transfer=") => {
                    let v = &norm["-transfer=".len()..];
                    opts.transfer_mode = parse_transfer_mode(v).ok_or_else(|| {
                        self.wrong_args("synchronize", &format!("Invalid '-transfer' mode '{v}'."))
                    })?;
                }
                _ if low.starts_with("-speed=") => {
                    let kb: u64 = norm["-speed=".len()..]
                        .parse()
                        .map_err(|_| self.wrong_args("synchronize", "Invalid '-speed' value."))?;
                    opts.speed_kbytes_per_sec = if kb == 0 { None } else { Some(kb) };
                }
                _ => {
                    let h = self.trp(
                        "Unsupported switch '{switch}'; it will not be ignored.",
                        &[("switch", a)],
                    );
                    return Err(self.wrong_args("synchronize", &h));
                }
            }
        }

        if positional.is_empty() || positional.len() > 3 {
            return Err(self.wrong_args(
                "synchronize",
                "Syntax: synchronize local|remote|both [ <localdir> [ <remotedir> ] ] [ switches ]",
            ));
        }
        const SYNC_MODES: &[&str] = &["local", "remote", "both"];
        opts.mode = match resolve_prefixed_name(SYNC_MODES, &positional[0]) {
            PrefixMatch::ExactOrUnique(m) => SyncMode::parse(m).unwrap_or(SyncMode::Local),
            _ => {
                return Err(self.wrong_args(
                    "synchronize",
                    &format!(
                        "Invalid synchronize direction '{}' (expected local, remote or both).",
                        positional[0]
                    ),
                ));
            }
        };

        // Validate `both` combination constraints BEFORE requiring an active connection!
        if opts.mode == SyncMode::Both {
            if opts.criteria.checksum {
                return Err(self.wrong_args(
                    "synchronize",
                    self.tr("'-criteria=checksum' cannot be combined with the 'both' direction, which compares the record of the previous synchronization instead of the files; synchronize 'local' or 'remote' to compare contents."),
                ));
            }
            if !opts.criteria.time && !opts.criteria.size && !opts.criteria.checksum {
                return Err(self.wrong_args(
                    "synchronize",
                    self.tr("'-criteria=none' cannot be combined with the 'both' direction: with nothing compared there is no way to tell which side changed."),
                ));
            }
            if opts.mirror {
                return Err(self.wrong_args(
                    "synchronize",
                    self.tr("'-mirror' cannot be combined with the 'both' direction."),
                ));
            }
        }

        let local_root = if let Some(ld) = positional.get(1) {
            resolve_local_against(&self.local_cwd, &expand_tilde(ld))
        } else {
            self.local_cwd.clone()
        };
        let remote_cwd = self.active_slot()?.remote_cwd.clone();
        let remote_root = if let Some(rd) = positional.get(2) {
            resolve_remote_path(&remote_cwd, rd)
        } else {
            remote_cwd
        };
        let hostport = {
            let s = &self.active_slot()?.spec.session;
            format!("{}:{}", s.host, s.port)
        };

        let state_key =
            SyncState::make_key(&hostport, &local_root.display().to_string(), &remote_root);
        let state_file = SyncState::state_path(&self.cfg.config_dir, &state_key);
        let mut state = SyncState::load_with_vault(&state_file, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;

        let plan = plan_synchronization(
            self.slots[self.active_slot].session.as_ref(),
            &local_root,
            &remote_root,
            &opts,
            &state,
            None,
        )
        .await?;

        if opts.preview_only {
            self.out(&format!("SYNCPLAN local={}\tremote={}\tmode={}\tcriteria={}\tmask={}",
                local_root.display(),
                remote_root,
                opts.mode.as_str(),
                opts.criteria.name(),
                opts.file_mask.describe()));
            let mut n_dl = 0usize;
            let mut n_ul = 0usize;
            let mut n_del_l = 0usize;
            let mut n_del_r = 0usize;
            let mut n_conf = 0usize;
            let mut n_none = 0usize;
            let mut bytes_total = 0u64;
            for item in &plan {
                match item.action {
                    SyncAction::Download => {
                        n_dl += 1;
                        bytes_total = bytes_total.saturating_add(item.remote_size);
                    }
                    SyncAction::Upload => {
                        n_ul += 1;
                        bytes_total = bytes_total.saturating_add(item.local_size);
                    }
                    SyncAction::DeleteLocal => n_del_l += 1,
                    SyncAction::DeleteRemote => n_del_r += 1,
                    SyncAction::Conflict => n_conf += 1,
                    SyncAction::None => {
                        n_none += 1;
                        continue;
                    }
                }
                let mut detail = item.reason.clone();
                if item.local_mtime != 0 || item.remote_mtime != 0 {
                    detail.push_str(&format!(
                        " (local {}, remote {})",
                        format_sync_time(item.local_mtime),
                        format_sync_time(item.remote_mtime)
                    ));
                }
                self.out(&format!("{}\t{}\t{}", item.action.as_str(), item.rel_path, detail));
            }
            self.out(&format!("SYNCSUMMARY download={n_dl} upload={n_ul} delete-local={n_del_l} delete-remote={n_del_r} conflict={n_conf} unchanged={n_none} bytes={bytes_total}"));
        }

        let actionable_count = plan
            .iter()
            .filter(|i| i.action != SyncAction::None)
            .count();

        let applied_result = apply_sync_plan(
            self.slots[self.active_slot].session.as_ref(),
            &local_root,
            &remote_root,
            &plan,
            &opts,
            &mut state,
            &mut self.logger,
            None,
        ).await;

        // File operations may already have succeeded when a later operation
        // fails. Preserve that partial baseline before reporting the failure.
        let save_result = if !opts.preview_only && opts.mode == SyncMode::Both {
            state.save_with_vault(&state_file, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))
        } else { Ok(()) };
        let (applied, conflicts) = match (applied_result, save_result) {
            (Ok(result), Ok(())) => result,
            (Err(error), Ok(())) => return Err(error),
            (Ok(_), Err(error)) => return Err(format!("Synchronization file operations completed, but the baseline could not be saved: {error}")),
            (Err(error), Err(save_error)) => return Err(format!("Synchronization failed: {error}; its partial baseline could not be saved: {save_error}")),
        };

        if opts.preview_only {
            return Ok(());
        }

        if actionable_count == 0 {
            self.out(&format!("Nothing to synchronize."));
            return Ok(());
        }

        if conflicts > 0 {
            let mut first_msg = None;
            for item in &plan {
                if item.action == SyncAction::Conflict {
                    let msg = self.trp(
                        "Conflict: '{path}' {reason}, so it was left unchanged.",
                        &[("path", &item.rel_path), ("reason", &item.reason)],
                    );
                    if first_msg.is_none() {
                        first_msg = Some(msg);
                    } else {
                        self.emit_error(&msg);
                    }
                }
            }
            return Err(first_msg.unwrap_or_else(|| {
                format!(
                    "Synchronization encountered {conflicts} conflict(s); pass '-conflict=local|remote|newer' or resolve manually."
                )
            }));
        }
        self.out(&format!("Synchronized {applied} item(s)."));
        Ok(())
    }

    async fn cmd_keepuptodate(&mut self, args: &[String]) -> Result<(), String> {
        let base_tflags = self.base_transfer_flags(None)?;
        let mut opts = KeepUpToDateOptions {
            delete_obsolete: self.synch_delete,
            transfer_mode: base_tflags.transfer_mode,
            preserve_time: base_tflags.preserve_time,
            permissions: base_tflags.permissions,
            speed_kbytes_per_sec: base_tflags.speed_kbytes_per_sec,
            file_mask: base_tflags.file_mask,
            sftp_risky_publish: self.sftp_risky_publish,
            ..KeepUpToDateOptions::default()
        };
        let mut positional = Vec::new();
        for a in args {
            if !a.starts_with('-') && !is_slash_switch(a) {
                positional.push(a.clone());
                continue;
            }
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            match low.as_str() {
                "-delete" => opts.delete_obsolete = true,
                "-continue" => opts.continue_on_error = true,
                "-once" => opts.max_passes = 1,
                _ if low.starts_with("-interval=") => {
                    let raw_iv = &norm["-interval=".len()..];
                    let secs: f64 = raw_iv
                        .parse()
                        .ok()
                        .filter(|&v: &f64| v > 0.0 && v <= 86_400.0)
                        .ok_or_else(|| {
                            self.wrong_args(
                                "keepuptodate",
                                "The value of '-interval' must be between 1 and 86400 seconds.",
                            )
                        })?;
                    opts.interval_ms = ((secs * 1000.0) as u64).max(50);
                }
                _ if low.starts_with("-count=") || low.starts_with("-iterations=") => {
                    let eq = norm.find('=').unwrap() + 1;
                    let n: u32 = norm[eq..]
                        .parse()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| {
                            self.wrong_args(
                                "keepuptodate",
                                "The value of '-count' must be a positive number of passes.",
                            )
                        })?;
                    opts.max_passes = n;
                }
                _ if low.starts_with("-criteria=") => {
                    let _ = SyncCriteria::parse(&norm["-criteria=".len()..])
                        .map_err(|e| self.wrong_args("keepuptodate", &e))?;
                }
                _ if low.starts_with("-filemask=") => {
                    opts.file_mask = FileMask::parse(&norm["-filemask=".len()..])
                        .map_err(|e| self.wrong_args("keepuptodate", &e))?;
                }
                _ if low.starts_with("-transfer=") => {
                    let v = &norm["-transfer=".len()..];
                    opts.transfer_mode = parse_transfer_mode(v).ok_or_else(|| {
                        self.wrong_args("keepuptodate", &format!("Invalid '-transfer' mode '{v}'."))
                    })?;
                }
                _ => {
                    let h = self.trp(
                        "Unsupported switch '{switch}'; it will not be ignored.",
                        &[("switch", a)],
                    );
                    return Err(self.wrong_args("keepuptodate", &h));
                }
            }
        }
        if positional.len() > 2 {
            return Err(self.wrong_args(
                "keepuptodate",
                "Syntax: keepuptodate [ <localdir> [ <remotedir> ] ] [ switches ]",
            ));
        }
        let local_root = if let Some(ld) = positional.first() {
            resolve_local_against(&self.local_cwd, &expand_tilde(ld))
        } else {
            self.local_cwd.clone()
        };
        let remote_cwd = self.active_slot()?.remote_cwd.clone();
        let remote_root = if let Some(rd) = positional.get(1) {
            resolve_remote_path(&remote_cwd, rd)
        } else {
            remote_cwd
        };
        let verbose = self.cfg.log_level >= 0;
        let console = self.console.clone();
        run_keep_up_to_date(
            self.slots[self.active_slot].session.as_ref(),
            &local_root,
            &remote_root,
            None,
            &opts,
            &mut self.logger,
            // The callback cannot borrow the whole interpreter while the
            // logger inside it is mutably borrowed; a console handle is
            // enough to report progress.
            |msg| {
                if verbose {
                    Self::status_to(console.as_ref(), msg);
                }
            },
        )
        .await?;
        Ok(())
    }

    async fn cmd_edit(&mut self, args: &[String]) -> Result<(), String> {
        let mut opts = EditOptions {
            editor: self.editor_cmd.clone(),
            max_size: self.edit_max_size,
            confirm_upload: self.is_interactive_confirm(),
            ..EditOptions::default()
        };
        let mut paths = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-force" {
                opts.force = true;
            } else if low == "-keep" || low == "-keeptemp" {
                opts.keep_temp_file = true;
            } else if low == "-binary" {
                opts.allow_binary = true;
            } else if low.starts_with("-editor=") {
                opts.editor = a["-editor=".len()..].to_string();
            } else if let Some(rest) = low.strip_prefix("-eol=") {
                let e = rest.to_string();
                if !matches!(e.as_str(), "preserve" | "lf" | "crlf") {
                    return Err("The value of '-eol' must be preserve, lf or crlf.".to_string());
                }
                opts.eol = e;
            } else if low.starts_with("-encoding=") {
                opts.encoding = a["-encoding=".len()..].to_string();
            } else if low == "-monitor" {
                opts.monitor = true;
                opts.monitor_passes = 1;
            } else if low.starts_with("-monitor=") {
                let val = &a["-monitor=".len()..];
                let passes: u32 = val.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
                    "The value of '-monitor' must be a positive number of passes.".to_string()
                })?;
                opts.monitor = true;
                opts.monitor_passes = passes;
            } else if a.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("edit", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1 {
            let h = self.tr("Syntax: edit [-force] [-keep] [-editor=COMMAND] <remotefile>. One file at a time.");
            return Err(self.wrong_args("edit", h));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let remote_path = resolve_remote_path(&cwd, &paths[0]);
        let verbose = self.cfg.log_level >= 0;
        let console = self.console.clone();
        edit_remote_file(
            self.slots[self.active_slot].session.as_ref(),
            &remote_path,
            &opts,
            &mut self.logger,
            // The callback cannot borrow the whole interpreter while the
            // logger inside it is mutably borrowed; a console handle is
            // enough to report progress.
            |msg| {
                if verbose {
                    Self::status_to(console.as_ref(), msg);
                }
            },
        )
        .await
    }

    async fn cmd_etag(&mut self, args: &[String]) -> Result<(), String> {
        let mut match_etag: Option<String> = None;
        let mut nomatch_etag: Option<String> = None;
        let mut get_given = false;
        let mut clear_given = false;
        let mut paths = Vec::new();

        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-get" {
                get_given = true;
            } else if low == "-clear" {
                clear_given = true;
            } else if low.starts_with("-match=") {
                let v = &a["-match=".len()..];
                if v.is_empty() {
                    return Err(self.wrong_args("etag", "'-match=' requires a non-empty ETag."));
                }
                match_etag = Some(dav_entity_tag(v));
            } else if low.starts_with("-nomatch=") {
                let v = &a["-nomatch=".len()..];
                if v.is_empty() {
                    return Err(self.wrong_args("etag", "'-nomatch=' requires a non-empty ETag."));
                }
                nomatch_etag = Some(dav_entity_tag(v));
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("etag", &h));
            } else {
                paths.push(a.clone());
            }
        }

        if paths.len() != 1 {
            return Err(self.wrong_args(
                "etag",
                self.tr("Syntax: etag <file> -match=ETAG | -nomatch=ETAG | -get | -clear"),
            ));
        }
        if match_etag.as_deref() == Some("*") || nomatch_etag.as_deref() == Some("*") {
            return Err(self.wrong_args(
                "etag",
                self.tr("'*' is not an entity tag. Give the tag 'etag <file> -get' prints, which a path that is not there answers with."),
            ));
        }

        let mode_count = usize::from(get_given)
            + usize::from(clear_given)
            + usize::from(match_etag.is_some())
            + usize::from(nomatch_etag.is_some());
        if mode_count != 1 {
            return Err(self.wrong_args(
                "etag",
                self.tr("Give exactly one of -match=ETAG, -nomatch=ETAG, -get or -clear."),
            ));
        }

        let slot = self.active_slot()?;
        let scheme = slot.session.scheme();
        let proto_name = scheme.as_str();
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);

        if get_given {
            if !is_webdav_scheme(scheme) {
                self.out(&format!("{}",
                    self.trp(
                        "(ETag not available for {protocol} protocol.)",
                        &[("protocol", proto_name)],
                    )));
                return Ok(());
            }
            let (etag_opt, missing) = self.slots[self.active_slot]
                .session
                .dav_get_etag(&path)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(etag) = etag_opt.filter(|s| !s.is_empty()) {
                self.out(&format!("{etag}"));
            } else if missing {
                self.out(&format!("{}",
                    self.trp("No ETag: '{path}' does not exist.", &[("path", &path)])));
            } else {
                self.out(&format!("{}",
                    self.trp(
                        "The server reported no ETag for '{path}'.",
                        &[("path", &path)],
                    )));
            }
            return Ok(());
        }

        if !is_webdav_scheme(scheme) {
            return Err(self.trp(
                "(ETag not available for {protocol} protocol.)",
                &[("protocol", proto_name)],
            ));
        }

        if clear_given {
            self.slots[self.active_slot]
                .session
                .dav_set_etag_precondition(&path, None)
                .await
                .map_err(|e| e.to_string())?;
            self.out(&format!("{}",
                self.trp("Cleared ETag precondition on {path}.", &[("path", &path)])));
            return Ok(());
        }

        let (hdr_kind, val) = if let Some(ref m) = match_etag {
            ("If-Match", m.clone())
        } else {
            ("If-None-Match", nomatch_etag.clone().unwrap_or_default())
        };
        let pre = DavEtagPrecondition {
            if_match: match_etag,
            if_none_match: nomatch_etag,
        };
        self.slots[self.active_slot]
            .session
            .dav_set_etag_precondition(&path, Some(pre))
            .await
            .map_err(|e| e.to_string())?;
        self.out(&format!("{}",
            self.trp(
                "{type}: {etag} on {path}.",
                &[("type", hdr_kind), ("etag", &val), ("path", &path)],
            )));
        Ok(())
    }

    async fn cmd_lock(&mut self, args: &[String]) -> Result<(), String> {
        let mut timeout_secs = 3600u32;
        let mut paths = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low.starts_with("-timeout=") {
                timeout_secs = a["-timeout=".len()..]
                    .parse::<u32>()
                    .ok()
                    .filter(|&t| t > 0)
                    .ok_or_else(|| {
                        "'-timeout=' must be a positive number of seconds.".to_string()
                    })?;
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("lock", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1 {
            return Err("Syntax: lock <file> [-timeout=SECONDS]".to_string());
        }
        let slot = self.active_slot()?;
        if !is_webdav_scheme(slot.session.scheme()) {
            return Err("'lock' is supported only for WebDAV sessions.".to_string());
        }
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);
        let token = self.slots[self.active_slot]
            .session
            .dav_lock(&path, timeout_secs)
            .await
            .map_err(|e| e.to_string())?;
        self.out(&format!("{}",
            self.trp(
                "Locked {path} with token {token}.",
                &[("path", &path), ("token", &token)],
            )));
        Ok(())
    }

    async fn cmd_unlock(&mut self, args: &[String]) -> Result<(), String> {
        let mut token_opt: Option<String> = None;
        let mut paths = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low.starts_with("-token=") {
                token_opt = Some(a["-token=".len()..].to_string());
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("unlock", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1 {
            return Err("Syntax: unlock <file>".to_string());
        }
        let slot = self.active_slot()?;
        if !is_webdav_scheme(slot.session.scheme()) {
            return Err("'unlock' is supported only for WebDAV sessions.".to_string());
        }
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);
        self.slots[self.active_slot]
            .session
            .dav_unlock(&path, token_opt.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        self.out(&format!("{}",
            self.trp("Unlocked {path}.", &[("path", &path)])));
        Ok(())
    }

    async fn cmd_property(&mut self, args: &[String]) -> Result<(), String> {
        let mut get_name: Option<String> = None;
        let mut set_pair: Option<(String, String)> = None;
        let mut paths = Vec::new();

        for a in args {
            let low = a.to_ascii_lowercase();
            if low.starts_with("-get=") {
                get_name = Some(a["-get=".len()..].to_string());
            } else if low.starts_with("-set=") {
                let rest = &a["-set=".len()..];
                let Some((k, v)) = rest.split_once('=') else {
                    return Err(self.wrong_args("property", self.tr("'-set' takes NAME=VALUE.")));
                };
                set_pair = Some((k.to_string(), v.to_string()));
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("property", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1
            || get_name.is_some() == set_pair.is_some()
            || get_name.as_deref() == Some("")
        {
            return Err(self.wrong_args(
                "property",
                self.tr("Syntax: property <file> -get=NAME | property <file> -set=NAME=VALUE"),
            ));
        }

        let slot = self.active_slot()?;
        if !is_webdav_scheme(slot.session.scheme()) {
            return Err("'property' is supported only for WebDAV sessions.".to_string());
        }
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);

        if let Some((k, v)) = set_pair {
            self.slots[self.active_slot]
                .session
                .dav_set_property(&path, &k, &v)
                .await
                .map_err(|e| e.to_string())?;
            self.out(&format!("{}",
                self.trp(
                    "Set {name} on {path}.",
                    &[("name", &k), ("path", &path)],
                )));
            return Ok(());
        }

        let name = get_name.unwrap();
        match self.slots[self.active_slot]
            .session
            .dav_get_property(&path, &name)
            .await
            .map_err(|e| e.to_string())?
        {
            Some(val) => { self.out(&format!("{}",
                self.trp("{name}={value}", &[("name", &name), ("value", &val)]))); }
            None => { self.out(&format!("{}",
                self.trp(
                    "{name} is not set on {path}.",
                    &[("name", &name), ("path", &path)],
                ))); }
        }
        Ok(())
    }

    async fn cmd_versions(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() > 1 || args.first().is_some_and(|a| a.starts_with('-')) {
            return Err(self.wrong_args("versions", self.tr("Syntax: versions [<object-or-prefix>]")));
        }
        let slot = self.active_slot()?;
        if slot.session.scheme() != ProtocolScheme::S3 {
            return Err(self.wrong_args(
                "versions",
                self.tr("The 'versions' command is available only for S3 sessions."),
            ));
        }
        let path = if let Some(arg) = args.first() {
            resolve_remote_path(&slot.remote_cwd, arg)
        } else {
            slot.remote_cwd.clone()
        };
        let versions = self.slots[self.active_slot]
            .session
            .s3_list_versions(&path)
            .await
            .map_err(|e| {
                let es = e.to_string();
                self.trp(
                    "Could not list S3 object versions for '{path}': {reason}",
                    &[("path", &path), ("reason", &es)],
                )
            })?;
        if versions.is_empty() {
            self.out(&format!("{}",
                self.trp(
                    "No S3 object versions found for '{path}'.",
                    &[("path", &path)],
                )));
            return Ok(());
        }
        self.out(&format!("{}",
            self.trp("Object versions for '{path}':", &[("path", &path)])));
        let bucket_root = match path[1..].find('/') {
            Some(idx) => &path[..idx + 1],
            None => path.as_str(),
        };
        for item in versions {
            let state = if item.is_delete_marker {
                self.tr("delete marker")
            } else if item.is_latest {
                self.tr("latest")
            } else {
                self.tr("version")
            };
            let size_str = if item.is_delete_marker {
                "-".to_string()
            } else {
                item.size.to_string()
            };
            let mod_str = if item.mtime == 0 {
                "?".to_string()
            } else {
                format_ls_time(item.mtime)
            };
            self.out(&format!("{state}  {bucket_root}/{}  {}  {size_str}  {mod_str}",
                item.key, item.version_id));
        }
        Ok(())
    }

    async fn cmd_terminal(&mut self, args: &[String]) -> Result<(), String> {
        let mut desktop = false;
        let mut mosh_override: Option<bool> = None;
        for a in args {
            if a.eq_ignore_ascii_case("-desktop") {
                desktop = true;
            } else if a.eq_ignore_ascii_case("-mosh") {
                mosh_override = Some(true);
            } else if a.eq_ignore_ascii_case("-ssh") {
                mosh_override = Some(false);
            } else {
                return Err("Syntax: terminal [-desktop] [-mosh | -ssh]".to_string());
            }
        }
        let spec = self.active_slot()?.spec.clone();
        if !is_ssh_scheme(spec.session.protocol) {
            return Err("'terminal' requires an SSH/SFTP/SCP session.".to_string());
        }
        if desktop {
            let user = if spec.session.username.is_empty() {
                sshboss_platform::terminal::current_username()
            } else {
                spec.session.username.clone()
            };
            return launch_desktop_ssh_terminal(
                &spec.session.host,
                spec.session.port,
                &user,
                &self.slots[self.active_slot].remote_cwd,
            );
        }
        let use_mosh = mosh_override
            .unwrap_or_else(|| spec.raw_fields.get("mosh").is_some_and(|v| v == "1"));
        if use_mosh {
            if let Some(reason) = crate::url_and_raw::mosh_direct_udp_incompatibility(&spec) {
                return Err(reason);
            }
        }
        let mosh_port = sshboss_proto::mosh::MoshPortSpec::parse_optional(
            spec.raw_fields.get("mosh_port").map_or("", String::as_str),
        )?;

        let mut dial_spec = spec.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut dial_spec, &self.cfg.config_dir, vault)?;
        let (conn, jump) = connect_ssh_for_shell_with_vault(
            &dial_spec,
            &self.cfg.config_dir,
            self.is_interactive_confirm(),
            self.is_interactive_auth(),
            &self.cfg.locale,
            self.cfg.log_level,
            None,
            self.secret_vault.clone(),
        )
        .await?;

        if use_mosh {
            let installed = sshboss_proto::mosh::check_mosh_on_ssh_connection(&conn)
                .await
                .map_err(|e| e.to_string())?;
            if !installed {
                let prefs =
                    crate::PreferencesStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                let script = crate::resolve_install_script(&prefs, "mosh")
                    .map(|(eff, _, _)| eff)
                    .unwrap_or_else(sshboss_proto::mosh::mosh_install_script);
                let _ = conn.disconnect().await;
                if let Some(j) = jump {
                    let _ = j.close().await;
                }
                return Err(format!(
                    "Mosh server (mosh-server) was not detected on '{}'.\n\
                     Review the automated installer script below and run it in an interactive SSH session (`terminal -ssh`), then retry `terminal -mosh`:\n\
                     --- begin mosh installer script ---\n\
                     {script}\
                     --- end mosh installer script ---",
                    spec.session.host
                ));
            }
            let res = run_mosh_shell_session(&conn, &spec.session.host, mosh_port).await;
            let _ = conn.disconnect().await;
            if let Some(j) = jump {
                let _ = j.close().await;
            }
            return res;
        }

        let code = run_pty_shell_session(&conn).await?;
        let _ = conn.disconnect().await;
        if let Some(j) = jump {
            let _ = j.close().await;
        }
        if code != 0 {
            return Err(format!("Remote shell exited with status {code}."));
        }
        Ok(())
    }

    async fn expand_remote_pattern(
        &mut self,
        resolved_pattern: &str,
    ) -> Result<Vec<(String, FileEntry)>, String> {
        if has_wildcard(resolved_pattern) {
            let (parent, mask) = remote_parent_and_name(resolved_pattern);
            let entries = self.slots[self.active_slot]
                .session
                .list_dir(&parent)
                .await
                .map_err(|e| e.to_string())?;
            let mut out: Vec<(String, FileEntry)> = entries
                .into_iter()
                .filter(|e| e.name != "." && e.name != ".." && matches_wildcard(&mask, &e.name))
                .map(|e| {
                    let p = join_remote_path(&parent, &e.name);
                    (p, e)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(out)
        } else {
            match self.slots[self.active_slot]
                .session
                .stat(resolved_pattern)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(mut entry) => {
                    if entry.name.is_empty() || entry.name == "/" {
                        let (_, leaf) = remote_parent_and_name(resolved_pattern);
                        if !leaf.is_empty() {
                            entry.name = leaf;
                        }
                    }
                    Ok(vec![(resolved_pattern.to_string(), entry)])
                }
                None => {
                    let (_, leaf) = remote_parent_and_name(resolved_pattern);
                    let fallback = FileEntry {
                        name: if leaf.is_empty() {
                            resolved_pattern.to_string()
                        } else {
                            leaf
                        },
                        size: 0,
                        is_dir: false,
                        is_symlink: false,
                        broken_link: false,
                        date: String::new(),
                        mtime: 0,
                        permissions: String::new(),
                        owner: None,
                        group: None,
                    };
                    Ok(vec![(resolved_pattern.to_string(), fallback)])
                }
            }
        }
    }
}

/// Splits a `-command=...` string on unquoted `;` delimiters while preserving
/// `;` inside single or double quotes (`\"` and `\\` escaped inside double quotes).
pub fn split_semicolon_commands(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        if in_single {
            cur.push(c);
            if c == '\'' {
                in_single = false;
            }
        } else if in_double {
            cur.push(c);
            if c == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                cur.push(chars.next().unwrap());
            } else if c == '"' {
                in_double = false;
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    cur.push(c);
                }
                '"' => {
                    in_double = true;
                    cur.push(c);
                }
                '\\' => {
                    cur.push('\\');
                    if let Some(nc) = chars.next() {
                        cur.push(nc);
                    }
                }
                ';' => {
                    out.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Runs an interactive SSH PTY shell (`sshboss -shell <site>` or `terminal`),
/// enforcing `xterm-256color`, `SIGWINCH` window-change forwarding, full stdout/stderr
/// draining, and strict verification that `ChannelMsg::Eof` arrived alongside `exit-status`.
pub async fn run_pty_shell_session(conn: &SshConnection) -> Result<i32, String> {
    let (cols, rows) = terminal_size();
    let mut channel = conn
        .open_pty_shell("xterm-256color", cols, rows)
        .await
        .map_err(|e| e.to_string())?;

    let (_raw_guard, raw_problems) = RawTerminalGuard::enter();
    // A shell that could not take over the terminal still runs; it just runs with
    // the local line discipline in the way, which is worth one line on stderr
    // before the remote prompt appears rather than a mystery to the user.
    for problem in raw_problems {
        eprintln!("Warning: {problem}.");
    }

    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Option<Vec<u8>>>(16);
    let stop_stdin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop_stdin.clone();

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            match read_stdin_chunk(&mut buf) {
                Ok(0) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if stdin_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
            }
        }
    });

    let mut saw_eof = false;
    let mut exit_code: Option<u32> = None;
    let mut sent_stdin_eof = false;
    let mut resize_tick = tokio::time::interval(Duration::from_millis(100));

    loop {
        tokio::select! {
            msg_opt = channel.wait() => {
                match msg_opt {
                    Some(ChannelMsg::Data { data }) => {
                        let _ = std::io::stdout().write_all(&data);
                        let _ = std::io::stdout().flush();
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let _ = std::io::stdout().write_all(&data);
                        let _ = std::io::stdout().flush();
                    }
                    Some(ChannelMsg::Eof) => {
                        saw_eof = true;
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                    }
                    Some(ChannelMsg::ExitSignal { .. }) => {
                        if exit_code.is_none() {
                            exit_code = Some(128);
                        }
                    }
                    Some(ChannelMsg::Close) | None => {
                        break;
                    }
                    _ => {}
                }
            }
            in_item = stdin_rx.recv(), if !sent_stdin_eof => {
                match in_item {
                    Some(Some(bytes)) => {
                        if channel.data(&bytes[..]).await.is_err() {
                            break;
                        }
                    }
                    Some(None) | None => {
                        sent_stdin_eof = true;
                        let _ = channel.eof().await;
                    }
                }
            }
            _ = resize_tick.tick() => {
                if take_window_resized() {
                    let (nc, nr) = terminal_size();
                    let _ = channel.window_change(nc, nr, 0, 0).await;
                }
            }
        }
    }

    stop_stdin.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(_raw_guard);

    match (exit_code, saw_eof) {
        (Some(code), true) => Ok(code as i32),
        (Some(_), false) => Err(
            "Remote SSH shell closed with an exit-status before sending channel EOF (output may have been truncated)."
                .to_string(),
        ),
        (None, _) => Err("Remote SSH shell closed without reporting an exit status.".to_string()),
    }
}

pub async fn run_mosh_shell_session(
    conn: &SshConnection,
    host: &str,
    port_spec: Option<sshboss_proto::mosh::MoshPortSpec>,
) -> Result<(), String> {
    use sshboss_proto::mosh::{start_mosh_session, HostOp, MoshSessionEvent};

    let (cols, rows) = terminal_size();
    let (handle, mut events) = start_mosh_session(
        conn,
        host,
        port_spec,
        cols.clamp(1, u32::from(u16::MAX)) as u16,
        rows.clamp(1, u32::from(u16::MAX)) as u16,
        Duration::from_secs(4),
    )
    .await
    .map_err(|e| e.to_string())?;

    // Once mosh-server has forked and UDP association is live, SSH TCP is no longer needed.
    let _ = conn.disconnect().await;

    let (_raw_guard, raw_problems) = RawTerminalGuard::enter();
    // A shell that could not take over the terminal still runs; it just runs with
    // the local line discipline in the way, which is worth one line on stderr
    // before the remote prompt appears rather than a mystery to the user.
    for problem in raw_problems {
        eprintln!("Warning: {problem}.");
    }

    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Option<Vec<u8>>>(16);
    let stop_stdin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop_stdin.clone();

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            match read_stdin_chunk(&mut buf) {
                Ok(0) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if stdin_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
            }
        }
    });

    let mut resize_tick = tokio::time::interval(Duration::from_millis(100));
    let mut stdin_closed = false;

    loop {
        tokio::select! {
            evt_opt = events.recv() => {
                match evt_opt {
                    Some(MoshSessionEvent::AdvanceAnchor(_)) => {}
                    Some(MoshSessionEvent::Incremental(ops) | MoshSessionEvent::RebranchFromAnchor(ops)) => {
                        for op in ops {
                            if let HostOp::HostBytes(bytes) = op {
                                let _ = std::io::stdout().write_all(&bytes);
                            }
                        }
                        let _ = std::io::stdout().flush();
                    }
                    Some(MoshSessionEvent::Closed) | None => {
                        break;
                    }
                }
            }
            in_item = stdin_rx.recv(), if !stdin_closed => {
                match in_item {
                    Some(Some(bytes)) => {
                        if handle.write_bytes(bytes).is_err() {
                            break;
                        }
                    }
                    Some(None) | None => {
                        stdin_closed = true;
                        let _ = handle.write_bytes(vec![4]); // Ctrl-D EOF to remote shell
                    }
                }
            }
            _ = resize_tick.tick() => {
                if take_window_resized() {
                    let (nc, nr) = terminal_size();
                    let _ = handle.resize(nc, nr);
                }
            }
        }
    }

    handle.close();
    stop_stdin.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(_raw_guard);
    Ok(())
}

pub fn parse_open_switch_bool(val: Option<&str>) -> Option<bool> {
    let Some(s) = val else {
        return Some(true);
    };
    if s.is_empty() || s.eq_ignore_ascii_case("on") {
        return Some(true);
    }
    if s.eq_ignore_ascii_case("off") {
        return Some(false);
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(n != 0);
    }
    None
}

pub fn apply_open_switches(
    spec: &mut ParsedSiteSpec,
    switches: &[String],
    allow_preset_switch: bool,
    locale: &str,
) -> Result<(), String> {
    let mut i = 0usize;
    while i < switches.len() {
        let raw = &switches[i];
        let norm = normalize_switch_prefix(raw);
        let low = norm.to_ascii_lowercase();

        if low == "-rawsettings" || low.starts_with("-rawsettings=") {
            if let Some(cs) = low.strip_prefix("-rawsettings=") {
                let cnt: usize = cs.parse().ok().filter(|&c| c > 0).ok_or_else(|| {
                    format!("'{raw}' requires a positive setting count.")
                })?;
                if i + cnt >= switches.len() {
                    return Err(format!(
                        "'{raw}' requires {cnt} NAME=VALUE setting(s), but fewer were given."
                    ));
                }
                let raw_pairs: Vec<String> = switches[i + 1..=i + cnt].to_vec();
                apply_raw_settings(spec, &raw_pairs)?;
                i += cnt + 1;
                continue;
            }
            let raw_pairs: Vec<String> = switches[i + 1..].to_vec();
            if raw_pairs.is_empty() {
                return Err("'-rawsettings' requires at least one NAME=VALUE setting.".to_string());
            }
            apply_raw_settings(spec, &raw_pairs)?;
            break;
        } else if low.starts_with("-hostkey=") {
            spec.session.hostkey = norm["-hostkey=".len()..].to_string();
        } else if low.starts_with("-password=") {
            spec.session.password = Some(norm["-password=".len()..].to_string());
        } else if low.starts_with("-username=") {
            spec.session.username = norm["-username=".len()..].to_string();
        } else if low.starts_with("-privatekey=") || low.starts_with("-keyfile=") {
            let eq = norm.find('=').unwrap() + 1;
            let val = &norm[eq..];
            spec.session.keyfile = if val.is_empty() {
                None
            } else {
                Some(expand_tilde(val))
            };
        } else if low.starts_with("-passphrase=") {
            spec.passphrase = Some(norm["-passphrase=".len()..].to_string());
        } else if low.starts_with("-clientcert=") {
            let val = expand_tilde(&norm["-clientcert=".len()..]);
            spec.raw_fields
                .insert("tls_certificate_file".to_string(), val);
        } else if low.starts_with("-certificate=") {
            let val = &norm["-certificate=".len()..];
            if val == "*" {
                spec.session.hostkey = "*".to_string();
            } else {
                apply_raw_settings(spec, &[format!("PinnedPublicKey={val}")])?;
            }
        } else if low.starts_with("-timeout=") {
            let secs: u64 = norm["-timeout=".len()..]
                .parse()
                .ok()
                .filter(|&s| s > 0)
                .ok_or_else(|| "'-timeout=' must be a positive number of seconds.".to_string())?;
            spec.timeout_secs = secs;
        } else if low == "-implicit" || low.starts_with("-implicit=") {
            let val = norm.split_once('=').map(|(_, v)| v);
            let Some(on) = parse_open_switch_bool(val) else {
                let sw_err = format!("Invalid value for '{raw}' (expected on, off, 1 or 0).");
                return Err(translate_with(
                    CatalogDomain::Cli,
                    locale,
                    "Wrong arguments of '{command}' command. {hint}",
                    &[("command", "open"), ("hint", &sw_err)],
                ));
            };
            spec.raw_fields
                .insert("ftps".to_string(), (if on { "1" } else { "0" }).to_string());
        } else if low == "-explicit"
            || low.starts_with("-explicit=")
            || low == "-explicittls"
            || low.starts_with("-explicittls=")
            || low == "-explicitssl"
            || low.starts_with("-explicitssl=")
        {
            let val = norm.split_once('=').map(|(_, v)| v);
            let Some(on) = parse_open_switch_bool(val) else {
                let sw_err = format!("Invalid value for '{raw}' (expected on, off, 1 or 0).");
                return Err(translate_with(
                    CatalogDomain::Cli,
                    locale,
                    "Wrong arguments of '{command}' command. {hint}",
                    &[("command", "open"), ("hint", &sw_err)],
                ));
            };
            spec.raw_fields
                .insert("ftps".to_string(), (if on { "3" } else { "0" }).to_string());
        } else if low == "-passive" || low.starts_with("-passive=") {
            let val = norm.split_once('=').map(|(_, v)| v);
            let Some(on) = parse_open_switch_bool(val) else {
                let sw_err = format!("Invalid value for '{raw}' (expected on, off, 1 or 0).");
                return Err(translate_with(
                    CatalogDomain::Cli,
                    locale,
                    "Wrong arguments of '{command}' command. {hint}",
                    &[("command", "open"), ("hint", &sw_err)],
                ));
            };
            spec.raw_fields.insert(
                "ftp_pasv_mode".to_string(),
                (if on { "1" } else { "0" }).to_string(),
            );
        } else if low.starts_with("-sessionname=") {
            let sn = norm["-sessionname=".len()..].to_string();
            spec.session_label = sn.clone();
            spec.explicit_session_name = Some(sn);
        } else if allow_preset_switch && low.starts_with("-preset=") {
            spec.preset_name = norm["-preset=".len()..].to_string();
        } else {
            let sw_err = translate_with(
                CatalogDomain::Cli,
                locale,
                "Unknown switch '{switch}'.",
                &[("switch", raw)],
            );
            return Err(translate_with(
                CatalogDomain::Cli,
                locale,
                "Wrong arguments of '{command}' command. {hint}",
                &[("command", "open"), ("hint", &sw_err)],
            ));
        }
        i += 1;
    }
    Ok(())
}

fn apply_raw_transfer_pair(flags: &mut TransferFlags, pair: &str) -> Result<(), String> {
    let Some((raw_k, raw_v)) = pair.split_once('=') else {
        return Err(format!("'{pair}' is not a 'key=value' raw transfer setting."));
    };
    let raw_key = raw_k.trim();
    let v = raw_v.trim();
    let key = raw_key.to_ascii_lowercase();
    let parse_raw_bool = |val: &str| -> Option<bool> {
        match val.to_ascii_lowercase().as_str() {
            "1" | "on" | "true" => Some(true),
            "0" | "off" | "false" => Some(false),
            _ => None,
        }
    };
    match key.as_str() {
        "transfermode" => {
            flags.transfer_mode = match v {
                "0" | "binary" => TransferMode::Binary,
                "1" | "ascii" => TransferMode::Ascii,
                "2" | "automatic" => TransferMode::Automatic,
                _ => {
                    return Err(
                        "The raw transfer setting 'TransferMode' must be 0 (binary), 1 (ascii) or 2 (automatic)."
                            .to_string(),
                    );
                }
            };
        }
        "preservetime" | "preservetimedirs" | "neweronly" => {
            let Some(on) = parse_raw_bool(v) else {
                return Err(format!(
                    "The raw transfer setting '{raw_key}' must be 1 or 0."
                ));
            };
            match key.as_str() {
                "preservetime" => flags.preserve_time = on,
                "preservetimedirs" => flags.preserve_time_dirs = on,
                _ => flags.newer_only = on,
            }
        }
        "resumesupport" => {
            let cur_thresh = match flags.resume_support {
                ResumeSupportMode::Smart(t) => t,
                _ => 100 * 1024,
            };
            flags.explicit_resume_support = true;
            flags.resume_support = match v {
                "0" => {
                    flags.resume = true;
                    ResumeSupportMode::On
                }
                "1" => ResumeSupportMode::Smart(cur_thresh),
                "2" => {
                    flags.resume = false;
                    ResumeSupportMode::Off
                }
                _ => {
                    return Err(
                        "The raw transfer setting 'ResumeSupport' must be 0 (on), 1 (smart) or 2 (off)."
                            .to_string(),
                    );
                }
            };
        }
        "resumethreshold" => {
            let bytes: u64 = v.parse().map_err(|_| {
                "The raw transfer setting 'ResumeThreshold' must be a number of bytes.".to_string()
            })?;
            flags.explicit_resume_support = true;
            flags.resume_support = ResumeSupportMode::Smart(bytes);
        }
        "cpslimit" | "speedlimit" => {
            let cps: u64 = v.parse().map_err(|_| {
                "The raw transfer setting 'CPSLimit' must be a number of bytes per second."
                    .to_string()
            })?;
            let kb = if key == "cpslimit" {
                cps.div_ceil(1024)
            } else {
                cps
            };
            flags.speed_kbytes_per_sec = if kb == 0 { None } else { Some(kb) };
        }
        "preserverights" => {
            let Some(on) = parse_raw_bool(v) else {
                return Err("The raw transfer setting 'PreserveRights' must be 1 or 0.".to_string());
            };
            if !on {
                flags.permissions = PresetPermissions::Off;
            }
        }
        "text" => {
            let mode = parse_permissions_expr(v, 0o644, false).map_err(|e| {
                format!("The raw transfer setting 'Text' is not a permission mode: {e}")
            })?;
            flags.permissions = PresetPermissions::Mode(mode & 0o7777);
        }
        "masks"
        | "includefilemask"
        | "excludefilemask"
        | "negativeexclude"
        | "filenamecase"
        | "preservereadonly"
        | "ignorepermerrors"
        | "addxtodirectories"
        | "cleararchive"
        | "removectrlz"
        | "removebom"
        | "replaceinvalidchars"
        | "localinvalidchars"
        | "calculatesize"
        | "encryptnewfiles"
        | "excludehiddenfiles"
        | "excludeemptydirectories" => {
            return Err(format!(
                "The raw transfer setting '{raw_key}' has no equivalent in this build and will not be ignored."
            ));
        }
        _ => {
            return Err(format!(
                "The raw transfer setting '{raw_key}' is not known to this build; the settings it accepts are TransferMode, PreserveTime, PreserveTimeDirs, ResumeSupport, ResumeThreshold, CPSLimit, NewerOnly, PreserveRights and Text."
            ));
        }
    }
    Ok(())
}

fn canonical_alias(name: &str) -> &str {
    match name {
        "!" => "call",
        "?" | "man" => "help",
        "del" => "rm",
        "delsession" => "rmsession",
        "dir" => "ls",
        "end" | "quit" | "bye" => "exit",
        "md" => "mkdir",
        "mget" | "recv" => "get",
        "mput" | "send" => "put",
        "rename" => "mv",
        "symlink" => "ln",
        "sync" => "synchronize",
        other => other,
    }
}

fn parse_option_on_off(val: &str, opt_name: &str) -> Result<bool, String> {
    const VALS: &[&str] = &["on", "off"];
    match resolve_prefixed_name(VALS, val) {
        PrefixMatch::ExactOrUnique("on") => Ok(true),
        PrefixMatch::ExactOrUnique("off") => Ok(false),
        _ => Err(format!("The value of '{opt_name}' must be 'on' or 'off'.")),
    }
}

fn is_slash_switch(tok: &str) -> bool {
    if !tok.starts_with('/') || tok.len() < 2 {
        return false;
    }
    let body = &tok[1..];
    if let Some((name, _)) = body.split_once(['=', ':']) {
        return !name.is_empty() && !name.contains('/');
    }
    false
}

pub fn normalize_switch_prefix(raw: &str) -> String {
    let body = if let Some(b) = raw.strip_prefix("--") {
        b
    } else if let Some(b) = raw.strip_prefix('-') {
        b
    } else if is_slash_switch(raw) {
        &raw[1..]
    } else {
        return raw.to_string();
    };
    if let Some(idx) = body.find(['=', ':']) {
        format!("-{}={}", &body[..idx], &body[idx + 1..])
    } else {
        format!("-{body}")
    }
}

fn resolve_local_against(cwd: &Path, input: &str) -> PathBuf {
    let p = Path::new(input);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn format_ls_3col_date(mtime: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, hh, mm, _, _) = sshboss_platform::terminal::local_ymdhms_wday(mtime.max(0));
    let mon = MONTHS
        .get(m.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    // Standard POSIX `ls -l`: recent files within ~6 months show `HH:MM`, older/future show `YYYY`
    let diff = (now_secs - mtime).abs();
    if mtime > 0 && diff < 180 * 86_400 {
        format!("{mon} {d:>2} {hh:02}:{mm:02}")
    } else {
        format!("{mon} {d:>2}  {y:04}")
    }
}

fn format_listing_line(entry: &FileEntry, link_target: Option<&str>) -> String {
    let perms = if entry.permissions.len() == 10 {
        entry.permissions.clone()
    } else {
        let m = mode_from_permissions_str(&entry.permissions);
        let default_m = if m != 0 {
            m
        } else if entry.is_dir {
            0o755
        } else {
            0o644
        };
        format_permissions_10(default_m, entry.is_dir, entry.is_symlink)
    };
    let owner = entry.owner.as_deref().filter(|s| !s.is_empty()).unwrap_or("0");
    let group = entry.group.as_deref().filter(|s| !s.is_empty()).unwrap_or("0");
    let ts = format_ls_3col_date(entry.mtime);
    let display_name = match link_target {
        Some(tgt) if entry.is_symlink && !tgt.is_empty() && !entry.name.contains(" -> ") => {
            format!("{} -> {tgt}", entry.name)
        }
        _ => entry.name.clone(),
    };
    format!(
        "{perms} 1 {owner:<8} {group:<8} {:>10} {ts} {display_name}",
        entry.size
    )
}

fn slot_display_name_from_spec(spec: &ParsedSiteSpec) -> String {
    if !spec.session_label.is_empty() {
        spec.session_label.clone()
    } else if !spec.session.host.is_empty() {
        spec.session.host.clone()
    } else {
        "session".to_string()
    }
}

fn xml_session_name(spec: &ParsedSiteSpec) -> String {
    if let Some(ref explicit) = spec.explicit_session_name {
        if !explicit.is_empty() {
            return explicit.clone();
        }
    }
    if spec.session.username.is_empty() {
        spec.session.host.clone()
    } else {
        format!("{}@{}", spec.session.username, spec.session.host)
    }
}

fn ssh_key_identity(line: &str) -> String {
    let mut parts = line.split_whitespace();
    let Some(alg) = parts.next() else {
        return String::new();
    };
    let Some(blob) = parts.next() else {
        return String::new();
    };
    format!("{alg} {blob}")
}

#[cfg(test)]
mod console_sink_tests {
    use super::*;

    #[test]
    fn container_script_savesession_imports_key_atomically() {
        use crate::container_credentials::{ContainerSessionVault, CredentialContainer};
        let dir = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let key = source.path().join("id_test");
        std::fs::write(&key, b"script private key").unwrap();
        let path = dir.path().join("vault.dat");
        let file = CredentialContainer::acquire(&path).unwrap();
        file.create("test password").unwrap();
        let vault = Arc::new(ContainerSessionVault::new(dir.path(), file.unlock("test password").ok().unwrap()).unwrap());
        let cfg = ScriptRunConfig { config_dir: dir.path().to_path_buf(), ..ScriptRunConfig::default() };
        let logger = SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
        let mut interpreter = ScriptInterpreter::new(cfg, logger);
        interpreter.set_secret_vault(vault.clone());
        interpreter.cmd_savesession(&["site".into(), "sftp://alice@example.test".into(), format!("-privatekey={}", key.display())]).unwrap();
        let store = SessionStore::load_from_dir(dir.path(), vault.as_ref()).unwrap();
        let reference = store.find("site").unwrap().private_key.as_deref().unwrap();
        let id = reference.strip_prefix("vaultkey://").unwrap();
        assert_eq!(vault.read_ssh_key(id).unwrap().as_slice(), b"script private key");
        assert!(!dir.path().join("sessions.ini").exists());
        assert!(!dir.path().join("keys").exists());
        let before = std::fs::read(&path).unwrap();
        assert!(interpreter.cmd_savesession(&["bad".into(), "sftp://example.test".into(), format!("-privatekey={}", source.path().join("missing").display())]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    fn interpreter() -> ScriptInterpreter {
        let cfg = ScriptRunConfig {
            batch_mode: BatchMode::Abort,
            echo: false,
            log_level: 0,
            ..ScriptRunConfig::default()
        };
        let logger = SessionLogger::open(None, 0, false, None, None, false, "")
            .expect("an in-memory logger opens");
        ScriptInterpreter::new(cfg, logger)
    }

    fn collector() -> (Arc<Mutex<Vec<(String, bool)>>>, ScriptInterpreter) {
        let mut slot = interpreter();
        let seen = slot.capture_console();
        (seen, slot)
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshboss-console-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.canonicalize().expect("canonical temp dir")
    }

    /// Everything a command prints has to reach the console that is attached,
    /// not the process's own terminal: the GUI's command panel reads the sink.
    #[tokio::test]
    async fn a_commands_output_reaches_the_attached_console() {
        let dir = temp_dir("out");
        let (seen, mut slot) = collector();
        slot.set_local_dir(dir.clone());
        assert!(slot.execute_line("lpwd").await, "lpwd needs no session");
        let text: String = seen
            .lock()
            .expect("collector mutex")
            .iter()
            .map(|(line, _)| line.clone())
            .collect();
        assert!(
            text.contains(&dir.display().to_string()),
            "the panel shows the local directory, got {text:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A command failure is reported to the error side of the same console.
    #[tokio::test]
    async fn a_command_failure_is_written_to_the_error_side() {
        let (seen, mut slot) = collector();
        assert!(!slot.execute_line("lcd /nonexistent-sshboss-console-test").await);
        let seen = seen.lock().expect("collector mutex");
        assert!(
            seen.iter()
                .any(|(line, is_error)| *is_error && line.contains("nonexistent")),
            "the failure is on the error side, got {seen:?}"
        );
        assert!(
            seen.iter().all(|(_, is_error)| *is_error),
            "and no line of a failed command claims success"
        );
    }

    /// `run_captured` is the whole contract a command panel needs: the line
    /// runs, and both channels come back without the caller managing a sink.
    #[tokio::test]
    async fn run_captured_returns_both_channels() {
        let mut slot = interpreter();
        let (ok, stdout, stderr) = slot.run_captured("lpwd").await;
        assert!(ok, "lpwd succeeds");
        assert!(!stdout.trim().is_empty(), "the directory is reported");
        assert!(stderr.is_empty(), "and nothing is reported as an error: {stderr:?}");
        let (ok, stdout, stderr) = slot.run_captured("lcd /nonexistent-sshboss-console-test").await;
        assert!(!ok);
        assert!(stderr.contains("nonexistent"), "the failure is reported: {stderr:?}");
        assert!(!stdout.contains("nonexistent"), "and not as output: {stdout:?}");
    }

    /// The two channels stay separate: what a command printed is not mixed
    /// into what it reported as an error, which is what lets a caller answer
    /// with both without guessing.
    #[tokio::test]
    async fn the_two_channels_are_collected_separately() {
        let (seen, mut slot) = collector();
        assert!(slot.execute_line("lpwd").await);
        assert!(!slot.execute_line("lcd /nonexistent-sshboss-console-test").await);
        let (stdout, stderr) = ScriptInterpreter::collected_console(&seen);
        assert!(!stdout.trim().is_empty(), "the directory was reported: {stdout:?}");
        assert!(stderr.contains("nonexistent"), "the failure is on the error side: {stderr:?}");
        assert!(!stdout.contains("nonexistent"), "and not on the output side: {stdout:?}");
    }

    /// Without a console the interpreter still works the way the console
    /// client always did; the sink is an addition, not a replacement.
    #[tokio::test]
    async fn without_a_console_the_interpreter_still_runs() {
        let dir = temp_dir("plain");
        let mut slot = interpreter();
        slot.set_local_dir(dir.clone());
        assert!(slot.execute_line("lpwd").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `lmkdir`, `find -local`, and `local_dir()` work without an open remote
    /// session slot so the GUI's CLI panel can manage and search local folders.
    #[tokio::test]
    async fn lmkdir_find_local_and_local_dir_work_without_a_session() {
        let dir = temp_dir("lmkdir_find");
        let mut slot = interpreter();
        slot.set_local_dir(dir.clone());
        let (ok, stdout, stderr) = slot.run_captured("lmkdir -parents nested/sub").await;
        assert!(ok, "lmkdir -parents succeeds: {stderr:?}");
        assert!(dir.join("nested").join("sub").is_dir(), "{stdout:?}");

        std::fs::write(dir.join("nested").join("sub").join("report.log"), b"ok").unwrap();
        let (ok, stdout, stderr) = slot.run_captured("find -local *.log").await;
        assert!(ok, "find -local succeeds: {stderr:?}");
        assert!(stdout.contains("report.log"), "find reports matched path: {stdout:?}");

        let (ok, _, stderr) = slot.run_captured("lcd nested").await;
        assert!(ok, "lcd nested succeeds: {stderr:?}");
        assert!(
            slot.local_dir().ends_with("nested"),
            "local_dir() reflects lcd without a remote slot: {:?}",
            slot.local_dir()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
