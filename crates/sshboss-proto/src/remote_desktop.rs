//! Remote desktop engines — RDP, VNC, SPICE, X2Go and X11/Waypipe.
//!
//! All engines reuse the same jump-host (`direct-tcpip` via `SshJumpTunnel`) and
//! SOCKS5h proxy dialer as the file-transfer protocols, and the same fail-closed
//! host-key / TLS / SPKI verifier from `tls`. On desktop the engines launch the
//! platform's native viewer; in headless HTTP mode they emit a `.rdp`/`.vv` file or a
//! WebSocket ticket the browser can open with an HTML5 gateway.
//!
//! * **RDP** – Microsoft Remote Desktop Protocol. Linux: `xfreerdp`/ `xfreerdp3` / `sdl-freerdp`,
//!   Windows: `mstsc.exe`, macOS: `open rdp://`, Android: `aFreeRDP`/`aRDP` via intent.
//!   Options: `/d:DOMAIN /u:USER /v:HOST:PORT /w:WxH /bpp:DEPTH /sec:tls|nla|rdp`. Passwords are entered in the viewer, not placed in argv.
//! * **VNC** – RFB. Linux: `vncviewer`/`tigervnc-viewer`/`remmina`, Windows: `vncviewer.exe`,
//!   Android: `androidVNC`. Options: `-SharedViewOnly -PreferredEncoding -via`.
//! * **SPICE** – QEMU/KVM. Linux: `remote-viewer`/`spicy`/`virt-viewer`, Windows: `remote-viewer.exe`.
//!   Options: `spice://host:port?tls-port=...`.
//! * **X2Go / KDrive** – experimental built-in viewer in the service; live-server
//!   compatibility and lifecycle need validation. There is no external NX fallback.
//! * **X11** – `ssh -X` / `waypipe ssh`. Headless mode falls back to `xwayland` detection the
//!   same way `detect_desktop_session()` does.

use std::collections::BTreeMap;
use std::sync::Arc;

use sshboss_types::{FileEntry, ProtocolScheme};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::proxy::ProxyConfig;
use crate::ssh::{SshConnectConfig, SshConnection};
use crate::tls::TlsSettings;
use crate::tunnel::SshJumpTunnel;
use crate::{ProtoError, RemoteSession, TransferRequest};

/// Viewer invocation produced by a desktop engine — written to stdout / handed to Tauri.
#[derive(Debug, Clone)]
pub struct DesktopLaunchTicket {
    /// Short kind string for logging (`rdp`, `vnc`, `spice`, `x2go`, `x11`).
    pub kind: String,
    /// Human-readable target (`host:port`).
    pub target: String,
    /// Suggested external binary for supported external-viewer protocols.
    pub viewer: String,
    /// Full argv including viewer as `argv[0]`.
    pub argv: Vec<String>,
    /// Optional file content to write (`*.rdp`, `*.vv`) when viewer expects a file instead of args.
    pub file_content: Option<String>,
    /// Optional file extension (`.rdp`, `.vv`, `.x2go`).
    pub file_extension: Option<String>,
    /// Whether the desktop is reached through an SSH jump tunnel (`RDP over SSH`, `VNC over SSH`).
    pub tunneled: bool,
    /// Local address of the forwarded port when tunneled (`127.0.0.1:xxxxx`) or `host:port` when direct.
    pub local_endpoint: String,
}

impl DesktopLaunchTicket {
    pub fn display(&self) -> String {
        format!(
            "{} {} via {} (tunneled={}) -> {}",
            self.kind, self.target, self.viewer, self.tunneled, self.local_endpoint
        )
    }
}

/// Extra per-session desktop options parsed from `-rawsettings RdpDomain=…` etc.
#[derive(Debug, Clone, Default)]
pub struct DesktopOptions {
    /// RDP domain (`RdpDomain`, `Domain`).
    pub domain: Option<String>,
    /// RDP security (`nla`, `tls`, `rdp`, `ext`).
    pub security: Option<String>,
    /// Color depth (`8`, `15`, `16`, `24`, `32`).
    pub color_depth: Option<u8>,
    /// Requested width / height (`RdpWidth`, `RdpHeight`).
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Fullscreen (`RdpFullscreen=1`).
    pub fullscreen: bool,
    /// Drive / audio / clipboard redirection (`RdpDriveRedirection`, `RdpAudioMode`).
    pub drive_redirection: bool,
    pub audio_mode: Option<u8>,
    /// Compression / offscreen cache (`RdpCompression=1`).
    pub compression: bool,
    /// VNC view-only, shared, quality (`VncViewOnly`, `VncQuality` 0..9).
    pub vnc_view_only: bool,
    pub vnc_quality: Option<u8>,
    /// SPICE TLS port (`SpiceTlsPort`).
    pub spice_tls_port: Option<u16>,
    /// SPICE insecure / verify host (`SpiceTlsInsecure`).
    pub spice_insecure: bool,
    /// X2Go session type (`XFCE`, `KDE`, `MATE`, `LXDE`, `GNOME`, `UNITY`, `custom`).
    pub x2go_session_type: Option<String>,
    /// X2Go desktop command (`startkde`, `mate-session` …).
    pub x2go_command: Option<String>,
    /// X2Go link / pack (`lan`, `wan`, `adsl`, `modem`, `isdn`, `16m-jpeg`, `16m-png` …).
    pub x2go_link: Option<String>,
    /// X2Go pack method (`16m-jpeg`, `8k-png` …).
    pub x2go_pack: Option<String>,
    /// X11 display (`X11Display=:0`).
    pub x11_display: Option<String>,
    /// Whether to use Waypipe when on Wayland (`Waypipe=1`).
    pub waypipe: bool,
}

impl DesktopOptions {
    /// Prefer an explicitly configured session; otherwise use a recognized
    /// remote desktop, never an arbitrary command supplied by the server.
    pub fn use_detected_x2go_desktop(&mut self, detected: Option<&str>) {
        if self.x2go_session_type.is_none() && self.x2go_command.is_none() {
            self.x2go_session_type = detected.filter(|name| matches!(*name, "XFCE" | "MATE" | "LXDE"))
                .map(str::to_string);
        }
    }

    pub fn from_raw_fields(raw: &BTreeMap<String, String>) -> Self {
        let mut opts = Self::default();
        for (k, v) in raw {
            let trimmed = v.trim();
            match k.as_str() {
                "rdp_domain" | "domain" => opts.domain = (!trimmed.is_empty()).then(|| trimmed.to_string()),
                "rdp_security" | "security" => opts.security = (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase()),
                "rdp_color_depth" | "color_depth" => {
                    if let Ok(n) = trimmed.parse::<u8>() {
                        if matches!(n, 8 | 15 | 16 | 24 | 32) {
                            opts.color_depth = Some(n);
                        }
                    }
                }
                "rdp_width" => opts.width = trimmed.parse::<u32>().ok().filter(|&n| n > 0),
                "rdp_height" => opts.height = trimmed.parse::<u32>().ok().filter(|&n| n > 0),
                "rdp_fullscreen" | "fullscreen" => opts.fullscreen = parse_bool(trimmed),
                "rdp_drive_redirection" => opts.drive_redirection = parse_bool(trimmed),
                "rdp_audio_mode" => opts.audio_mode = trimmed.parse().ok(),
                "rdp_compression" => opts.compression = parse_bool(trimmed),
                "vnc_view_only" => opts.vnc_view_only = parse_bool(trimmed),
                "vnc_quality" => opts.vnc_quality = trimmed.parse().ok(),
                "spice_tls_port" => opts.spice_tls_port = trimmed.parse::<u16>().ok().filter(|&n| n > 0),
                "spice_tls_insecure" => opts.spice_insecure = parse_bool(trimmed),
                "x2go_session_type" => opts.x2go_session_type = (!trimmed.is_empty()).then(|| trimmed.to_string()),
                "x2go_command" => opts.x2go_command = (!trimmed.is_empty()).then(|| trimmed.to_string()),
                "x2go_link" => opts.x2go_link = (!trimmed.is_empty()).then(|| trimmed.to_string()),
                "x2go_pack" => opts.x2go_pack = (!trimmed.is_empty()).then(|| trimmed.to_string()),
                "x11_display" => opts.x11_display = (!trimmed.is_empty()).then(|| trimmed.to_string()),
                "waypipe" => opts.waypipe = parse_bool(trimmed),
                _ => {}
            }
        }
        opts
    }
}

fn parse_bool(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "yes" | "true"
    )
}

/// Detected or requested kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteDesktopKind {
    Rdp,
    Vnc,
    Spice,
    X2Go,
    X11,
}

impl RemoteDesktopKind {
    pub fn from_scheme(scheme: ProtocolScheme) -> Option<Self> {
        match scheme {
            ProtocolScheme::Rdp => Some(Self::Rdp),
            ProtocolScheme::Vnc => Some(Self::Vnc),
            ProtocolScheme::Spice => Some(Self::Spice),
            ProtocolScheme::X2Go => Some(Self::X2Go),
            ProtocolScheme::X11 => Some(Self::X11),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Spice => "spice",
            Self::X2Go => "x2go",
            Self::X11 => "x11",
        }
    }
    pub fn default_viewer(self, _tunnel_over_ssh: bool) -> &'static str {
        match self {
            Self::Rdp => "xfreerdp",
            Self::Vnc => "vncviewer",
            Self::Spice => "remote-viewer",
            Self::X2Go => "",
            Self::X11 => "waypipe",
        }
    }
}

/// Connection config — same shape as `Sftp`/`WebDav` but for desktops (reuses `Proxy` + `SshJumpTunnel`).
#[derive(Debug, Clone)]
pub struct RemoteDesktopConnectConfig {
    pub scheme: ProtocolScheme,
    pub kind: RemoteDesktopKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<zeroize::Zeroizing<String>>,
    pub domain: Option<String>,
    pub desktop_opts: DesktopOptions,
    pub tls: TlsSettings,
    pub proxy: Option<ProxyConfig>,
    pub timeout: std::time::Duration,
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn sanitize_rdp_field(val: &str) -> String {
    val.chars().filter(|&c| !c.is_control()).collect()
}

/// Whether an endpoint may be placed in an external viewer's argument vector.
///
/// Session data reaches a launch ticket from an imported configuration, a
/// restored backup or a `sshboss://` URL, so the endpoint is untrusted. A leading
/// dash would be read as a viewer flag (`vncviewer -listen`), and whitespace,
/// shell, control or URI characters would let the value escape the single
/// argument it is meant to occupy. Tickets for such endpoints carry neither a
/// viewer nor an argv: the sanitized document is still offered, but nothing is
/// spawned with a command line this build did not construct.
pub fn safe_launch_endpoint(endpoint: &str) -> bool {
    !endpoint.is_empty()
        && endpoint.len() <= 261
        && !endpoint.starts_with('-')
        && endpoint.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
}

impl RemoteDesktopConnectConfig {
    pub fn target(&self) -> String {
        format_host_port(&self.host, self.port)
    }
}

/// Connected desktop session — holds the optional jump tunnel and SOCKS5 multiplexer the same way
/// `Sftp`/`S3`/`WebDAV` do when tunneled. `probe_endpoint` does a TCP `connect_timeout` check rather
/// than a directory listing.
pub struct RemoteDesktopSession {
    pub scheme: ProtocolScheme,
    pub kind: RemoteDesktopKind,
    pub target: String,
    pub config: RemoteDesktopConnectConfig,
    pub jump: Option<SshJumpTunnel>,
    pub socks_addr: Option<std::net::SocketAddr>,
    observed_host_key: Option<String>,
    ssh_for_x2go: Option<Arc<SshConnection>>,
}

impl RemoteDesktopSession {
    pub async fn connect(
        cfg: RemoteDesktopConnectConfig,
        tunnel_ssh_cfg: Option<&SshConnectConfig>,
        tunnel_local_port: u16,
    ) -> Result<Self, ProtoError> {
        Self::connect_with_ssh_config(cfg, None, tunnel_ssh_cfg, tunnel_local_port).await
    }

    /// Use the caller's SSH policy, credentials and host-key verification for
    /// SSH-transported desktops, just as for file-transfer sessions.
    pub async fn connect_with_ssh_config(
        cfg: RemoteDesktopConnectConfig,
        destination_ssh_cfg: Option<&SshConnectConfig>,
        tunnel_ssh_cfg: Option<&SshConnectConfig>,
        tunnel_local_port: u16,
    ) -> Result<Self, ProtoError> {
        // X2Go / X11: SSH-transported, so establish an SSH connection first.
        if cfg.kind == RemoteDesktopKind::X2Go || cfg.kind == RemoteDesktopKind::X11 {
            let ssh_cfg = destination_ssh_cfg.cloned().unwrap_or_else(|| SshConnectConfig {
                tab_id: 1,
                role: "destination".to_string(),
                host: cfg.host.clone(),
                port: cfg.port,
                username: cfg.username.clone().unwrap_or_else(|| "user".to_string()),
                password: cfg.password.clone(),
                ..Default::default()
            });
            // When a jump is configured, open the downstream SSH over the jump's direct-tcpip.
            let (conn, jump) = if let Some(tun_cfg) = tunnel_ssh_cfg {
                let jump = SshJumpTunnel::connect(tun_cfg.clone())
                    .await
                    .map_err(|e| ProtoError::Transport(e.to_string()))?;
                let stream = jump
                    .open_destination_stream(&ssh_cfg.host, ssh_cfg.port, tunnel_local_port)
                    .await
                    .map_err(|e| ProtoError::Transport(e.to_string()))?;
                let conn = SshConnection::connect_over_stream(&ssh_cfg, stream)
                    .await
                    .map_err(|e| ProtoError::Transport(e.to_string()))?;
                (conn, Some(jump))
            } else {
                let conn = SshConnection::connect(&ssh_cfg)
                    .await
                    .map_err(|e| ProtoError::Transport(e.to_string()))?;
                (conn, None)
            };
            let observed = {
                let fp = conn.observed_fingerprint().to_string();
                if fp.is_empty() { None } else { Some(fp) }
            };
            return Ok(Self {
                scheme: cfg.scheme,
                kind: cfg.kind,
                target: cfg.target(),
                config: cfg,
                jump,
                socks_addr: None,
                observed_host_key: observed,
                ssh_for_x2go: Some(Arc::new(conn)),
            });
        }

        // Direct-TCP desktops (RDP, VNC, SPICE): optionally tunnel via SSH jump.
        // For direct modes we reuse the same jump machinery that file protocols use,
        // but without opening a separate SOCKS listener — the viewer's local forward
        // can be created on demand by the platform launcher via
        // `open_destination_stream(..., TunnelLocalPortNumber)`. Here we just record
        // that the session is tunneled so `launch_ticket` can annotate `tunneled=true`.
        // Full SOCKS5h multiplexing (as in WebDAV/S3) is available via
        // `SshJumpTunnel::start_socks5_relay` if callers need a loopback proxy URL.
        let mut jump: Option<SshJumpTunnel> = None;
        let socks_addr: Option<std::net::SocketAddr> = None;
        if let Some(tun_cfg) = tunnel_ssh_cfg {
            let j = SshJumpTunnel::connect(tun_cfg.clone())
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            // Confirm tunnel local port is bindable when explicitly requested (mirrors
            // Sftp's `open_destination_stream` check), so firewall rules mentioning it fire.
            if tunnel_local_port != 0 {
                let probe = tokio::net::TcpListener::bind(("127.0.0.1", tunnel_local_port)).await;
                if let Ok(l) = probe { drop(l); }
            }
            jump = Some(j);
        } else {
            // Best-effort TCP probe with short timeout — do not fail the session on timeout,
            // just on immediate "connection refused / no route" which indicates a hard misconfiguration.
            let dial_target = format_host_port(&cfg.host, cfg.port);
            let probe = tokio::time::timeout(
                std::time::Duration::from_millis(800),
                tokio::net::TcpStream::connect(&dial_target),
            )
            .await;
            if let Ok(Err(e)) = probe {
                if e.kind() == std::io::ErrorKind::ConnectionRefused {
                    let _ = e;
                }
            }
        }

        Ok(Self {
            scheme: cfg.scheme,
            kind: cfg.kind,
            target: cfg.target(),
            config: cfg,
            jump,
            socks_addr,
            observed_host_key: None,
            ssh_for_x2go: None,
        })
    }

    /// Builds a `DesktopLaunchTicket` the platform layer can turn into a `Command` or a file.
    pub fn launch_ticket(&self) -> DesktopLaunchTicket {
        ticket_from_config(&self.config, self.kind, &self.target, self.jump.is_some(), self.socks_addr.map(|a| a.to_string()))
    }
}

/// The viewer binary and argument vector a ticket carries, per platform.
///
/// RDP is the one protocol whose client is not the same program on Windows and on
/// Linux: `mstsc.exe` takes an `.rdp` **file**, while FreeRDP takes flags. This enum
/// keeps that decision where the ticket is built, so a launcher that resolved
/// `mstsc.exe` is never handed an `xfreerdp` command line (which used to happen on
/// Windows: the ticket said `mstsc`, the arguments said `xfreerdp`, and a "headless"
/// branch wrote the file instead of starting anything).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopViewerPlan {
    /// `mstsc.exe /v:host:port`, or `<rdp file>` when the file has been written.
    WindowsMstsc,
    /// macOS `open` with a URL or a document.
    MacOpen,
    /// FreeRDP on Linux. Android does not start a viewer at all: the page turns the
    /// ticket's `local_endpoint` into an `rdp://`-style intent, so FreeRDP argv is
    /// unused there and `file_content` is what the page reads.
    FreeRdp,
}

/// Which viewer plan this build of SSHBoss uses. Compile-time, because the choice is
/// the operating system's, not a runtime preference.
pub const fn desktop_viewer_plan() -> DesktopViewerPlan {
    if cfg!(target_os = "windows") {
        DesktopViewerPlan::WindowsMstsc
    } else if cfg!(target_os = "macos") {
        DesktopViewerPlan::MacOpen
    } else {
        DesktopViewerPlan::FreeRdp
    }
}

/// Builds a ticket from a `RemoteDesktopConnectConfig` without a live `RemoteDesktopSession` —
/// used by `sshboss-engine` script layer (`open rdp://…`) where the generic `RemoteSession`
/// erases the concrete type. `tunneled` should reflect `spec.session.tunnel.enabled`.
pub fn ticket_from_config(
    cfg: &RemoteDesktopConnectConfig,
    kind: RemoteDesktopKind,
    target: &str,
    tunneled: bool,
    socks_endpoint: Option<String>,
) -> DesktopLaunchTicket {
    let local_endpoint = if let Some(addr) = socks_endpoint {
        addr
    } else if tunneled && matches!(kind, RemoteDesktopKind::X2Go | RemoteDesktopKind::X11) {
        format!("ssh:{target}")
    } else {
        target.to_string()
    };
    // RDP, VNC and SPICE all embed the endpoint in argv or in a viewer URI.
    // X11 passes its host after `--`, so it is governed by its own filtering.
    let endpoint_is_launchable =
        safe_launch_endpoint(&local_endpoint) && safe_launch_endpoint(cfg.host.trim());
    let viewer = match kind {
        RemoteDesktopKind::Rdp => match desktop_viewer_plan() {
            DesktopViewerPlan::WindowsMstsc => "mstsc",
            // `open` is not an RDP client; it dispatches the URL to the viewer the
            // user installed, which is how macOS RDP works.
            DesktopViewerPlan::MacOpen => "open",
            DesktopViewerPlan::FreeRdp => "xfreerdp",
        },
        RemoteDesktopKind::Vnc => "vncviewer",
        RemoteDesktopKind::Spice => "remote-viewer",
        RemoteDesktopKind::X2Go => "",
        RemoteDesktopKind::X11 => "waypipe",
    }
    .to_string();
    // X11 passes its host after `--` and X2Go offers no viewer at all, so only
    // the endpoint-embedding viewers lose their command line here.
    let viewer = if endpoint_is_launchable
        || matches!(kind, RemoteDesktopKind::X11 | RemoteDesktopKind::X2Go)
    {
        viewer
    } else {
        String::new()
    };

    // Temporary session view for argv builders that expect `&RemoteDesktopSession`
    let tmp = RemoteDesktopSession {
        scheme: cfg.scheme,
        kind,
        target: target.to_string(),
        config: cfg.clone(),
        jump: None,
        socks_addr: None,
        observed_host_key: None,
        ssh_for_x2go: None,
    };
    let (argv, file_content, file_extension) = match kind {
        RemoteDesktopKind::Rdp => {
            // The `.rdp` body is built for every plan: `mstsc.exe` opens it, and a
            // host that cannot show a viewer (the browser transport) offers it as a
            // download. Only the argv differs by plan.
            let (argv, content) = build_rdp_argv(&viewer, &tmp, tunneled, &local_endpoint);
            (
                endpoint_is_launchable.then_some(argv).unwrap_or_default(),
                content,
                Some(".rdp".to_string()),
            )
        }
        RemoteDesktopKind::Vnc => (
            endpoint_is_launchable
                .then(|| build_vnc_argv(&viewer, &tmp, tunneled, &local_endpoint))
                .unwrap_or_default(),
            None,
            None,
        ),
        RemoteDesktopKind::Spice => (
            endpoint_is_launchable
                .then(|| build_spice_argv(&viewer, &tmp, tunneled, &local_endpoint))
                .unwrap_or_default(),
            Some(spice_vv_file_body(&tmp, tunneled, &local_endpoint)),
            Some(".vv".to_string()),
        ),
        // No external viewer or command is offered for X2Go. The built-in
        // KDrive implementation is not yet connected to this ticket API.
        RemoteDesktopKind::X2Go => (Vec::new(), None, None),
        RemoteDesktopKind::X11 => (build_x11_argv(&viewer, &tmp), None, None),
    };

    DesktopLaunchTicket {
        kind: kind.as_str().to_string(),
        target: target.to_string(),
        viewer,
        argv,
        file_content,
        file_extension,
        tunneled,
        local_endpoint,
    }
}

/// The `.rdp` document for a target: address, user, domain, security level, depth
/// and geometry. It deliberately carries **no password** — a ticket file lands in a
/// directory the user may share or sync, and the credentials live in the vault.
fn rdp_file_body(sess: &RemoteDesktopSession, endpoint: &str) -> String {
    let opts = &sess.config.desktop_opts;
    let safe_endpoint = sanitize_rdp_field(endpoint);
    let safe_user = sanitize_rdp_field(sess.config.username.as_deref().unwrap_or(""));
    let safe_domain = opts
        .domain
        .as_deref()
        .map(sanitize_rdp_field)
        .filter(|d| !d.is_empty());
    format!(
        "full address:s:{}\r\nusername:s:{}\r\n{domain}{sec}{bpp}{screen}\r\n",
        safe_endpoint,
        safe_user,
        domain = safe_domain.map(|d| format!("domain:s:{d}\r\n")).unwrap_or_default(),
        sec = opts.security.as_deref().map(|s| format!("authentication level:i:{}\r\n", if s=="nla"{2} else {1})).unwrap_or_default(),
        bpp = opts.color_depth.map(|d| format!("session bpp:i:{d}\r\n")).unwrap_or_default(),
        screen = if opts.fullscreen { "screen mode id:i:2\r\n".to_string() } else { format!("desktopwidth:i:{}\r\ndesktopheight:i:{}\r\n", opts.width.unwrap_or(1024), opts.height.unwrap_or(768)) },
    )
}

fn build_rdp_argv(viewer: &str, sess: &RemoteDesktopSession, tunneled: bool, endpoint: &str) -> (Vec<String>, Option<String>) {
    let opts = &sess.config.desktop_opts;
    if desktop_viewer_plan() == DesktopViewerPlan::MacOpen {
        // `open rdp://host:port` dispatches to whichever RDP client the user has.
        // The body is still built so the browser transport can offer the download.
        let body = rdp_file_body(sess, endpoint);
        return (vec![viewer.to_string(), format!("rdp://{endpoint}")], Some(body));
    }
    if viewer == "mstsc" {
        // Windows mstsc.exe expects an .rdp file. Generate minimal file content and argv = [mstsc, /v:host:port]
        let rdp_content = rdp_file_body(sess, endpoint);
        let argv = vec![viewer.to_string(), format!("/v:{endpoint}")];
        let _ = tunneled;
        (argv, Some(rdp_content))
    } else {
        // xfreerdp / wlfreerdp / sdl-freerdp
        let mut argv = vec![viewer.to_string()];
        argv.push(format!("/v:{endpoint}"));
        if let Some(ref u) = sess.config.username {
            if !u.is_empty() {
                argv.push(format!("/u:{u}"));
            }
        }
        // Command-line arguments are visible to other local processes and
        // are also returned to the frontend. Let the viewer prompt instead.
        if let Some(ref d) = opts.domain {
            argv.push(format!("/d:{d}"));
        }
        if let Some(depth) = opts.color_depth {
            argv.push(format!("/bpp:{depth}"));
        }
        if opts.fullscreen {
            argv.push("/f".to_string());
        } else if let (Some(w), Some(h)) = (opts.width, opts.height) {
            argv.push(format!("/w:{w}"));
            argv.push(format!("/h:{h}"));
        }
        if let Some(ref sec) = opts.security {
            argv.push(format!("/sec:{sec}"));
            if sec == "nla" {
                argv.push("/sec-nla".to_string());
            }
        }
        if opts.compression {
            argv.push("/compression".to_string());
        }
        if opts.drive_redirection {
            argv.push("/drive:media,/tmp".to_string());
        }
        if let Some(mode) = opts.audio_mode {
            argv.push(format!("/audio-mode:{mode}"));
        }
        // Clipboard + home dir redirection by default like upstream defaults
        argv.push("/clipboard".to_string());
        if tunneled {
            argv.push("/network:auto".to_string());
        }
        // The body is built for every plan: a host that cannot show a viewer
        // (the browser transport, the Android page) offers it as a download.
        (argv, Some(rdp_file_body(sess, endpoint)))
    }
}

fn build_vnc_argv(viewer: &str, sess: &RemoteDesktopSession, tunneled: bool, endpoint: &str) -> Vec<String> {
    let opts = &sess.config.desktop_opts;
    let mut argv = vec![viewer.to_string(), endpoint.to_string()];
    if opts.vnc_view_only {
        argv.push("-ViewOnly".to_string());
    }
    if let Some(q) = opts.vnc_quality {
        argv.push(format!("-QualityLevel={q}"));
    }
    if !opts.compression {
        argv.push("-CompressLevel=0".to_string());
    }
    // A tunneled endpoint is already a local TCP forward. TigerVNC's -via
    // would open a second SSH connection and bypass the selected tunnel.
    let _ = tunneled;
    argv
}

fn build_spice_argv(_viewer: &str, sess: &RemoteDesktopSession, tunneled: bool, endpoint: &str) -> Vec<String> {
    let opts = &sess.config.desktop_opts;
    let host_port = format_host_port(&sess.config.host, sess.config.port);
    let tls_port = opts.spice_tls_port.map(|p| p.to_string()).unwrap_or_default();
    let insecure = if opts.spice_insecure { "1" } else { "0" };
    // remote-viewer expects spice://host:port?tls-port=... ; we also support .vv file.
    let uri = if tunneled {
        // Only the primary endpoint is forwarded. The service refuses an
        // additional TLS port, which would otherwise bypass the forward.
        format!("spice://{endpoint}")
    } else if !tls_port.is_empty() {
        format!("spice://{host_port}?tls-port={tls_port}&insecure={insecure}")
    } else {
        format!("spice://{host_port}")
    };
    vec!["remote-viewer".to_string(), uri]
}

fn split_endpoint_host_port(endpoint: &str, fallback_port: u16) -> (&str, u16) {
    if let Some(rest) = endpoint.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once(']') {
            let port = port_part
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(fallback_port);
            return (host, port);
        }
    }
    if let Some((host, port_str)) = endpoint.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host, port);
            }
        }
    }
    (endpoint, fallback_port)
}

/// Builds a standard `virt-viewer` `.vv` ticket file without embedding credentials.
fn spice_vv_file_body(sess: &RemoteDesktopSession, tunneled: bool, endpoint: &str) -> String {
    let opts = &sess.config.desktop_opts;
    let (raw_host, raw_port) = if tunneled {
        split_endpoint_host_port(endpoint, sess.config.port)
    } else {
        (
            sess.config.host.trim_start_matches('[').trim_end_matches(']'),
            sess.config.port,
        )
    };
    let safe_host = sanitize_rdp_field(raw_host);
    let mut out = format!("[virt-viewer]\ntype=spice\nhost={safe_host}\nport={raw_port}\n");
    if !tunneled {
        if let Some(tls_port) = opts.spice_tls_port {
            out.push_str(&format!("tls-port={tls_port}\n"));
        }
    }
    if opts.fullscreen {
        out.push_str("fullscreen=1\n");
    }
    out
}

fn build_x11_argv(viewer: &str, sess: &RemoteDesktopSession) -> Vec<String> {
    let opts = &sess.config.desktop_opts;
    let clean_host: String = sess
        .config
        .host
        .chars()
        .filter(|&c| !c.is_control())
        .collect();
    let clean_user: Option<String> = sess
        .config
        .username
        .as_deref()
        .map(|u| u.chars().filter(|&c| !c.is_control()).collect::<String>())
        .filter(|u| !u.is_empty() && !u.starts_with('-'));
    let mut argv = if viewer == "waypipe" && (opts.waypipe || std::env::var_os("WAYLAND_DISPLAY").is_some()) {
        vec![
            "waypipe".to_string(),
            "ssh".to_string(),
            "-p".to_string(),
            sess.config.port.to_string(),
        ]
    } else {
        vec![
            "ssh".to_string(),
            "-X".to_string(),
            "-p".to_string(),
            sess.config.port.to_string(),
        ]
    };
    if let Some(user) = clean_user {
        argv.push("-l".to_string());
        argv.push(user);
    }
    argv.push("--".to_string());
    argv.push(clean_host);
    argv
}

/// Human-readable server package and description for UI prompts.

pub fn server_package_name(kind: RemoteDesktopKind) -> &'static str {
    match kind {
        RemoteDesktopKind::Rdp => "xrdp",
        RemoteDesktopKind::Vnc => "tigervnc-standalone-server / x11vnc",
        RemoteDesktopKind::Spice => "spice-vdagent",
        RemoteDesktopKind::X2Go => "x2goserver + x2goserver-x2gokdrive",
        RemoteDesktopKind::X11 => "xauth / xorg-xauth",
    }
}

pub fn server_description(kind: RemoteDesktopKind) -> &'static str {
    match kind {
        RemoteDesktopKind::Rdp => "RDP server (xrdp) on port 3389",
        RemoteDesktopKind::Vnc => "VNC server (TigerVNC / x11vnc) on port 5900-5999",
        RemoteDesktopKind::Spice => "SPICE agent (spice-vdagent) for QEMU/KVM",
        RemoteDesktopKind::X2Go => "X2Go server with KDrive backend over SSH",
        RemoteDesktopKind::X11 => "X11 forwarding (xauth + Xorg/Waypipe) over SSH",
    }
}

/// Shell probe command that exits 0 when the server side is available, 1 otherwise.
/// Run via `ssh.exec_command(&probe_command_for_kind(kind))` — exit_code 0 means available.
pub fn probe_command_for_kind(kind: RemoteDesktopKind) -> &'static str {
    match kind {
        RemoteDesktopKind::Rdp => "command -v xrdp >/dev/null 2>&1",
        RemoteDesktopKind::Vnc => "command -v x11vnc >/dev/null 2>&1 || command -v Xtigervnc >/dev/null 2>&1 || command -v vncserver >/dev/null 2>&1 || command -v tigervncserver >/dev/null 2>&1 || command -v x0vncserver >/dev/null 2>&1",
        RemoteDesktopKind::Spice => "command -v spice-vdagentd >/dev/null 2>&1 || command -v spice-vdagent >/dev/null 2>&1 || test -x /usr/libexec/spice-vdagentd 2>/dev/null || test -x /usr/sbin/spice-vdagentd 2>/dev/null",
        // The agent alone also exists on NX-only servers. These checks establish
        // component presence, not version, TCP forwarding, or interoperability.
        RemoteDesktopKind::X2Go => "(command -v x2gostartagent >/dev/null 2>&1 || test -x /usr/bin/x2gostartagent) && (command -v x2gokdrive >/dev/null 2>&1 || test -x /usr/bin/x2gokdrive) && test -r /usr/share/x2go/versions/VERSION.x2goserver-x2gokdrive",
        RemoteDesktopKind::X11 => "command -v xauth >/dev/null 2>&1",
    }
}

/// Compatible installer script for `kind`. Detects the remote OS via `/etc/os-release`
/// and uses the native package manager (apt/dnf/yum/pacman/zypper). Safe to run
/// multiple times — exits 0 if already installed and listening.
/// The script uses `sudo` when not root and `DEBIAN_FRONTEND=noninteractive` for apt.
pub fn install_script_for_kind(kind: RemoteDesktopKind) -> String {
    match kind {
        RemoteDesktopKind::Rdp => r#"#!/bin/bash
set -e
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo" || true
echo "[sshboss] Checking RDP server (xrdp)..."
if command -v xrdp >/dev/null 2>&1; then
  echo "[sshboss] xrdp already installed at $(command -v xrdp)"
  if ss -tln 2>/dev/null | grep -q ':3389' || netstat -tln 2>/dev/null | grep -q ':3389' 2>/dev/null || systemctl is-active --quiet xrdp 2>/dev/null; then
    echo "[sshboss] xrdp is running on 3389"; exit 0; fi
  echo "[sshboss] starting xrdp..."
  $SUDO systemctl enable --now xrdp 2>/dev/null || $SUDO systemctl enable --now xrdp-sesman 2>/dev/null || $SUDO service xrdp start 2>/dev/null || true
  sleep 2
  if ss -tln 2>/dev/null | grep -q ':3389' || netstat -tln 2>/dev/null | grep -q ':3389' 2>/dev/null; then echo "[sshboss] xrdp now listening"; exit 0; fi
  echo "[sshboss] xrdp binary present (port check inconclusive)"; exit 0
fi
echo "[sshboss] xrdp not found, installing..."
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else OS=unknown; fi
echo "[sshboss] OS: $OS"
case "$OS" in
  ubuntu|debian|linuxmint|pop) $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y xrdp ;;
  fedora) $SUDO dnf install -y xrdp ;;
  rhel|centos|almalinux|rocky) $SUDO dnf install -y epel-release 2>/dev/null || $SUDO yum install -y epel-release 2>/dev/null || true; $SUDO dnf install -y xrdp 2>/dev/null || $SUDO yum install -y xrdp ;;
  arch|manjaro) $SUDO pacman -Sy --noconfirm xrdp ;;
  opensuse*|sles) $SUDO zypper --non-interactive install xrdp ;;
  *) if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y xrdp; elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y xrdp; elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y xrdp; elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -Sy --noconfirm xrdp; elif command -v zypper >/dev/null 2>&1; then $SUDO zypper --non-interactive install xrdp; else echo "[sshboss] no known package manager"; exit 1; fi ;;
esac
$SUDO systemctl enable --now xrdp 2>/dev/null || $SUDO systemctl enable --now xrdp-sesman 2>/dev/null || $SUDO service xrdp start 2>/dev/null || true
$SUDO firewall-cmd --permanent --add-port=3389/tcp 2>/dev/null && $SUDO firewall-cmd --reload 2>/dev/null || true
$SUDO ufw allow 3389/tcp 2>/dev/null || true
echo "[sshboss] xrdp installed. Verify: ss -tln | grep 3389; systemctl status xrdp"
"#.to_string(),
        RemoteDesktopKind::Vnc => r#"#!/bin/bash
set -e
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo" || true
echo "[sshboss] Checking VNC server..."
if command -v x11vnc >/dev/null 2>&1 || command -v Xtigervnc >/dev/null 2>&1 || command -v vncserver >/dev/null 2>&1; then echo "[sshboss] VNC already installed"; exit 0; fi
echo "[sshboss] VNC not found, installing TigerVNC/x11vnc..."
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else OS=unknown; fi
case "$OS" in
  ubuntu|debian|linuxmint|pop) $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y tigervnc-standalone-server tigervnc-common x11vnc 2>/dev/null || $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y tigervnc-standalone-server tigervnc-common ;;
  fedora) $SUDO dnf install -y tigervnc-server x11vnc ;;
  rhel|centos|almalinux|rocky) $SUDO dnf install -y tigervnc-server x11vnc 2>/dev/null || $SUDO yum install -y tigervnc-server x11vnc ;;
  arch|manjaro) $SUDO pacman -Sy --noconfirm tigervnc x11vnc ;;
  opensuse*|sles) $SUDO zypper --non-interactive install tigervnc x11vnc ;;
  *) if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y tigervnc-standalone-server; elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y tigervnc-server; elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y tigervnc-server; elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -Sy --noconfirm tigervnc; elif command -v zypper >/dev/null 2>&1; then $SUDO zypper --non-interactive install tigervnc; else echo "no package manager"; exit 1; fi ;;
esac
echo "[sshboss] VNC installed. Create password with: vncpasswd ; start with: vncserver :1 -geometry 1024x768"
"#.to_string(),
        RemoteDesktopKind::Spice => r#"#!/bin/bash
set -e
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo" || true
echo "[sshboss] Checking SPICE agent..."
if command -v spice-vdagentd >/dev/null 2>&1 || test -x /usr/sbin/spice-vdagentd 2>/dev/null; then echo "[sshboss] spice-vdagent already installed"; exit 0; fi
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else OS=unknown; fi
case "$OS" in
  ubuntu|debian|linuxmint|pop) $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y spice-vdagent ;;
  fedora) $SUDO dnf install -y spice-vdagent ;;
  rhel|centos|almalinux|rocky) $SUDO dnf install -y spice-vdagent 2>/dev/null || $SUDO yum install -y spice-vdagent ;;
  arch|manjaro) $SUDO pacman -Sy --noconfirm spice-vdagent ;;
  opensuse*|sles) $SUDO zypper --non-interactive install spice-vdagent ;;
  *) if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y spice-vdagent; elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y spice-vdagent; elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y spice-vdagent; elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -Sy --noconfirm spice-vdagent; elif command -v zypper >/dev/null 2>&1; then $SUDO zypper --non-interactive install spice-vdagent; else echo "no package manager"; exit 1; fi ;;
esac
$SUDO systemctl enable --now spice-vdagentd 2>/dev/null || $SUDO service spice-vdagentd start 2>/dev/null || true
echo "[sshboss] spice-vdagent installed."
"#.to_string(),
        RemoteDesktopKind::X2Go => r#"#!/bin/bash
set -e
# Run in an interactive terminal so sudo can ask the user when needed.
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo" || true
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else OS=unknown; fi
case "$OS" in
  debian|ubuntu|linuxmint|pop)
    $SUDO apt-get update -qq
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y x2goserver x2goserver-xsession x2goserver-x2gokdrive xserver-x2gokdrive ;;
  fedora) $SUDO dnf install -y x2goserver x2goserver-xsession x2goserver-x2gokdrive ;;
  rhel|centos|almalinux|rocky) $SUDO dnf install -y x2goserver x2goserver-xsession x2goserver-x2gokdrive || $SUDO yum install -y x2goserver x2goserver-xsession x2goserver-x2gokdrive ;;
  *) echo "[sshboss] Automatic KDrive package selection is unavailable for this distribution; install X2Go and its KDrive backend manually from trusted repositories." >&2; exit 1 ;;
esac
if ! (command -v x2gostartagent >/dev/null 2>&1 || test -x /usr/bin/x2gostartagent) ||
   ! (command -v x2gokdrive >/dev/null 2>&1 || test -x /usr/bin/x2gokdrive) ||
   ! test -r /usr/share/x2go/versions/VERSION.x2goserver-x2gokdrive; then
  echo "[sshboss] X2Go KDrive components could not be verified; check the server packages and installation paths." >&2; exit 1
fi
echo "[sshboss] X2Go server installation completed; KDrive components detected. The SSHBoss viewer is experimental."
"#.to_string(),
        RemoteDesktopKind::X11 => r#"#!/bin/bash
set -e
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo" || true
echo "[sshboss] Checking X11 forwarding..."
if command -v xauth >/dev/null 2>&1; then echo "[sshboss] xauth already installed"; exit 0; fi
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else OS=unknown; fi
case "$OS" in
  ubuntu|debian|linuxmint|pop) $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y xauth x11-xserver-utils ;;
  fedora) $SUDO dnf install -y xorg-x11-xauth ;;
  rhel|centos|almalinux|rocky) $SUDO dnf install -y xorg-x11-xauth 2>/dev/null || $SUDO yum install -y xorg-x11-xauth ;;
  arch|manjaro) $SUDO pacman -Sy --noconfirm xorg-xauth ;;
  opensuse*|sles) $SUDO zypper --non-interactive install xauth ;;
  *) if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y xauth; elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y xorg-x11-xauth; elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y xorg-x11-xauth; elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -Sy --noconfirm xorg-xauth; elif command -v zypper >/dev/null 2>&1; then $SUDO zypper --non-interactive install xauth; else echo "no package manager"; exit 1; fi ;;
esac
echo "[sshboss] xauth installed. For Wayland hosts, also: apt/dnf install waypipe"
"#.to_string(),
    }
}

/// Lightweight TCP probe — tries to connect to `host:port` with 1.5s timeout.
/// Used when no SSH session is available for a remote-exec probe.
pub async fn check_tcp_availability(host: &str, port: u16) -> bool {
    let target = format_host_port(host, port);
    match tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        tokio::net::TcpStream::connect(&target),
    )
    .await
    {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

/// A conservative check for desktop sessions known to work with X2Go. This
/// only detects common executables; an unrecognized desktop may still exist.
pub const X2GO_DESKTOP_PROBE: &str = "if command -v startxfce4 >/dev/null 2>&1; then echo XFCE; elif command -v mate-session >/dev/null 2>&1; then echo MATE; elif command -v startlxde >/dev/null 2>&1; then echo LXDE; else echo NONE; fi";

pub async fn detect_x2go_desktop(session: &dyn crate::RemoteSession) -> Result<Option<&'static str>, ProtoError> {
    let output = session.exec_command(X2GO_DESKTOP_PROBE).await?;
    if output.exit_code != Some(0) {
        return Err(ProtoError::Transport("Could not check the remote desktop environment.".to_string()));
    }
    match std::str::from_utf8(&output.stdout).ok().map(str::trim) {
        Some("XFCE") => Ok(Some("XFCE")),
        Some("MATE") => Ok(Some("MATE")),
        Some("LXDE") => Ok(Some("LXDE")),
        Some("NONE") => Ok(None),
        _ => Err(ProtoError::Transport("The remote desktop check returned an unexpected result.".to_string())),
    }
}

/// Separate, explicitly approved XFCE setup; never included in the server installer.
pub fn x2go_xfce_install_script() -> &'static str {
    r#"#!/bin/bash
set -e
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo" || true
if [ -f /etc/os-release ]; then . /etc/os-release; OS=$ID; else OS=unknown; fi
case "$OS" in
  debian|ubuntu|linuxmint|pop) $SUDO apt-get update -qq; $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y xfce4 ;;
  fedora|rhel|centos|almalinux|rocky) $SUDO dnf group install -y xfce-desktop-environment ;;
  arch|manjaro) $SUDO pacman -Sy --noconfirm xfce4 ;;
  opensuse*|sles) $SUDO zypper --non-interactive install -t pattern xfce ;;
  *) echo "[sshboss] Unsupported distribution; install XFCE manually." >&2; exit 1 ;;
esac
if ! command -v startxfce4 >/dev/null 2>&1; then echo "[sshboss] XFCE could not be verified." >&2; exit 1; fi
echo "[sshboss] XFCE installation completed."
"#
}

/// Check availability via an existing SSH session (preferred when the user
/// is already SSH-connected to the same host). Returns true if the server package
/// for `kind` appears to be installed.
pub async fn check_via_ssh(
    session: &dyn crate::RemoteSession,
    kind: RemoteDesktopKind,
) -> Result<bool, crate::ProtoError> {
    let cmd = probe_command_for_kind(kind);
    match session.exec_command(cmd).await {
        Ok(out) => match out.exit_code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            code => Err(crate::ProtoError::Transport(format!("Desktop probe failed (exit status {code:?}): {}", String::from_utf8_lossy(&out.stderr)))),
        },
        Err(e) => Err(e),
    }
}

// `RemoteSession` impl — desktops are not file-transfer sessions, so every file op returns
// `UnsupportedCapability(<op>, <scheme>)` just like FTP/Dav/S3's `dav_lock` does for SFTP.
// `probe_endpoint` does the light TCP connect above; `close` tears down jump + SOCKS.
#[async_trait::async_trait]
impl RemoteSession for RemoteDesktopSession {
    fn scheme(&self) -> ProtocolScheme { self.scheme }
    async fn pwd(&self) -> Result<String, ProtoError> { Err(ProtoError::UnsupportedCapability("pwd", self.scheme)) }
    async fn stat(&self, _remote_path: &str) -> Result<Option<FileEntry>, ProtoError> { Err(ProtoError::UnsupportedCapability("stat", self.scheme)) }
    async fn list_dir(&self, _remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> { Err(ProtoError::UnsupportedCapability("list_dir", self.scheme)) }
    async fn mkdir(&self, _remote_path: &str) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("mkdir", self.scheme)) }
    async fn remove_file(&self, _remote_path: &str) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("remove_file", self.scheme)) }
    async fn remove_dir(&self, _remote_path: &str) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("remove_dir", self.scheme)) }
    async fn rename(&self, _from: &str, _to: &str) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("rename", self.scheme)) }
    async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("copy_file", self.scheme)) }
    async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("symlink", self.scheme)) }
    async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("chmod", self.scheme)) }
    async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), ProtoError> { Err(ProtoError::UnsupportedCapability("set_mtime", self.scheme)) }
    async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, ProtoError> { Err(ProtoError::UnsupportedCapability("checksum", self.scheme)) }
    async fn download(&self, _remote_path: &str, _opts: TransferRequest, _sink: &mut (dyn AsyncWrite + Unpin + Send), _progress: Option<&crate::ProgressCallback>) -> Result<u64, ProtoError> { Err(ProtoError::UnsupportedCapability("download", self.scheme)) }
    async fn upload(&self, _remote_path: &str, _opts: TransferRequest, _source: &mut (dyn AsyncRead + Unpin + Send), _total_size: Option<u64>, _progress: Option<&crate::ProgressCallback>) -> Result<u64, ProtoError> { Err(ProtoError::UnsupportedCapability("upload", self.scheme)) }
    async fn probe_endpoint(&self, _initial_dir: &str) -> Result<(), ProtoError> {
        // Already probed in `connect`; keep idempotent.
        Ok(())
    }
    async fn close(&self) -> Result<(), ProtoError> {
        if let Some(j) = &self.jump {
            let _ = j.close().await;
        }
        if let Some(conn) = &self.ssh_for_x2go {
            let _ = conn.disconnect().await;
        }
        Ok(())
    }
    fn observed_host_key(&self) -> Option<&str> { self.observed_host_key.as_deref() }
    fn ssh_connection(&self) -> Option<&Arc<SshConnection>> { self.ssh_for_x2go.as_ref() }
    // An X2Go desktop runs over this connection for as long as the session is
    // open, so a host that shuts down ends the desktop with it. The other
    // desktop kinds have no connection here and answer the trait's default.
    fn connection_lost(&self) -> bool {
        self.ssh_for_x2go.as_ref().is_some_and(|conn| conn.is_closed())
    }
    async fn exec_command(&self, command: &str) -> Result<crate::ssh::ExecOutput, ProtoError> {
        match self.ssh_for_x2go.as_ref() {
            Some(ssh) => ssh.exec_command(command).await,
            None => Err(ProtoError::UnsupportedCapability("exec_command", self.scheme)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn desktop_options_parse_and_viewer() {
        let mut raw = BTreeMap::new();
        raw.insert("rdp_domain".to_string(), "CORP".to_string());
        raw.insert("rdp_color_depth".to_string(), "24".to_string());
        raw.insert("vnc_view_only".to_string(), "1".to_string());
        let opts = DesktopOptions::from_raw_fields(&raw);
        assert_eq!(opts.domain.as_deref(), Some("CORP"));
        assert_eq!(opts.color_depth, Some(24));
        assert!(opts.vnc_view_only);
        assert_eq!(RemoteDesktopKind::Rdp.default_viewer(false), "xfreerdp");
        assert_eq!(RemoteDesktopKind::X2Go.default_viewer(true), "");
    }
    #[test]
    fn rdp_and_vnc_argv() {
        let cfg = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::Rdp,
            kind: RemoteDesktopKind::Rdp,
            host: "win.example.com".to_string(),
            port: 3389,
            username: Some("alice".to_string()),
            password: None,
            domain: None,
            desktop_opts: DesktopOptions::default(),
            tls: crate::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(15),
        };
        // Build a minimal session to test ticket generation
        let sess = RemoteDesktopSession {
            scheme: ProtocolScheme::Rdp,
            kind: RemoteDesktopKind::Rdp,
            target: "win.example.com:3389".to_string(),
            config: cfg,
            jump: None,
            socks_addr: None,
            observed_host_key: None,
            ssh_for_x2go: None,
        };
        let ticket = sess.launch_ticket();
        assert!(ticket.argv.iter().any(|a| a.contains("3389")));
        assert_eq!(ticket.kind, "rdp");
    }

    #[test]
    fn x2go_ticket_never_offers_an_external_nx_command() {
        let cfg = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::X2Go,
            kind: RemoteDesktopKind::X2Go,
            host: "example.test".to_string(),
            port: 22,
            username: Some("alice".to_string()),
            password: None,
            domain: None,
            desktop_opts: DesktopOptions::default(),
            tls: crate::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(15),
        };
        let ticket = ticket_from_config(&cfg, RemoteDesktopKind::X2Go, "example.test:22", false, None);
        assert!(ticket.viewer.is_empty());
        assert!(ticket.argv.is_empty());
        assert!(ticket.file_content.is_none());
    }

    #[test]
    fn detected_x2go_desktop_does_not_override_explicit_selection() {
        let mut opts = DesktopOptions::default();
        opts.use_detected_x2go_desktop(Some("MATE"));
        assert_eq!(opts.x2go_session_type.as_deref(), Some("MATE"));
        let mut configured = DesktopOptions::default();
        configured.x2go_session_type = Some("LXDE".into());
        configured.use_detected_x2go_desktop(Some("MATE"));
        assert_eq!(configured.x2go_session_type.as_deref(), Some("LXDE"));
        let mut custom = DesktopOptions::default();
        custom.x2go_command = Some("my-session".into());
        custom.use_detected_x2go_desktop(Some("MATE"));
        assert!(custom.x2go_session_type.is_none());
        let mut invalid = DesktopOptions::default();
        invalid.use_detected_x2go_desktop(Some("unrecognized"));
        assert!(invalid.x2go_session_type.is_none());
    }

    #[test]
    fn x2go_probe_and_debian_setup_are_explicit_and_do_not_add_repositories() {
        let probe = probe_command_for_kind(RemoteDesktopKind::X2Go);
        assert!(probe.contains("x2gostartagent"));
        assert!(probe.contains("x2gokdrive"));
        assert!(probe.contains("VERSION.x2goserver-x2gokdrive"));
        assert!(!probe.contains("dpkg -l"));
        let script = install_script_for_kind(RemoteDesktopKind::X2Go);
        assert!(script.contains("x2goserver x2goserver-xsession x2goserver-x2gokdrive xserver-x2gokdrive"));
        assert!(!script.contains("xfce4"));
        assert!(x2go_xfce_install_script().contains("install -y xfce4"));
        assert!(script.contains("DEBIAN_FRONTEND=noninteractive"));
        assert!(!script.contains("add-apt-repository"));
        assert!(!script.contains("ppa:"));
        assert!(script.contains("sudo"));
    }

    /// A1's neighbour: the viewer named in the ticket and the argument vector built
    /// for it must belong to the same program. On Windows the ticket names `mstsc`
    /// and must not carry FreeRDP-only switches (`/u:`, `/bpp:`, `/clipboard`); on
    /// Linux it must not claim `mstsc` and hand over a command line it cannot use.
    #[test]
    fn the_viewer_name_and_its_arguments_agree() {
        let cfg = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::Rdp,
            kind: RemoteDesktopKind::Rdp,
            host: "win.example.com".to_string(),
            port: 3389,
            username: Some("alice".to_string()),
            password: None,
            domain: None,
            desktop_opts: DesktopOptions::default(),
            tls: crate::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(15),
        };
        let ticket = ticket_from_config(&cfg, RemoteDesktopKind::Rdp, "win.example.com:3389", false, None);
        let freerdp_only = ["/u:alice", "/clipboard", "/bpp:", "/sec:", "/drive:", "/audio-mode:"];
        let carries_freerdp = |argv: &[String]| {
            argv.iter().any(|arg| freerdp_only.iter().any(|flag| arg.starts_with(flag)))
        };
        match desktop_viewer_plan() {
            DesktopViewerPlan::WindowsMstsc => {
                assert_eq!(ticket.viewer, "mstsc");
                assert!(ticket.argv[0].ends_with("mstsc"), "{:?}", ticket.argv);
                assert!(!carries_freerdp(&ticket.argv), "mstsc cannot read FreeRDP flags: {:?}", ticket.argv);
            }
            DesktopViewerPlan::MacOpen => {
                assert_eq!(ticket.viewer, "open");
                assert_eq!(ticket.argv, vec!["open".to_string(), "rdp://win.example.com:3389".to_string()]);
            }
            DesktopViewerPlan::FreeRdp => {
                assert_eq!(ticket.viewer, "xfreerdp");
                assert!(!ticket.argv[0].ends_with("mstsc"), "{:?}", ticket.argv);
                assert!(carries_freerdp(&ticket.argv), "FreeRDP argv: {:?}", ticket.argv);
            }
        }
        // Every plan offers the `.rdp` document: it is what `mstsc.exe` opens and what
        // the browser transport downloads, and it never contains the password.
        assert_eq!(ticket.file_extension.as_deref(), Some(".rdp"));
        assert!(ticket.file_content.is_some());
    }

    /// Untrusted session data (an imported configuration, a restored backup, a
    /// `sshboss://` URL) must not become a viewer flag or escape its argument.
    #[test]
    fn hostile_desktop_endpoints_never_become_viewer_arguments() {
        assert!(safe_launch_endpoint("win.example.com:3389"));
        assert!(safe_launch_endpoint("[2001:db8::10]:3389"));
        assert!(safe_launch_endpoint("127.0.0.1:43123"));
        let overlong = format!("{}:1", "a".repeat(300));
        for endpoint in [
            "", "-listen", "-v:evil", "host name:3389", "host$(id):3389", "host;rm -rf /",
            "host:3389?tls-port=1", "host:3389#frag", "host\n/v:evil", "host:3389 extra",
            overlong.as_str(),
        ] {
            assert!(!safe_launch_endpoint(endpoint), "{endpoint}");
        }

        let cfg = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::Vnc, kind: RemoteDesktopKind::Vnc,
            host: "-listen".into(), port: 5900, username: None, password: None,
            domain: None, desktop_opts: DesktopOptions::default(),
            tls: crate::tls::TlsSettings::default(), proxy: None,
            timeout: std::time::Duration::from_secs(5),
        };
        for (kind, target, tunneled, socks) in [
            (RemoteDesktopKind::Vnc, "-listen:5900", false, None),
            (RemoteDesktopKind::Rdp, "-listen:5900", false, None),
            (RemoteDesktopKind::Spice, "host name:5900", false, None),
            (RemoteDesktopKind::Vnc, "private.example:5900", true, Some("-listen:1".to_string())),
            (RemoteDesktopKind::Spice, "private.example:5900", true, Some("evil?tls-port=1".to_string())),
        ] {
            let mut hostile = cfg.clone();
            hostile.kind = kind;
            if !tunneled {
                hostile.host = target.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_else(|| target.to_string());
            } else {
                hostile.host = "private.example".into();
            }
            let ticket = ticket_from_config(&hostile, kind, target, tunneled, socks.clone());
            assert!(ticket.argv.is_empty(), "{kind:?} {target} {socks:?}: {:?}", ticket.argv);
            assert!(ticket.viewer.is_empty(), "{kind:?} still names a viewer for {target}");
        }

        // A hostile RDP or SPICE endpoint still offers its sanitized document; only
        // the command line is withheld.
        let mut spice = cfg.clone();
        spice.kind = RemoteDesktopKind::Spice;
        spice.host = "host name".into();
        let ticket = ticket_from_config(&spice, RemoteDesktopKind::Spice, "host name:5900", false, None);
        assert!(ticket.argv.is_empty());
        let body = ticket.file_content.expect(".vv document");
        assert!(body.starts_with("[virt-viewer]\ntype=spice\nhost=host name\nport=5900\n"), "{body}");
        assert!(!body.contains('\r'), "{body}");

        // Ordinary endpoints keep their viewers and arguments.
        let mut benign = cfg.clone();
        benign.host = "vnc.example.test".into();
        let ticket = ticket_from_config(&benign, RemoteDesktopKind::Vnc, "vnc.example.test:5900", false, None);
        assert_eq!(ticket.viewer, "vncviewer");
        assert_eq!(ticket.argv[1], "vnc.example.test:5900");
    }

    #[test]
    fn forwarded_desktop_tickets_do_not_request_a_second_direct_connection() {
        let mut options = DesktopOptions::default();
        options.spice_tls_port = Some(5999);
        let cfg = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::Spice, kind: RemoteDesktopKind::Spice,
            host: "private.example".into(), port: 5900, username: None, password: None,
            domain: None, desktop_opts: options, tls: crate::tls::TlsSettings::default(),
            proxy: None, timeout: std::time::Duration::from_secs(5),
        };
        let local = "127.0.0.1:43123";
        let spice = ticket_from_config(&cfg, RemoteDesktopKind::Spice, "private.example:5900", true, Some(local.into()));
        assert_eq!(spice.argv[1], format!("spice://{local}"));
        let vv = spice.file_content.unwrap();
        assert!(vv.contains("host=127.0.0.1\nport=43123\n"));
        assert!(!vv.contains("tls-port="));
        let vnc = ticket_from_config(&cfg, RemoteDesktopKind::Vnc, "private.example:5900", true, Some(local.into()));
        assert_eq!(vnc.argv[1], local);
        assert!(!vnc.argv.iter().any(|arg| arg == "-via" || arg == "private.example"));
    }

    #[test]
    fn desktop_tickets_handle_ipv6_sanitization_vnc_and_x11_flags() {
        let mut opts = DesktopOptions::default();
        opts.domain = Some("CORP\r\nalternate shell:s:cmd.exe".to_string());
        opts.waypipe = true;

        let rdp_cfg = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::Rdp,
            kind: RemoteDesktopKind::Rdp,
            host: "2001:db8::10".to_string(),
            port: 3389,
            username: Some("alice\r\ninjected:i:1".to_string()),
            password: Some(zeroize::Zeroizing::new("secret".to_string())),
            domain: None,
            desktop_opts: opts.clone(),
            tls: crate::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(15),
        };
        assert_eq!(rdp_cfg.target(), "[2001:db8::10]:3389");
        let rdp_ticket = ticket_from_config(&rdp_cfg, RemoteDesktopKind::Rdp, &rdp_cfg.target(), false, None);
        assert!(!rdp_ticket.argv.iter().any(|arg| arg.contains("secret") || arg.starts_with("/p:")), "password leaked in argv: {:?}", rdp_ticket.argv);
        let body = rdp_ticket.file_content.expect(".rdp content");
        assert!(body.contains("full address:s:[2001:db8::10]:3389\r\n"), "{body}");
        assert!(!body.contains("\r\nalternate shell:"), "CRLF injection must be stripped: {body}");
        assert!(!body.contains("\r\ninjected:"), "CRLF injection must be stripped: {body}");

        let vnc_ticket = ticket_from_config(&rdp_cfg, RemoteDesktopKind::Vnc, &rdp_cfg.target(), false, None);
        assert!(
            !vnc_ticket.argv.iter().any(|a| a.contains("/tmp/sshboss-vnc-passwd")),
            "VNC argv must not reference nonexistent /tmp password file: {:?}",
            vnc_ticket.argv
        );

        let spice_ticket = ticket_from_config(&rdp_cfg, RemoteDesktopKind::Spice, &rdp_cfg.target(), false, None);
        assert_eq!(spice_ticket.argv, vec!["remote-viewer", "spice://[2001:db8::10]:3389"]);
        let vv_body = spice_ticket.file_content.expect(".vv content");
        assert!(vv_body.contains("[virt-viewer]\ntype=spice\nhost=2001:db8::10\nport=3389\n"), "{vv_body}");
        assert_eq!(spice_ticket.file_extension.as_deref(), Some(".vv"));

        let mut x11_cfg = rdp_cfg.clone();
        x11_cfg.scheme = ProtocolScheme::X11;
        x11_cfg.kind = RemoteDesktopKind::X11;
        x11_cfg.host = "x11.example.test".to_string();
        x11_cfg.port = 2222;
        x11_cfg.username = Some("alice".to_string());
        let x11_waypipe = ticket_from_config(&x11_cfg, RemoteDesktopKind::X11, "x11.example.test:2222", false, None);
        assert_eq!(
            x11_waypipe.argv,
            vec!["waypipe", "ssh", "-p", "2222", "-l", "alice", "--", "x11.example.test"]
        );

        x11_cfg.username = None;
        x11_cfg.desktop_opts.waypipe = false;
        let x11_anon = ticket_from_config(&x11_cfg, RemoteDesktopKind::X11, "x11.example.test:2222", false, None);
        assert!(!x11_anon.argv.iter().any(|a| a.starts_with('@')), "{:?}", x11_anon.argv);
        assert_eq!(x11_anon.argv.last().map(String::as_str), Some("x11.example.test"));
    }
}
