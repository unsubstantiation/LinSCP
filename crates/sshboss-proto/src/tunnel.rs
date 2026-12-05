//! SSH jump-host (`direct-tcpip`) tunnel, loopback SOCKS5h relay for non-SSH
//! destinations (FTP/FTPS/WebDAV/S3), and strict `-L`/`-R`/`-D` tunnel spec
//! parser porting `SshTunnel.{h,cpp}`.

use std::sync::Arc;

use rand::RngCore;
use subtle::ConstantTimeEq;
use russh::client;
use russh::ChannelStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::proxy::parse_socks5_connect_request;
use crate::ssh::{SshConnectConfig, SshConnection};
use crate::ProtoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelType {
    Local,
    Remote,
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTunnelSpec {
    pub kind: TunnelType,
    pub bind_address: String,
    pub bind_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

fn parse_strict_port(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: u32 = text.parse().ok()?;
    if (1..=65535).contains(&val) {
        Some(val as u16)
    } else {
        None
    }
}

fn split_tunnel_tokens(spec: &str) -> Result<Vec<String>, ProtoError> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_brackets = false;
    for ch in spec.chars() {
        match ch {
            '[' if !in_brackets && cur.is_empty() => {
                in_brackets = true;
            }
            ']' if in_brackets => {
                in_brackets = false;
            }
            ':' if !in_brackets => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if in_brackets {
        return Err(ProtoError::Transport(format!(
            "Unclosed '[' in tunnel specification '{spec}'."
        )));
    }
    parts.push(cur);
    Ok(parts)
}

/// Parses an `ssh(1)`-style `-L`, `-R`, or `-D` forwarding specification with
/// strict port and host checks matching `ParseTunnelSpec` in `SshTunnel.cpp`.
pub fn parse_tunnel_spec(spec: &str, kind: TunnelType) -> Result<SshTunnelSpec, ProtoError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ProtoError::Transport(
            "Tunnel specification is empty.".to_string(),
        ));
    }
    let parts = split_tunnel_tokens(trimmed)?;
    match kind {
        TunnelType::Dynamic => match parts.as_slice() {
            [port_str] => {
                let bind_port = parse_strict_port(port_str).ok_or_else(|| {
                    ProtoError::Transport(format!("Invalid dynamic tunnel port '{port_str}'."))
                })?;
                Ok(SshTunnelSpec {
                    kind,
                    bind_address: String::new(),
                    bind_port,
                    remote_host: String::new(),
                    remote_port: 0,
                })
            }
            [bind_addr, port_str] => {
                let bind_port = parse_strict_port(port_str).ok_or_else(|| {
                    ProtoError::Transport(format!("Invalid dynamic tunnel port '{port_str}'."))
                })?;
                Ok(SshTunnelSpec {
                    kind,
                    bind_address: bind_addr.clone(),
                    bind_port,
                    remote_host: String::new(),
                    remote_port: 0,
                })
            }
            _ => Err(ProtoError::Transport(format!(
                "Invalid dynamic tunnel specification '{trimmed}' (expected [bind:]port)."
            ))),
        },
        TunnelType::Local | TunnelType::Remote => match parts.as_slice() {
            [bport, rhost, rport] => {
                let bind_port = parse_strict_port(bport).ok_or_else(|| {
                    ProtoError::Transport(format!("Invalid tunnel bind port '{bport}'."))
                })?;
                let remote_port = parse_strict_port(rport).ok_or_else(|| {
                    ProtoError::Transport(format!("Invalid tunnel destination port '{rport}'."))
                })?;
                if rhost.trim().is_empty() || rhost == "*" {
                    return Err(ProtoError::Transport(
                        "Tunnel destination host must not be empty or '*'.".to_string(),
                    ));
                }
                Ok(SshTunnelSpec {
                    kind,
                    bind_address: String::new(),
                    bind_port,
                    remote_host: rhost.clone(),
                    remote_port,
                })
            }
            [bind_addr, bport, rhost, rport] => {
                let bind_port = parse_strict_port(bport).ok_or_else(|| {
                    ProtoError::Transport(format!("Invalid tunnel bind port '{bport}'."))
                })?;
                let remote_port = parse_strict_port(rport).ok_or_else(|| {
                    ProtoError::Transport(format!("Invalid tunnel destination port '{rport}'."))
                })?;
                if rhost.trim().is_empty() || rhost == "*" {
                    return Err(ProtoError::Transport(
                        "Tunnel destination host must not be empty or '*'.".to_string(),
                    ));
                }
                Ok(SshTunnelSpec {
                    kind,
                    bind_address: bind_addr.clone(),
                    bind_port,
                    remote_host: rhost.clone(),
                    remote_port,
                })
            }
            _ => Err(ProtoError::Transport(format!(
                "Invalid tunnel specification '{trimmed}' (expected [bind:]port:host:hostport)."
            ))),
        },
    }
}

pub fn tunnel_ssh_flags(spec: &SshTunnelSpec) -> String {
    let bind_prefix = if spec.bind_address.is_empty() {
        String::new()
    } else if spec.bind_address.contains(':') {
        format!("[{}]:", spec.bind_address)
    } else {
        format!("{}:", spec.bind_address)
    };
    match spec.kind {
        TunnelType::Dynamic => format!("-D {}{}", bind_prefix, spec.bind_port),
        TunnelType::Local => {
            let rhost = if spec.remote_host.contains(':') {
                format!("[{}]", spec.remote_host)
            } else {
                spec.remote_host.clone()
            };
            format!(
                "-L {}{}:{}:{}",
                bind_prefix, spec.bind_port, rhost, spec.remote_port
            )
        }
        TunnelType::Remote => {
            let rhost = if spec.remote_host.contains(':') {
                format!("[{}]", spec.remote_host)
            } else {
                spec.remote_host.clone()
            };
            format!(
                "-R {}{}:{}:{}",
                bind_prefix, spec.bind_port, rhost, spec.remote_port
            )
        }
    }
}

/// Active loopback SOCKS5h relay forwarding every accepted `CONNECT` over a
/// fresh `direct-tcpip` channel on an authenticated bastion `SshConnection`.
pub struct Socks5JumpRelay {
    local_port: u16,
    password: String,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl Socks5JumpRelay {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Credentials are generated per relay and stay in the client process.
    pub fn proxy_config(&self) -> crate::proxy::ProxyConfig {
        let mut proxy = crate::proxy::ProxyConfig::socks5_loopback(self.local_port);
        proxy.username = Some("sshboss".to_string());
        proxy.password = Some(self.password.clone());
        proxy
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_task.await;
    }
}

/// Authenticated SSH jump-host (bastion) session capable of opening private
/// in-memory `direct-tcpip` streams (for SFTP/SCP/SSH) or a loopback-only
/// SOCKS5h relay (for FTP/FTPS/WebDAV/S3).
type TunnelWatchSignal = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

pub struct SshJumpTunnel {
    ssh: Arc<SshConnection>,
    watcher_thread: std::sync::Mutex<Option<(TunnelWatchSignal, std::thread::JoinHandle<()>)>>,
}

impl SshJumpTunnel {
    pub async fn connect(mut bastion_cfg: SshConnectConfig) -> Result<Self, ProtoError> {
        bastion_cfg.role = "tunnel".to_string();
        let ssh = SshConnection::connect(&bastion_cfg)
            .await
            .map_err(|err| match err {
                ProtoError::HostKeyChallengeRequired { .. }
                | ProtoError::WeakHostKeyPolicy(_) => err,
                other => ProtoError::Transport(format!("SSH tunnel: {other}")),
            })?;
        let sig: TunnelWatchSignal =
            Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let sig_bg = Arc::clone(&sig);
        let handle = std::thread::Builder::new()
            .name("sshboss-tunnel".to_string())
            .spawn(move || {
                let (lock, cvar) = &*sig_bg;
                if let Ok(mut done) = lock.lock() {
                    while !*done {
                        let Ok(next) = cvar.wait(done) else {
                            break;
                        };
                        done = next;
                    }
                }
            })
            .ok()
            .map(|jh| (sig, jh));
        Ok(Self {
            ssh: Arc::new(ssh),
            watcher_thread: std::sync::Mutex::new(handle),
        })
    }

    fn stop_watcher(&self) {
        if let Ok(mut guard) = self.watcher_thread.lock() {
            if let Some((sig, jh)) = guard.take() {
                let (lock, cvar) = &*sig;
                if let Ok(mut done) = lock.lock() {
                    *done = true;
                    cvar.notify_all();
                }
                let _ = jh.join();
            }
        }
    }

    pub fn observed_fingerprint(&self) -> &str {
        self.ssh.observed_fingerprint()
    }

    /// Opens an in-memory `direct-tcpip` stream to `dest_host:dest_port` with
    /// zero listening TCP sockets when `local_port == 0`. If `local_port > 0`,
    /// binds `127.0.0.1:<local_port>` for that single connection so local
    /// firewall rules naming `TunnelLocalPortNumber` observe it.
    pub async fn open_destination_stream(
        &self,
        dest_host: &str,
        dest_port: u16,
        local_port: u16,
    ) -> Result<Box<dyn sshboss_platform::AsyncStream>, ProtoError> {
        if local_port == 0 {
            let stream: ChannelStream<client::Msg> =
                self.ssh.open_direct_tcpip_stream(dest_host, dest_port).await?;
            return Ok(Box::new(stream));
        }

        let listener = TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| {
                ProtoError::Transport(format!(
                    "Cannot listen on the tunnel local port 127.0.0.1:{local_port}: {e}"
                ))
            })?;
        let bound_addr = listener.local_addr().map_err(|e| {
            ProtoError::Transport(format!("Failed to read local tunnel address: {e}"))
        })?;
        // Reserve the client's source port before accepting. A different local
        // process must not win the accept race and receive the SSH stream.
        let socket = tokio::net::TcpSocket::new_v4().map_err(|e| ProtoError::Transport(e.to_string()))?;
        socket.bind("127.0.0.1:0".parse().expect("loopback address"))
            .map_err(|e| ProtoError::Transport(e.to_string()))?;
        let expected_peer = socket.local_addr().map_err(|e| ProtoError::Transport(e.to_string()))?;
        let ssh = Arc::clone(&self.ssh);
        let target_host = dest_host.to_string();
        tokio::spawn(async move {
            let accept_client = async {
                loop {
                    let (accepted, peer) = listener.accept().await?;
                    if peer == expected_peer { return Ok::<_, std::io::Error>(accepted); }
                }
            };
            if let Ok(Ok(mut accepted)) = tokio::time::timeout(std::time::Duration::from_secs(10), accept_client).await {
                drop(listener);
                if let Ok(mut remote) = ssh.open_direct_tcpip_stream(&target_host, dest_port).await {
                    let _ = tokio::io::copy_bidirectional(&mut accepted, &mut remote).await;
                }
            }
        });
        let client_sock = socket.connect(bound_addr).await.map_err(|e| {
            ProtoError::Transport(format!("Failed to connect local jump port: {e}"))
        })?;
        let _ = client_sock.set_nodelay(true);
        Ok(Box::new(client_sock))
    }

    /// Starts a loopback-only (`127.0.0.1`) SOCKS5h listener whose `CONNECT`
    /// requests each open a fresh `direct-tcpip` channel on the jump host.
    pub async fn start_socks5_relay(&self, local_port: u16) -> Result<Socks5JumpRelay, ProtoError> {
        let listener = TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| {
                ProtoError::Transport(format!(
                    "Cannot listen on the tunnel local port 127.0.0.1:{local_port}: {e}"
                ))
            })?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| ProtoError::Transport(format!("SOCKS5 local_addr failed: {e}")))?
            .port();

        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let password = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let relay_password = Arc::new(password.clone());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let ssh = Arc::clone(&self.ssh);

        let accept_task = tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        // Bound unauthenticated clients and handshake lifetime.
                        if clients.len() >= 128 { continue; }
                        let ssh_conn = Arc::clone(&ssh);
                        let password = Arc::clone(&relay_password);
                        clients.spawn(async move {
                            let _ = handle_socks5_jump_client(stream, ssh_conn, &password).await;
                        });
                    }
                }
            }
            clients.abort_all();
            while clients.join_next().await.is_some() {}
        });

        Ok(Socks5JumpRelay {
            local_port: actual_port,
            password,
            shutdown_tx,
            accept_task,
        })
    }

    pub async fn close(&self) -> Result<(), ProtoError> {
        let res = self.ssh.disconnect().await;
        self.stop_watcher();
        res
    }
}

impl Drop for SshJumpTunnel {
    fn drop(&mut self) {
        self.stop_watcher();
    }
}

/// How many relayed streams the external-desktop forward will hold at once.
///
/// The listener takes unauthenticated loopback clients - any local process can
/// connect while the forward is open - and every relayed stream holds an SSH
/// channel, so an unbounded accept loop would let one local process exhaust the
/// connection's channels and starve the user's own sessions. Real viewers open a
/// handful of streams; the SOCKS5h relay above caps at 128 for the same reason.
const MAX_LOCAL_FORWARD_CLIENTS: usize = 64;

/// Loopback (`127.0.0.1:<port>`) port-forwarding relay backed by an active
/// `SshConnection`, used for external remote-desktop viewers (e.g. Android
/// RDP/VNC/SPICE viewers) over SSH tunnels with an automatic idle lease.
pub struct LocalForwardRelay {
    local_port: u16,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl LocalForwardRelay {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LocalForwardRelay {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub async fn start_local_forward_relay(
    ssh: Arc<SshConnection>,
    remote_host: String,
    remote_port: u16,
    idle_lease: std::time::Duration,
) -> Result<LocalForwardRelay, ProtoError> {
    start_local_forward_relay_with_connector(idle_lease, move || {
        let ssh_conn = Arc::clone(&ssh);
        let host = remote_host.clone();
        async move {
            let remote = ssh_conn.open_direct_tcpip_stream(&host, remote_port).await?;
            let boxed: Box<dyn sshboss_platform::AsyncStream> = Box::new(remote);
            Ok(boxed)
        }
    })
    .await
}

pub async fn start_local_forward_relay_with_connector<F, Fut>(
    idle_lease: std::time::Duration,
    connector: F,
) -> Result<LocalForwardRelay, ProtoError>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Box<dyn sshboss_platform::AsyncStream>, ProtoError>>
        + Send
        + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| {
        ProtoError::Transport(format!("Cannot bind local desktop forwarder on 127.0.0.1: {e}"))
    })?;
    let local_port = listener
        .local_addr()
        .map_err(|e| ProtoError::Transport(format!("Cannot query local forwarder port: {e}")))?
        .port();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let active_clients = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_clients = Arc::clone(&active_clients);
    let connector = Arc::new(connector);

    let accept_task = tokio::spawn(async move {
        let mut deadline = tokio::time::Instant::now() + idle_lease;
        // A relayed connection must not outlive the listener. The forward has no
        // authentication of its own, so a stream accepted here - the viewer's or
        // any other local process's - is the only thing keeping an unauthenticated
        // path to the desktop open. Shutting the relay down aborts those streams
        // instead of detaching them, and finished ones are reaped so the set stays
        // bounded on a long-lived forward.
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline), if accept_clients.load(std::sync::atomic::Ordering::SeqCst) == 0 => {
                    break;
                }
                Some(_) = clients.join_next(), if !clients.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((mut stream, _peer)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    // Refuse beyond the cap instead of queuing: a viewer that
                    // needs more than this is not a viewer, and the stream is
                    // closed by being dropped here.
                    if clients.len() >= MAX_LOCAL_FORWARD_CLIENTS {
                        continue;
                    }
                    deadline = tokio::time::Instant::now() + idle_lease;
                    let connect_fn = Arc::clone(&connector);
                    let counter = Arc::clone(&accept_clients);
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    clients.spawn(async move {
                        if let Ok(mut remote) = connect_fn().await {
                            let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
                        }
                        counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    });
                }
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
    });

    Ok(LocalForwardRelay {
        local_port,
        shutdown_tx,
        accept_task: Some(accept_task),
    })
}

async fn authenticate_jump_client<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    password: &str,
) -> Result<(), ProtoError> {
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    if greet[0] != 0x05 || greet[1] == 0 {
        return Err(ProtoError::Transport("Invalid SOCKS5 greeting.".to_string()));
    }
    let mut methods = vec![0u8; greet[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    if !methods.contains(&0x02) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err(ProtoError::Transport("Jump relay requires authentication.".to_string()));
    }
    stream.write_all(&[0x05, 0x02]).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    if header[0] != 1 || header[1] == 0 { return Err(ProtoError::Transport("Invalid jump relay authentication.".into())); }
    let mut user = vec![0u8; header[1] as usize];
    stream.read_exact(&mut user).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut supplied = zeroize::Zeroizing::new(vec![0u8; len[0] as usize]);
    stream.read_exact(&mut supplied).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    let accepted = user.as_slice().ct_eq(b"sshboss").unwrap_u8() == 1
        && supplied.as_slice().ct_eq(password.as_bytes()).unwrap_u8() == 1;
    stream.write_all(&[1, if accepted { 0 } else { 1 }]).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
    if !accepted { return Err(ProtoError::Transport("Jump relay authentication failed.".into())); }
    Ok(())
}

async fn handle_socks5_jump_client(
    mut stream: TcpStream,
    ssh: Arc<SshConnection>,
    password: &str,
) -> Result<(), ProtoError> {
    tokio::time::timeout(std::time::Duration::from_secs(10), authenticate_jump_client(&mut stream, password))
        .await.map_err(|_| ProtoError::Transport("Jump relay authentication timed out.".into()))??;
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| ProtoError::Transport(e.to_string()))?;
    let mut req = Vec::from(hdr);
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.extend_from_slice(&rest);
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            stream
                .read_exact(&mut dlen)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.push(dlen[0]);
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.extend_from_slice(&rest);
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            req.extend_from_slice(&rest);
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(ProtoError::Transport("Unsupported SOCKS5 ATYP.".to_string()));
        }
    }

    let (dest_host, dest_port) = match parse_socks5_connect_request(&req) {
        Ok(target) => target,
        Err(err) => {
            let _ = stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    match ssh.open_direct_tcpip_stream(&dest_host, dest_port).await {
        Ok(mut channel_stream) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            stream
                .flush()
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut channel_stream).await;
            Ok(())
        }
        Err(err) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_spec_parser_enforces_strict_ports_and_ipv6_brackets() {
        let local = parse_tunnel_spec("127.0.0.1:8080:[2001:db8::5]:443", TunnelType::Local)
            .expect("valid IPv6 local tunnel");
        assert_eq!(local.bind_address, "127.0.0.1");
        assert_eq!(local.bind_port, 8080);
        assert_eq!(local.remote_host, "2001:db8::5");
        assert_eq!(local.remote_port, 443);
        assert_eq!(
            tunnel_ssh_flags(&local),
            "-L 127.0.0.1:8080:[2001:db8::5]:443"
        );

        let dyn_spec = parse_tunnel_spec("1080", TunnelType::Dynamic).unwrap();
        assert_eq!(tunnel_ssh_flags(&dyn_spec), "-D 1080");

        assert!(parse_tunnel_spec("80x:example.com:80", TunnelType::Local).is_err());
        assert!(parse_tunnel_spec("70000:example.com:80", TunnelType::Local).is_err());
        assert!(parse_tunnel_spec("8080:*:80", TunnelType::Local).is_err());
    }

    #[tokio::test]
    async fn local_forward_relay_streams_both_directions_and_shuts_down_on_drop() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.expect("accept upstream");
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.expect("read upstream");
            sock.write_all(&buf[..n]).await.expect("echo upstream");
            sock.shutdown().await.expect("shutdown upstream");
        });

        let relay = start_local_forward_relay_with_connector(
            std::time::Duration::from_secs(60),
            move || async move {
                let stream = tokio::net::TcpStream::connect(upstream_addr)
                    .await
                    .map_err(|e| ProtoError::Transport(e.to_string()))?;
                let boxed: Box<dyn sshboss_platform::AsyncStream> = Box::new(stream);
                Ok(boxed)
            },
        )
        .await
        .expect("start local forward relay");

        let relay_port = relay.local_port();
        assert!(relay_port > 0);
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", relay_port))
            .await
            .expect("connect to relay");
        client.write_all(b"rdp-probe-payload").await.unwrap();
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"rdp-probe-payload");
        echo_task.await.unwrap();

        relay.shutdown().await;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", relay_port))
                .await
                .is_err(),
            "stopped relay must close its loopback listener"
        );
    }

    /// The forward carries no authentication: whatever connected to loopback
    /// holds the only path to the desktop. Shutting it down must therefore end
    /// the relayed streams, not just stop accepting new ones, or closing the tab
    /// would leave an established viewer (or any other local process) attached.
    #[tokio::test]
    async fn local_forward_relay_ends_established_streams_on_shutdown() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().unwrap();
        let (connected_tx, connected_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.expect("accept upstream");
            let _ = connected_tx.send(());
            // The relay never sends anything back, so this read only completes
            // when its half of the stream is gone.
            let mut buf = [0u8; 32];
            let _ = sock.read(&mut buf).await;
        });

        let relay = start_local_forward_relay_with_connector(
            std::time::Duration::from_secs(60),
            move || async move {
                let stream = tokio::net::TcpStream::connect(upstream_addr)
                    .await
                    .map_err(|e| ProtoError::Transport(e.to_string()))?;
                let boxed: Box<dyn sshboss_platform::AsyncStream> = Box::new(stream);
                Ok(boxed)
            },
        )
        .await
        .expect("start local forward relay");

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", relay.local_port()))
            .await
            .expect("connect to relay");
        connected_rx.await.expect("the relay must reach the configured endpoint");

        relay.shutdown().await;

        let mut buf = [0u8; 8];
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("relay kept an established stream open after shutdown");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "the client must see end-of-stream or a reset, got {closed:?}"
        );
        let _ = server.await;
    }

    /// The forward is unauthenticated, so it must not relay an unbounded number
    /// of loopback streams: each one holds an SSH channel for as long as it runs
    /// and could starve the user's own sessions. The connector here never
    /// resolves, so every accepted stream keeps its slot and the cap is
    /// deterministic rather than a race against fast clients.
    #[tokio::test]
    async fn local_forward_relay_refuses_streams_beyond_its_client_cap() {
        let relay = start_local_forward_relay_with_connector(
            std::time::Duration::from_secs(60),
            move || async move {
                std::future::pending::<()>().await;
                unreachable!("the connector must stay pending for the whole case")
            },
        )
        .await
        .expect("start local forward relay");

        let mut held = Vec::new();
        for _ in 0..MAX_LOCAL_FORWARD_CLIENTS {
            held.push(
                tokio::net::TcpStream::connect(("127.0.0.1", relay.local_port()))
                    .await
                    .expect("connect to relay"),
            );
        }
        // Give the accept loop the chance to take them all before asking for one
        // more, so the extra connection meets a full set rather than an empty one.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let mut extra = tokio::net::TcpStream::connect(("127.0.0.1", relay.local_port()))
            .await
            .expect("connect to relay");
        let mut buf = [0u8; 8];
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), extra.read(&mut buf))
            .await
            .expect("the cap must close the stream beyond it");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "a stream beyond the cap must be closed, got {closed:?}"
        );

        drop(held);
        relay.shutdown().await;
    }

    /// The external desktop viewer forward has no authentication of its own: any
    /// local process that can reach loopback can connect for the length of the
    /// lease. What that process must *not* be able to do is choose a destination.
    /// The relay never reads a target out of the client's bytes, so a SOCKS or
    /// HTTP request sent to it is forwarded verbatim to the one configured
    /// endpoint instead of turning the authenticated jump host into an open proxy.
    #[tokio::test]
    async fn local_forward_relay_is_not_an_open_proxy() {
        let destination = TcpListener::bind("127.0.0.1:0").await.expect("bind destination");
        let destination_addr = destination.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (mut socket, peer) = destination.accept().await.expect("accept destination");
            let mut buffer = [0u8; 128];
            let read = socket.read(&mut buffer).await.expect("read destination");
            (peer, buffer[..read].to_vec())
        });

        let dialed = Arc::new(std::sync::Mutex::new(Vec::<std::net::SocketAddr>::new()));
        let recorded = Arc::clone(&dialed);
        let relay = start_local_forward_relay_with_connector(
            std::time::Duration::from_secs(30),
            move || {
                let recorded = Arc::clone(&recorded);
                async move {
                    recorded.lock().expect("m").push(destination_addr);
                    let stream = tokio::net::TcpStream::connect(destination_addr)
                        .await
                        .map_err(|e| ProtoError::Transport(e.to_string()))?;
                    let boxed: Box<dyn sshboss_platform::AsyncStream> = Box::new(stream);
                    Ok(boxed)
                }
            },
        )
        .await
        .expect("start local forward relay");

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", relay.local_port()))
            .await
            .expect("connect to relay");
        // A SOCKS5 greeting followed by CONNECT to a host the session never named.
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00, 0x03, 0x11]).await.unwrap();
        client.write_all(b"evil.example.test").await.unwrap();
        client.write_all(&[0x00, 0x50]).await.unwrap();
        client.shutdown().await.unwrap();

        let (peer, forwarded) = served.await.expect("destination task");
        assert_eq!(peer.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert_eq!(
            forwarded,
            [&[0x05, 0x01, 0x00][..], &[0x05, 0x01, 0x00, 0x03, 0x11][..], b"evil.example.test", &[0x00, 0x50][..]].concat(),
            "the request must reach the configured endpoint as opaque bytes"
        );
        assert_eq!(
            dialed.lock().expect("m").clone(),
            vec![destination_addr],
            "the relay dialed something other than the configured destination"
        );
        relay.shutdown().await;
    }
}
