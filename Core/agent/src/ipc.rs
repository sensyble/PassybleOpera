//! Local IPC with the native-messaging host: a named pipe on Windows, a 0600 unix socket
//! elsewhere, one JSON message per line. Any process of the same user can connect, so
//! [`Server::start_restricted`] checks each peer's executable against an allow-list, and clients
//! check the server with [`server_is_allowed`] since another process could create the pipe first.
//!
//! On macOS the agent can also listen in the App Group container it shares with Safari's app
//! extension ([`Server::listen_app_group`]), the only place the sandboxed extension can reach.

use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use interprocess::local_socket::traits::{ListenerExt as _, Stream as _};
use interprocess::local_socket::{ListenerOptions, Name, SendHalf, Stream};
use serde_json::Value;

use crate::Agent;

fn user() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "default".into())
}

/// The socket's file name in `$XDG_RUNTIME_DIR` and in the App Group container (Safari's
/// `AgentProtocol.socketFileName`).
pub const SOCKET_FILE: &str = "pass-agent.sock";

/// The socket the native host, the AI tools connector and the app itself use on unix.
#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    unix_socket_path(
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        &std::env::temp_dir(),
        &user(),
    )
}

/// `$XDG_RUNTIME_DIR/pass-agent.sock`, else `<temp>/pass-agent-<user>.sock` (on macOS `$TMPDIR`,
/// a folder of the user's own).
#[cfg_attr(not(unix), allow(dead_code))]
fn unix_socket_path(runtime_dir: Option<&OsStr>, temp_dir: &Path, user: &str) -> PathBuf {
    match runtime_dir {
        Some(dir) => PathBuf::from(dir).join(SOCKET_FILE),
        None => temp_dir.join(format!("pass-agent-{user}.sock")),
    }
}

/// The App Group Passyble shares with Safari's app extension is `<TEAMID>.com.sensyble.pass`
/// (`$(TeamIdentifierPrefix)com.sensyble.pass` in both apps' entitlements).
pub const APP_GROUP_NAME: &str = "com.sensyble.pass";

/// The bundle ID of Safari's app extension (Safari/project.yml), the only client the App Group
/// socket accepts.
pub const SAFARI_EXTENSION_ID: &str = "com.sensyble.pass.safari.extension";

/// The Team ID of an App Group ID `<TEAMID>.com.sensyble.pass`: 10 upper-case letters or digits.
pub fn app_group_team(group: &str) -> Option<&str> {
    let team = group.strip_suffix(APP_GROUP_NAME)?.strip_suffix('.')?;
    (team.len() == 10
        && team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    .then_some(team)
}

/// The App Group shared with Safari among the app's `com.apple.security.application-groups`
/// entitlement values. None when the app was signed without it (ad hoc builds): then there is no
/// listener for Safari.
pub fn safari_app_group<S: AsRef<str>>(groups: &[S]) -> Option<&str> {
    groups
        .iter()
        .map(AsRef::as_ref)
        .find(|g| app_group_team(g).is_some())
}

/// The code requirement a client of the App Group socket must meet: Safari's app extension,
/// signed by the team that owns the group (Developer ID or App Store, both Apple anchored).
pub fn safari_extension_requirement(team: &str) -> String {
    format!(
        "anchor apple generic and identifier \"{SAFARI_EXTENSION_ID}\" and certificate leaf[subject.OU] = \"{team}\""
    )
}

/// Where the agent listens for Safari: `<group container>/pass-agent.sock`. Safari's extension
/// finds the same container with `containerURL(forSecurityApplicationGroupIdentifier:)`.
pub fn app_group_socket(container: &Path) -> PathBuf {
    container.join(SOCKET_FILE)
}

/// Darwin's `sockaddr_un.sun_path` holds 104 bytes, the terminating NUL included.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
const MAX_SUN_PATH: usize = 103;

/// How a socket path is bound: as is, or (longer than `sun_path` allows, e.g. a long user name in
/// `~/Library/Group Containers/...`) by its bare name relative to its folder with `bindat(2)`.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
enum BindTarget<'a> {
    Path(&'a Path),
    InDir { dir: &'a Path, name: &'a OsStr },
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn bind_target(path: &Path) -> io::Result<BindTarget<'_>> {
    let too_long = || io::Error::new(io::ErrorKind::InvalidInput, "socket path too long");
    if path.as_os_str().len() <= MAX_SUN_PATH {
        return Ok(BindTarget::Path(path));
    }
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) if name.len() <= MAX_SUN_PATH => {
            Ok(BindTarget::InDir { dir, name })
        }
        _ => Err(too_long()),
    }
}

pub fn socket_name() -> io::Result<Name<'static>> {
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        format!("pass-agent-{}", user())
            .to_ns_name::<GenericNamespaced>()
            .map(|n| n.into_owned())
    }
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        socket_path()
            .to_fs_name::<GenericFilePath>()
            .map(|n| n.into_owned())
    }
}

/// Connects to a running agent.
pub fn connect() -> io::Result<Stream> {
    Stream::connect(socket_name()?)
}

/// The process ID of the agent at the other end of a stream from [`connect`] (Windows only).
#[cfg(windows)]
pub fn server_process_id(stream: &Stream) -> Option<u32> {
    win::pipe_process_id(stream, win::PipeEnd::Server)
}

/// Whether the agent at the other end of a stream from [`connect`] runs one of the executables
/// in `allowed` (Windows: `GetNamedPipeServerProcessId` + `QueryFullProcessImageNameW`). A pipe
/// created by any other program, or by another user (whose process this user can't open), is
/// refused. Always `true` on other platforms.
#[cfg(windows)]
pub fn server_is_allowed(stream: &Stream, allowed: &[PathBuf]) -> bool {
    let allowed: Vec<PathBuf> = allowed.iter().map(|p| canonical(p)).collect();
    let pid = win::pipe_process_id(stream, win::PipeEnd::Server);
    let exe = pid.and_then(win::process_image);
    let ok = exe
        .as_deref()
        .is_some_and(|e| is_allowed_client(&canonical(e), &allowed));
    if !ok {
        eprintln!(
            "pass: the agent pipe is held by pid {pid:?} ({exe:?}), not by Passyble; refusing it"
        );
    }
    ok
}

/// macOS: the same check through `LOCAL_PEERPID` and `proc_pidpath`.
#[cfg(target_os = "macos")]
pub fn server_is_allowed(stream: &Stream, allowed: &[PathBuf]) -> bool {
    let allowed: Vec<PathBuf> = allowed.iter().map(|p| canonical(p)).collect();
    let pid = mac::peer_pid(stream);
    let exe = pid.and_then(mac::process_path).map(|e| canonical(&e));
    let ok = exe
        .as_deref()
        .is_some_and(|e| is_allowed_client(e, &allowed));
    if !ok {
        eprintln!(
            "pass: the agent socket is held by pid {pid:?} ({exe:?}), not by Passyble; refusing it"
        );
        if let Some(hint) = translocation_hint(exe.as_deref(), &allowed) {
            eprintln!("pass: {hint}");
        }
    }
    ok
}

/// Linux: the same check through `SO_PEERCRED` and `/proc/<pid>/exe`.
#[cfg(target_os = "linux")]
pub fn server_is_allowed(stream: &Stream, allowed: &[PathBuf]) -> bool {
    let allowed: Vec<PathBuf> = allowed.iter().map(|p| canonical(p)).collect();
    let pid = linux::peer_pid(stream);
    let exe = pid.and_then(linux::process_path);
    let ok = linux_peer_allowed(exe.as_deref(), &allowed, "pass");
    if !ok {
        eprintln!(
            "pass: the agent socket is held by pid {pid:?} ({exe:?}), not by Passyble; refusing it"
        );
    }
    ok
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn server_is_allowed(_stream: &Stream, _allowed: &[PathBuf]) -> bool {
    true
}

/// The suffix the kernel adds to `/proc/<pid>/exe` when the executable was deleted or replaced
/// (a package update while Passyble runs).
#[cfg(any(target_os = "linux", test))]
const REPLACED_SUFFIX: &str = " (deleted)";

/// Linux: whether the peer executable `exe` (from `/proc/<pid>/exe`) is exactly one of
/// `allowed`, compared byte for byte. A replaced binary (`" (deleted)"`) is refused. `who` names
/// the side in the log.
#[cfg(any(target_os = "linux", test))]
fn linux_peer_allowed(exe: Option<&Path>, allowed: &[PathBuf], who: &str) -> bool {
    let Some(exe) = exe else {
        return false;
    };
    if exe.as_os_str().to_string_lossy().ends_with(REPLACED_SUFFIX) {
        eprintln!(
            "{who}: the other end runs a replaced executable ({exe:?}); Passyble was updated, restart it"
        );
        return false;
    }
    // An absolute unix path (`Path::is_absolute` would mean a drive letter in the Windows tests).
    exe.as_os_str().to_string_lossy().starts_with('/')
        && allowed.iter().any(|a| a.as_os_str() == exe.as_os_str())
}

/// A log hint when the peer or the app runs from a Gatekeeper App Translocation copy, whose path
/// never matches the allowed one.
#[cfg(any(target_os = "macos", test))]
fn translocation_hint(peer: Option<&Path>, allowed: &[PathBuf]) -> Option<&'static str> {
    let translocated = |p: &Path| p.components().any(|c| c.as_os_str() == "AppTranslocation");
    (peer.is_some_and(translocated) || allowed.iter().any(|a| translocated(a))).then_some(
        "Passyble runs from a translocated copy; move Passyble to the Applications folder and open it again",
    )
}

/// `path` with symlinks and 8.3 names resolved, or as given if it doesn't exist (yet).
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Windows paths compare case-insensitively, and `canonicalize` adds a `\\?\` prefix that
/// `QueryFullProcessImageNameW` doesn't. (macOS volumes are usually case-insensitive too.)
#[cfg(any(windows, target_os = "macos", test))]
fn path_key(path: &Path) -> String {
    let path = path.to_string_lossy();
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    path.replace('/', "\\").to_lowercase()
}

/// Whether the executable `exe` is one of `allowed`.
#[cfg(any(windows, target_os = "macos", test))]
fn is_allowed_client(exe: &Path, allowed: &[PathBuf]) -> bool {
    let exe = path_key(exe);
    !exe.is_empty() && allowed.iter().any(|a| path_key(a) == exe)
}

type Writer = Arc<Mutex<SendHalf>>;

/// Whether the process at the other end of a connection may use the browser protocol
/// ([`Server::listen_app_group`]).
pub type PeerCheck = Arc<dyn Fn(&Stream) -> bool + Send + Sync>;

/// macOS: the audit token of the process at the other end of `stream`
/// (`getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`), for a code signature check of that process
/// (`SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit`). Unlike a PID it can't be
/// reused by another process.
#[cfg(target_os = "macos")]
pub fn peer_audit_token(stream: &Stream) -> Option<[u8; 32]> {
    mac::peer_token(stream)
}

thread_local! {
    /// The process at the other end of the IPC connection whose request this thread answers.
    static REQUEST_CLIENT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// The process ID of the IPC client whose request the current thread is answering, so a
/// [`crate::Ui`] can tell browser requests from the app's own calls. `None` outside an IPC
/// request thread.
pub fn request_client_pid() -> Option<u32> {
    REQUEST_CLIENT.with(|c| c.get())
}

/// What a connection may ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The browser protocol ([`Agent::handle_line`]): the native host, the app itself.
    Browser,
    /// The connector for AI tools: `ai.*` only ([`Agent::handle_ai_line`]), no pushed events.
    Ai,
    /// [`Server::start`] (tests): `ai.*` methods go to [`Agent::handle_ai_line`], the rest to
    /// [`Agent::handle_line`].
    Any,
}

/// The IPC server. Keeps track of connected hosts so events can be pushed to them.
#[derive(Default)]
pub struct Server {
    clients: Mutex<Vec<Writer>>,
    /// Executables allowed to connect, with what they may ask for (checked on Windows, macOS and
    /// Linux); `None` allows any process ([`Role::Any`]).
    #[cfg_attr(
        not(any(windows, target_os = "macos", target_os = "linux")),
        allow(dead_code)
    )]
    allowed_clients: Option<Vec<(PathBuf, Role)>>,
}

/// Whether a request line asks for an `ai.*` method (for [`Role::Any`]).
fn is_ai_request(line: &str) -> bool {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|v| v.get("method").and_then(Value::as_str).map(str::to_string))
        .is_some_and(|m| m.starts_with("ai."))
}

fn write_line(writer: &Writer, line: &str) -> io::Result<()> {
    let mut w = writer.lock().unwrap_or_else(|p| p.into_inner());
    w.write_all(line.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush()
}

impl Server {
    /// Starts listening on a background thread; each connection gets its own thread. Any
    /// process that can open the socket may connect (tests, other platforms).
    pub fn start(agent: Arc<Agent>) -> io::Result<Arc<Server>> {
        Self::listen(agent, None)
    }

    /// Like [`Server::start`], but only processes running one of `allowed_clients` may connect.
    /// Others are disconnected and logged.
    pub fn start_restricted(
        agent: Arc<Agent>,
        allowed_clients: Vec<PathBuf>,
    ) -> io::Result<Arc<Server>> {
        Self::start_restricted_with_ai(agent, allowed_clients, Vec::new())
    }

    /// [`Server::start_restricted`] that also accepts the connector for AI tools from
    /// `ai_clients` (e.g. `passyble-mcp.exe` beside `Pass.exe`). Those connections may only send
    /// `ai.*` requests, and the others may not send any.
    pub fn start_restricted_with_ai(
        agent: Arc<Agent>,
        allowed_clients: Vec<PathBuf>,
        ai_clients: Vec<PathBuf>,
    ) -> io::Result<Arc<Server>> {
        let allowed = allowed_clients
            .iter()
            .map(|p| (canonical(p.as_path()), Role::Browser))
            .chain(
                ai_clients
                    .iter()
                    .map(|p| (canonical(p.as_path()), Role::Ai)),
            )
            .collect();
        Self::listen(agent, Some(allowed))
    }

    fn listen(
        agent: Arc<Agent>,
        allowed_clients: Option<Vec<(PathBuf, Role)>>,
    ) -> io::Result<Arc<Server>> {
        #[cfg(unix)]
        {
            let path = socket_path();
            // A socket file left over from a crash blocks binding; only remove it if nobody answers.
            if path.exists() && connect().is_err() {
                let _ = std::fs::remove_file(&path);
            }
        }
        let listener = ListenerOptions::new().name(socket_name()?).create_sync()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket_path(), std::fs::Permissions::from_mode(0o600))?;
        }
        let server = Arc::new(Server {
            clients: Mutex::default(),
            allowed_clients,
        });
        let accept_server = server.clone();
        thread::Builder::new()
            .name("pass-ipc-accept".into())
            .spawn(move || {
                for conn in listener.incoming().filter_map(Result::ok) {
                    let agent = agent.clone();
                    let server = accept_server.clone();
                    let _ = thread::Builder::new()
                        .name("pass-ipc-conn".into())
                        .spawn(move || server.serve(agent, conn));
                }
            })?;
        Ok(server)
    }

    /// The allowed executables of `role`.
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    fn allowed_of(allowed: &[(PathBuf, Role)], role: Role) -> Vec<PathBuf> {
        allowed
            .iter()
            .filter(|(_, r)| *r == role)
            .map(|(p, _)| p.clone())
            .collect()
    }

    /// What the process at the other end of `conn` may ask for; `None`: it may not use the agent.
    #[cfg(windows)]
    fn client_role(&self, conn: &Stream) -> Option<Role> {
        let Some(allowed) = &self.allowed_clients else {
            return Some(Role::Any);
        };
        let pid = win::pipe_process_id(conn, win::PipeEnd::Client);
        let exe = pid.and_then(win::process_image);
        for role in [Role::Browser, Role::Ai] {
            let paths = Self::allowed_of(allowed, role);
            if exe
                .as_deref()
                .is_some_and(|e| is_allowed_client(&canonical(e), &paths))
            {
                return Some(role);
            }
        }
        eprintln!("pass-agent: rejected IPC connection from pid {pid:?} ({exe:?})");
        None
    }

    #[cfg(target_os = "macos")]
    fn client_role(&self, conn: &Stream) -> Option<Role> {
        let Some(allowed) = &self.allowed_clients else {
            return Some(Role::Any);
        };
        let pid = mac::peer_pid(conn);
        let exe = pid.and_then(mac::process_path).map(|e| canonical(&e));
        for role in [Role::Browser, Role::Ai] {
            let paths = Self::allowed_of(allowed, role);
            if exe.as_deref().is_some_and(|e| is_allowed_client(e, &paths)) {
                return Some(role);
            }
        }
        eprintln!("pass-agent: rejected IPC connection from pid {pid:?} ({exe:?})");
        let all: Vec<PathBuf> = allowed.iter().map(|(p, _)| p.clone()).collect();
        if let Some(hint) = translocation_hint(exe.as_deref(), &all) {
            eprintln!("pass-agent: {hint}");
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn client_role(&self, conn: &Stream) -> Option<Role> {
        let Some(allowed) = &self.allowed_clients else {
            return Some(Role::Any);
        };
        let pid = linux::peer_pid(conn);
        let exe = pid.and_then(linux::process_path);
        for role in [Role::Browser, Role::Ai] {
            let paths = Self::allowed_of(allowed, role);
            if linux_peer_allowed(exe.as_deref(), &paths, "pass-agent") {
                return Some(role);
            }
        }
        eprintln!("pass-agent: rejected IPC connection from pid {pid:?} ({exe:?})");
        None
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    fn client_role(&self, _conn: &Stream) -> Option<Role> {
        Some(Role::Any)
    }

    fn serve(&self, agent: Arc<Agent>, conn: Stream) {
        let Some(role) = self.client_role(&conn) else {
            return;
        };
        self.serve_as(agent, conn, role);
    }

    fn serve_as(&self, agent: Arc<Agent>, conn: Stream, role: Role) {
        if role == Role::Ai {
            return Self::serve_ai(agent, conn);
        }
        // Asked once per connection: every request on it comes from the same process.
        #[cfg(windows)]
        let client_pid = win::pipe_process_id(&conn, win::PipeEnd::Client);
        #[cfg(target_os = "macos")]
        let client_pid = mac::peer_pid(&conn);
        #[cfg(target_os = "linux")]
        let client_pid = linux::peer_pid(&conn);
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        let client_pid: Option<u32> = None;
        let (recv, send) = conn.split();
        let writer: Writer = Arc::new(Mutex::new(send));
        self.clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(writer.clone());
        for line in BufReader::new(recv).lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            // Requests may block on the user (unlock, passkey consent): answer each on its own
            // thread so a pending dialog doesn't hold up other requests from the same browser.
            let agent = agent.clone();
            let writer = writer.clone();
            thread::spawn(move || {
                if role == Role::Any && is_ai_request(&line) {
                    let mut response = agent.handle_ai_line(&line);
                    let _ = write_line(&writer, &response);
                    zeroize::Zeroize::zeroize(&mut response);
                    return;
                }
                REQUEST_CLIENT.with(|c| c.set(client_pid));
                let response = agent.handle_line(&line);
                let _ = write_line(&writer, &response);
            });
        }
        self.clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|w| !Arc::ptr_eq(w, &writer));
    }

    /// A connection of the connector for AI tools: `ai.*` requests only, each on its own thread
    /// (an approval prompt may wait for minutes), no pushed events, and no
    /// [`request_client_pid`] (its requests are not the browser's). Responses can carry secrets
    /// (`ai.run`, `ai.reveal`): cleared from memory once written.
    fn serve_ai(agent: Arc<Agent>, conn: Stream) {
        let (recv, send) = conn.split();
        let writer: Writer = Arc::new(Mutex::new(send));
        for line in BufReader::new(recv).lines() {
            let Ok(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            let agent = agent.clone();
            let writer = writer.clone();
            thread::spawn(move || {
                let mut response = agent.handle_ai_line(&line);
                let _ = write_line(&writer, &response);
                zeroize::Zeroize::zeroize(&mut response);
            });
        }
    }

    /// macOS: also listens at `path` in the App Group container shared with Safari's app extension
    /// ([`app_group_socket`]), which can't reach the main socket from its sandbox. Same agent, same
    /// framing, same events; a connection is served (as a browser) only when `peer_ok` accepts it,
    /// e.g. a code signature check against [`safari_extension_requirement`]. Call it after the main
    /// listener started: that one proves no other agent of this user runs, so a socket file left at
    /// `path` is stale and removed. The socket is 0600, and a path longer than `sun_path` is bound
    /// relative to its folder.
    #[cfg(target_os = "macos")]
    pub fn listen_app_group(
        self: &Arc<Self>,
        agent: Arc<Agent>,
        path: &Path,
        peer_ok: PeerCheck,
    ) -> io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, PermissionsExt as _};

        if let Some(dir) = path.parent() {
            // The container already exists when found through containerURL; else only this user.
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
            std::fs::remove_file(path)?;
        }
        let listener = mac::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let server = self.clone();
        thread::Builder::new()
            .name("pass-ipc-group-accept".into())
            .spawn(move || {
                for conn in listener.incoming().filter_map(Result::ok) {
                    let conn = Stream::from(
                        interprocess::os::unix::uds_local_socket::Stream::from(conn),
                    );
                    let agent = agent.clone();
                    let server = server.clone();
                    let peer_ok = peer_ok.clone();
                    let _ = thread::Builder::new()
                        .name("pass-ipc-group-conn".into())
                        .spawn(move || {
                            if peer_ok(&conn) {
                                server.serve_as(agent, conn, Role::Browser);
                            } else {
                                let pid = mac::peer_pid(&conn);
                                eprintln!(
                                    "pass-agent: rejected App Group connection from pid {pid:?}: not Passyble's Safari extension"
                                );
                            }
                        });
                }
            })?;
        Ok(())
    }

    /// Pushes an event (`{"event": name, "data": data}`) to every connected host.
    pub fn notify(&self, event: &str, data: Value) {
        let line = serde_json::json!({ "event": event, "data": data }).to_string();
        self.clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|w| write_line(w, &line).is_ok());
    }
}

/// The peer of a unix socket on macOS. interprocess's `PeerCreds` has no PID on Darwin, so this
/// asks the socket itself.
#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::c_void;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    use interprocess::local_socket::Stream;

    /// The process at the other end of `stream` (`getsockopt(SOL_LOCAL, LOCAL_PEERPID)`). Like
    /// the Windows check, it can race with that process exiting and its PID being reused.
    pub fn peer_pid(stream: &Stream) -> Option<u32> {
        let Stream::UdSocket(socket) = stream;
        let fd = socket.as_fd().as_raw_fd();
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `fd` is the stream's open socket; `pid` and `len` are valid for writes and
        // `len` holds the size of `pid`.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast::<c_void>(),
                &mut len,
            )
        };
        (result == 0 && pid > 0).then_some(pid as u32)
    }

    /// The audit token (`audit_token_t`, eight 32-bit words) of the process at the other end of
    /// `stream` (`getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`, macOS 10.15+).
    pub fn peer_token(stream: &Stream) -> Option<[u8; 32]> {
        let Stream::UdSocket(socket) = stream;
        let fd = socket.as_fd().as_raw_fd();
        let mut token = [0u8; 32];
        let mut len = token.len() as libc::socklen_t;
        // SAFETY: `fd` is the stream's open socket; `token` has `len` writable bytes.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                token.as_mut_ptr().cast::<c_void>(),
                &mut len,
            )
        };
        (result == 0 && len as usize == token.len()).then_some(token)
    }

    extern "C" {
        /// `bind(2)` with a path relative to the folder `fd` (sys/socket.h, macOS 10.11+).
        fn bindat(
            fd: libc::c_int,
            s: libc::c_int,
            name: *const libc::sockaddr,
            namelen: libc::socklen_t,
        ) -> libc::c_int;
    }

    /// `sockaddr_un` for `name` (no NUL inside, shorter than `sun_path`).
    fn socket_address(name: &[u8]) -> std::io::Result<(libc::sockaddr_un, libc::socklen_t)> {
        // SAFETY: sockaddr_un is plain old data; all zeroes is a valid (empty) address.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if name.is_empty() || name.len() >= addr.sun_path.len() || name.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "socket path too long",
            ));
        }
        for (to, from) in addr.sun_path.iter_mut().zip(name) {
            *to = *from as libc::c_char;
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1;
        addr.sun_len = len as u8;
        Ok((addr, len as libc::socklen_t))
    }

    /// A listening unix socket at `path`, bound with `bindat(2)` relative to its folder when the
    /// path doesn't fit in `sun_path` ([`super::bind_target`]).
    pub fn bind(path: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixListener> {
        use std::io::Error;
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let target = super::bind_target(path)?;
        // SAFETY: plain system call; the descriptor is owned right after.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor nobody else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: `fd` is open (owned by `socket`).
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let result = match target {
            super::BindTarget::Path(p) => {
                let (addr, len) = socket_address(p.as_os_str().as_bytes())?;
                // SAFETY: `addr` is a valid sockaddr_un of `len` bytes.
                unsafe {
                    libc::bind(
                        fd,
                        (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                        len,
                    )
                }
            }
            super::BindTarget::InDir { dir, name } => {
                let (addr, len) = socket_address(name.as_bytes())?;
                let dir = std::fs::File::open(dir)?;
                // SAFETY: `dir` is an open folder, `addr` a valid sockaddr_un of `len` bytes.
                unsafe {
                    bindat(
                        dir.as_raw_fd(),
                        fd,
                        (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                        len,
                    )
                }
            }
        };
        if result != 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `fd` is a bound socket.
        if unsafe { libc::listen(fd, 128) } != 0 {
            return Err(Error::last_os_error());
        }
        Ok(std::os::unix::net::UnixListener::from(socket))
    }

    /// The executable of process `pid` (`proc_pidpath`).
    pub fn process_path(pid: u32) -> Option<PathBuf> {
        let pid = i32::try_from(pid).ok()?;
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` has PROC_PIDPATHINFO_MAXSIZE writable bytes.
        let len =
            unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
        if len <= 0 {
            return None;
        }
        buf.truncate(len as usize);
        Some(PathBuf::from(std::ffi::OsString::from_vec(buf)))
    }
}

/// The peer of a unix socket on Linux.
#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::c_void;
    use std::os::fd::{AsFd, AsRawFd};
    use std::path::PathBuf;

    use interprocess::local_socket::Stream;

    /// The process at the other end of `stream` (`getsockopt(SOL_SOCKET, SO_PEERCRED)`: the
    /// credentials the peer had when it connected). Like the Windows check, it can race with that
    /// process exiting and its PID being reused.
    pub fn peer_pid(stream: &Stream) -> Option<u32> {
        let Stream::UdSocket(socket) = stream;
        let fd = socket.as_fd().as_raw_fd();
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `fd` is the stream's open socket; `cred` and `len` are valid for writes and
        // `len` holds the size of `cred`.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<c_void>(),
                &mut len,
            )
        };
        (result == 0 && cred.pid > 0).then_some(cred.pid as u32)
    }

    /// The executable of process `pid` (`/proc/<pid>/exe`). Another user's process can't be read,
    /// so it has none and is refused.
    pub fn process_path(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use std::path::PathBuf;

    use interprocess::local_socket::Stream;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub enum PipeEnd {
        Client,
        Server,
    }

    /// The process at one end of a named-pipe stream.
    pub fn pipe_process_id(stream: &Stream, end: PipeEnd) -> Option<u32> {
        let handle: HANDLE = match stream {
            Stream::NamedPipe(pipe) => pipe.as_handle().as_raw_handle(),
            #[allow(unreachable_patterns)]
            _ => return None,
        };
        let mut pid = 0u32;
        // SAFETY: `handle` is a live pipe handle owned by `stream`, which outlives the call.
        let ok = unsafe {
            match end {
                PipeEnd::Client => GetNamedPipeClientProcessId(handle, &mut pid),
                PipeEnd::Server => GetNamedPipeServerProcessId(handle, &mut pid),
            }
        };
        (ok != 0 && pid != 0).then_some(pid)
    }

    /// Full path of a process's executable.
    pub fn process_image(pid: u32) -> Option<PathBuf> {
        // SAFETY: plain Win32 calls; the process handle is closed before returning.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 32 * 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                buf.as_mut_ptr(),
                &mut size,
            );
            CloseHandle(process);
            if ok == 0 {
                return None;
            }
            Some(PathBuf::from(OsString::from_wide(&buf[..size as usize])))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_client_outside_a_request() {
        assert_eq!(request_client_pid(), None);
    }

    #[test]
    fn main_unix_socket_path() {
        let temp = Path::new("/var/folders/ab/xyz/T");
        assert_eq!(
            unix_socket_path(Some(OsStr::new("/run/user/1000")), temp, "alice"),
            Path::new("/run/user/1000").join("pass-agent.sock")
        );
        assert_eq!(
            unix_socket_path(None, temp, "alice"),
            temp.join("pass-agent-alice.sock")
        );
    }

    #[test]
    fn safari_app_group_and_requirement() {
        assert_eq!(
            app_group_team("ABCDE12345.com.sensyble.pass"),
            Some("ABCDE12345")
        );
        for bad in [
            "com.sensyble.pass",
            ".com.sensyble.pass",
            "group.com.sensyble.pass",
            "abcde12345.com.sensyble.pass",
            "ABCDE1234.com.sensyble.pass",
            "ABCDE12345.com.sensyble.pass.safari",
            "ABCDE12345com.sensyble.pass",
            "ABCDE\"2345.com.sensyble.pass",
            "$(TeamIdentifierPrefix)com.sensyble.pass",
        ] {
            assert_eq!(app_group_team(bad), None, "{bad}");
        }
        let groups = [
            "group.com.sensyble.pass",
            "ABCDE12345.com.sensyble.other",
            "ABCDE12345.com.sensyble.pass",
        ];
        assert_eq!(
            safari_app_group(&groups),
            Some("ABCDE12345.com.sensyble.pass")
        );
        assert_eq!(safari_app_group::<&str>(&[]), None);
        assert_eq!(
            safari_extension_requirement("ABCDE12345"),
            "anchor apple generic and identifier \"com.sensyble.pass.safari.extension\" and certificate leaf[subject.OU] = \"ABCDE12345\""
        );
    }

    #[test]
    fn app_group_socket_binds_relative_to_its_folder_when_long() {
        let container =
            Path::new("/Users/alice/Library/Group Containers/ABCDE12345.com.sensyble.pass");
        let socket = app_group_socket(container);
        assert_eq!(socket, container.join("pass-agent.sock"));
        // 77 bytes plus the user name: fits for names up to 26 characters (Safari/README.md).
        assert_eq!(socket.as_os_str().len(), 77 + "alice".len());
        assert_eq!(bind_target(&socket).unwrap(), BindTarget::Path(&socket));

        let long = Path::new("/Users")
            .join("a".repeat(27))
            .join("Library/Group Containers/ABCDE12345.com.sensyble.pass");
        let socket = app_group_socket(&long);
        assert_eq!(socket.as_os_str().len(), 104);
        assert_eq!(
            bind_target(&socket).unwrap(),
            BindTarget::InDir {
                dir: &long,
                name: OsStr::new("pass-agent.sock")
            }
        );
        let exact = Path::new("/").join("x".repeat(MAX_SUN_PATH - 1));
        assert_eq!(bind_target(&exact).unwrap(), BindTarget::Path(&exact));
        let name_too_long = Path::new("/").join("x".repeat(MAX_SUN_PATH + 1));
        assert!(bind_target(&name_too_long).is_err());
    }

    #[test]
    fn allowed_client_paths() {
        let allowed = [PathBuf::from(r"C:\Program Files\Pass\pass-native-host.exe")];
        let ok = |p: &str| is_allowed_client(Path::new(p), &allowed);
        assert!(ok(r"C:\Program Files\Pass\pass-native-host.exe"));
        assert!(ok(r"c:\program files\pass\PASS-NATIVE-HOST.EXE"));
        assert!(ok(r"\\?\C:\Program Files\Pass\pass-native-host.exe"));
        assert!(!ok(r"C:\Program Files\Pass\pass-native-host.exe.bak"));
        assert!(!ok(r"C:\Users\me\Downloads\pass-native-host.exe"));
        assert!(!ok(r"C:\Program Files\Pass\Pass.exe"));
        assert!(!ok(""));
        assert!(!is_allowed_client(
            Path::new(r"C:\Program Files\Pass\pass-native-host.exe"),
            &[]
        ));
    }

    #[test]
    fn mac_client_paths_and_translocation() {
        let allowed = [PathBuf::from(
            "/Applications/Passyble.app/Contents/MacOS/pass-native-host",
        )];
        let ok = |p: &str| is_allowed_client(Path::new(p), &allowed);
        assert!(ok(
            "/Applications/Passyble.app/Contents/MacOS/pass-native-host"
        ));
        assert!(!ok(
            "/Users/me/Downloads/Passyble.app/Contents/MacOS/pass-native-host"
        ));

        let moved = Path::new(
            "/private/var/folders/ab/xyz/T/AppTranslocation/0A1B/d/Passyble.app/Contents/MacOS/Pass",
        );
        assert!(translocation_hint(Some(moved), &allowed).is_some());
        let translocated_allowed = [moved.with_file_name("pass-native-host")];
        assert!(translocation_hint(None, &translocated_allowed).is_some());
        assert!(
            translocation_hint(Some(Path::new("/Users/me/Downloads/other")), &allowed).is_none()
        );
    }

    #[test]
    fn linux_client_paths() {
        let allowed = [
            PathBuf::from("/usr/bin/pass-native-host"),
            PathBuf::from("/tmp/.mount_PassAb12/usr/bin/Pass"),
        ];
        let ok = |p: &str| linux_peer_allowed(Some(Path::new(p)), &allowed, "test");
        assert!(ok("/usr/bin/pass-native-host"));
        assert!(ok("/tmp/.mount_PassAb12/usr/bin/Pass"));
        // Case-sensitive, exact: no prefix, no other mount, no relative path.
        assert!(!ok("/usr/bin/Pass-Native-Host"));
        assert!(!ok("/usr/bin/pass-native-host.bak"));
        assert!(!ok("/tmp/.mount_PassZz99/usr/bin/Pass"));
        assert!(!ok("/tmp/.mount_PassAb12"));
        assert!(!ok("usr/bin/pass-native-host"));
        assert!(!ok(""));
        // A binary replaced by an update is refused (restart Passyble).
        assert!(!ok("/usr/bin/pass-native-host (deleted)"));
        assert!(!linux_peer_allowed(None, &allowed, "test"));
        assert!(!linux_peer_allowed(
            Some(Path::new("/usr/bin/pass-native-host")),
            &[],
            "test"
        ));
    }
}
