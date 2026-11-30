//! The admission gate for the bridge socket.
//!
//! The bridge is a deputy with one identity: the Rex protocol has no
//! delegation, so Rex gives the bridge nothing authenticated about a client,
//! and the bridge gates who may use it before any request is read. Every
//! accepted connection, control and data alike, is decided here before the
//! first byte: the peer must run as the bridge owner's uid, inside a logind
//! session scope, and logind must attest an sshd login from an allowlisted
//! remote address that is neither loopback nor one of the host's own
//! addresses. A session scope that already holds a live Pohunek session is
//! refused too, because that scope is an admitted client's workspace, not a
//! door. Everything else is refused and the refusal is logged with the peer
//! pid and the reason.
//!
//! This module holds the pure decision core: it takes captured facts (uid,
//! cgroup path, logind record, allowlist, live session scopes) and returns
//! admit or refuse-with-reason. The side-effecting capture (peer credentials,
//! pidfd liveness, cgroup read, logind lookup) lives beside it and feeds it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

use anyhow::{bail, Context, Result};

/// The PAM service name an admitted session must carry: the peer logged in
/// over ssh.
pub const SSHD_SERVICE: &str = "sshd";

/// The logind session state of a live login.
pub const LOGIND_STATE_ACTIVE: &str = "active";

/// The logind session state of a session being torn down, after its owner
/// logged out but while its scope may still hold forked processes.
pub const LOGIND_STATE_CLOSING: &str = "closing";
/// Why a connection was refused. The names are stable: they go into the
/// refusal log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseReason {
    /// The peer runs as another uid than the bridge owner.
    ForeignUid,
    /// `/proc/<pid>/cgroup` could not be read; fail closed.
    CgroupUnreadable,
    /// The peer's cgroup is not the owner's logind session scope: a worker
    /// unit, a systemd user service, a desktop session, a system slice.
    CgroupNotLoginScope,
    /// logind could not attest the peer's session; fail closed.
    LogindUnavailable,
    /// The logind session was not registered by sshd.
    NotSshdService,
    /// The logind session is not a remote login.
    NotRemote,
    /// The logind remote host is not an IP literal (a hostname, such as a
    /// `UseDNS yes` value).
    RemoteHostNotIp,
    /// The logind remote host is not on the allowlist.
    RemoteHostUnlisted,
    /// The logind remote host is loopback.
    LoopbackRefused,
    /// The logind remote host is one of the host's own addresses; refused
    /// even when it is on the allowlist.
    OwnAddressRefused,
    /// The peer's logind session state is not `active`. logind may define
    /// more states later, so anything but the measured state of a healthy
    /// ssh login is refused.
    SessionNotActive,
    /// The peer's logind session is being torn down, so the login it names
    /// has ended: a forked process left in the scope must not reach the
    /// bridge after its owner logged out.
    SessionClosing,
    /// The peer's session scope already holds a live Pohunek session.
    SharedWithLiveSession,
    /// The live-session-scope check did not answer within its bound.
    LiveScopesTimedOut,
}

impl RefuseReason {
    /// The stable log code for the reason.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ForeignUid => "foreign_uid",
            Self::CgroupUnreadable => "cgroup_unreadable",
            Self::CgroupNotLoginScope => "cgroup_not_login_scope",
            Self::LogindUnavailable => "logind_unavailable",
            Self::NotSshdService => "not_sshd_service",
            Self::NotRemote => "not_remote",
            Self::RemoteHostNotIp => "remote_host_not_ip",
            Self::RemoteHostUnlisted => "remote_host_unlisted",
            Self::LoopbackRefused => "loopback_refused",
            Self::OwnAddressRefused => "own_address_refused",
            Self::SessionNotActive => "session_not_active",
            Self::SessionClosing => "session_closing",
            Self::SharedWithLiveSession => "shared_with_live_session",
            Self::LiveScopesTimedOut => "live_scopes_timeout",
        }
    }
}

/// The logind record of the peer's session, as logind attests it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogindRecord {
    /// The PAM service name the session was registered by.
    pub service: String,
    /// Whether the session is a remote login.
    pub remote: bool,
    /// The remote host, as logind reports it; empty when there is none.
    pub remote_host: String,
    /// The logind session state, for example `active`, `online` or `closing`.
    /// Only `active` is admitted; every other value fails closed.
    pub state: String,
}

/// The logind session scope a cgroup path names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeId {
    /// The uid the user slice names.
    pub user: u32,
    /// The logind session id, for example `5` or `c1`.
    pub session: String,
}

/// The inputs of one admission decision.
#[derive(Debug, Clone)]
pub struct Decision<'a> {
    /// The bridge owner's uid: the bridge process's effective uid.
    pub bridge_uid: u32,
    /// The peer's uid from `SO_PEERCRED`.
    pub peer_uid: u32,
    /// The peer's cgroup path; `None` when it could not be read (fail
    /// closed).
    pub cgroup: Option<&'a str>,
    /// The peer session's logind record; `None` when logind could not attest
    /// the session (fail closed).
    pub logind: Option<&'a LogindRecord>,
    /// The allowlisted remote addresses.
    pub allow_remote_hosts: &'a [IpAddr],
    /// The host's own addresses; a remote host equal to one is refused even
    /// when it is on the allowlist.
    pub host_addresses: &'a [IpAddr],
    /// The session scopes that hold a live Pohunek session.
    pub live_session_scopes: &'a [ScopeId],
}

/// The outcome of an admission decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The connection is admitted.
    Admit,
    /// The connection is refused for the given reason.
    Refuse(RefuseReason),
}

/// Decide whether an accepted connection is admitted, before any byte is read.
///
/// The order follows the design: the peer must be the bridge owner's uid, its
/// cgroup must name the owner's logind session scope, logind must attest the
/// session, the session state must be `active`, the session must be an sshd
/// login from an allowlisted remote IP literal that is neither loopback nor one
/// of the host's own addresses, and the session scope must not hold a live
/// Pohunek session.
#[must_use]
pub fn decide(d: &Decision<'_>) -> Verdict {
    // 1. The peer must run as the bridge owner's uid.
    if d.peer_uid != d.bridge_uid {
        return Verdict::Refuse(RefuseReason::ForeignUid);
    }
    // 2. The peer's cgroup must name the owner's logind session scope.
    let Some(cgroup) = d.cgroup else {
        return Verdict::Refuse(RefuseReason::CgroupUnreadable);
    };
    let Some(scope) = session_scope(cgroup) else {
        return Verdict::Refuse(RefuseReason::CgroupNotLoginScope);
    };
    if scope.user != d.peer_uid {
        return Verdict::Refuse(RefuseReason::CgroupNotLoginScope);
    }
    // 3. logind must attest the session.
    let Some(record) = d.logind else {
        return Verdict::Refuse(RefuseReason::LogindUnavailable);
    };
    // 4. The session must still be a live login. Only the measured state of a
    // healthy ssh login is admitted: a state logind adds later, or `online`,
    // must not slip through a denylist, so every other value fails closed.
    if record.state != LOGIND_STATE_ACTIVE {
        if record.state == LOGIND_STATE_CLOSING {
            return Verdict::Refuse(RefuseReason::SessionClosing);
        }
        return Verdict::Refuse(RefuseReason::SessionNotActive);
    }
    // 5. The session must be an sshd login from an allowlisted remote address.
    if record.service != SSHD_SERVICE {
        return Verdict::Refuse(RefuseReason::NotSshdService);
    }
    if !record.remote {
        return Verdict::Refuse(RefuseReason::NotRemote);
    }
    let Ok(remote) = record.remote_host.parse::<IpAddr>() else {
        return Verdict::Refuse(RefuseReason::RemoteHostNotIp);
    };
    // Compare canonical forms only: an IPv4-mapped IPv6 address (`::ffff:`)
    // must not escape the loopback, own-address or allowlist checks.
    let remote = remote.to_canonical();
    if remote.is_loopback() {
        return Verdict::Refuse(RefuseReason::LoopbackRefused);
    }
    if d.host_addresses
        .iter()
        .any(|addr| addr.to_canonical() == remote)
    {
        return Verdict::Refuse(RefuseReason::OwnAddressRefused);
    }
    if !d
        .allow_remote_hosts
        .iter()
        .any(|addr| addr.to_canonical() == remote)
    {
        return Verdict::Refuse(RefuseReason::RemoteHostUnlisted);
    }
    // 6. The session scope must not hold a live Pohunek session.
    if d.live_session_scopes.contains(&scope) {
        return Verdict::Refuse(RefuseReason::SharedWithLiveSession);
    }
    Verdict::Admit
}

/// Parse a cgroup path into the logind session scope it names.
///
/// An admitted peer's cgroup is exactly
/// `/user.slice/user-<uid>.slice/session-<N>.scope`; a worker unit, an
/// `app.slice` service, a system slice and every other shape is `None`. The
/// named user slice must also be the peer uid's slice, which [`decide`]
/// checks against `Decision::peer_uid`.
#[must_use]
pub fn session_scope(cgroup: &str) -> Option<ScopeId> {
    let parts: Vec<&str> = cgroup.split('/').filter(|part| !part.is_empty()).collect();
    let [user_slice, user_part, session_part] = parts.as_slice() else {
        return None;
    };
    if *user_slice != "user.slice" {
        return None;
    }
    let uid = user_part.strip_prefix("user-")?.strip_suffix(".slice")?;
    if uid.is_empty() || !uid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let user = uid.parse::<u32>().ok()?;
    let session = session_part
        .strip_prefix("session-")?
        .strip_suffix(".scope")?;
    if session.is_empty() || !session.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    Some(ScopeId {
        user,
        session: session.to_owned(),
    })
}

/// Parse the allowlist values into IP literals.
///
/// The allowlist is a required, explicit list of remote addresses: every
/// value must be an IP literal, and the list must not be empty. The failure
/// messages name the offending value so the start-up error is actionable.
pub fn parse_allowlist(values: &[String]) -> Result<Vec<IpAddr>> {
    let mut hosts = Vec::with_capacity(values.len());
    for value in values {
        let Ok(host) = value.parse::<IpAddr>() else {
            bail!(
                "--allow-remote-host {value} is not an IP literal; the allowlist takes addresses only, hostnames are refused"
            );
        };
        hosts.push(host.to_canonical());
    }
    if hosts.is_empty() {
        bail!(
            "no --allow-remote-host was given; the admission gate has no allowlist, so it would refuse every peer"
        );
    }
    Ok(hosts)
}

/// The peer facts captured from an accepted connection before any byte is
/// read. The refusal paths keep the peer credentials: a refusal is always
/// logged with the peer pid and a reason.
#[derive(Debug, Clone)]
pub struct PeerCtx {
    /// The peer process id from `SO_PEERCRED`.
    pub pid: u32,
    /// The peer uid from `SO_PEERCRED`.
    pub uid: u32,
    /// The peer's cgroup path; `None` when `/proc/<pid>/cgroup` could not be
    /// read (fail closed).
    pub cgroup_path: Option<String>,
    /// The peer session's logind record; `None` when logind could not attest
    /// the session (fail closed).
    pub logind: Option<LogindRecord>,
}

/// Why the peer could not be captured. Every failure fails closed: the
/// connection is never admitted on a capture error. The fields the refusal
/// log needs are exposed through [`CaptureFailure::pid`], [`code`] and
/// [`detail`]; the log never carries a payload.
#[derive(Debug, Clone)]
pub enum CaptureFailure {
    /// `SO_PEERCRED` could not be read; the peer pid is unknown.
    Peercred(String),
    /// `SO_PEERPIDFD` could not be read, so the check cannot guard against
    /// pid reuse.
    Pidfd {
        /// The peer pid from `SO_PEERCRED`.
        pid: u32,
        /// The `errno` text.
        error: String,
    },
    /// The peer process exited while the check ran.
    Exited {
        /// The peer pid.
        pid: u32,
    },
    /// The pid the pidfd names could not be read back; fail closed.
    PidUnreadable {
        /// The peer pid.
        pid: u32,
        /// Why the pid could not be read.
        error: String,
    },
    /// The pidfd does not refer to the peer process.
    PidMismatch {
        /// The peer pid from `SO_PEERCRED`.
        pid: u32,
        /// The pid the pidfd names.
        pidfd_pid: u32,
    },
    /// `/proc/<pid>/cgroup` could not be read.
    Cgroup {
        /// The peer pid.
        pid: u32,
        /// The `errno` text.
        error: String,
    },
}

/// [`code`](CaptureFailure::code) for a `SO_PEERCRED` failure.
const FAILURE_PEERCRED: &str = "peercred";
/// [`code`](CaptureFailure::code) for a `SO_PEERPIDFD` failure.
const FAILURE_PIDFD: &str = "pidfd";
/// [`code`](CaptureFailure::code) for an exited peer.
const FAILURE_EXITED: &str = "exited";
/// [`code`](CaptureFailure::code) for an unreadable pidfd pid.
const FAILURE_PID_UNREADABLE: &str = "pidfd_pid_unreadable";
/// [`code`](CaptureFailure::code) for a pidfd/pid mismatch.
const FAILURE_PID_MISMATCH: &str = "pid_mismatch";
/// [`code`](CaptureFailure::code) for an unreadable cgroup.
const FAILURE_CGROUP: &str = "cgroup_unreadable";
/// [`code`](Refusal::Capture::code) when the host's own addresses cannot be
/// re-enumerated for a decision.
const FAILURE_HOST_ADDRESSES: &str = "host_addresses_unavailable";

impl CaptureFailure {
    /// The peer pid, when the credentials were read before the failure. A
    /// `SO_PEERCRED` failure has none.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        match self {
            Self::Peercred(_) => None,
            Self::Pidfd { pid, .. }
            | Self::Exited { pid }
            | Self::PidUnreadable { pid, .. }
            | Self::PidMismatch { pid, .. }
            | Self::Cgroup { pid, .. } => Some(*pid),
        }
    }

    /// The stable log code for the failure.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Peercred(_) => FAILURE_PEERCRED,
            Self::Pidfd { .. } => FAILURE_PIDFD,
            Self::Exited { .. } => FAILURE_EXITED,
            Self::PidUnreadable { .. } => FAILURE_PID_UNREADABLE,
            Self::PidMismatch { .. } => FAILURE_PID_MISMATCH,
            Self::Cgroup { .. } => FAILURE_CGROUP,
        }
    }

    /// The `errno` text for the failures that carry one.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Peercred(error)
            | Self::Pidfd { error, .. }
            | Self::PidUnreadable { error, .. }
            | Self::Cgroup { error, .. } => Some(error),
            Self::Exited { .. } | Self::PidMismatch { .. } => None,
        }
    }
}

/// The refusal of one connection, shaped for the refusal log: a decided
/// reason, or a captured peer that could not be decided (fail closed).
#[derive(Debug, Clone)]
pub enum Refusal {
    /// The pure decision refused the captured peer.
    Reason {
        /// The peer pid.
        pid: u32,
        /// Why it was refused.
        reason: RefuseReason,
    },
    /// The peer could not be captured, so the connection fails closed.
    Capture {
        /// The peer pid, when it is known.
        pid: Option<u32>,
        /// The stable capture-failure code.
        code: &'static str,
        /// The failure detail, when there is one.
        detail: String,
    },
}

/// A live session whose cgroup could not be read; the shared-scope check
/// fails closed on it.
#[derive(Debug, Clone)]
pub struct LiveScopeError {
    /// The session pid.
    pub pid: u32,
    /// Why `/proc/<pid>/cgroup` could not be read.
    pub error: String,
}

impl std::fmt::Display for LiveScopeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the session scopes are unknown: pid {} ({}); the gate fails closed",
            self.pid, self.error
        )
    }
}

impl std::error::Error for LiveScopeError {}

/// Whether a cgroup read error means the session's process is gone, so the
/// pid can be skipped when collecting live scopes. Every other error fails
/// the check closed.
fn cgroup_error_is_process_gone(error: &std::io::Error) -> bool {
    // `read_to_string` on a dead pid reports `NotFound`; a syscall-based read
    // would report `ESRCH`. Both mean the same thing here: no such process.
    matches!(error.kind(), std::io::ErrorKind::NotFound)
        || error.raw_os_error() == Some(libc::ESRCH)
}

/// The session scopes that hold a live Pohunek session, from the session pids
/// the backend reported. A pid whose process is already gone (`NotFound` or
/// `ESRCH`) and pid 0 are skipped: they are not a scope that could be shared.
/// Any other read error fails the whole check closed: the gate cannot rule out
/// that the peer shares that scope. A live session whose cgroup is not a logind
/// session scope cannot be in the peer's scope, so it is skipped.
pub fn live_session_scopes(pids: &[u32]) -> Result<Vec<ScopeId>, LiveScopeError> {
    let mut scopes = Vec::new();
    for &pid in pids {
        if pid == 0 {
            continue;
        }
        match cgroup_path(pid) {
            Ok(path) => {
                if let Some(scope) = session_scope(&path) {
                    scopes.push(scope);
                }
            }
            Err(error) if cgroup_error_is_process_gone(&error) => continue,
            Err(error) => {
                return Err(LiveScopeError {
                    pid,
                    error: error.to_string(),
                });
            }
        }
    }
    Ok(scopes)
}

/// The runtime admission gate: what the bridge needs to decide every accepted
/// connection before its first byte. Built once at start, so the allowlist
/// and the logind handle are fixed for the run; the host's own addresses are
/// re-enumerated for every decision, so an interface that comes up later is
/// refused when listed. The startup snapshot feeds the ready log.
pub struct Gate {
    bridge_uid: u32,
    allow_remote_hosts: Vec<IpAddr>,
    host_addresses: Vec<IpAddr>,
    systemd: Option<Systemd>,
}

impl Gate {
    /// Build the gate: the bridge owner's uid, the host's own addresses (fail
    /// fast when they cannot be enumerated), the dlopen'd libsystemd (fail
    /// closed later when it is missing) and the allowlist.
    pub fn new(allow_remote_hosts: Vec<IpAddr>) -> Result<Gate> {
        let host_addresses = host_addresses()
            .context("failed to enumerate the host's own addresses for the admission gate")?;
        // SAFETY: `geteuid` is a syscall the kernel answers without failure.
        let bridge_uid = unsafe { libc::geteuid() } as u32;
        let systemd = Systemd::load();
        Ok(Gate {
            bridge_uid,
            allow_remote_hosts,
            host_addresses,
            systemd,
        })
    }

    /// The bridge owner's uid.
    #[must_use]
    pub fn bridge_uid(&self) -> u32 {
        self.bridge_uid
    }

    /// The allowlisted remote addresses.
    #[must_use]
    pub fn allow_remote_hosts(&self) -> &[IpAddr] {
        &self.allow_remote_hosts
    }

    /// The host's own addresses, refused even when allowlisted.
    #[must_use]
    pub fn host_addresses(&self) -> &[IpAddr] {
        &self.host_addresses
    }

    /// Whether logind lookups are available; `false` fails closed on every
    /// session-scope peer.
    #[must_use]
    pub fn logind_available(&self) -> bool {
        self.systemd.is_some()
    }

    /// Capture the peer of an accepted connection, before any byte is read. A
    /// capture failure fails closed and fills the refusal log fields.
    pub fn capture(&self, fd: RawFd) -> Result<PeerCtx, Refusal> {
        capture(fd, self.systemd.as_ref()).map_err(|failure| Refusal::Capture {
            pid: failure.pid(),
            code: failure.code(),
            detail: failure.detail().unwrap_or_default().to_owned(),
        })
    }

    /// Decide an already captured peer against the allowlist, the host's own
    /// addresses (re-enumerated now) and the live session scopes the caller
    /// gathered.
    pub fn decide(&self, peer: &PeerCtx, live_scopes: &[ScopeId]) -> Result<(), Refusal> {
        let host_addresses = self.decide_host_addresses(peer)?;
        self.decide_against(peer, live_scopes, &host_addresses)
    }

    /// Decide the captured facts that need no daemon call: uid, cgroup,
    /// logind, loopback, own and allowlist. When they pass, the caller
    /// gathers the live session scopes under a timeout and calls [`decide`]
    /// once more; a peer refused here is never passed to the daemon check.
    pub fn decide_before_live_check(&self, peer: &PeerCtx) -> Result<(), Refusal> {
        let host_addresses = self.decide_host_addresses(peer)?;
        self.decide_against(peer, &[], &host_addresses)
    }

    /// The host's own addresses for the next decision, re-enumerated; an
    /// enumeration failure fails closed.
    fn decide_host_addresses(&self, peer: &PeerCtx) -> Result<Vec<IpAddr>, Refusal> {
        host_addresses().map_err(|error| Refusal::Capture {
            pid: Some(peer.pid),
            code: FAILURE_HOST_ADDRESSES,
            detail: error.to_string(),
        })
    }

    /// The pure decision with already-known host addresses.
    fn decide_against(
        &self,
        peer: &PeerCtx,
        live_scopes: &[ScopeId],
        host_addresses: &[IpAddr],
    ) -> Result<(), Refusal> {
        match decide(&Decision {
            bridge_uid: self.bridge_uid,
            peer_uid: peer.uid,
            cgroup: peer.cgroup_path.as_deref(),
            logind: peer.logind.as_ref(),
            allow_remote_hosts: &self.allow_remote_hosts,
            host_addresses,
            live_session_scopes: live_scopes,
        }) {
            Verdict::Admit => Ok(()),
            Verdict::Refuse(reason) => Err(Refusal::Reason {
                pid: peer.pid,
                reason,
            }),
        }
    }
}

/// `SO_PEERCRED` as a `#[repr(C)]` struct.
///
/// `libc` does not expose `struct ucred` for linux gnu, so the shape is
/// declared here: pid first, then uid and gid, all as the kernel's `ucred`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct Ucred {
    pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

/// An owned pidfd; closed when it drops.
struct Pidfd(RawFd);
impl Drop for Pidfd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a pidfd returned by the kernel and owned by
        // this struct; closing it here returns the descriptor.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Read the peer credentials of an accepted connection.
fn peercred(fd: RawFd) -> Result<Ucred, CaptureFailure> {
    let mut cred = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<Ucred>() as libc::socklen_t;
    let rc = unsafe {
        // SAFETY: `cred` is a writable buffer of `Ucred` size, `fd` a socket
        // descriptor, and `len` tracks the buffer size in and out.
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(CaptureFailure::Peercred(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(cred)
}

/// Read the pidfd the kernel pins for the peer of `fd`. The pidfd keeps the
/// peer process identity stable while the check runs, so a pid cannot be
/// reused under it.
fn peer_pidfd(fd: RawFd, pid: u32) -> Result<RawFd, CaptureFailure> {
    let mut pidfd: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        // SAFETY: `pidfd` is a writable buffer the size of an `int`; the
        // value on success is a descriptor we now own.
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            std::ptr::addr_of_mut!(pidfd).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(CaptureFailure::Pidfd {
            pid,
            error: std::io::Error::last_os_error().to_string(),
        });
    }
    Ok(pidfd as RawFd)
}

/// The pid the pidfd names, read from `/proc/self/fdinfo/<fd>`; `None` when
/// the line is missing.
fn pidfd_pid(pidfd: &Pidfd) -> Option<u32> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.0)).ok()?;
    for line in info.lines() {
        if let Some(value) = line.strip_prefix("Pid:") {
            return value.trim().parse::<u32>().ok();
        }
    }
    None
}

/// Whether the peer process has exited: a pidfd becomes readable when its
/// process dies, and a zero-timeout poll reports it without blocking.
fn poll_exited(pidfd: &Pidfd) -> Result<bool, std::io::Error> {
    let mut fds = libc::pollfd {
        fd: pidfd.0 as libc::c_int,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe {
        // SAFETY: `fds` is one pollfd for a valid pidfd and a zero timeout.
        libc::poll(std::ptr::addr_of_mut!(fds), 1, 0)
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Any event on a pidfd means the process exited (or the pidfd is broken);
    // either way the check fails closed.
    Ok(rc > 0)
}

/// The peer's cgroup path from `/proc/<pid>/cgroup`: the `0::` v2 line.
fn cgroup_path(pid: u32) -> std::io::Result<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            return Ok(path.to_owned());
        }
    }
    Err(std::io::Error::other(
        "no cgroup v2 line in /proc/<pid>/cgroup",
    ))
}

/// An owned `dlopen` handle; closed when it drops.
struct DlHandle(*mut libc::c_void);

impl Drop for DlHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a handle this struct owns and is still valid;
        // dlclose returns the library reference.
        unsafe {
            libc::dlclose(self.0);
        }
    }
}

/// `sd_session_is_remote(const char *session)`.
type SdSessionIntFn = unsafe extern "C" fn(*const libc::c_char) -> libc::c_int;

/// `sd_session_get_service(const char *session, char **ret)` and friends.
type SdSessionGetFn =
    unsafe extern "C" fn(*const libc::c_char, *mut *mut libc::c_char) -> libc::c_int;

/// A loaded `libsystemd.so.0` for the `sd_session_*` lookups.
///
/// The design queries logind through its own library, never the internal
/// `/run/systemd/sessions` files. Every failure yields no record and the
/// connection fails closed.
pub struct Systemd {
    // Held for its drop: closing the libsystemd handle when the gate goes
    // away. The field itself is never read.
    _handle: DlHandle,
    is_remote: SdSessionIntFn,
    get_service: SdSessionGetFn,
    get_remote_host: SdSessionGetFn,
    get_state: SdSessionGetFn,
}

// SAFETY: the resolved sd-login functions are thread-safe, and the handle is
// used only for lookups after `load` returned; sharing the struct across the
// accept tasks is sound.
unsafe impl Send for Systemd {}
// SAFETY: see `Send`; lookups only read state logind guards itself.
unsafe impl Sync for Systemd {}

/// Resolve `name` from `handle`; `None` when the symbol is absent.
unsafe fn dlsym_fn<T>(handle: *mut libc::c_void, name: &std::ffi::CStr) -> Option<T> {
    // SAFETY: dlsym resolves a symbol; a null result means it is absent.
    let sym = unsafe { libc::dlsym(handle, name.as_ptr()) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: `sym` is a non-null symbol address the caller matched to the
    // requested function pointer type.
    Some(unsafe { std::mem::transmute_copy::<*mut libc::c_void, T>(&sym) })
}

impl Systemd {
    /// Load `libsystemd.so.0` and resolve the `sd_session_*` symbols. `None`
    /// when the library or a symbol is missing; the admission gate then
    /// refuses every session-scope peer (fail closed).
    pub fn load() -> Option<Systemd> {
        // SAFETY: dlopen of a public system library is thread-safe and the
        // handle is used only for sd-login lookups by this gate.
        let handle = unsafe {
            libc::dlopen(
                c"libsystemd.so.0".as_ptr(),
                libc::RTLD_LAZY | libc::RTLD_LOCAL,
            )
        };
        if handle.is_null() {
            return None;
        }
        let handle = DlHandle(handle);
        let is_remote =
            // SAFETY: `dlsym_fn` checks the symbol is present and types it.
            unsafe { dlsym_fn(handle.0, c"sd_session_is_remote") }?;
        let get_service =
            // SAFETY: `dlsym_fn` checks the symbol is present and types it.
            unsafe { dlsym_fn(handle.0, c"sd_session_get_service") }?;
        let get_remote_host =
            // SAFETY: `dlsym_fn` checks the symbol is present and types it.
            unsafe { dlsym_fn(handle.0, c"sd_session_get_remote_host") }?;
        let get_state =
            // SAFETY: `dlsym_fn` checks the symbol is present and types it.
            unsafe { dlsym_fn(handle.0, c"sd_session_get_state") }?;
        Some(Systemd {
            _handle: handle,
            is_remote,
            get_service,
            get_remote_host,
            get_state,
        })
    }

    /// The logind record for `session_id`; `None` when logind does not know
    /// the session or any getter fails (fail closed).
    pub fn session_record(&self, session_id: &str) -> Option<LogindRecord> {
        let c_session = std::ffi::CString::new(session_id).ok()?;
        let ptr = c_session.as_ptr();
        // SAFETY: `is_remote` is sd-login's; a NUL-terminated session id is
        // its contract.
        let remote_rc = unsafe { (self.is_remote)(ptr) };
        if remote_rc < 0 {
            return None;
        }
        let service = self.get_string(self.get_service, ptr)?;
        let remote_host = self
            .get_string(self.get_remote_host, ptr)
            .unwrap_or_default();
        let state = self.get_string(self.get_state, ptr)?;
        Some(LogindRecord {
            service,
            remote: remote_rc > 0,
            remote_host,
            state,
        })
    }

    /// Call a logind string getter and return the allocated string, freed
    /// with libc `free` as the sd-login contract demands.
    fn get_string(&self, getter: SdSessionGetFn, session: *const libc::c_char) -> Option<String> {
        let mut out: *mut libc::c_char = std::ptr::null_mut();
        // SAFETY: `getter` allocates `out` on success and the caller owns it.
        let rc = unsafe { getter(session, std::ptr::addr_of_mut!(out)) };
        if rc < 0 || out.is_null() {
            return None;
        }
        // SAFETY: `out` is a NUL-terminated string we now own.
        let text = unsafe { std::ffi::CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: logind strings come from `malloc`; the sd-login contract
        // asks the caller to free them with `free`.
        unsafe {
            libc::free(out.cast());
        }
        Some(text)
    }
}

/// Capture the peer facts of an accepted connection: the uid, the pid, a
/// pidfd-guarded liveness check, the cgroup path and the logind record, all
/// before any byte is read. `SO_PEERPIDFD` pins the peer process while the
/// check runs. `systemd` is the dlopen'd libsystemd for the logind lookup,
/// when loading it succeeded; a peer whose cgroup is a logind session scope
/// whose record is unavailable fails closed.
pub fn capture(fd: RawFd, systemd: Option<&Systemd>) -> Result<PeerCtx, CaptureFailure> {
    let cred = peercred(fd)?;
    let pid = cred.pid.max(0) as u32;
    let pidfd = Pidfd(peer_pidfd(fd, pid)?);
    // The pidfd is the kernel's pin on the peer process, so the pid cannot be
    // reused under the check. Fail closed when the pinned pid cannot be read
    // back or does not match the peer's.
    let pidfd_pid = pidfd_pid(&pidfd).ok_or_else(|| CaptureFailure::PidUnreadable {
        pid,
        error: "no Pid: line in /proc/self/fdinfo".to_owned(),
    })?;
    if pidfd_pid != pid {
        return Err(CaptureFailure::PidMismatch { pid, pidfd_pid });
    }
    let cgroup = match cgroup_path(pid) {
        Ok(path) => path,
        Err(error) => {
            return Err(CaptureFailure::Cgroup {
                pid,
                error: error.to_string(),
            });
        }
    };
    let logind = match session_scope(&cgroup) {
        Some(scope) => systemd.and_then(|systemd| systemd.session_record(&scope.session)),
        None => None,
    };
    // Confirm through the pidfd, once, that the peer is still alive after the
    // facts above were read about the process it pins. An exited process (or
    // a failed poll) fails closed.
    match poll_exited(&pidfd) {
        Ok(false) => {}
        Ok(true) => {
            return Err(CaptureFailure::Exited { pid });
        }
        Err(error) => {
            return Err(CaptureFailure::Pidfd {
                pid,
                error: error.to_string(),
            });
        }
    }
    Ok(PeerCtx {
        pid,
        uid: cred.uid,
        cgroup_path: Some(cgroup),
        logind,
    })
}

/// The host's own addresses, from `getifaddrs`. A remote host equal to one is
/// refused even when it is on the allowlist.
pub fn host_addresses() -> std::io::Result<Vec<IpAddr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    let rc = unsafe {
        // SAFETY: `head` receives an allocated list owned by the caller and
        // freed below with `freeifaddrs`.
        libc::getifaddrs(std::ptr::addr_of_mut!(head))
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut hosts = Vec::new();
    let mut current = head;
    while !current.is_null() {
        // SAFETY: `current` walks the list `getifaddrs` returned; each entry
        // lives until `freeifaddrs` at the end of this function.
        let ifa = unsafe { &*current };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` is a `sockaddr` that glibc allocated with
            // enough room for the family-specific shape.
            let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
            match family {
                libc::AF_INET => {
                    // SAFETY: the address claims AF_INET, so it is the
                    // `sockaddr_in` shape.
                    let sin = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
                    hosts.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        sin.sin_addr.s_addr,
                    ))));
                }
                libc::AF_INET6 => {
                    // SAFETY: the address claims AF_INET6, so it is the
                    // `sockaddr_in6` shape.
                    let sin6 = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in6>() };
                    hosts.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)).to_canonical());
                }
                _ => {}
            }
        }
        current = ifa.ifa_next;
    }
    // SAFETY: `head` is the list from `getifaddrs` above; freeing it is
    // required and cannot be done by a guard.
    unsafe {
        libc::freeifaddrs(head);
    }
    hosts.sort();
    hosts.dedup();
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::{
        capture, cgroup_error_is_process_gone, decide, host_addresses, live_session_scopes,
        parse_allowlist, session_scope, CaptureFailure, Decision, Gate, LogindRecord, RefuseReason,
        ScopeId, Systemd, Verdict, LOGIND_STATE_ACTIVE, LOGIND_STATE_CLOSING, SSHD_SERVICE,
    };
    use std::net::IpAddr;

    /// One table row: an admitted ssh login from an allowlisted host, with
    /// every field overridable for the refusal cases.
    struct Case {
        bridge_uid: u32,
        peer_uid: u32,
        cgroup: Option<String>,
        logind: Option<LogindRecord>,
        allow: Vec<std::net::IpAddr>,
        host: Vec<std::net::IpAddr>,
        live: Vec<ScopeId>,
    }

    impl Case {
        fn ssh_login() -> Self {
            Self {
                bridge_uid: 1000,
                peer_uid: 1000,
                cgroup: Some("/user.slice/user-1000.slice/session-5.scope".to_owned()),
                logind: Some(LogindRecord {
                    service: SSHD_SERVICE.to_owned(),
                    remote: true,
                    remote_host: "203.0.113.7".to_owned(),
                    state: LOGIND_STATE_ACTIVE.to_owned(),
                }),
                allow: vec!["203.0.113.7".parse::<IpAddr>().expect("parse ip")],
                host: Vec::new(),
                live: Vec::new(),
            }
        }

        fn run(&self) -> Verdict {
            decide(&Decision {
                bridge_uid: self.bridge_uid,
                peer_uid: self.peer_uid,
                cgroup: self.cgroup.as_deref(),
                logind: self.logind.as_ref(),
                allow_remote_hosts: &self.allow,
                host_addresses: &self.host,
                live_session_scopes: &self.live,
            })
        }
    }

    fn record(service: &str, remote: bool, remote_host: &str) -> LogindRecord {
        LogindRecord {
            service: service.to_owned(),
            remote,
            remote_host: remote_host.to_owned(),
            state: LOGIND_STATE_ACTIVE.to_owned(),
        }
    }

    #[test]
    fn refuses_a_session_that_is_being_torn_down() {
        let case = Case {
            logind: Some(LogindRecord {
                service: SSHD_SERVICE.to_owned(),
                remote: true,
                remote_host: "203.0.113.7".to_owned(),
                state: LOGIND_STATE_CLOSING.to_owned(),
            }),
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::SessionClosing));
    }

    #[test]
    fn only_an_active_session_state_is_admitted() {
        let rows = [
            (LOGIND_STATE_ACTIVE, None),
            ("online", Some(RefuseReason::SessionNotActive)),
            (LOGIND_STATE_CLOSING, Some(RefuseReason::SessionClosing)),
            ("future-state", Some(RefuseReason::SessionNotActive)),
            ("", Some(RefuseReason::SessionNotActive)),
        ];
        for (state, reason) in rows {
            let case = Case {
                logind: Some(LogindRecord {
                    state: state.to_owned(),
                    ..record(SSHD_SERVICE, true, "203.0.113.7")
                }),
                ..Case::ssh_login()
            };
            let expected = match reason {
                Some(reason) => Verdict::Refuse(reason),
                None => Verdict::Admit,
            };
            assert_eq!(case.run(), expected, "state {state:?}");
        }
    }

    #[test]
    fn admits_an_ssh_login_from_an_allowlisted_host() {
        assert_eq!(Case::ssh_login().run(), Verdict::Admit);
    }

    #[test]
    fn refuses_a_foreign_uid() {
        let case = Case {
            peer_uid: 1001,
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::ForeignUid));
    }

    #[test]
    fn refuses_an_unreadable_cgroup() {
        let case = Case {
            cgroup: None,
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::CgroupUnreadable));
    }

    #[test]
    fn refuses_a_worker_unit() {
        let case = Case {
            cgroup: Some(
                "/user.slice/user-1000.slice/user@1000.service/pohunek.slice/pohunek-7dfe7c984626.slice/pohunek-7dfe7c984626-sessions.slice/pohunek-7dfe7c984626-worker-s-01M8PE9MTE2XCGVFS70QDY4BMB-wn4m6fo3.service"
                    .to_owned(),
            ),
            ..Case::ssh_login()
        };
        assert_eq!(
            case.run(),
            Verdict::Refuse(RefuseReason::CgroupNotLoginScope)
        );
    }

    #[test]
    fn refuses_an_app_slice_service() {
        let case = Case {
            cgroup: Some(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-terminal@2666-2ebf7.scope"
                    .to_owned(),
            ),
            ..Case::ssh_login()
        };
        assert_eq!(
            case.run(),
            Verdict::Refuse(RefuseReason::CgroupNotLoginScope)
        );
    }

    #[test]
    fn refuses_a_local_desktop_session() {
        let case = Case {
            cgroup: Some("/user.slice/user-1000.slice/session-2.scope".to_owned()),
            logind: Some(record("gdm-password", false, "")),
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::NotSshdService));
    }

    #[test]
    fn refuses_a_cgroup_outside_the_peers_user_slice() {
        let case = Case {
            cgroup: Some("/user.slice/user-1001.slice/session-5.scope".to_owned()),
            ..Case::ssh_login()
        };
        assert_eq!(
            case.run(),
            Verdict::Refuse(RefuseReason::CgroupNotLoginScope)
        );
    }

    #[test]
    fn refuses_when_logind_cannot_attest_the_session() {
        let case = Case {
            logind: None,
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::LogindUnavailable));
    }

    #[test]
    fn refuses_a_non_sshd_service() {
        let case = Case {
            logind: Some(record("login", true, "203.0.113.7")),
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::NotSshdService));
    }

    #[test]
    fn refuses_a_local_login() {
        let case = Case {
            logind: Some(record(SSHD_SERVICE, false, "")),
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::NotRemote));
    }

    #[test]
    fn refuses_a_hostname_remote_host() {
        let case = Case {
            logind: Some(record(SSHD_SERVICE, true, "lab.example.net")),
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::RemoteHostNotIp));
    }

    #[test]
    fn refuses_an_unlisted_remote_host() {
        let case = Case {
            logind: Some(record(SSHD_SERVICE, true, "198.51.100.9")),
            ..Case::ssh_login()
        };
        assert_eq!(
            case.run(),
            Verdict::Refuse(RefuseReason::RemoteHostUnlisted)
        );
    }

    #[test]
    fn refuses_loopback_even_when_listed() {
        for host in ["127.0.0.1", "::1"] {
            let case = Case {
                logind: Some(record(SSHD_SERVICE, true, host)),
                allow: vec![host.parse::<IpAddr>().expect("parse ip")],
                ..Case::ssh_login()
            };
            assert_eq!(
                case.run(),
                Verdict::Refuse(RefuseReason::LoopbackRefused),
                "{host}"
            );
        }
    }

    #[test]
    fn refuses_an_ipv4_mapped_loopback_even_when_listed() {
        // `::ffff:127.0.0.1` is loopback in canonical form; the mapped form
        // must not escape the refusal.
        let case = Case {
            logind: Some(record(SSHD_SERVICE, true, "::ffff:127.0.0.1")),
            allow: vec!["::ffff:127.0.0.1".parse::<IpAddr>().expect("parse ip")],
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::LoopbackRefused));
    }

    #[test]
    fn refuses_an_ipv4_mapped_own_address_even_when_listed() {
        // The host's own address is `198.18.0.5`; the mapped form of it is
        // refused even when both forms are on the allowlist.
        let case = Case {
            logind: Some(record(SSHD_SERVICE, true, "::ffff:198.18.0.5")),
            allow: vec![
                "::ffff:198.18.0.5".parse::<IpAddr>().expect("parse ip"),
                "198.18.0.5".parse::<IpAddr>().expect("parse ip"),
            ],
            host: vec!["198.18.0.5".parse::<IpAddr>().expect("parse ip")],
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::OwnAddressRefused));
    }

    #[test]
    fn admits_a_plain_address_when_the_allowlist_holds_the_mapped_form() {
        // The allowlist itself is canonicalised at parse, and the comparison
        // canonicalises both sides, so the plain form is admitted.
        let case = Case {
            logind: Some(record(SSHD_SERVICE, true, "203.0.113.7")),
            allow: vec!["::ffff:203.0.113.7".parse::<IpAddr>().expect("parse ip")],
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Admit);
    }

    #[test]
    fn refuses_the_hosts_own_address_even_when_listed() {
        let case = Case {
            logind: Some(record(SSHD_SERVICE, true, "198.18.0.5")),
            allow: vec!["198.18.0.5".parse::<IpAddr>().expect("parse ip")],
            host: vec!["198.18.0.5".parse::<IpAddr>().expect("parse ip")],
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Refuse(RefuseReason::OwnAddressRefused));
    }

    #[test]
    fn refuses_a_scope_shared_with_a_live_session() {
        let case = Case {
            live: vec![ScopeId {
                user: 1000,
                session: "5".to_owned(),
            }],
            ..Case::ssh_login()
        };
        assert_eq!(
            case.run(),
            Verdict::Refuse(RefuseReason::SharedWithLiveSession)
        );
    }

    #[test]
    fn a_live_session_in_another_users_scope_does_not_block() {
        let case = Case {
            live: vec![ScopeId {
                user: 1001,
                session: "5".to_owned(),
            }],
            ..Case::ssh_login()
        };
        assert_eq!(case.run(), Verdict::Admit);
    }

    #[test]
    fn parses_a_session_scope() {
        assert_eq!(
            session_scope("/user.slice/user-1000.slice/session-5.scope"),
            Some(ScopeId {
                user: 1000,
                session: "5".to_owned(),
            })
        );
        assert_eq!(
            session_scope("/user.slice/user-1000.slice/session-c1.scope"),
            Some(ScopeId {
                user: 1000,
                session: "c1".to_owned(),
            })
        );
    }

    #[test]
    fn rejects_other_cgroup_shapes() {
        assert_eq!(session_scope(""), None);
        assert_eq!(session_scope("/user.slice"), None);
        assert_eq!(
            session_scope("/user.slice/user-1000.slice/session-5.scope/sub.slice"),
            None
        );
        assert_eq!(session_scope("/system.slice/sshd.service"), None);
        assert_eq!(
            session_scope("/user.slice/user@1000.service/pohunek.slice/pohunek-x.service"),
            None
        );
        assert_eq!(
            session_scope("/user.slice/user-x.slice/session-5.scope"),
            None
        );
        assert_eq!(
            session_scope("/user.slice/user-1000.slice/session-.scope"),
            None
        );
    }

    #[test]
    fn parses_ip_literals() {
        let values = vec!["203.0.113.7".to_owned(), "2001:db8::5".to_owned()];
        assert_eq!(
            parse_allowlist(&values).expect("parse allowlist"),
            vec![
                "203.0.113.7".parse::<IpAddr>().expect("parse ip"),
                "2001:db8::5".parse::<IpAddr>().expect("parse ip"),
            ]
        );
    }

    #[test]
    fn parses_the_allowlist_canonicalised() {
        let values = vec!["::ffff:203.0.113.7".to_owned()];
        assert_eq!(
            parse_allowlist(&values).expect("parse allowlist"),
            vec!["203.0.113.7".parse::<IpAddr>().expect("parse ip")]
        );
    }

    #[test]
    fn fails_fast_on_a_hostname_and_on_a_port_suffix() {
        let values = vec!["lab.example.net".to_owned()];
        assert!(parse_allowlist(&values).is_err());
        let values = vec!["203.0.113.7:22".to_owned()];
        assert!(parse_allowlist(&values).is_err());
    }

    #[test]
    fn fails_fast_without_values() {
        let values: Vec<String> = Vec::new();
        assert!(parse_allowlist(&values).is_err());
    }

    #[test]
    fn only_a_vanished_process_error_is_skipped() {
        // `NotFound` and `ESRCH` are a vanished session process: skipped.
        // Every other read error leaves the check failing closed.
        assert!(cgroup_error_is_process_gone(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
        assert!(cgroup_error_is_process_gone(
            &std::io::Error::from_raw_os_error(libc::ESRCH)
        ));
        assert!(!cgroup_error_is_process_gone(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
        assert!(!cgroup_error_is_process_gone(&std::io::Error::other("x")));
    }

    #[test]
    fn capture_fails_closed_on_a_bad_fd() {
        assert!(matches!(
            capture(-1, None),
            Err(CaptureFailure::Peercred(_))
        ));
    }

    /// Tests that read the real host: `/proc`, a real socket pair, this
    /// machine's interfaces and `libsystemd.so.0`. They prove that the code
    /// wires live host state into the pure decision covered above. When
    /// `libsystemd.so.0` is not loadable the sd-login probe is skipped with a
    /// visible reason, never silently passed; the pure tests need no host.
    mod host_probes {
        use super::*;

        #[test]
        fn live_scopes_skip_a_process_that_is_gone_and_pid_zero() {
            // A listed session whose process has exited (the reap-to-state
            // update window, or a stale observer entry) and pid 0 from a
            // starting record are not scopes that could be shared; neither may
            // refuse every connection. A pid that cannot exist reads as
            // `NotFound`.
            assert_eq!(
                live_session_scopes(&[u32::MAX]).expect("a gone pid is skipped"),
                Vec::new()
            );
            assert_eq!(
                live_session_scopes(&[0]).expect("pid zero is skipped"),
                Vec::new()
            );
        }

        #[test]
        fn live_scopes_skip_non_session_cgroups() {
            // A real pid's cgroup may or may not be a session scope; either
            // way the function returns without error (readable cgroup) and
            // maps the scope when there is one. This exercises the happy path
            // against the running process.
            let scopes =
                live_session_scopes(&[std::process::id()]).expect("self cgroup is readable");
            for scope in scopes {
                assert!(session_scope(&format!(
                    "/user.slice/user-{}.slice/session-{}.scope",
                    scope.user, scope.session
                ))
                .is_some());
            }
        }

        #[test]
        fn gate_captures_and_decides_a_peer() {
            // Captures the real peer of a socket pair and decides it; the
            // local peer of this test process is never admitted.
            use std::os::fd::AsRawFd;
            use std::os::unix::net::UnixStream;

            let gate =
                Gate::new(vec!["203.0.113.7".parse().expect("parse ip")]).expect("build gate");
            let (a, _b) = UnixStream::pair().expect("socket pair");
            let peer = gate.capture(a.as_raw_fd()).expect("capture the peer");
            assert_eq!(peer.pid, std::process::id());
            // The local peer is a worker unit (or not a session scope at all),
            // so the gate refuses it; it never admits a local peer.
            let refused = gate.decide(&peer, &[]);
            assert!(refused.is_err());
        }

        #[test]
        fn captures_a_socketpair_peer() {
            // Captures the real peer facts over a socket pair.
            use std::os::fd::AsRawFd;
            use std::os::unix::net::UnixStream;

            let (a, _b) = UnixStream::pair().expect("socket pair");
            let ctx = capture(a.as_raw_fd(), None).expect("capture the peer");
            assert_eq!(ctx.pid, std::process::id());
            assert_eq!(ctx.uid, unsafe { libc::geteuid() });
            assert!(ctx.cgroup_path.is_some());
        }

        #[test]
        fn logind_lookup_fails_closed_for_an_unknown_session() {
            // Needs `libsystemd.so.0`. When the library is missing the gate is
            // closed anyway; the skip must be visible, never silent.
            let Some(systemd) = Systemd::load() else {
                eprintln!(
                    "skipped: libsystemd.so.0 is not loadable on this host, so the dlopen'd sd-login lookup is not probed"
                );
                return;
            };
            assert!(systemd
                .session_record("definitely-not-a-session-xyz")
                .is_none());
        }

        #[test]
        fn host_addresses_are_parsed_and_deduped() {
            // Enumerates the real interfaces.
            let hosts = host_addresses().expect("enumerate addresses");
            assert!(!hosts.is_empty());
            let mut sorted = hosts.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(hosts, sorted);
        }
    }
}
