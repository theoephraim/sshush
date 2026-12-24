//! The Unix socket server: one thread per connection.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::thread::JoinHandle;

use crate::agent::{Agent, Connection};
use crate::platform::Peer;
use crate::proto::MAX_MESSAGE;

pub struct Server {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    active: Arc<(Mutex<usize>, Condvar)>,
    thread: Option<JoinHandle<()>>,
    /// Held (flock) for as long as we serve, so two agents never fight over
    /// one socket path.
    _lock: fs::File,
}

/// At most this many clients at once; more are turned away so a runaway
/// script can't exhaust threads.
const MAX_CLIENTS: usize = 16;
/// A client that stalls mid-message is dropped. Approvals happen between
/// messages (we're the one waiting), so this doesn't cut off a slow Touch ID.
const IO_TIMEOUT: Duration = Duration::from_secs(120);

/// The peer's pid, uid and audit token, from the kernel (not from anything
/// the peer sends).
fn peer_credentials(stream: &UnixStream) -> io::Result<(Peer, u32)> {
    let fd = stream.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "macos")]
    let peer = {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, &mut pid as *mut _ as *mut libc::c_void, &mut len)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // The audit token pins the exact process (pid + pid version).
        let mut token = [0u32; 8];
        let mut len = std::mem::size_of_val(&token) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, token.as_mut_ptr() as *mut libc::c_void, &mut len)
        };
        if rc != 0 || len as usize != std::mem::size_of_val(&token) {
            return Err(io::Error::last_os_error());
        }
        // val[5] is the pid; it must agree with LOCAL_PEERPID.
        if token[5] as i32 != pid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "peer pid and audit token disagree"));
        }
        Peer { pid, audit_token: Some(token) }
    };
    #[cfg(not(target_os = "macos"))]
    let peer = Peer { pid: 0, audit_token: None };
    Ok((peer, uid))
}

fn read_message(stream: &mut UnixStream) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad message length"));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_message(stream: &mut UnixStream, msg: &[u8]) -> io::Result<()> {
    stream.write_all(&(msg.len() as u32).to_be_bytes())?;
    stream.write_all(msg)
}

fn serve_connection(agent: &Agent, mut stream: UnixStream) {
    let Ok((peer, uid)) = peer_credentials(&stream) else {
        return;
    };
    // Only the user who runs the agent may talk to it. The socket is already
    // 0600 in a 0700 directory; this is defence in depth.
    if uid != unsafe { libc::getuid() } {
        return;
    }
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut conn = Connection::new(peer);
    while let Ok(Some(msg)) = read_message(&mut stream) {
        let reply = agent.handle(&mut conn, &msg);
        if write_message(&mut stream, &reply).is_err() {
            break;
        }
    }
}

impl Server {
    pub fn start(agent: Arc<Agent>, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let me = unsafe { libc::getuid() };
        let dir = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no directory"))?;
        fs::create_dir_all(dir)?;
        // The directory must be a real directory we own (not a symlink to
        // somewhere else), private to us.
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != me {
            return Err(refuse(format!("{} isn't a directory owned by you", dir.display())));
        }
        if meta.mode() & 0o777 != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }

        // One agent per socket: hold an exclusive lock for our lifetime.
        let lock_path = path.with_extension("lock");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "another SSHush agent is already running"));
        }

        // With the lock held, anything at the path is a leftover. Only ever
        // remove our own stale socket, never a file, symlink or someone
        // else's socket.
        match fs::symlink_metadata(&path) {
            Ok(m) => {
                if !m.file_type().is_socket() || m.uid() != me {
                    return Err(refuse(format!("{} exists and isn't a SSHush socket; not replacing it", path.display())));
                }
                if UnixStream::connect(&path).is_ok() {
                    return Err(io::Error::new(io::ErrorKind::AddrInUse, "another agent is already listening on this socket"));
                }
                fs::remove_file(&path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        // No umask dance: umask is process-wide, so changing it here raced
        // with other threads creating files and directories (they'd get
        // mode 0600 dirs). The directory is ours and 0700 (checked above), so
        // the socket is unreachable to anyone else until it's tightened.
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let active = Arc::new((Mutex::new(0usize), Condvar::new()));
        let active_loop = active.clone();
        let thread = std::thread::Builder::new()
            .name("sshush-accept".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    {
                        let mut count = active_loop.0.lock().unwrap();
                        if *count >= MAX_CLIENTS {
                            crate::agent::debug("refusing client: too many connections");
                            continue; // dropping the stream closes it
                        }
                        *count += 1;
                    }
                    let agent = agent.clone();
                    let active_conn = active_loop.clone();
                    let spawned = std::thread::Builder::new().name("sshush-conn".into()).spawn({
                        let active_conn = active_conn.clone();
                        move || {
                            serve_connection(&agent, stream);
                            let mut count = active_conn.0.lock().unwrap();
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                active_conn.1.notify_all();
                            }
                        }
                    });
                    if spawned.is_err() {
                        let mut count = active_conn.0.lock().unwrap();
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            active_conn.1.notify_all();
                        }
                    }
                }
            })?;
        Ok(Self {
            path,
            stop,
            active,
            thread: Some(thread),
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the flag.
        let _ = UnixStream::connect(&self.path);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = fs::remove_file(&self.path);
        // Give active connection threads a brief window to finish cleanly;
        // any still-blocked worker keeps its own Arc<Agent> / FfiPlatform alive
        // until it exits (destroy_ctx runs on the final Drop).
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut count = self.active.0.lock().unwrap();
        while *count > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else { break };
            let (guard, timeout) = self.active.1.wait_timeout(count, remaining).unwrap();
            count = guard;
            if timeout.timed_out() {
                break;
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.stop();
        }
    }
}

fn refuse(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentConfig;
    use crate::hybrid::software::SoftwareDevice;
    use crate::softplatform::{ApproveMode, SoftPlatform};
    use crate::store::Store;

    fn agent(dir: &Path) -> Arc<Agent> {
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.join("store"), device.public_key()).unwrap();
        let platform = Arc::new(SoftPlatform::new(SoftwareDevice::from_bytes(&device.to_bytes()).unwrap(), ApproveMode::Deny));
        Arc::new(Agent::new(store, device.public_key(), platform, AgentConfig::default()))
    }

    #[test]
    fn one_agent_per_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s/agent.sock");
        let _first = Server::start(agent(dir.path()), &sock).unwrap();
        let second = Server::start(agent(dir.path()), &sock);
        assert_eq!(second.err().unwrap().kind(), io::ErrorKind::AddrInUse);
        let meta = fs::symlink_metadata(&sock).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o777, 0o600);
    }

    #[test]
    fn never_replaces_a_file_or_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s/agent.sock");
        fs::create_dir_all(sock.parent().unwrap()).unwrap();
        fs::write(&sock, b"important").unwrap();
        assert!(Server::start(agent(dir.path()), &sock).is_err());
        assert_eq!(fs::read(&sock).unwrap(), b"important");

        fs::remove_file(&sock).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &sock).unwrap();
        assert!(Server::start(agent(dir.path()), &sock).is_err());
        assert!(fs::symlink_metadata(&sock).unwrap().file_type().is_symlink());
    }

    #[test]
    fn replaces_a_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s/agent.sock");
        fs::create_dir_all(sock.parent().unwrap()).unwrap();
        drop(UnixListener::bind(&sock).unwrap()); // leaves the socket file
        let _server = Server::start(agent(dir.path()), &sock).unwrap();
        assert!(UnixStream::connect(&sock).is_ok());
    }
}
