//! Basic caller identification from the process table (macOS).
//!
//! This is the platform-neutral fallback. The Swift app adds code-signing
//! checks and the responsible app; these values are hints (design §6.3).

use crate::platform::{CallerInfo, Peer, ProcessEntry};

/// AI coding agents, matched by process name in the caller's ancestry.
const AI_AGENTS: &[(&str, &str)] = &[
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("cursor-agent", "Cursor Agent"),
    ("gemini", "Gemini CLI"),
    ("aider", "Aider"),
];

/// AI agents are matched on the exact executable name of their CLI
/// (`claude`, `codex`, …), case-sensitively, so GUI apps with similar names
/// ("Claude", "Claude Helper", "Cursor") don't count: a terminal inside the
/// Claude desktop app is the user's, not an agent's.
fn ai_agent_label(executable: &str) -> Option<&'static str> {
    AI_AGENTS
        .iter()
        .find(|(needle, _)| {
            executable == *needle
                || executable.strip_prefix(needle).is_some_and(|rest| rest.starts_with('-') && !rest.contains(' '))
        })
        .map(|(_, label)| *label)
}

/// Script runtimes that commonly wrap Node/Python AI coding agent CLIs
/// (`node /.../claude`, `python3 -m aider`, `bun /.../codex`, …).
fn is_script_runtime(executable: &str) -> bool {
    matches!(executable, "node" | "bun" | "deno" | "python" | "python3" | "ruby" | "uv" | "npx")
        || executable
            .strip_prefix("python3.")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

/// Match an AI coding agent either directly by executable name or via a script
/// runtime's argv (`node /path/to/claude`, `python3 -m aider`, …).
fn ai_agent_for_process(executable: &str, args: &[String]) -> Option<&'static str> {
    if let Some(label) = ai_agent_label(executable) {
        return Some(label);
    }
    if !is_script_runtime(executable) {
        return None;
    }
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "-m" {
            if let Some(module) = iter.next() {
                if let Some(label) = ai_agent_label(module) {
                    return Some(label);
                }
            }
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        let leaf = arg.rsplit('/').next().unwrap_or(arg);
        let stem = leaf.strip_suffix(".js").or_else(|| leaf.strip_suffix(".mjs")).or_else(|| leaf.strip_suffix(".cjs")).unwrap_or(leaf);
        return ai_agent_label(stem);
    }
    None
}

/// VM and container hosts that relay a guest's agent requests to the Mac's
/// socket, matched on the executable name of the process that connected.
fn vm_label(executable: &str) -> Option<&'static str> {
    const VMS: &[(&str, &str)] = &[
        ("com.docker.backend", "Docker Desktop"),
        ("com.docker.vpnkit", "Docker Desktop"),
        ("com.docker.virtualization", "Docker Desktop"),
        ("OrbStack Helper", "OrbStack"),
        ("gvproxy", "Podman"),
        ("com.apple.Virtualization.VirtualMachine", "a virtual machine"),
    ];
    if executable.starts_with("qemu-system-") {
        return Some("a QEMU virtual machine");
    }
    VMS.iter().find(|(name, _)| executable == *name).map(|(_, label)| *label)
}

#[cfg(target_os = "macos")]
fn bsd_info(pid: i32) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    (rc == size).then_some(info)
}

/// `struct proc_uniqidentifierinfo` (sys/proc_info.h, not in the libc crate).
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct UniqIdentifierInfo {
    uuid: [u8; 16],
    unique_id: u64,
    /// The unique id of the process that forked this one. Unlike the ppid,
    /// it isn't changed when the parent exits and launchd adopts the child.
    parent_unique_id: u64,
    pid_version: i32,
    _orig_parent_pid_version: i32,
    _reserved: [u64; 2],
}

#[cfg(target_os = "macos")]
const PROC_PIDUNIQIDENTIFIERINFO: i32 = 17;

/// launchd is the first process, so its kernel unique id is always 1.
#[cfg(target_os = "macos")]
const LAUNCHD_UNIQUE_ID: u64 = 1;

#[cfg(target_os = "macos")]
fn uniq_info(pid: i32) -> Option<UniqIdentifierInfo> {
    let mut info = UniqIdentifierInfo::default();
    let size = std::mem::size_of::<UniqIdentifierInfo>() as i32;
    let rc = unsafe {
        libc::proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, &mut info as *mut _ as *mut libc::c_void, size)
    };
    (rc == size).then_some(info)
}

/// The current pid version of `pid` (changes on pid reuse and exec).
#[cfg(target_os = "macos")]
pub fn pid_version(pid: i32) -> Option<i32> {
    uniq_info(pid).map(|u| u.pid_version)
}

#[cfg(not(target_os = "macos"))]
pub fn pid_version(_pid: i32) -> Option<i32> {
    None
}

/// Whether the process that connected is still the one with this pid.
pub fn peer_is_current(peer: &Peer) -> bool {
    match peer.pid_version() {
        Some(v) => pid_version(peer.pid) == Some(v),
        // No token (not macOS): nothing to compare.
        None => true,
    }
}

/// An app's main executable (`…/Name.app/Contents/MacOS/Name`).
fn is_app_executable(path: &str) -> bool {
    path.contains(".app/Contents/MacOS/")
}

#[cfg(target_os = "macos")]
fn process_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

/// argv via sysctl KERN_PROCARGS2 (works for the user's own processes).
#[cfg(target_os = "macos")]
fn process_args(pid: i32) -> Vec<String> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) };
    if rc != 0 || size < 4 {
        return vec![];
    }
    let mut buf = vec![0u8; size];
    let rc = unsafe {
        libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr() as *mut libc::c_void, &mut size, std::ptr::null_mut(), 0)
    };
    if rc != 0 || size < 4 {
        return vec![];
    }
    parse_procargs(&buf[..size])
}

/// Layout: argc (i32), exec path, NUL padding, then argc NUL-terminated args.
fn parse_procargs(buf: &[u8]) -> Vec<String> {
    let Some(argc) = buf.get(..4).map(|b| i32::from_ne_bytes(b.try_into().unwrap())) else { return vec![] };
    let mut rest = &buf[4..];
    // Skip the exec path and the NULs after it.
    let Some(end) = rest.iter().position(|&b| b == 0) else { return vec![] };
    rest = &rest[end..];
    let start = rest.iter().position(|&b| b != 0).unwrap_or(rest.len());
    rest = &rest[start..];
    rest.split(|&b| b == 0)
        .take(argc.clamp(0, 256) as usize)
        .map(|a| String::from_utf8_lossy(a).chars().take(500).collect())
        .collect()
}

#[cfg(target_os = "macos")]
fn process_cwd(pid: i32) -> Option<String> {
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_vnodepathinfo>() as i32;
    let rc = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDVNODEPATHINFO, 0, &mut info as *mut _ as *mut libc::c_void, size)
    };
    if rc != size {
        return None;
    }
    let raw: &[u8] = unsafe {
        std::slice::from_raw_parts(info.pvi_cdir.vip_path.as_ptr() as *const u8, std::mem::size_of_val(&info.pvi_cdir.vip_path))
    };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    (end > 0).then(|| String::from_utf8_lossy(&raw[..end]).into_owned())
}

#[cfg(target_os = "macos")]
fn process_name(pid: i32) -> Option<String> {
    let path = process_path(pid)?;
    // Prefer the app bundle name for GUI apps ("…/Visual Studio Code.app/…").
    if let Some(app) = path.split('/').find(|c| c.ends_with(".app")) {
        let leaf = path.rsplit('/').next().unwrap_or_default();
        if path.ends_with(&format!("MacOS/{leaf}")) {
            return Some(app.trim_end_matches(".app").to_string());
        }
    }
    path.rsplit('/').next().map(str::to_string)
}

#[cfg(target_os = "macos")]
pub fn caller_info(peer: Peer) -> CallerInfo {
    let pid = peer.pid;
    let mut chain = vec![];
    let mut processes: Vec<ProcessEntry> = vec![];
    let mut unverified = None;
    let mut detached = false;

    // The pid must still be the process that connected; otherwise
    // everything below would describe some other process.
    if !peer_is_current(&peer) {
        unverified = Some("the process that connected has exited or changed".to_string());
    }

    // Walk up the ppids. Each step is checked against the child's
    // *original* parent (its unique id, which the kernel never reuses), so a
    // reused pid can't stand in for an ancestor, and a chain whose parent
    // exited shows up as detached instead of looking like a launchd job.
    let mut current = pid;
    let mut child_parent: Option<u64> = None;
    for _ in 0..32 {
        // Reached launchd. Its unique id is always 1 (and inside the app we
        // may not be allowed to read it), so compare against that: anything
        // else means the real parent exited and launchd adopted the child.
        if current <= 1 {
            match child_parent {
                Some(want) if want != LAUNCHD_UNIQUE_ID => detached = true,
                Some(_) => {}
                None if !processes.is_empty() => {
                    unverified.get_or_insert_with(|| "couldn't check how the caller was started".to_string());
                }
                None => {}
            }
            break;
        }
        let uniq = uniq_info(current);
        // (Only the unique id: the pid version also changes when the parent
        // execs after forking, which is harmless.)
        if let Some(want) = child_parent {
            match uniq {
                Some(u) if u.unique_id == want => {}
                Some(_) => {
                    unverified.get_or_insert_with(|| format!("pid {current} isn't the process that started its child"));
                    break;
                }
                None => {
                    unverified.get_or_insert_with(|| format!("couldn't check pid {current}"));
                    break;
                }
            }
        }
        let Some(info) = bsd_info(current) else {
            // Never silently truncate the ancestry chain while leaving the
            // caller looking verified (an AI agent ancestor could be above).
            unverified.get_or_insert_with(|| format!("couldn't read process info for pid {current}"));
            break;
        };
        let name = process_name(current).unwrap_or_else(|| format!("pid {current}"));
        processes.push(ProcessEntry {
            pid: current,
            name: name.clone(),
            path: process_path(current),
            args: process_args(current),
            cwd: process_cwd(current),
            unique_id: uniq.map(|u| u.unique_id),
            pid_version: uniq.map(|u| u.pid_version),
            ..Default::default()
        });
        chain.push(name);
        let Some(u) = uniq else {
            // Can't pin this process down, so nothing above it either.
            unverified.get_or_insert_with(|| format!("couldn't check pid {current}"));
            break;
        };
        child_parent = Some(u.parent_unique_id);
        current = info.pbi_ppid as i32;
    }
    // A chain that ends at launchd normally ends at an app (Terminal,
    // Claude, VS Code…). Ending at a bare command-line tool means its parent
    // exited and launchd adopted it (the kernel doesn't always keep the
    // original parent's id, so this is the second signal): a background job
    // from a closed shell, or a daemon like tmux.
    let reached_launchd = current <= 1;
    if reached_launchd && !detached && unverified.is_none() {
        if let Some(top) = processes.last() {
            if !top.path.as_deref().is_some_and(is_app_executable) {
                detached = true;
            }
        }
    }

    // "Whole app" target pid: the outermost app, else (detached) the top
    // process. `app_key` is intentionally left `None` here — the platform's
    // code-signing layer fills in a cryptographic `dr:…` identity, so raw
    // filesystem paths can never be used for whole-app approvals.
    let app = processes
        .iter()
        .rev()
        .find(|p| p.path.as_deref().is_some_and(is_app_executable))
        .or(if detached { processes.last() } else { None });
    let app_pid = app.map(|p| p.pid);
    let app_key: Option<String> = None;

    let repo = processes
        .first()
        .and_then(|peer| crate::repo::for_request(peer.path.as_deref(), &peer.args, peer.cwd.as_deref()));

    // Re-check after reading: the peer could have exited (and its pid been
    // reused) while we were looking.
    if unverified.is_none() && !peer_is_current(&peer) {
        unverified = Some("the process that connected has exited or changed".to_string());
    }

    let ai = processes.iter().find_map(|p| {
        let exe = p.path.as_deref().and_then(|path| path.rsplit('/').next()).unwrap_or(&p.name);
        ai_agent_for_process(exe, &p.args)
            .map(|label| (label.to_string(), p.unique_id.unwrap_or(p.pid as u64)))
    });

    // Only the peer: a VM host further up the chain (e.g. `limactl` starting
    // the host's own ssh) is the user's, and forwarded requests are already
    // caught by session-bind.
    let vm = processes.first().and_then(|p| {
        let exe = p.path.as_deref().and_then(|path| path.rsplit('/').next()).unwrap_or(&p.name);
        vm_label(exe).map(str::to_string)
    });

    let session_id = match &ai {
        // Each AI agent process is its own session, keyed by kernel unique_id
        // so PID reuse can never collide with an earlier session.
        Some((label, ai_uid)) => Some(format!("ai:{label}:{ai_uid}")),
        None => {
            let sid = unsafe { libc::getsid(pid) };
            (sid > 1).then(|| format!("sid:{sid}"))
        }
    };

    // The outermost .app-like name (or the top of the chain) is the app.
    let app_name = chain
        .iter()
        .rev()
        .find(|n| n.chars().next().is_some_and(|c| c.is_uppercase()))
        .cloned()
        .or_else(|| chain.last().cloned());

    CallerInfo {
        pid,
        session_id,
        app_name,
        bundle_id: None,
        team_id: None,
        chain,
        ai_agent: ai.map(|(label, _)| label),
        vm,
        processes,
        audit_token: peer.audit_token.map(|t| t.to_vec()),
        detached,
        unverified,
        app_key,
        app_pid,
        repo,
    }
}

#[cfg(not(target_os = "macos"))]
pub fn caller_info(peer: Peer) -> CallerInfo {
    CallerInfo {
        pid: peer.pid,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_agents_match_cli_executables_only() {
        assert_eq!(ai_agent_label("claude"), Some("Claude Code"));
        assert_eq!(ai_agent_label("codex"), Some("Codex"));
        assert_eq!(ai_agent_label("cursor-agent"), Some("Cursor Agent"));
        assert_eq!(ai_agent_label("Claude"), None);
        assert_eq!(ai_agent_label("Claude Helper"), None);
        assert_eq!(ai_agent_label("Cursor"), None);
        assert_eq!(ai_agent_label("claudette"), None);

        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(ai_agent_for_process("node", &v(&["node", "/opt/homebrew/bin/claude", "--print"])), Some("Claude Code"));
        assert_eq!(ai_agent_for_process("python3.12", &v(&["python3.12", "-m", "aider"])), Some("Aider"));
        assert_eq!(ai_agent_for_process("bun", &v(&["bun", "/usr/local/lib/codex.js"])), Some("Codex"));
        assert_eq!(ai_agent_for_process("node", &v(&["node", "server.js"])), None);
    }

    #[test]
    fn vm_hosts_match_by_exact_name() {
        assert_eq!(vm_label("com.docker.backend"), Some("Docker Desktop"));
        assert_eq!(vm_label("OrbStack Helper"), Some("OrbStack"));
        assert_eq!(vm_label("qemu-system-aarch64"), Some("a QEMU virtual machine"));
        assert_eq!(vm_label("OrbStack"), None, "the app itself isn't the relay");
        assert_eq!(vm_label("docker"), None, "the CLI runs on the Mac");
        assert_eq!(vm_label("ssh"), None);
    }

    #[test]
    fn parses_procargs2() {
        let mut buf = 3i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/bin/git\0\0\0\0git\0push\0origin\0HOME=/Users/me\0");
        assert_eq!(parse_procargs(&buf), ["git", "push", "origin"]);
        assert!(parse_procargs(&[1, 0]).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_own_process() {
        let info = caller_info(Peer { pid: std::process::id() as i32, audit_token: None });
        let me = &info.processes[0];
        assert!(!me.args.is_empty());
        assert!(me.cwd.is_some());
        assert!(me.path.is_some());
    }

    #[test]
    fn own_chain_is_attached_and_verified() {
        let pid = std::process::id() as i32;
        let token = [0, 0, 0, 0, 0, pid as u32, 0, pid_version(pid).unwrap() as u32];
        let info = caller_info(Peer { pid, audit_token: Some(token) });
        assert!(info.unverified.is_none(), "{:?}", info.unverified);
        assert!(info.processes[0].unique_id.is_some());
    }

    #[test]
    fn stale_pid_version_is_unverified() {
        let pid = std::process::id() as i32;
        let wrong = pid_version(pid).unwrap().wrapping_add(1) as u32;
        let info = caller_info(Peer { pid, audit_token: Some([0, 0, 0, 0, 0, pid as u32, 0, wrong]) });
        assert!(info.unverified.is_some());
        assert!(info.trusted_session_id().is_none());
    }

    #[test]
    fn orphaned_process_is_detached() {
        // sh starts a background sleep and exits; launchd adopts the sleep.
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 5 >/dev/null 2>&1 & echo $!"])
            .output()
            .unwrap();
        let pid: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        let info = caller_info(Peer { pid, audit_token: None });
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert!(info.detached, "{info:?}");
        assert!(info.trusted_session_id().is_none());
    }
}
