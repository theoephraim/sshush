//! Which git repository a request is for, so approvals can be limited to
//! one repository.
//!
//! For git over ssh, the repository comes from ssh's own command line
//! (`git-receive-pack 'owner/repo.git'`): that's what the server is asked
//! for. For commit signing, it's the repository the command runs in, read
//! from `.git` files. Anything else has no repository. git itself is never run: the
//! folder belongs to whatever is asking, and a repository's config can make
//! git run commands.
//!
//! This is a guardrail, not a hard boundary: one ssh sign-in to GitHub works
//! for every repository the key can reach.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoRef {
    /// What approvals match on: "github.com/owner/repo" (lowercase, no
    /// ".git"), or "local:/path/to/repo" for one without a remote.
    pub key: String,
    /// "owner/repo", or the folder name.
    pub name: String,
    /// "github.com"; None for a local-only repository.
    pub host: Option<String>,
    pub branch: Option<String>,
    /// Taken from ssh's command line (git push / fetch) rather than the folder.
    #[serde(default)]
    pub from_command: bool,
}

const GIT_COMMANDS: &[&str] = &["git-receive-pack", "git-upload-pack", "git-upload-archive", "git-lfs-authenticate"];

/// The repository a request is for, only when it's a git operation:
/// ssh running a git command (from its argv), or ssh-keygen signing a git
/// commit or tag (the repository it runs in). Plain `ssh server` or
/// `ssh -T git@github.com` isn't about any repository, so it gets none even
/// when run from inside one.
pub fn for_request(peer_exe: Option<&str>, args: &[String], cwd: Option<&str>) -> Option<RepoRef> {
    let local = || cwd.and_then(|c| find(Path::new(c)));
    match peer_exe.and_then(|p| p.rsplit('/').next()) {
        Some("ssh") => {
            let (host, path) = from_ssh_args(args)?;
            let key = remote_key(&host, &path);
            let branch = local().filter(|l| l.key == key).and_then(|l| l.branch);
            Some(RepoRef { key, name: path, host: Some(host), branch, from_command: true })
        }
        Some("ssh-keygen") if is_git_signing(args) => local(),
        _ => None,
    }
}

/// git signs with `ssh-keygen -Y sign -n git …`.
fn is_git_signing(args: &[String]) -> bool {
    let has = |a: &str, b: &str| args.windows(2).any(|w| w[0] == a && w[1] == b);
    has("-Y", "sign") && has("-n", "git")
}

/// `ssh [opts] [user@]host "git-receive-pack 'owner/repo.git'"` → (host, "owner/repo").
pub fn from_ssh_args(args: &[String]) -> Option<(String, String)> {
    let (i, command) = args.iter().enumerate().find(|(_, a)| {
        GIT_COMMANDS.iter().any(|c| a.starts_with(&format!("{c} ")))
    })?;
    let path = command.split_once(' ')?.1.trim().trim_matches(|c| c == '\'' || c == '"');
    // git puts the destination right before the command.
    let dest = args.get(i.checked_sub(1)?)?;
    if dest.starts_with('-') {
        return None;
    }
    let host = dest.rsplit('@').next()?.to_string();
    let path = clean_path(path);
    (!host.is_empty() && !path.is_empty()).then_some((host, path))
}

fn clean_path(p: &str) -> String {
    let p = p.trim_start_matches('~').trim_matches('/');
    p.strip_suffix(".git").unwrap_or(p).to_string()
}

fn remote_key(host: &str, path: &str) -> String {
    format!("{}/{}", host.to_ascii_lowercase(), path.to_ascii_lowercase())
}

/// The repository containing `folder`, if any.
pub fn find(folder: &Path) -> Option<RepoRef> {
    let mut dir = folder.to_path_buf();
    for _ in 0..40 {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            let git_dir = if meta.is_dir() { dot_git } else { linked_git_dir(&dot_git, &dir)? };
            return Some(read(&git_dir, &dir));
        }
        if !dir.pop() {
            return None;
        }
    }
    None
}

/// Worktrees and submodules have a `.git` file: "gitdir: <path>".
fn linked_git_dir(file: &Path, root: &Path) -> Option<PathBuf> {
    let text = small_file(file)?;
    let path = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    Some(if path.starts_with('/') { PathBuf::from(path) } else { root.join(path) })
}

fn read(git_dir: &Path, root: &Path) -> RepoRef {
    // A worktree's config lives in the main repository ("commondir").
    let common = match small_file(&git_dir.join("commondir")).map(|s| s.trim().to_string()) {
        Some(rel) if !rel.is_empty() => {
            if rel.starts_with('/') { PathBuf::from(rel) } else { git_dir.join(rel) }
        }
        _ => git_dir.to_path_buf(),
    };
    let branch = small_file(&git_dir.join("HEAD")).and_then(|head| {
        let head = head.trim();
        match head.strip_prefix("ref: refs/heads/") {
            Some(b) => Some(b.to_string()),
            None if head.len() >= 7 => Some(head[..7].to_string()), // detached HEAD
            None => None,
        }
    });
    let remote = small_file(&common.join("config")).and_then(|c| remote_url(&c)).and_then(|u| parse_remote(&u));
    // Without a remote, the repository is its main checkout, so every
    // worktree of it (e.g. one per Claude Code session) counts as the same
    // repository. Anything else (submodules, bare repos) is its own folder.
    let main_root = fs::canonicalize(&common)
        .ok()
        .filter(|c| c.file_name().is_some_and(|n| n == ".git"))
        .and_then(|c| c.parent().map(Path::to_path_buf));
    let root = main_root.as_deref().unwrap_or(root);
    match remote {
        Some((host, path)) => RepoRef { key: remote_key(&host, &path), name: path, host: Some(host), branch, from_command: false },
        None => RepoRef {
            key: format!("local:{}", root.display()),
            name: root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            host: None,
            branch,
            from_command: false,
        },
    }
}

/// The "origin" remote's url, else the first remote's.
pub fn remote_url(config: &str) -> Option<String> {
    let mut section = String::new();
    let mut first = None;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            continue;
        }
        if !section.starts_with("[remote ") {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        if !k.trim().eq_ignore_ascii_case("url") {
            continue;
        }
        let v = v.trim().to_string();
        if section == "[remote \"origin\"]" {
            return Some(v);
        }
        first.get_or_insert(v);
    }
    first
}

/// `git@github.com:owner/repo.git`, `ssh://git@host:22/owner/repo`,
/// `https://host/owner/repo.git` → (host, "owner/repo").
pub fn parse_remote(url: &str) -> Option<(String, String)> {
    let (host, path) = if let Some((_, rest)) = url.split_once("://") {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next()?;
        let host = host.split(':').next()?; // drop a port
        (host.to_string(), path.to_string())
    } else if !url.starts_with('/') && !url.starts_with('.') {
        // scp-like: [user@]host:path
        let (left, path) = url.split_once(':')?;
        (left.rsplit('@').next()?.to_string(), path.to_string())
    } else {
        return None; // a local path
    };
    let path = clean_path(&path);
    (!host.is_empty() && !path.is_empty()).then_some((host, path))
}

/// Small regular text files only; FIFOs, devices, huge files, and binary data
/// are rejected without blocking (`O_NONBLOCK` + post-open `is_file()`).
fn small_file(path: &Path) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(64 * 1024).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn repo_from_git_over_ssh() {
        let a = args(&["/usr/bin/ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-receive-pack 'Org/Repo.git'"]);
        assert_eq!(from_ssh_args(&a), Some(("github.com".into(), "Org/Repo".into())));
        let a = args(&["ssh", "-p", "2222", "git@gitlab.example.com", "git-upload-pack '/group/sub/proj.git'"]);
        assert_eq!(from_ssh_args(&a), Some(("gitlab.example.com".into(), "group/sub/proj".into())));
        assert_eq!(from_ssh_args(&args(&["ssh", "-T", "git@github.com"])), None);
        assert_eq!(from_ssh_args(&args(&["ssh", "server", "ls"])), None);
    }

    #[test]
    fn parses_remotes() {
        assert_eq!(parse_remote("git@github.com:a/b.git"), Some(("github.com".into(), "a/b".into())));
        assert_eq!(parse_remote("ssh://git@host:22/a/b"), Some(("host".into(), "a/b".into())));
        assert_eq!(parse_remote("https://gitlab.com/g/s/p.git"), Some(("gitlab.com".into(), "g/s/p".into())));
        assert_eq!(parse_remote("/srv/git/x.git"), None);
        let config = "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = git@a:x/y\n[remote \"origin\"]\n\turl = git@b:p/q.git\n";
        assert_eq!(remote_url(config).as_deref(), Some("git@b:p/q.git"));
    }

    #[test]
    fn finds_repo_and_branch() {
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join(".git");
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/feature/x\n").unwrap();
        fs::write(git.join("config"), "[remote \"origin\"]\n\turl = git@github.com:Org/Repo.git\n").unwrap();
        let sub = dir.path().join("src/deep");
        fs::create_dir_all(&sub).unwrap();
        let r = find(&sub).unwrap();
        assert_eq!(r.key, "github.com/org/repo");
        assert_eq!(r.name, "Org/Repo");
        assert_eq!(r.branch.as_deref(), Some("feature/x"));

        // ssh's command line wins, and keeps the branch when it's the same repo.
        let a = args(&["/usr/bin/ssh", "git@github.com", "git-upload-pack 'org/repo.git'"]);
        let r = for_request(Some("/usr/bin/ssh"), &a, sub.to_str()).unwrap();
        assert!(r.from_command);
        assert_eq!(r.branch.as_deref(), Some("feature/x"));
        // …but only when the peer really is ssh.
        assert_eq!(for_request(Some("/tmp/evil"), &a, sub.to_str()), None);
        // Plain ssh from inside a repository isn't about the repository.
        let a = args(&["ssh", "-T", "git@github.com"]);
        assert_eq!(for_request(Some("/usr/bin/ssh"), &a, sub.to_str()), None);
        // git commit signing uses the repository it runs in.
        let a = args(&["ssh-keygen", "-Y", "sign", "-n", "git", "-f", "/k.pub", "/tmp/x"]);
        let r = for_request(Some("/usr/bin/ssh-keygen"), &a, sub.to_str()).unwrap();
        assert_eq!(r.key, "github.com/org/repo");
        assert!(!r.from_command);
        let a = args(&["ssh-keygen", "-Y", "sign", "-n", "file", "-f", "/k.pub", "/tmp/x"]);
        assert_eq!(for_request(Some("/usr/bin/ssh-keygen"), &a, sub.to_str()), None);
    }

    #[test]
    fn local_only_repo() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let r = find(dir.path()).unwrap();
        assert!(r.key.starts_with("local:"));
        assert_eq!(r.host, None);
        assert_eq!(r.branch.as_deref(), Some("main"));
    }

    /// `git worktree add` layout: the worktree's `.git` file points into the
    /// main repository's `.git/worktrees/<name>`, whose `commondir` leads back.
    fn add_worktree(main: &Path, wt: &Path, branch: &str) {
        let admin = main.join(".git/worktrees").join(wt.file_name().unwrap());
        fs::create_dir_all(&admin).unwrap();
        fs::write(admin.join("HEAD"), format!("ref: refs/heads/{branch}\n")).unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        fs::create_dir_all(wt).unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    }

    #[test]
    fn worktrees_are_the_same_repo_as_their_main_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("proj");
        fs::create_dir_all(main.join(".git")).unwrap();
        fs::write(main.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let wt = main.join(".claude/worktrees/session-a");
        add_worktree(&main, &wt, "feature");

        // No remote: keyed on the main checkout, not the worktree folder.
        let m = find(&main).unwrap();
        let w = find(&wt).unwrap();
        assert_eq!(w.key, m.key);
        assert_eq!(w.name, "proj");
        assert_eq!(w.branch.as_deref(), Some("feature"), "the worktree's own branch");

        // With a remote: the remote, from the shared config.
        fs::write(main.join(".git/config"), "[remote \"origin\"]\n\turl = git@github.com:Org/Proj.git\n").unwrap();
        assert_eq!(find(&wt).unwrap().key, "github.com/org/proj");
    }
}
