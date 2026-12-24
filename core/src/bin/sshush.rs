//! `sshush`: the command line for SSHush, mostly for AI agents. It talks to
//! the running app through its agent socket and never touches keys: it can
//! look (status, keys, public keys) and ask the user to review the changes
//! waiting in `~/.sshush/settings.json`, which only the user can approve, in
//! the app. Format and workflow: `docs/settings-file.md` (`sshush docs`).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use sshush_core::agent::{SETTINGS_REVIEW_EXTENSION, SETTINGS_STATUS_EXTENSION, SettingsStatus};
use sshush_core::proto::{SSH_AGENT_SUCCESS, SSH_AGENTC_EXTENSION};
use sshush_core::settingsfile::{self, Proposal};
use sshush_core::wire::{Reader, Writer};

const APPROVED: u8 = 0;
const REJECTED: u8 = 1;
const FILE_ERRORS: u8 = 2;
const STILL_WAITING: u8 = 3;
const FAILED: u8 = 4;

const USAGE: &str = "\
sshush: the command line for SSHush

Usage:
  sshush status [--json]            What's waiting for approval in ~/.sshush/settings.json
  sshush review [--wait] [--timeout SECONDS]
                                    Ask the user to review the changes in the settings file
  sshush keys [--json]              The keys, with ids, fingerprints and status
  sshush public-key NAME_OR_ID      Print a key's public key
  sshush host-keys HOST[:PORT]      `hosts` entries for a server, ready to paste
  sshush docs                       How the settings file works (format, workflow)

To change a key's settings: edit ~/.sshush/settings.json, then run
`sshush review --wait`. Exit status: 0 approved, 1 rejected, 2 mistakes in the
file, 3 still waiting (timed out), 4 SSHush isn't running or another error.
";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut flag = |name: &str| match args.iter().position(|a| a == name) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    };
    let json = flag("--json");
    let wait = flag("--wait");
    let help = flag("--help") || flag("-h");
    let timeout = match args.iter().position(|a| a == "--timeout") {
        Some(i) => {
            args.remove(i);
            match (i < args.len()).then(|| args.remove(i)).and_then(|s| s.parse::<u64>().ok()) {
                Some(secs) => Duration::from_secs(secs),
                None => return fail("--timeout needs a number of seconds"),
            }
        }
        None => Duration::from_secs(600),
    };
    if help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let result = match args.first().map(String::as_str) {
        Some("status") => status(json),
        Some("review") => review(wait, timeout),
        Some("keys") => keys(json),
        Some("public-key") => match args.get(1) {
            Some(which) => public_key(which),
            None => return fail("usage: sshush public-key NAME_OR_ID"),
        },
        Some("host-keys") => match args.get(1) {
            Some(host) => host_keys(host),
            None => return fail("usage: sshush host-keys HOST[:PORT]"),
        },
        Some("docs") => {
            print!("{}", settingsfile::DOCS);
            Ok(APPROVED)
        }
        Some("help") => {
            print!("{USAGE}");
            Ok(APPROVED)
        }
        None => {
            eprint!("{USAGE}");
            Ok(FAILED)
        }
        Some(other) => Err(format!("unknown command “{other}” (see sshush --help)")),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => fail(&e),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("sshush: {msg}");
    ExitCode::from(FAILED)
}

// MARK: Talking to the agent

fn socket() -> PathBuf {
    if let Some(s) = std::env::var_os("SSHUSH_SOCKET").filter(|s| !s.is_empty()) {
        return s.into();
    }
    std::env::home_dir().unwrap_or_default().join(".sshush/agent.sock")
}

fn ask(extension: &str) -> Result<SettingsStatus, String> {
    let path = socket();
    let not_running = |e: std::io::Error| {
        format!("couldn't reach SSHush at {} ({e}). Is the app running?", path.display())
    };
    let mut stream = UnixStream::connect(&path).map_err(not_running)?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut msg = Writer::new();
    msg.u8(SSH_AGENTC_EXTENSION).string(extension.as_bytes());
    let msg = msg.into_inner();
    stream.write_all(&(msg.len() as u32).to_be_bytes()).map_err(not_running)?;
    stream.write_all(&msg).map_err(not_running)?;
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).map_err(not_running)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > sshush_core::proto::MAX_MESSAGE {
        return Err("SSHush returned a malformed message (length out of range)".into());
    }
    let mut reply = vec![0u8; len];
    stream.read_exact(&mut reply).map_err(not_running)?;
    let mut r = Reader::new(&reply);
    let bad = || "SSHush didn't answer (an older version, or not SSHush at that socket?)".to_string();
    if r.u8().map_err(|_| bad())? != SSH_AGENT_SUCCESS {
        return Err(bad());
    }
    serde_json::from_slice(r.string().map_err(|_| bad())?).map_err(|_| bad())
}

// MARK: Commands

fn print_proposal(p: &Proposal, file: &str) {
    if !p.errors.is_empty() {
        println!("{file} has mistakes, so it can't be reviewed yet:");
        for e in &p.errors {
            println!("  - {e}");
        }
        println!("Fix them and run `sshush review` again (format: `sshush docs`).");
    } else if p.changes.is_empty() {
        println!("Nothing waiting: {file} matches the approved settings.");
    } else {
        println!("Changes waiting for approval in {file}:");
        let color = unsafe { libc::isatty(1) } == 1 && std::env::var_os("NO_COLOR").is_none();
        for c in &p.changes {
            println!("\n  “{}”:", c.key_name);
            for line in &c.lines {
                println!("    • {line}");
            }
            println!();
            for line in &c.diff {
                let paint = match line.chars().next() {
                    Some('+') if color => "\x1b[32m",
                    Some('-') if color => "\x1b[31m",
                    Some('…') if color => "\x1b[2m",
                    _ => "",
                };
                let reset = if paint.is_empty() { "" } else { "\x1b[0m" };
                println!("    {paint}{line}{reset}");
            }
        }
        println!();
    }
}

fn status(json: bool) -> Result<u8, String> {
    let s = ask(SETTINGS_STATUS_EXTENSION)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "file": s.file, "docs": s.docs, "proposal": s.proposal })).unwrap());
    } else {
        print_proposal(&s.proposal, &s.file);
    }
    Ok(if s.proposal.errors.is_empty() { APPROVED } else { FILE_ERRORS })
}

fn review(wait: bool, timeout: Duration) -> Result<u8, String> {
    let first = ask(SETTINGS_REVIEW_EXTENSION)?;
    let proposal = &first.proposal;
    print_proposal(proposal, &first.file);
    if !proposal.errors.is_empty() {
        return Ok(FILE_ERRORS);
    }
    if proposal.changes.is_empty() {
        return Ok(APPROVED);
    }
    if !first.review_shown {
        return Err("SSHush didn't open the review".into());
    }
    if !wait {
        println!("Opened in SSHush for the user to approve or reject.");
        return Ok(APPROVED);
    }
    println!("Waiting for the user to approve or reject it in SSHush…");
    let _ = std::io::stdout().flush();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(1));
        let now = ask(SETTINGS_STATUS_EXTENSION)?;
        if now.proposal.digest == proposal.digest {
            continue;
        }
        if !now.proposal.is_empty() {
            println!("The settings file changed again while waiting; nothing was decided. Run `sshush review` again.");
            return Ok(STILL_WAITING);
        }
        let approved = proposal.changes.iter().all(|c| {
            now.keys.iter().any(|k| k.id == c.id && k.name == c.name && k.policy == c.policy)
        });
        return Ok(if approved {
            println!("Approved: the new settings are in effect.");
            APPROVED
        } else {
            println!("Rejected: the settings file was put back to the approved settings.");
            REJECTED
        });
    }
    println!("Still waiting for the user after {}s; the change stays in the file for them to review.", timeout.as_secs());
    Ok(STILL_WAITING)
}

fn keys(json: bool) -> Result<u8, String> {
    let s = ask(SETTINGS_STATUS_EXTENSION)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&s.keys).unwrap());
        return Ok(APPROVED);
    }
    if s.keys.is_empty() {
        println!("No keys yet: add one in the SSHush app.");
    }
    for k in &s.keys {
        let state = match k.settings {
            sshush_core::settings::SettingsState::Approved => "",
            sshush_core::settings::SettingsState::Changed => "  (its key file was edited outside SSHush; ignored)",
            sshush_core::settings::SettingsState::Unapproved => "  (settings not approved yet: not usable)",
        };
        let hosts = if k.policy.hosts.is_empty() {
            "any server".to_string()
        } else {
            let mut names: Vec<_> = k.policy.hosts.iter().map(|h| h.name.as_str()).collect();
            names.dedup();
            names.join(", ")
        };
        println!("{}{state}", k.name);
        println!("  id: {}  {}", k.id, k.fingerprint);
        println!("  {}; servers: {hosts}; git signing: {}", k.kind, if k.policy.allow_git_signing { "on" } else { "off" });
    }
    Ok(APPROVED)
}

fn public_key(which: &str) -> Result<u8, String> {
    let s = ask(SETTINGS_STATUS_EXTENSION)?;
    let found: Vec<_> = s.keys.iter().filter(|k| k.id == which || k.name == which || k.fingerprint == which).collect();
    match found.as_slice() {
        [k] => {
            println!("{}", k.public_key);
            Ok(APPROVED)
        }
        [] => Err(format!("no key named “{which}” (see `sshush keys`)")),
        _ => Err(format!("more than one key is named “{which}”: use its id (see `sshush keys`)")),
    }
}

fn host_keys(input: &str) -> Result<u8, String> {
    let (host, port) = match input.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && !p.is_empty() && p.parse::<u16>().ok().is_some_and(|n| n > 0) => (h, Some(p)),
        _ => (input, None),
    };
    if sshush_core::sshconfig::host_pattern(input).is_none() {
        return Err(format!("“{input}” isn't a hostname"));
    }
    let mut scan = Command::new("/usr/bin/ssh-keyscan");
    scan.arg("-T").arg("5");
    if let Some(port) = port {
        scan.arg("-p").arg(port);
    }
    let scanned = scan
        .arg("--")
        .arg(host)
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("couldn't run ssh-keyscan: {e}"))?;
    if scanned.stdout.is_empty() {
        return Err(format!("couldn't reach {input}, or it sent no host keys"));
    }
    let mut keygen = Command::new("/usr/bin/ssh-keygen")
        .args(["-l", "-E", "sha256", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("couldn't run ssh-keygen: {e}"))?;
    let mut stdin = keygen.stdin.take().unwrap();
    let payload = scanned.stdout;
    let out = std::thread::scope(|s| -> Result<std::process::Output, String> {
        let writer = s.spawn(move || stdin.write_all(&payload));
        let out = keygen.wait_with_output().map_err(|e| e.to_string())?;
        let _ = writer.join();
        Ok(out)
    })?;
    let mut fingerprints: Vec<String> = vec![];
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(fp) = line.split_whitespace().find(|w| w.starts_with("SHA256:"))
            && !fingerprints.iter().any(|f| f == fp)
        {
            fingerprints.push(fp.to_string());
        }
    }
    if fingerprints.is_empty() {
        return Err(format!("no host keys found for {input}"));
    }
    let entries: Vec<_> = fingerprints
        .iter()
        .map(|fp| serde_json::json!({ "name": input, "host_key_fingerprint": fp }))
        .collect();
    println!("{}", serde_json::to_string_pretty(&entries).unwrap());
    Ok(APPROVED)
}
