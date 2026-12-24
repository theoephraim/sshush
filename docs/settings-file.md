# SSHush settings file

`~/.sshush/settings.json` lists every SSH key in SSHush with its name and
policy (which servers it may be used with, and a few rules). You, or an AI
agent working for you, can edit it. **Edits don't take effect on their own**:
they're a proposal. SSHush shows the user exactly what changed, and nothing is
used until they approve it (with Touch ID, or with the YubiKey for a YubiKey
key). Rejected edits are removed from the file.

This document is also at `~/.sshush/SETTINGS.md`, and `sshush docs` prints it.

## Making a change (for AI agents)

1. Read `~/.sshush/settings.json`.
2. Edit the `name` or `policy` of one or more keys. Keep the JSON valid and
   leave `id`, `fingerprint` and `type` as they are.
3. Run:

   ```sh
   ~/.sshush/bin/sshush review --wait
   ```

   This checks the file. If there's a mistake it prints what's wrong and exits
   with status 2, without bothering the user; fix it and run it again.
   Otherwise SSHush opens to the review, and the command waits for the user:

   | Exit status | Meaning |
   |---|---|
   | 0 | Approved: the new settings are in effect (or there was nothing to review) |
   | 1 | Rejected: the file was put back to the approved settings |
   | 2 | The file has mistakes (printed); nothing was shown to the user |
   | 3 | Still waiting when `--timeout` ran out (default 10 minutes), or the file changed again meanwhile |
   | 4 | SSHush isn't running, or something else went wrong |

   Without `--wait` it opens the review and returns straight away (status 0).

Ask the user before proposing changes they didn't ask for, and tell them what
you changed and why: they'll see the change in SSHush and decide.

## Format

```json
{
  "$docs": "…",
  "keys": [
    {
      "id": "3f9c2a71d4e8b605",
      "name": "Work laptop",
      "fingerprint": "SHA256:Tq3cK0n6m1f7Jf0eN2t1x0vV6b0yQm6m8l2K0Zf9c1E",
      "type": "ED25519, software key, encrypted to this Mac",
      "policy": {
        "hosts": [
          {
            "name": "github.com",
            "host_key_fingerprint": "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
          }
        ],
        "allow_git_signing": true,
        "ai_agents_ask_every_time": false,
        "allow_forwarded": false
      }
    }
  ]
}
```

Every field must be present, and unknown fields are errors (so a typo can't
quietly do nothing).

### Key fields

| Field | Editable | Meaning |
|---|---|---|
| `id` | no | Which key. |
| `name` | yes | What SSHush calls the key. One line, at most 100 characters. |
| `fingerprint` | no | `SHA256:…` fingerprint of the public key, to recognise it. |
| `type` | no | The key's algorithm and where it lives (software key, Secure Enclave, YubiKey). |
| `policy` | yes | See below. |

Keys can't be added or removed here; that's done in the SSHush app. An entry
removed from the file is put back.

### Policy fields

| Field | Meaning |
|---|---|
| `hosts` | The servers this key may sign in to. **Empty = any server.** When it lists servers, a sign-in is only allowed if the server proves it holds one of the pinned host keys, and SSHush's ssh config offers the key only to those servers. |
| `hosts[].name` | The server as you'd type it for ssh: `github.com`, or `host:port` for a non-standard port (`git.example.com:2222`). |
| `hosts[].host_key_fingerprint` | `SHA256:…` fingerprint of one of the server's host keys. A server usually has several (Ed25519, ECDSA, RSA): add one entry per key, all with the same `name`. |
| `allow_git_signing` | The key may sign git commits and tags. |
| `ai_agents_ask_every_time` | Ask the user for every request that comes from an AI agent, instead of once per session. |
| `allow_forwarded` | The key may be used through agent forwarding (`ssh -A`) from another machine. Off unless the user really needs it. |

### Getting host key fingerprints

```sh
~/.sshush/bin/sshush host-keys github.com
```

prints the `hosts` entries for a server, ready to paste. It asks the server
for its keys (like `ssh-keyscan`), so run it on a network you trust and
compare the `SHA256:…` fingerprints out of band before approving:

- **GitHub:** [GitHub SSH key fingerprints](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints), or fetch over HTTPS:
  ```sh
  curl -s https://api.github.com/meta | jq .ssh_key_fingerprints
  ```
- **GitLab.com:** [GitLab.com SSH host key fingerprints](https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints)
- **Bitbucket:** [Bitbucket SSH host key fingerprints](https://support.atlassian.com/bitbucket-cloud/docs/configure-ssh-and-two-step-verification/)

## Other commands

| Command | What it does |
|---|---|
| `sshush status` | What's waiting for approval, or what's wrong with the file. |
| `sshush keys` | The keys: name, id, fingerprint, type, and whether their settings are approved. |
| `sshush public-key NAME_OR_ID` | Print a key's public key (to add to GitHub, `authorized_keys`, …). |
| `sshush host-keys HOST[:PORT]` | `hosts` entries for a server, ready to paste. |
| `sshush docs` | Print this document. |

The commands talk to the running SSHush app through its agent socket
(`~/.sshush/agent.sock`; override with `SSHUSH_SOCKET`).

## What isn't editable

The key files under `~/Library/Application Support/SSHush` hold each key's
settings with the key's own signature over them. Editing those directly does
nothing: SSHush keeps using the settings the key signed, and shows a warning
until the file is put back. This file is the way to propose a change.
