// C interface to the sshush Rust core. Matches core/src/ffi.rs.
//
// - Strings are NUL-terminated UTF-8. Strings returned by sshush_* functions must
//   be freed with sshush_string_free().
// - Results are JSON: {"ok": <value>} or {"error": "<message>"}.
// - Callbacks may be called from any thread, concurrently, and may block.

#ifndef SSHUSH_H
#define SSHUSH_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SshushAgent SshushAgent;

typedef struct {
    void *ctx;
    // ML-KEM-768 decapsulation + P-256 ECDH with this Mac's Secure Enclave
    // keys. Writes 32 bytes to each output. Returns 0 on success.
    int32_t (*decapsulate)(void *ctx,
                           const uint8_t *ml_kem_ct, size_t ml_kem_ct_len,
                           const uint8_t *p256_point, size_t p256_point_len,
                           const char *reason,
                           uint8_t *out_ml_kem, uint8_t *out_p256);
    // Returns JSON CallerInfo (freed with free_string), or NULL to keep
    // base_json (the core's own process-table lookup).
    char *(*caller_info)(void *ctx, int32_t pid, const char *base_json);
    // Returns the answer as JSON, freed with free_string (NULL = deny):
    // {"answer":"deny"} | {"answer":"once"} |
    // {"answer":"remember","who":"session"|"app","this_repo":bool,"seconds":N|null} |
    // {"answer":"unavailable"}  (no prompt could be shown: screen locked, user switched away)
    char *(*approve)(void *ctx, const char *request_json);
    void (*notify)(void *ctx, const char *event_json);
    void (*free_string)(void *ctx, char *s);
    // Session key: a hardware key pair needing no Touch ID, kept in memory
    // until the keys lock. After one Touch ID unlock the core re-wraps SSH
    // keys to it, so signatures decrypt in hardware with no prompt and no
    // plaintext kept. Writes the 1249-byte public key (creating the session
    // key if needed) and returns its length, or 0 for "no session keys".
    size_t (*session_public_key)(void *ctx, uint8_t *out, size_t out_len);
    // Like decapsulate, with the session key; never prompts.
    int32_t (*session_decapsulate)(void *ctx,
                                   const uint8_t *ml_kem_ct, size_t ml_kem_ct_len,
                                   const uint8_t *p256_point, size_t p256_point_len,
                                   uint8_t *out_ml_kem, uint8_t *out_p256);
    // Sign with a hardware-resident key (Secure Enclave now; YubiKey next).
    // request_json: {"key_id","key_name","key":HardwareKey,"algorithm",
    // "data":base64 message (the device hashes it per algorithm),"reason",
    // "unlock":bool (first use since the keys locked: do the key's
    // per_unlock interaction, e.g. Touch ID, before signing),
    // "secret":string (only for sealed keys: the decrypted sealed secret;
    // for the Secure Enclave, the key's dataRepresentation)}.
    // Returns JSON freed with free_string:
    //   {"signature":"<base64 raw>"}  (ECDSA: r||s, each field-size big-endian)
    // | {"error":"...","kind":"unavailable"|"cancelled"|"failed"}
    char *(*hardware_sign)(void *ctx, const char *request_json);
    // Whether a hardware key's device is present right now. key_json is a
    // HardwareKey {"kind","handle","device","interaction"}. Must be quick.
    bool (*hardware_available)(void *ctx, const char *key_json);
    // Ask for a YubiKey key's PIN (keys set to "ask each session"). request_json:
    // {"key_id","key_name","device","reason","previous_error":string|null,
    //  "operation","destination","forwarded","caller"}. Returns the PIN (freed
    // with free_string; the core wipes it first) or NULL if cancelled.
    char *(*ask_secret)(void *ctx, const char *request_json);
    // Optional destructor for `ctx`. If non-NULL, the core takes ownership of
    // `ctx` upon calling sshush_agent_start (even on error) and invokes
    // destroy_ctx(ctx) once the last reference to the platform (including all
    // connection threads) has been dropped.
    void (*destroy_ctx)(void *ctx);
} SshushPlatform;

// device_public_key: ML-KEM-768 encapsulation key (1184 bytes) followed by
// the uncompressed P-256 point (65 bytes).
SshushAgent *sshush_agent_start(const char *data_dir,
                        const char *socket_path,
                        const uint8_t *device_public_key, size_t device_public_key_len,
                        SshushPlatform platform,
                        char **error_out);
void sshush_agent_stop(SshushAgent *agent);
void sshush_agent_lock_all(const SshushAgent *agent);
// Cancel on the "Plug in your YubiKey" panel (event plug_in_device): signatures
// waiting for a device give up. They also give up by themselves after 60 s.
void sshush_agent_cancel_device_wait(const SshushAgent *agent);
char *sshush_agent_list_keys(const SshushAgent *agent);
char *sshush_agent_status(const SshushAgent *agent);
// {"ok": [ApprovalInfo]}: remembered approvals that are still active.
char *sshush_agent_list_approvals(const SshushAgent *agent);
// Forget one remembered approval, or all of them when id is 0.
bool sshush_agent_revoke_approval(const SshushAgent *agent, uint64_t id);
char *sshush_agent_import_openssh(const SshushAgent *agent, const char *pem,
                              const char *passphrase, const char *name,
                              const char *source);
// New Ed25519 key; comment (may be NULL) goes in the public key.
char *sshush_agent_generate_key(const SshushAgent *agent, const char *name, const char *comment);
// Register a hardware-resident key the app created. request_json:
// {"name","comment","algorithm":"ecdsa-sha2-nistp256","public_key":base64 SEC1 point,
//  "hardware":{"kind":"secure_enclave","handle":"...","device":"...",
//              "interaction":{"per_unlock":["user_presence"],"per_signature":[]}}}
// Returns {"ok": KeyInfo}.
char *sshush_agent_add_hardware_key(const SshushAgent *agent, const char *request_json);
// YubiKey PIV (spoken by the core over PC/SC; never reaches hardware_sign).
// Plugged-in YubiKeys and their PIV keys: {"ok":[{"serial","version","reader",
// "label","pin_retries","slots":[{"slot":"9a","label","algorithm",
// "ssh_algorithm","public_key":base64,"pin_policy":"never"|"once"|"always",
// "touch_policy":"never"|"always"|"cached","policies_known"}]}]}
char *sshush_piv_list(void);
// Use a PIV slot's key. request_json: {"name","serial","slot":"9a","pin","save_pin":bool}.
// The PIN is checked on the YubiKey (one try). save_pin (default true): sealed to
// the device key; false: not stored, asked once per session (ask_secret).
// Returns {"ok": KeyInfo}.
char *sshush_agent_add_piv_key(const SshushAgent *agent, const char *request_json);
// Save a YubiKey key's PIN: re-enter it (changed, or refused:
// KeyInfo.hardware.secret_rejected), or start saving it for an "ask each session" key.
char *sshush_agent_set_hardware_secret(const SshushAgent *agent, const char *key_id,
                                       const char *secret);
// Stop saving a YubiKey key's PIN (deleted; asked once per session instead).
char *sshush_agent_forget_hardware_secret(const SshushAgent *agent, const char *key_id);
// Fails for hardware keys (KeyInfo.exportable == false).
char *sshush_agent_export_openssh(const SshushAgent *agent, const char *key_id,
                              const char *passphrase);
// Move keys to another Mac. request_json: {"key_ids": [...], "recipient":
// "age1tagpq1...", "from": "<this Mac's name>"}. {"ok": "<armored age file>"}
char *sshush_agent_export_transfer(const SshushAgent *agent, const char *request_json);
// Import a file from sshush_agent_export_transfer. {"ok": ImportReport}
char *sshush_agent_import_transfer(const SshushAgent *agent, const char *file);
// Settings signed by the key (settings.rs). Approve: the key signs the
// current settings (Touch ID / PIN / touch). Restore: back to the last
// approved ones after an outside change. Both {"ok": KeyInfo}.
char *sshush_agent_approve_settings(const SshushAgent *agent, const char *key_id);
char *sshush_agent_restore_settings(const SshushAgent *agent, const char *key_id);

/* ~/.sshush/settings.json, the file you or an AI agent can edit: what's
 * waiting in it ({"ok": Proposal}), approving exactly what the user was shown
 * (digest from the proposal; may prompt, never on the main thread), or
 * throwing it away. */
char *sshush_agent_settings_proposal(const SshushAgent *agent);
char *sshush_agent_approve_settings_file(const SshushAgent *agent, const char *digest);
char *sshush_agent_reject_settings_file(const SshushAgent *agent);
char *sshush_agent_delete_key(const SshushAgent *agent, const char *key_id);
// name and policy_json (a KeyPolicy) may each be NULL to leave unchanged.
char *sshush_agent_update_key(const SshushAgent *agent, const char *key_id,
                          const char *name, const char *policy_json);
// ssh config integration. SSHush regenerates ~/.sshush/ssh_config on every
// key/server change; sshush_agent_ssh_setup adds/removes its Include at the top of
// ~/.ssh/config. Both return {"ok": SetupStatus}.
char *sshush_agent_ssh_setup_status(const SshushAgent *agent);
char *sshush_agent_ssh_setup(const SshushAgent *agent, bool enable);
char *sshush_device_recipient(const uint8_t *bytes, size_t len);
void sshush_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
