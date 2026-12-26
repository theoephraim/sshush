// Comparison of SSHush with other macOS SSH agents.
// Keep claims about other tools conservative and easy to verify; update `lastReviewed` when you check them.
export const lastReviewed = 'December 2026';

export type Level = 'yes' | 'partial' | 'no' | 'planned';
export type Cell = { level: Level; text: string };

export const tools = [
  { id: 'sshush', name: 'SSHush' },
  { id: 'secretive', name: 'Secretive', href: 'https://github.com/maxgoedjen/secretive' },
  { id: 'native', name: 'macOS Keychain', note: 'Secure Enclave keys, macOS 26' },
  { id: 'onepassword', name: '1Password', href: 'https://developer.1password.com/docs/ssh/' },
] as const;

export type ToolId = (typeof tools)[number]['id'];

export const rows: { label: string; cells: Record<ToolId, Cell> }[] = [
  {
    label: 'Where the private key lives',
    cells: {
      sshush: { level: 'yes', text: 'Encrypted to the Secure Enclave, or generated inside it, or on a YubiKey' },
      secretive: { level: 'yes', text: 'Generated inside the Secure Enclave' },
      native: { level: 'yes', text: 'Generated inside the Secure Enclave' },
      onepassword: { level: 'partial', text: 'In your 1Password vault, synced to its servers' },
    },
  },
  {
    label: 'Key types',
    cells: {
      sshush: { level: 'yes', text: 'Ed25519, Secure Enclave P-256, YubiKey PIV (P-256 and Ed25519)' },
      secretive: { level: 'partial', text: 'ECDSA P-256 only' },
      native: { level: 'partial', text: 'ECDSA P-256 only' },
      onepassword: { level: 'yes', text: 'Ed25519 and RSA' },
    },
  },
  {
    label: 'Works with any SSH client and host',
    cells: {
      sshush: { level: 'yes', text: 'Standard agent protocol and plain Ed25519 keys, accepted by every major Git host' },
      secretive: { level: 'partial', text: 'Standard agent protocol, but ECDSA keys only' },
      native: { level: 'partial', text: 'Security-key (sk-) format, which some servers, IDEs and Git GUIs don\'t support' },
      onepassword: { level: 'yes', text: 'Standard agent protocol, Ed25519 and RSA keys' },
    },
  },
  {
    label: 'Works alongside other agents',
    cells: {
      sshush: { level: 'yes', text: 'Takes over only the hosts you assign; everything else keeps its current agent' },
      secretive: { level: 'partial', text: 'Usually set as the agent for every host; per-host setup is manual' },
      native: { level: 'partial', text: 'Per-host setup is manual' },
      onepassword: { level: 'partial', text: 'Usually set as the agent for every host; per-host setup is manual' },
    },
  },
  {
    label: 'Use your existing ~/.ssh keys',
    cells: {
      sshush: { level: 'yes', text: 'Import key files or from 1Password, then optionally rotate' },
      secretive: { level: 'no', text: 'New keys only' },
      native: { level: 'no', text: 'New keys only' },
      onepassword: { level: 'yes', text: 'Import' },
    },
  },
  {
    label: 'Back up or move a key',
    cells: {
      sshush: { level: 'yes', text: 'Encrypted transfer to another Mac or export, from the app only. Hardware-bound keys never leave' },
      secretive: { level: 'no', text: 'Never leaves this Mac, by design' },
      native: { level: 'no', text: 'Never leaves this Mac, by design' },
      onepassword: { level: 'yes', text: 'Synced to all your devices' },
    },
  },
  {
    label: 'How often you approve',
    cells: {
      sshush: { level: 'yes', text: 'Once per app or terminal session (optionally one repo), until screen lock. Stricter per key if you want' },
      secretive: { level: 'partial', text: 'Per signature, or not at all' },
      native: { level: 'partial', text: 'Per signature' },
      onepassword: { level: 'yes', text: 'Once per app, until 1Password locks' },
    },
  },
  {
    label: 'Knows who is asking',
    cells: {
      sshush: { level: 'yes', text: 'App, full process chain, AI agent, destination host, repository and operation' },
      secretive: { level: 'partial', text: 'Shows the requesting app' },
      native: { level: 'no', text: 'No' },
      onepassword: { level: 'partial', text: 'Shows the requesting app' },
    },
  },
  {
    label: 'Recognizes AI coding agents',
    cells: {
      sshush: { level: 'yes', text: 'Claude Code, Codex, Cursor Agent, Gemini CLI and Aider by name; can ask every time for them' },
      secretive: { level: 'no', text: 'No' },
      native: { level: 'no', text: 'No' },
      onepassword: { level: 'no', text: 'No' },
    },
  },
  {
    label: 'Custom policy rules',
    cells: {
      sshush: { level: 'yes', text: 'Per key: allowed servers (pinned host keys), commit signing, forwarding, stricter for AI agents' },
      secretive: { level: 'no', text: 'No' },
      native: { level: 'no', text: 'No' },
      onepassword: { level: 'no', text: 'No' },
    },
  },
  {
    label: 'Settings protected from tampering',
    cells: {
      sshush: { level: 'yes', text: 'Each key signs its settings; agents can only propose changes you approve' },
      secretive: { level: 'partial', text: 'Few settings to protect' },
      native: { level: 'partial', text: 'Few settings to protect' },
      onepassword: { level: 'partial', text: 'Inside the 1Password app' },
    },
  },
  {
    label: 'Approve from your phone',
    cells: {
      sshush: { level: 'planned', text: 'Planned' },
      secretive: { level: 'no', text: 'No' },
      native: { level: 'no', text: 'No' },
      onepassword: { level: 'no', text: 'No' },
    },
  },
  {
    label: 'Needs an account',
    cells: {
      sshush: { level: 'yes', text: 'No' },
      secretive: { level: 'yes', text: 'No' },
      native: { level: 'yes', text: 'No' },
      onepassword: { level: 'no', text: 'Yes, paid subscription' },
    },
  },
  {
    label: 'Platforms',
    cells: {
      sshush: { level: 'partial', text: 'macOS (Linux planned)' },
      secretive: { level: 'partial', text: 'macOS' },
      native: { level: 'partial', text: 'macOS' },
      onepassword: { level: 'yes', text: 'macOS, Windows, Linux' },
    },
  },
  {
    label: 'Status',
    cells: {
      sshush: { level: 'partial', text: 'Early preview, open source (MIT)' },
      secretive: { level: 'yes', text: 'Stable, open source' },
      native: { level: 'yes', text: 'Built in' },
      onepassword: { level: 'yes', text: 'Stable, commercial' },
    },
  },
];
