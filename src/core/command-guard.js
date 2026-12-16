// Command denylist — defense-in-depth ONLY.
// Shell access is effectively full-machine access; a denylist is trivially
// bypassable (aliases, scripting languages, encoding) and must never be
// treated as a security boundary. It exists to stop accidental or
// prompt-injected one-liner destruction, and to make such attempts visible
// in the audit log. The real controls are the ALLOW_SHELL switch, the
// authorized roots for file tools, and audit + emergency stop.

const DENY_PATTERNS = [
  // Recursive force-delete of root/home/system dirs
  { re: /\brm\s+(?:(?:-[a-z]*[rf][a-z]*|--recursive|--force|--no-preserve-root)\s+)+(?:\/|~|\$HOME|\/Users|\/System|\/Library|\/etc|\/usr|\/var|\/bin|\/sbin)(?:\s|\/|\*|$)/i, label: "rm -rf on system/home path" },
  { re: /\brm\s+-[a-z]*r[a-z]*f?\s+\/\s*$/i, label: "rm -rf /" },
  // Disk destruction
  { re: /\bmkfs(\.\w+)?\b/i, label: "mkfs" },
  { re: /\bdd\b[^|;&]*\bof=\/dev\//i, label: "dd to raw device" },
  { re: />\s*\/dev\/(?:sd|hd|nvme|disk|rdisk)/i, label: "write to raw disk device" },
  { re: /\bdiskutil\s+(?:erase\w*|partitionDisk|secureErase)/i, label: "diskutil erase" },
  // Power / system integrity
  { re: /\b(?:shutdown|reboot|halt|poweroff)\b/i, label: "power control" },
  { re: /\bcsrutil\s+disable\b/i, label: "csrutil disable" },
  { re: /\bspctl\s+--master-disable\b/i, label: "spctl --master-disable" },
  { re: /\bnvram\b[^|;&]*\bboot-args\b/i, label: "nvram boot-args" },
  // Remote code pipe-to-shell
  { re: /\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|fi)?sh\b/i, label: "curl|sh remote code execution" },
  { re: /\bInvoke-Expression\b|\biex\s*\(/i, label: "PowerShell Invoke-Expression" },
  { re: /\b(?:iwr|Invoke-WebRequest)\b[^|;&]*\|\s*iex\b/i, label: "PowerShell download|iex" },
  // Permission nukes
  { re: /\bchmod\s+(?:-R\s+)?(?:777|a\+rwx)(?:\s+-R)?\s+\/(?:\s|\*|$)/i, label: "chmod 777 /" },
  { re: /\bchown\s+-R\s+\S+\s+\/(?:\s|$)/i, label: "chown -R /" },
  // Fork bomb
  { re: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, label: "fork bomb" },
  // Credential store access
  { re: /\bsecurity\s+(?:dump-keychain|find-generic-password|find-internet-password)\b/i, label: "macOS keychain extraction" },
  { re: /\bcat\s+[^|;&]*(?:\.ssh\/id_|id_rsa|id_ed25519|\.aws\/credentials)/i, label: "private key / cloud credential read" },
];

export function findDeniedCommand(command) {
  const text = Array.isArray(command) ? command.map(String).join(" ") : String(command || "");
  for (const { re, label } of DENY_PATTERNS) {
    if (re.test(text)) return label;
  }
  return null;
}

export function assertCommandAllowed(command) {
  const label = findDeniedCommand(command);
  if (label) {
    throw new Error(`Command blocked by denylist (${label}). This is a defense-in-depth guard; if this is intentional, run it manually in a terminal.`);
  }
}
