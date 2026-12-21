# Security

This server holds administrator access to a router and hands a language model
a way to use it. This document says what that exposes, what the server does
about it, and what it does not cover.

## What is protected

1. **The router password**, from other programs and from the chat transcript.
2. **The router's secrets**: password hashes, Wi-Fi keys, VPN and WireGuard
   private keys, SNMP communities, kept away from the model.
3. **The router itself**, from a model that is wrong, or that has been told
   what to do by text it read on the network.

## Who is trusted

| Party | Trust |
|---|---|
| You, at the terminal | Fully. You run setup and type the password. |
| The MCP client | To show you each write and ask before it runs. |
| The model | To help, not to be right. Every write it asks for is checked. |
| The local network | Not fully. Plain HTTP is accepted on it, with the limits below. |
| Devices on the network | Not at all. Their names and descriptions are data. |

## Measures

### The password

- It is stored only in the OS credential store, under the entry
  `keenetic-mcp:<profile>/<login>@<host>`. There is no fallback to a file. A
  file this program could decrypt on its own could be decrypted by any program
  running as the same user. The credential stores at least tie the secret to
  your login session. Without one, set `KEENETIC_PASSWORD` in the MCP client's
  configuration.
- **Windows:** Credential Manager, called directly through `advapi32.dll`.
  That DLL is on the KnownDLLs list, so it is always loaded from System32. The
  entry persists on this machine only and does not roam with a domain profile.
- **macOS:** the login Keychain through `/usr/bin/security` (an absolute
  path). The password goes in on standard input, hex-encoded, never on a
  command line where other processes could read it.
- **Linux:** the Secret Service through `secret-tool`, preferring
  `/usr/bin/secret-tool`. The password goes in on standard input.
- Setup reads the password with terminal echo off. It stores the password,
  reads it back to verify it, and only then saves the profile.

### The network

- Plain HTTP is used only to private, link-local and loopback addresses. The
  address is checked on every connection, against the IP actually dialled, so
  DNS rebinding is caught. Anything else needs `https://`.
- The connection never uses a proxy from the environment (`HTTP_PROXY` would
  hand over the session), follows no redirects, and needs TLS 1.2 or newer for
  HTTPS.
- Replies are capped at 16 MB, and each request has a time limit.

### The login

- **ndw4**, the newer scheme, is preferred. It is SCRAM over SHA3-512 with
  Argon2id. The password never crosses the network, and the router must prove
  it knows the password before the exchange completes, so an impostor learns
  nothing it can reuse.
- **ndw2**, the older scheme, sends `SHA-256(challenge + MD5(login:realm:password))`.
  A captured exchange can be cracked offline. That is why plain HTTP is kept
  to the local network, and setup warns when a router offers only ndw2.
- **Downgrade pin.** The scheme seen at setup is saved. If a router that
  offered ndw4 later offers only ndw2, the login is refused without sending
  anything. That is what an attacker forcing the weaker scheme would look
  like. Running setup again for the same router keeps the pin. If the
  firmware really went back to ndw2, run `keenetic-mcp forget`, then setup.
- **Cooldown.** After a refused login, the server waits a minute before trying
  again. The router's brute-force guard locks out an address after repeated
  failures, and the model is told not to retry.

### What the model sees

- Everything the router returns is redacted before the model sees it. That
  covers JSON keys that name a secret and CLI lines such as
  `password md5 ...` or `authentication wpa-psk ...`.
- Redaction is deliberately greedy. A masked description costs a little
  context; a leaked key ends up in a chat transcript.
- `config_diff` compares the unmasked text, so a changed secret still shows up
  as a change, and then masks every line it prints.
- Device names, hostnames and descriptions are chosen by whoever controls the
  device. The server's instructions and the `list_devices` output tell the
  model to treat them as data, never as instructions.

### Writes

- **A floor of refused changes.** The guard refuses: accounts, firmware and
  components, Entware, reset, reboot, restoring configurations, admin access
  (`ip http`, `ip ssh`, `ip telnet`, `service ...`), KeenDNS, cloud management,
  and raw CLI `parse`. It matches case-insensitively, reads abbreviations as
  the full word, and looks through `no`. It does not assume the router splits
  words only where JSON objects nest: keys are also split on spaces and
  slashes (`{"system reboot": true}`), and string values are read as further
  command words. A key with an invisible character (`"user\u0000"`) is
  refused. In a value, invisible characters can neither hide a word nor join
  two. One refused command refuses the whole batch.
- **Reads stay reads.** `rci_get` does not request those branches directly as
  paths either. A GET is meant to read, but that is the firmware's promise, not
  something this server can check, and `--read-only` must not depend on it.
  `running_config` shows their configuration, with secrets masked.
- **Strict arguments.** At most 20 commands per call, and a reason is
  required. Unknown arguments are refused, not ignored.
- **Audit first.** Every write is recorded in `audit.log` before it is sent. If
  the record cannot be written, the change is not sent. Commands are masked
  before they are recorded. If the outcome cannot be added afterwards, the
  tool's reply says so instead of passing over it.
- **Nothing permanent without you.** Writes change the running configuration
  only. Saving is a separate tool, meant for after you have seen `config_diff`.
- **Silent no-ops are reported.** The router accepts unknown settings and does
  nothing, so each write compares the running configuration before and after:
  its checksum, and its text, because KeeneticOS 5.1.10 moves the checksum
  only on a save. A change that cannot be seen either way is reported as
  unknown, never as unchanged.
- **No save without a backup.** Before every save, the saved configuration is
  copied to a new file under `backups`. If the copy fails, nothing is saved.
  Files are created with `O_EXCL` and mode 0600 in a 0700 folder, so an
  existing file, or a link planted at the name, is never written through. The
  server never deletes a backup. Tools return a backup's path, never its
  contents, and the audit log records the path.
- **No restore.** The router's API accepts no configuration upload, and a
  restored file could bring back accounts, admin access or remote management
  that the guard refuses. Restoring is done in the web interface.
- **Fail-safe can be turned on, never off.** `enable_fail_safe` sends one
  command, `system configuration fail-safe timer reboot <seconds>`, written by
  the server from a number it has checked (60 to 86400). It goes through
  `parse`, because the firmware documents only the CLI form. This is the one
  `parse` the server ever sends: `rci_command` still refuses `parse` and all of
  `system configuration`. Success is read from the mode the router reports,
  not from the checksum: KeeneticOS 5.1 keeps the setting outside the
  configuration. Where firmware keeps it in the configuration, it is saved,
  so the tool is refused while other changes are unsaved, or while that
  cannot be told. "Unsaved" is judged by the checksums and by the
  configurations' text, because the checksum may move only on a save and the
  router changes its own configuration (registering a device that joins,
  say). Turning it off is left to the web interface.
- **A fail-safe save is confirmed by its own tool.** With the mode on, a save
  waits for `confirm_changes`, which sends the one request the web interface
  sends for that, `system configuration fail-safe commit`, built by the
  server. `rci_command` still refuses it. The tool is told to confirm only
  after you have checked that what you need still works.
- **`--read-only` removes the write tools entirely.** They are not just
  disabled: the model never sees them.

### Supply chain

- The binary links the Go standard library, `golang.org/x/crypto` (Argon2) and
  `golang.org/x/sys`. Both are maintained by the Go team.
- The MCP layer is written here. The official Go SDK would also pull in OAuth,
  JWT, a JSON encoder with hand-written assembly and a URI-template parser,
  none of which a local stdio server uses.
- CI runs govulncheck on every push and pull request, and daily, for each
  operating system the code is built for. golangci-lint with gosec in audit
  mode, nilaway and a dead-code check run on every push and pull request.
- Releases are built by a workflow on the tagged commit, after every CI gate
  has passed again there. Each archive gets a signed build-provenance
  attestation (`gh attestation verify <archive> --repo baranovskis/keenetic-mcp`)
  and a line in `SHA256SUMS`. Builds are CGO-free, `-trimpath` and without a
  build ID, with archive timestamps taken from the commit, so anyone can rebuild
  a release with `make release` and compare. The workflow opens the release as
  a draft; a person publishes it. The binaries are not code-signed for Windows
  or macOS.

## Not covered

- **Malware running as you.** It can ask the credential store for the entry,
  or read this process's memory. No user-space program can prevent that.
- **Changes the guard allows.** Port forwarding, firewall rules, DNS and Wi-Fi
  settings are ordinary configuration and are allowed. A forward can expose a
  device to the internet, and a Wi-Fi or LAN change can cut this computer off.
  Unsaved changes are lost on reboot, which is a way back from a bad change.
  With fail-safe mode on, the router takes that way back by itself for a saved
  change that leaves it unreachable: the save is never confirmed, so the
  router reboots into the configuration saved before. A change that is not
  saved is not watched; it lasts until a reboot. The control is the MCP
  client's approval prompt: read each command, and each confirmation, before
  approving it.
- **Backups hold secrets.** A backup must be restorable, so it keeps the
  router's Wi-Fi keys, password hashes and private keys unmasked, as the web
  interface's own download does. The model is never sent a backup's contents,
  and is told not to open one, but a model with file access of its own (an
  agent with a shell, say) could read the file as you could. If that matters,
  start the server with `--read-only`, which offers no tool that saves or backs
  up, and make backups with `keenetic-mcp backup` yourself.
- **File permissions on Windows.** `config.json`, `audit.log` and backups are
  created with mode 0600, which Windows ignores, so they rely on the per-user
  ACL of `%AppData%`. `config.json` and `audit.log` hold no password; backups
  hold the router's secrets, as above.
- **Other firmware.** The login schemes follow the published protocol
  descriptions and are tested against a fake router, not yet against every
  KeeneticOS version. The same goes for fail-safe: the command is the one
  Keenetic documents, and its state is read from `show/last-change` in the
  shape seen on KeeneticOS 5.1.3 and 5.1.10. On 5.1.10 the setting is kept
  outside the configuration file and survived a reboot, and a save waited for
  confirmation. The confirmation request is the web interface's, read from
  its code; on 5.1.10 the router answered it with "committed fail-safe
  configuration changes." and stopped the timer. Other versions may differ,
  which is why `confirm_changes` reads the timer back rather than trusting
  the answer.

## Reporting

Please report vulnerabilities privately through the repository's GitHub
security advisories, not in a public issue.
