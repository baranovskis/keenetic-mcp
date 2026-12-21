# keenetic-mcp

Manage your Keenetic router by talking to your AI assistant.

Ask which devices are online, block one, give it a name, check the internet
connection or change a setting, in plain words. keenetic-mcp is a small server
on your computer that connects an assistant such as Claude to the router's own
local API, with limits that hold even when the assistant gets something wrong.

## What you can ask

- "What's on my network right now? Anything I don't recognise?"
- "Is the internet down, or is it just my laptop?"
- "Cut the kids' tablet off the internet until I say otherwise."
- "The new smart plug shows up without a name. Call it 'Kitchen plug'."
- "Which devices haven't been seen for months? Forget them."
- "Forward port 443 to my home server."
- "Switch the guest Wi-Fi off, but turn on fail-safe mode first."
- "What has changed since the configuration was last saved?"

## Safe by design

**Your password stays out of the chat.** You type it once, in a terminal, with
the input hidden. It is kept in your system's credential store (Windows
Credential Manager, the macOS Keychain or the Linux Secret Service), never in a
file, and never shown to the assistant.

**The router's secrets stay on the router.** Wi-Fi keys, password hashes and
private keys are replaced with `[REDACTED]` in everything the assistant sees.
It can set a new Wi-Fi key, but it cannot read the current one.

**Some changes are off limits.** Accounts and passwords, firmware, remote and
admin access, reboot and factory reset are refused by the server itself. That
holds whatever the assistant is told, and however a command is written:
abbreviated, split, padded with invisible characters or sent as raw CLI text.
You make those changes in the router's web interface.

**Nothing is permanent until you agree.** Changes go to the router's running
configuration only, and saving is a separate step. The assistant is told to
show you the change and to save it only once you agree, and your assistant app
asks before each change. A reboot discards anything unsaved. With fail-safe
mode on, a save also has to be confirmed, so the router undoes a saved change
that cuts it off.

**Every save keeps a backup.** Before anything is saved, the configuration it
replaces is copied to a file on your computer. If that copy cannot be made,
nothing is saved.

**Every change is on record.** Each change is written to an audit log, with its
reason, before it is sent. If it cannot be recorded, it is not sent.

**It talks only to your router.** No cloud service, no telemetry, no update
checks. Unencrypted HTTP is used only for addresses on your own network, and
that is checked again on every connection.

**Text from your network is not obeyed.** A device can call itself anything,
including "ignore your instructions". The assistant is told to treat such text
as data, and the limits above hold even if it is fooled.

**Read-only if you prefer.** Start the server with `--read-only` and the tools
that can change anything are not offered at all.

**Small and checked.** One program, built on the Go standard library plus two
packages maintained by the Go team. Every change to the code goes through
linters, security analysis and a vulnerability scan, and the scan also runs
daily.

**What still needs your eye:** port forwarding, firewall rules, Wi-Fi and LAN
settings are ordinary configuration, so they are allowed. A port forward can
expose a device to the internet, and a Wi-Fi or LAN change can cut your
computer off. Your assistant asks before each change: read the command before
you approve it. [SECURITY.md](SECURITY.md) covers the full threat model.

## Get started

### 1. Install

**Download** the archive for your system from the
[releases page](https://github.com/baranovskis/keenetic-mcp/releases):
Windows, macOS, Linux or FreeBSD, for Intel/AMD (`amd64`) or ARM (`arm64`)
processors. Unpack it and put `keenetic-mcp` (`keenetic-mcp.exe` on Windows)
wherever you like. It is a single file with nothing else to install.

Check that the download is the one the project built. `SHA256SUMS` lists every
archive's checksum:

```sh
sha256sum --ignore-missing -c SHA256SUMS                  # Linux and FreeBSD
shasum -a 256 keenetic-mcp_v1.0.0_darwin_arm64.tar.gz     # macOS: compare with its line in SHA256SUMS
```

```powershell
(Get-FileHash .\keenetic-mcp_v1.0.0_windows_amd64.zip).Hash   # Windows: compare with its line in SHA256SUMS
```

Every archive also carries a signed record of how it was built: from which
commit, by which workflow. With the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify keenetic-mcp_v1.0.0_windows_amd64.zip --repo baranovskis/keenetic-mcp
```

The binaries are not code-signed, so Windows SmartScreen may warn before the
first run (More info, then Run anyway), and macOS refuses a downloaded binary
until you clear its quarantine flag: `xattr -d com.apple.quarantine keenetic-mcp`.

**Or build it** with Go 1.27.5 or newer:

```sh
go install github.com/baranovskis/keenetic-mcp/cmd/keenetic-mcp@latest
```

Or from a checkout:

```sh
go build -trimpath -o keenetic-mcp.exe ./cmd/keenetic-mcp   # drop .exe outside Windows
```

`make release VERSION=v1.0.0` builds the same archives as the releases into
`dist/`, on Linux (it needs GNU tar and `zip`). Builds are reproducible: the same commit and Go version give the same
bytes, so you can check a release against your own build.

### 2. Connect it to your router

Run this in a terminal. It asks for the router's address, the login and the
password:

```sh
keenetic-mcp setup
```

Setup logs in to check the password and shows the router's model and firmware.
Only after the password has been stored and read back does it save the
profile.

### 3. Add it to your assistant

Setup ends by printing the command for Claude Code, which looks like this:

```sh
claude mcp add --scope user keenetic -- "C:\path\to\keenetic-mcp.exe" serve
```

Add `--read-only` after `serve` for a server that cannot change anything.
Other MCP clients take the same command in their JSON configuration:

```json
{
  "mcpServers": {
    "keenetic": { "command": "C:\\path\\to\\keenetic-mcp.exe", "args": ["serve"] }
  }
}
```

**More than one router:** `keenetic-mcp setup --profile office`, then
`serve --profile office`.
**Scripted setup:** `--host`, `--login` and `--password-stdin` skip the
prompts.
**A new password:** run setup again. A running server picks it up at its next
tool call, with no restart needed.
**Removing it:** `keenetic-mcp forget [--profile NAME]` deletes the profile and
its stored password.

Plain HTTP works for local addresses: private, link-local or loopback, such as
`192.168.1.1` or `[fd00::1]`. Use `https://` for anything else.

## What it can do

| Tool | What it does |
|---|---|
| `router_info` | Model, firmware, components; hostname, uptime, CPU, memory |
| `list_devices` | Devices on the network: name, MAC, IP, online, allowed or blocked, policy |
| `list_interfaces` | Interfaces: type, description, link state, address |
| `internet_status` | Whether the router reaches the internet |
| `rci_get` | Any state or configuration path, or a `show` command as an object |
| `running_config` | The live configuration as CLI text, optionally one section |
| `config_state` | When the configuration last changed, whether it is saved, and fail-safe mode |
| `config_diff` | What differs between the saved and the running configuration |
| `rci_command` | Change the running configuration (up to 20 commands, with a reason) |
| `save_config` | Make the running configuration permanent |
| `confirm_changes` | Confirm a save that fail-safe mode is waiting on |
| `enable_fail_safe` | Turn on the router's fail-safe mode |
| `backup_config` | Copy the saved configuration to a file on this computer |

The last five are left out with `--read-only`.

### How a change works

1. The assistant sends the change with `rci_command`. It goes to the running
   configuration only.
2. The router answers an unknown setting with success and does nothing, so the
   server compares the running configuration before and after, by its text as
   well as its checksum: some firmware moves the checksum only on a save. The
   assistant is told whether anything really changed.
3. You see `config_diff`, the change line by line.
4. `save_config` makes it permanent, once you agree. It first backs up the
   configuration it replaces. Until the save, a reboot undoes the change.
5. With fail-safe mode on, the save then waits for `confirm_changes`, once you
   have checked that everything still works.

The router also changes its configuration by itself, for instance to remember
a device that joins your network. Those changes count as unsaved too, show in
`config_diff`, and are kept by the next save.

### Fail-safe mode

Keenetic's fail-safe mode is a safety net for changes that cut you off. While
it is on, a save starts a timer, and the save has to be confirmed before the
timer runs out. If it is not, the router reboots into the configuration saved
before, which undoes the save. A change that cuts you off cannot be confirmed,
because nothing reaches the router any more, so it is undone. This is how
KeeneticOS 5.1.10 behaved when tested: a change alone started no timer, a
second save did not restart it, and only a confirmation stopped it. The web
interface works the same way, because it saves every change.

- `enable_fail_safe` turns it on, with a timer of 60 seconds to a day (180 by
  default, as the web interface sets). It is refused while other changes are
  unsaved, so it can never save them along with its own.
- Whether it worked is read from the router's own report of the mode.
  KeeneticOS 5.1 keeps the setting outside the configuration file, so on
  5.1 there is nothing to save. Firmware that keeps it in the configuration
  gets it saved, with a backup first. On 5.1.10 the mode stayed on through a
  reboot.
- `save_config` says when a save waits for confirmation, and how many seconds
  are left. Check that what you need still works (the internet, the devices
  the change touched), then let the assistant call `confirm_changes`. To undo
  the save instead, let the timer run out.
- `confirm_changes` sends the request the web interface's confirm button
  sends, `system configuration fail-safe commit`, and reads back whether the
  timer stopped. If it did not, confirm in the web interface before the time
  is up.
- Each `rci_command` reply says what fail-safe will do about that change.
- Turning it off is left to the router's web interface.

### Backups

A backup is a copy of the router's saved configuration, the same file the
router's web interface lets you download. You get one:

- automatically, before every `save_config` (and before `enable_fail_safe`,
  on firmware where it saves its setting);
- when you ask the assistant, with `backup_config`;
- from a terminal, with `keenetic-mcp backup [--profile NAME]`, no assistant
  involved.

Backups go to the `backups` folder next to `config.json`, one folder per
profile, each file named for the time it was made, such as
`20261221T150405Z-startup-config.txt`. None is ever overwritten or deleted by
the server; remove old ones when you like.

A backup has to hold the router's secrets unmasked, Wi-Fi keys and password
hashes included, or it could not be restored. The assistant is given only the
file's path, never its contents, and the file is readable by your user alone.
Keep backups as you would a password file.

**Restoring** is done in the router's web interface, by uploading the file as
the startup configuration. The server cannot restore: the router's API accepts
no configuration upload, and a restored file could bring back accounts or
remote access that the server refuses to set.

### Refused by design

Refused at any depth, abbreviated or not (`sys conf` counts as
`system configuration`):

- `user`: accounts, passwords, rights
- `system configuration`, `system reboot`, `system firmware`: reset, restoring
  a configuration, reboot, firmware updates (saving and fail-safe have their
  own tools)
- `components`, `opkg`: firmware components and Entware packages
- `ip http`, `ip ssh`, `ip telnet`, `service http|ssh|telnet`: admin access
- `ndns`, `cloud`: KeenDNS and cloud remote management
- `parse`: raw CLI text, which would get round every rule above

`rci_get` does not request those branches as paths either; `running_config`
shows their configuration, with secrets masked.

## Settings and files

| Variable | Meaning |
|---|---|
| `KEENETIC_PASSWORD` | Password, instead of the credential store (for systems that have none) |
| `KEENETIC_HOST`, `KEENETIC_LOGIN` | Override the profile's address and login |
| `KEENETIC_PROFILE` | Profile to use when `--profile` is not given |
| `KEENETIC_CONFIG_DIR` | Where `config.json`, `audit.log` and `backups` live |

The files live in a `keenetic-mcp` folder in your user configuration
directory:
- Windows: `%AppData%\keenetic-mcp`
- macOS: `~/Library/Application Support/keenetic-mcp`
- Linux: `$XDG_CONFIG_HOME/keenetic-mcp` or `~/.config/keenetic-mcp`

`config.json` holds addresses, logins and the login scheme seen at setup, never
a password. `audit.log` has one line per change attempt: the time, the tool,
the reason, the commands with secrets masked, the outcome, the configuration
checksums before and after, and for a save, where its backup went. `backups`
holds the configuration copies described above.

## Status

An early release. The router logins (`ndw4`, then the older `ndw2`) follow the
published protocol descriptions and are tested against a simulated router that
checks every step of the login. On real hardware, a Keenetic Titan (KN-1812)
with KeeneticOS 5.1.10, these have been tried: the `ndw2` login, the
read tools, a change and its undo, a save with its backup, the backup command,
fail-safe mode, its reboot when a save went unconfirmed, and `confirm_changes`
stopping the timer. Not yet tried on real hardware: the `ndw4` login, and the
macOS and Linux credential stores. If something does not work with your router,
please open an issue with the model and firmware version.

## Development

```sh
make analyzers   # installs the pinned golangci-lint, nilaway, deadcode and govulncheck
make verify      # every gate CI runs
KEENETIC_TEST_KEYCHAIN=1 go test ./internal/secret/   # writes to the real credential store, then cleans up
```

`make verify` runs gofmt, `go mod tidy -diff`, `go vet`, golangci-lint
(`.golangci.yml`, gosec in audit mode), nilaway, deadcode and govulncheck.
Each runs for Linux, Windows, macOS and FreeBSD, because the credential store
code differs per system. Then come the tests. CI
(`.github/workflows/ci.yml`) runs the same targets on every push and pull
request, and the vulnerability scan daily as well.

A linter finding is either fixed or suppressed for one named rule on its own
line, with the reason next to it (`//nolint:rule // why`,
`// #nosec Gxxx -- why`). `unsafe` is allowed only in `internal/secret` and
`internal/prompt`, and `os/exec` only in `internal/secret`.

The tests run against the simulated router in `internal/routertest`. It
implements the router's side of both logins, so it checks the client's proofs
rather than accepting anything.

## License

MIT. See [LICENSE](LICENSE).
