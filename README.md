# keenetic-mcp

An MCP server that lets an AI assistant read and configure a Keenetic router
over the router's local RCI API.

- **One binary, almost no dependencies.** Go standard library plus
  `golang.org/x/crypto` (for Argon2) and its `golang.org/x/sys`, both maintained
  by the Go team. The MCP protocol layer is written here instead of imported.
- **The password stays in the OS credential store**: Windows Credential Manager,
  the macOS Keychain or the Linux Secret Service. It is never written to a file,
  and you type it in a terminal, never in the chat.
- **Secrets never reach the model.** Password hashes, Wi-Fi keys, private keys
  and SNMP communities are replaced with `[REDACTED]` in everything returned.
- **Writes have a floor.** Accounts, firmware, remote and admin access, reboot
  and factory reset are refused whatever the model is told. Every write is
  recorded in an audit log, and nothing is saved until you agree.

See [SECURITY.md](SECURITY.md) for the threat model.

## Install

Requires Go 1.27.5 or newer.

```sh
go install github.com/baranovskis/keenetic-mcp/cmd/keenetic-mcp@latest
```

Or from a checkout:

```sh
go build -trimpath -o keenetic-mcp.exe ./cmd/keenetic-mcp   # drop .exe outside Windows
```

## Set up

Run this in a terminal. It asks for the router address, the login and the
password, with the password hidden as you type it:

```sh
keenetic-mcp setup
```

Setup logs in to check the password, shows the model and firmware, stores the
password in the system credential store, reads it back to verify it, and only
then saves the profile. It finishes by printing the command that adds the
server to Claude Code, which looks like this:

```sh
claude mcp add --scope user keenetic -- "C:\path\to\keenetic-mcp.exe" serve
```

Add `--read-only` after `serve` for a server that offers no tool that can
change anything.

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

**Removing it:** `keenetic-mcp forget [--profile NAME]` deletes the profile and
its stored password.

### Addresses

Plain HTTP is only used for local addresses: private, link-local or loopback
(such as `192.168.1.1` or `[fd00::1]`). Use `https://` for anything else. The
address is checked again each time a connection is made, so a name that later
resolves to a public address is refused too.

## Tools

| Tool | What it does |
|---|---|
| `router_info` | Model, firmware, components; hostname, uptime, CPU, memory |
| `list_devices` | Devices on the network: name, MAC, IP, online, allowed or blocked, policy |
| `list_interfaces` | Interfaces: type, description, link state, address |
| `internet_status` | Whether the router reaches the internet |
| `rci_get` | Any state or configuration path, or a `show` command as an object |
| `running_config` | The live configuration as CLI text, optionally one section |
| `config_state` | When the configuration last changed, and whether it is saved |
| `config_diff` | What differs between the saved and the running configuration |
| `rci_command` | Change the running configuration (up to 20 commands, with a reason) |
| `save_config` | Make the running configuration permanent |

The last two are left out with `--read-only`.

Changes go to the running configuration only. The intended flow is: change
with `rci_command`, show `config_diff`, then `save_config` once you agree. A
reboot before saving discards the change.

The router answers an unknown setting with success and does nothing, so
`rci_command` compares the configuration checksum before and after each
change. It tells the model when nothing really changed.

### Refused by design

These changes are refused, at any nesting depth and in abbreviated form
(`sys conf` counts as `system configuration`). Make them in the router's web
interface:

- `user`: accounts, passwords, rights
- `system configuration`, `system reboot`, `system firmware`: reset,
  restoring a configuration, reboot, firmware updates
- `components`, `opkg`: installing firmware components or Entware packages
- `ip http`, `ip ssh`, `ip telnet`, `service http|ssh|telnet`: admin access
- `ndns`, `cloud`: KeenDNS and cloud remote management
- `parse`: raw CLI text, which would get round every rule above

`rci_get` does not request those branches directly as paths either. Read
their configuration with `running_config`, where secrets are masked.

After you run setup again, for a new password say, a running server picks up
the change at its next tool call, with no restart needed.

Everything else is allowed. That includes port forwarding, firewall rules and
Wi-Fi settings, so the MCP client's approval prompt for each `rci_command` is
the main control. Read the command before you approve it.

## Configuration

| Variable | Meaning |
|---|---|
| `KEENETIC_PASSWORD` | Password, instead of the credential store (for systems that have none) |
| `KEENETIC_HOST`, `KEENETIC_LOGIN` | Override the profile's address and login |
| `KEENETIC_PROFILE` | Profile to use when `--profile` is not given |
| `KEENETIC_CONFIG_DIR` | Where `config.json` and `audit.log` live |

The default directory is `keenetic-mcp` under the user configuration
directory:
- Windows: `%AppData%\keenetic-mcp`
- macOS: `~/Library/Application Support/keenetic-mcp`
- Linux: `$XDG_CONFIG_HOME/keenetic-mcp` or `~/.config/keenetic-mcp`

`config.json` holds addresses, logins and the login scheme seen at setup, never
a password. `audit.log` holds one JSON line per write attempt: the time, the
tool, the reason, the commands with secrets masked, the outcome and the
configuration checksums before and after.

## Development

```sh
go test ./...
go vet ./...
KEENETIC_TEST_KEYCHAIN=1 go test ./internal/secret/   # writes to the real credential store, then cleans up
```

The tests run against a fake router (`internal/routertest`). It implements the
router's side of both login schemes, so it checks the client's proofs rather
than accepting anything.

Both logins (`ndw4`, then the older `ndw2`) are implemented from the published
descriptions of the protocol. They have been tested only against that fake
router, not yet against real firmware.

## License

MIT. See [LICENSE](LICENSE).
