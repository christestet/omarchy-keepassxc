# KeePassXC for Omarchy

[![Plugin version](https://img.shields.io/github/v/release/christestet/omarchy-keepassxc?label=plugin)](https://github.com/christestet/omarchy-keepassxc/releases/latest)
[![Omarchy](https://img.shields.io/badge/Omarchy-4.0%2B-blue)](https://omarchy.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

An [Omarchy shell plugin](https://omarchy.org/manual/shell-plugins/) that puts
[KeePassXC](https://keepassxc.org/) in the bar: vault state at a glance, login
search, clipboard copies that expire on their own, TOTP codes, auto-type, and a
password generator.

It talks KeePassXC's browser-integration protocol — the same socket the browser
extension uses. **The master password never passes through this plugin**, the
database file is never opened by it, and KeePassXC decides on every single
request. You can revoke the plugin at any time in KeePassXC under
*Settings > Browser Integration*.

## What it does

| In the bar | |
|---|---|
| Icon | KeePassXC's own icon, tinted to your bar theme; the padlock variant means the vault is locked, a dimmed icon means KeePassXC is not running |
| Left click | Open the panel |
| Right click | Re-check state now |
| Tooltip | `KeePassXC · Unlocked · <connection name>` |

| In the panel | |
|---|---|
| Search | Type a site (`github.com`) or an entry path (`Servers/NAS`) |
| Per row | Copy username, copy password, copy TOTP |
| Recent | The sites you looked up last, one click away |
| Generate | A password from `keepassxc-cli`, straight to the clipboard |
| Auto-type | KeePassXC types into the window you came from |
| Lock | Locks the database |
| Window | Opens or focuses KeePassXC |

### Keyboard

| Key | Action |
|---|---|
| any character | types into the search field |
| `↑` `↓` | move through results |
| `Enter` | copy password |
| `Shift+Enter` | copy username |
| `Ctrl+T` | copy TOTP |
| `Ctrl+Enter` | auto-type into the previous window |
| `Ctrl+B` | open the searched URL in the browser |
| `Ctrl+G` | generate a password |
| `Ctrl+L` | lock the database |
| `Ctrl+O` | open or focus the KeePassXC window |
| `Ctrl+R` | refresh state |
| `Backspace` / `Ctrl+U` | edit / clear the search |
| `Esc` | clear the search, then close |

## Requirements

- [Omarchy 4.0](https://omarchy.org/) or newer with shell plugin support
- [KeePassXC](https://keepassxc.org/) 2.7 or newer with **browser integration
  enabled** (*Settings > Browser Integration > Enable browser integration*).
  No browser extension is needed — only the integration itself.
- `wl-clipboard` for clipboard copies (2.2+ for `--sensitive`, see below)
- Python 3.9+ — no third-party modules, nothing to build

## Install

```bash
omarchy plugin add https://github.com/christestet/omarchy-keepassxc.git --enable
```

Then open the panel once and press **Connect to this database**. KeePassXC asks
you to name the connection — that name is what it shows next to the plugin in
*Settings > Browser Integration*, and revoking it there cuts the plugin off
immediately.

The connection is stored per database, so a second vault asks once as well.

## Searching

KeePassXC decides what a client may find, and its rule is narrow. From
`BrowserService::shouldIncludeEntry` in 2.7.12, an entry matches only through:

1. its **URL** or one of its **additional URLs**,
2. `keepassxc://by-uuid/<uuid>`,
3. `keepassxc://by-path/<Group/Title>` — the entry's full path, matched exactly.

**Titles are never searched**, and there is no way to list the vault. That is a
deliberate property of the protocol, not a gap in this plugin: a client never
gets to enumerate what it was not asked about.

So a typed term is looked up two ways at once:

| You type | Looked up as |
|---|---|
| `github.com` | `https://github.com` **and** `keepassxc://by-path/github.com` |
| `Servers/NAS` | `https://Servers/NAS` **and** `keepassxc://by-path/Servers/NAS` |
| `ssh://box.lan` | `ssh://box.lan` — anything with a scheme is used verbatim |

For entries that carry no URL you therefore have three options, in the order
they are worth doing:

- **Give the entry a URL.** `ssh://box.lan`, `https://box.lan`, anything. This
  also makes the entry work in the browser extension and in auto-type.
- **Type its path**, exactly as it sits in the tree: `Servers/NAS`.
- **Use auto-type** (`Ctrl+Enter`): KeePassXC's own global auto-type does search
  titles, and it types the credentials rather than handing them over.

The first time an entry is handed over, KeePassXC asks you to allow it. Tick
*Remember this decision* to be asked only once per entry.

## Security

What the plugin can reach is what KeePassXC hands it, and no more:

- **The master password is never involved.** The plugin cannot open the `.kdbx`
  file; it asks a running, unlocked KeePassXC.
- **Passwords never enter the shell process.** A search returns titles,
  usernames and UUIDs. A copy re-fetches the entry inside the short-lived helper
  process and pipes the value straight into `wl-copy`; the QML side only learns
  that a copy happened.
- **Copies are marked sensitive.** `wl-copy --sensitive` advertises the
  `x-kde-passwordManagerHint` type, which is what Omarchy's clipboard-history
  watcher checks before recording anything — so copied passwords stay out of
  `~/.local/state/omarchy/clipboard-history.json`. With wl-clipboard older than
  2.2 the flag does not exist; the panel says so on the copy notice.
- **Copies expire.** After `clipboardClearSec` seconds the clipboard is cleared,
  but only if it still holds what the plugin put there.
- **One idle process, no vault data in it.** A single `watch` helper keeps one
  socket open so the bar icon follows the vault the moment it locks or unlocks,
  instead of catching up on the next poll. It runs once per session — not once
  per monitor — holds a hash, a connection name and a public key, and dies with
  the shell (`setpriv --pdeathsig`). A short-lived poll every minute is the
  fallback if it ever stops.
- **State on disk is not secret.** `~/.local/state/omarchy/keepassxc/` holds the
  connection name and its public key (`associations.json`, mode 0600) and, if
  enabled, the last few search terms (`recent.json`). No entry data, ever.
- **Revocation is KeePassXC's.** Remove the connection in
  *Settings > Browser Integration* and every request from this plugin fails.

Omarchy plugins run unsandboxed inside `omarchy-shell`, so read the code before
installing this or any other plugin. There is not much to read: a QML panel and
two Python files.

## Settings

Configure in *Setup > Plugins* (or `omarchy bar set christestet.keepassxc <key> <value>`):

| Setting | Default | Meaning |
|---|---|---|
| `databasePath` | — | Database to open when KeePassXC is not running yet |
| `clipboardClearSec` | `25` | Seconds until a copied secret is cleared; `0` disables |
| `rememberSearches` | `true` | Offer recently searched sites as rows |
| `refreshIntervalSec` | `60` | How often the bar icon re-checks state |
| `generatorLength` | `20` | Length of generated passwords |
| `generatorSpecial` | `true` | Include special characters |

An older `config` file with `database_path=` is still read when `databasePath`
is empty.

## Keybindings

The widget owns an IPC target, so the panel can be summoned without the mouse.
In `~/.config/hypr/bindings.conf`:

```conf
bindd = SUPER CTRL, K, KeePassXC, exec, omarchy-shell christestet.keepassxc toggle
bindd = SUPER CTRL SHIFT, K, Lock vault, exec, omarchy-shell christestet.keepassxc lock
```

## Limits worth knowing

- **The vault must be unlocked.** A locked database answers nothing, by design;
  the panel offers to open KeePassXC instead.
- **Titles are not searchable.** See above — the protocol matches URLs and
  paths only.
- **Auto-type depends on KeePassXC.** The plugin asks KeePassXC to auto-type
  into the focused window; whether that works on Wayland is up to KeePassXC's
  own auto-type support and your compositor.
- **No entry editing.** The plugin reads and copies; creating or changing
  entries belongs in KeePassXC.

## Development

```bash
python3 -m unittest discover -s tests -t .     # runs without KeePassXC
omarchy plugin validate ~/.config/omarchy/plugins/christestet.keepassxc
```

The suite includes a stand-in KeePassXC that speaks the real protocol —
handshake, encryption, nonces, error codes — so a protocol change fails loudly
without a vault in the loop. The crypto is checked against frozen NaCl vectors
and, when libsodium is installed, against libsodium itself.

Saving any file under `~/.config/omarchy/plugins/` reloads the plugin. A QML
error is cached per URL for the life of the shell process, so after fixing one
run `omarchy-restart-shell`.

## Files

| File | Purpose |
|---|---|
| `Panel.qml` | Bar icon, panel, keyboard handling |
| `keepassxc_bridge.py` | Browser-protocol client and every action |
| `keepassxc_nacl.py` | `crypto_box` (X25519 + XSalsa20-Poly1305), standard library only |

## License

[MIT](LICENSE)
