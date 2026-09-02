# KeePassXC for Omarchy

[![Plugin version](https://img.shields.io/github/v/release/christestet/omarchy-keepassxc?label=plugin)](https://github.com/christestet/omarchy-keepassxc/releases/latest)
[![Omarchy](https://img.shields.io/badge/Omarchy-4.0%2B-blue)](https://omarchy.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

An [Omarchy shell plugin](https://omarchy.org/manual/shell-plugins/) that puts
[KeePassXC](https://keepassxc.org/) in the bar: vault state at a glance, login
search, one-key unlock, clipboard copies that expire on their own, TOTP codes,
auto-type, and a password generator.

It talks KeePassXC's browser-integration protocol — the same socket the browser
extension uses. **The master password never passes through this plugin, not
even to unlock**: unlocking asks KeePassXC to raise its own dialog, the
database file is never opened by the plugin, and KeePassXC decides on every
single request. You can revoke the plugin at any time in KeePassXC under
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
| Unlock | One key. KeePassXC raises its own master-password dialog; the panel follows the moment the vault opens |
| Search | Type a site (`github.com`), an entry path (`Servers/NAS`), or — with the Secret Service integration on — a title |
| Per row | Copy username, copy password, copy TOTP |
| Recent | The sites you looked up last, one click away |
| Generate | A password from `keepassxc-cli`, straight to the clipboard |
| Auto-type | KeePassXC types into the window you came from |
| Lock | Locks the database |
| Window | Opens or focuses KeePassXC |

### Keyboard

| Key | Action |
|---|---|
| any character | types into the search field — also while the vault is still locked |
| `↑` `↓` | move through results |
| `Enter` | copy password — or, while the vault is shut, ask KeePassXC to unlock (a typed search runs as soon as it opens) |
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
- A Rust toolchain to build the helper once: `./scripts/build-helper`
- Optional, for searching by title: KeePassXC's **Secret Service integration**
  (see below)

## Install

```bash
omarchy plugin add https://github.com/christestet/omarchy-keepassxc.git --enable
~/.config/omarchy/plugins/christestet.keepassxc/scripts/build-helper
```

The helper is a small Rust binary rather than a script, because a resident
daemon serving a password-manager panel should cost single-digit megabytes and
sub-millisecond answers. It is not committed to the repository — build it once,
and again after `omarchy plugin update`.

Then open the panel once and press **Connect to this database**. KeePassXC asks
you to name the connection — that name is what it shows next to the plugin in
*Settings > Browser Integration*, and revoking it there cuts the plugin off
immediately.

The connection is stored per database, so a second vault asks once as well.

## Unlocking

A locked or not-yet-running KeePassXC is one key away: `Enter` (or the button)
asks KeePassXC to raise **its own** unlock dialog — the protocol's
`triggerUnlock` flag, the same mechanism the browser extension uses — or starts
it with the configured database when it is not running at all. The master
password is typed into KeePassXC, never into the panel, and the panel follows
the vault the instant it opens. A search typed while the vault was shut runs
by itself once the unlock lands.

## Searching

KeePassXC's browser protocol decides what a client may find, and its rule is
narrow. From `BrowserService::shouldIncludeEntry` in 2.7.12, an entry matches
only through:

1. its **URL** or one of its **additional URLs**,
2. `keepassxc://by-uuid/<uuid>`,
3. `keepassxc://by-path/<Group/Title>` — the entry's full path, matched exactly.

**Titles are never matched by the protocol**, and there is no way to list the
vault through it. That is a deliberate property of the protocol, not a gap in
this plugin: a browser client never gets to enumerate what it was not asked
about.

So a typed term is looked up two ways at once:

| You type | Looked up as |
|---|---|
| `github.com` | `https://github.com` **and** `keepassxc://by-path/github.com` |
| `Servers/NAS` | `https://Servers/NAS` **and** `keepassxc://by-path/Servers/NAS` |
| `ssh://box.lan` | `ssh://box.lan` — anything with a scheme is used verbatim |

The first time an entry is handed over, KeePassXC asks you to allow it. Tick
*Remember this decision* to be asked only once per entry.

## Title search (Secret Service)

Titles come from the door KeePassXC built for exactly this: its **Secret
Service integration** (*Settings > Secret Service Integration*), which exposes
a group of your choosing on `org.freedesktop.secrets`. What an item publishes
there is its title, username, URL, group path and UUID — **never the
password** — so the helper's daemon can read that listing, keep it as a search
index, and merge title hits into the same result list. Copying one still goes
through the browser protocol by UUID: no secret ever crosses D-Bus, and
KeePassXC still authorizes every hand-over.

Setup, once:

1. In KeePassXC: *Settings > Secret Service Integration > Enable KeePassXC
   Freedesktop.org Secret Service integration*.
2. In the database settings, expose a group (the root group exposes
   everything).
3. Only one program can own `org.freedesktop.secrets`. If another keyring holds
   it — GNOME Keyring, typically — the panel's footer says so, and KeePassXC's
   integration stays silent until that keyring's secrets component is turned
   off. Taking the name over also means desktop apps that use the system
   keyring will start asking KeePassXC, which is rather the point — but decide
   that consciously.

Without the integration the panel says nothing about titles and searches URL
and path exactly as above. For entries that carry no URL there are still three
options: give the entry a URL (`ssh://box.lan` — this also helps the browser
extension and auto-type), type its exact path (`Servers/NAS`), or use
auto-type, whose matching is KeePassXC's own and does search titles.

## Security

What the plugin can reach is what KeePassXC hands it, and no more:

- **The master password is never involved.** Not for search, not for copies,
  and not for unlocking — the unlock dialog is KeePassXC's own. The plugin
  cannot open the `.kdbx` file.
- **Passwords never enter the shell process.** A search returns titles,
  usernames and UUIDs. A copy re-fetches the entry inside the helper and pipes
  the value straight into `wl-copy`; the QML side only learns that a copy
  happened.
- **The Secret Service index holds no secrets.** It is built from the
  attributes KeePassXC publishes on D-Bus — title, username, URL, path, UUID —
  and the helper never calls `GetSecret`. Copies resolve through the browser
  protocol, where KeePassXC confirms per entry.
- **Copies are marked sensitive.** `wl-copy --sensitive` advertises the
  `x-kde-passwordManagerHint` type, which is what Omarchy's clipboard-history
  watcher checks before recording anything — so copied passwords stay out of
  `~/.local/state/omarchy/clipboard-history.json`. With wl-clipboard older than
  2.2 the flag does not exist; the panel says so on the copy notice.
- **Copies expire.** After `clipboardClearSec` seconds the clipboard is cleared,
  but only if it still holds what the plugin put there.
- **One resident daemon, no vault data in it.** A single `serve` helper keeps
  one protocol socket open — so the bar icon follows the vault the moment it
  locks or unlocks — and answers the panel's commands on a private socket
  (`$XDG_RUNTIME_DIR/omarchy-keepassxc/bridge.sock`, mode 0600). It holds a
  hash, a connection name, a public key and the title index, runs once per
  session, and dies with the shell (`setpriv --pdeathsig`). A short-lived poll
  every minute is the fallback if it ever stops.
- **State on disk is not secret.** `~/.local/state/omarchy/keepassxc/` holds the
  connection name and its public key (`associations.json`, mode 0600) and, if
  enabled, the last few search terms (`recent.json`). No entry data, ever.
- **Revocation is KeePassXC's.** Remove the connection in
  *Settings > Browser Integration* and every request from this plugin fails.

Omarchy plugins run unsandboxed inside `omarchy-shell`, so read the code before
installing this or any other plugin. There is not much to read: a QML panel and
a small Rust crate.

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

- **The vault must be unlocked** for everything except the unlock request
  itself. A locked database answers nothing over the protocol, by design — but
  the unlock is one key away.
- **Titles need the Secret Service integration.** Without it the protocol
  matches URLs and paths only, as described above.
- **Auto-type depends on KeePassXC.** The plugin asks KeePassXC to auto-type
  into the focused window; whether that works on Wayland is up to KeePassXC's
  own auto-type support and your compositor.
- **No entry editing.** The plugin reads and copies; creating or changing
  entries belongs in KeePassXC.

## Development

```bash
cargo test                                     # runs without KeePassXC
./scripts/build-helper
omarchy plugin validate ~/.config/omarchy/plugins/christestet.keepassxc
```

The suite includes a stand-in KeePassXC that speaks the real protocol —
handshake, encryption, nonces, error codes, `triggerUnlock` — so a protocol
change fails loudly without a vault in the loop. The daemon is tested as the
real binary against that stand-in, socket and all. The crypto is checked
against frozen NaCl vectors and, when libsodium is installed, against libsodium
itself.

Saving any file under `~/.config/omarchy/plugins/` reloads the plugin. A QML
error is cached per URL for the life of the shell process, so after fixing one
run `omarchy-restart-shell`.

## Files

| File | Purpose |
|---|---|
| `Panel.qml` | Bar icon, panel, keyboard handling |
| `src/protocol.rs` | The browser protocol: socket, handshake, sealed messages |
| `src/session.rs` | Association, lookups, unlock requests, state snapshots |
| `src/daemon.rs` | The resident `serve` process: state stream, request socket, index refresh |
| `src/ops.rs` | Every operation once, shared by daemon and direct path |
| `src/search.rs` | One ranked result list, wherever a row came from |
| `src/secrets_index.rs` | The Secret Service title index: owner detection, read-only enumeration |
| `src/clipboard.rs` | Sensitive copies and their expiry |

## License

[MIT](LICENSE)
