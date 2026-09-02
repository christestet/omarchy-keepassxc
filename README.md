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
- A Rust toolchain to build the helper once: `./scripts/build-helper`

## Install

```bash
omarchy plugin add https://github.com/christestet/omarchy-keepassxc.git --enable
~/.config/omarchy/plugins/christestet.keepassxc/scripts/build-helper
```

The helper is a small Rust binary rather than a script, because it is the one
part of a password-manager plugin where memory behavior matters: the watcher it
runs is long-lived, and the opt-in title search holds a master password that
has to be locked out of swap and wiped afterwards. It is not committed to the
repository — build it once, and again after `omarchy plugin update`.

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
- **Turn on title search** (`cliSearch`), described below. It is the only way to
  search titles from the panel, and the only feature here that needs the master
  password.

The first time an entry is handed over, KeePassXC asks you to allow it. Tick
*Remember this decision* to be asked only once per entry.

## Title search (opt-in, uses the master password)

Everything above holds the plugin to what KeePassXC hands out. This one feature
does not, which is why it ships off:

```bash
omarchy bar set christestet.keepassxc cliSearch true --json
```

The panel then offers **Unlock title search** (`Ctrl+Shift+U`). The master
password goes over a pipe into a helper process, never into an argument list,
and never into the shell's own memory beyond the moment it is handed over. That
process:

- holds the passphrase in a fixed buffer that is `mlock`ed out of swap and
  wiped on exit — the panel's footer says `memory locked` when that worked;
- runs `keepassxc-cli ls` **once** to learn the entry paths, and holds only
  those paths: no passwords, no usernames, nothing that could be read out of it;
- fetches a value with `keepassxc-cli show` only when something is copied;
- locks itself again after `cliIdleSec` seconds, on **Lock**, or when the shell
  exits.

It reads the database file directly, so it also works while KeePassXC itself is
locked or not running. A wrong password is refused before the agent opens its
socket. Entries found this way are marked `cli` internally and copied through
the agent rather than through KeePassXC.

If that trade is not one you want, leave it off: the rest of the plugin never
sees your master password.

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
| `cliSearch` | `false` | Title search through `keepassxc-cli`, using the master password |
| `cliIdleSec` | `300` | How long the title search stays unlocked |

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

- **The vault must be unlocked** for everything except title search. A locked
  database answers nothing over the protocol, by design.
- **Titles are not searchable.** See above — the protocol matches URLs and
  paths only.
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
| `src/protocol.rs` | The browser protocol: socket, handshake, sealed messages |
| `src/session.rs` | Association, lookups, state snapshots |
| `src/vault.rs` | The opt-in title search agent |
| `src/secret.rs` | The locked, wiped buffer the master password lives in |
| `src/clipboard.rs` | Sensitive copies and their expiry |

## License

[MIT](LICENSE)
