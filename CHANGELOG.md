# Changelog

## 3.0.0

### Changed

- The helper is now a Rust binary instead of a Python script. The measurements
  that decided it: a status call went from 37 ms to 0.8 ms, and the long-lived
  watcher from 21.9 MB resident to 2.9 MB. Building it once with
  `./scripts/build-helper` is now part of installing the plugin.
- The NaCl `crypto_box` implementation the Python version carried is gone in
  favor of the audited `crypto_box` crate.

### Added

- **Title search**, off by default (`cliSearch`). KeePassXC's browser protocol
  cannot find an entry that has no URL, so this asks for the master password
  and searches through `keepassxc-cli` instead. The passphrase lives in an
  `mlock`ed buffer that is wiped on exit, in a process that holds entry paths
  and nothing else, and that locks itself again after `cliIdleSec` seconds, on
  Lock, or when the shell exits. It reads the database file, so it works while
  KeePassXC itself is locked.
- Boolean settings now accept the strings `omarchy bar set` writes without
  `--json`, so a checkbox and a command line mean the same thing.

## 2.0.1

### Fixed

- Searches failed with "association failed" on a correctly connected database.
  KeePassXC tracks association **per connection**: `get-logins` is refused with
  error 8 until `test-associate` has succeeded on that same socket. Verified
  against 2.7.12 and pinned by a test whose stand-in KeePassXC enforces it.
- The bar icon lagged behind the vault, changing only when the panel was
  opened. A `watch` helper now holds one socket and reports lock and unlock as
  they happen; the periodic poll stayed on as a fallback.
- The watcher runs once per session instead of once per monitor.
- The locked icon variant was never shown: freedesktop icon lookup silently
  drops trailing name segments, so `keepassxc-monochrome-light-locked` resolved
  to plain `keepassxc`. The installed files are used first now.
- The search field's magnifier glyph was missing.

### Added

- Entries are also looked up by path (`keepassxc://by-path/Group/Title`), the
  only handle the protocol offers on entries that carry no URL.

## 2.0.0

The widget stops being a launcher and starts being a password manager surface.

### Added

- Panel with login search over KeePassXC's browser-integration protocol.
  Type a site, get its entries, copy username, password, or TOTP.
- Bar icon reflects vault state: running, locked (padlock variant), unlocked.
- Clipboard copies are marked sensitive (`wl-copy --sensitive`), so Omarchy's
  clipboard history does not record them, and are cleared after a configurable
  timeout — but only when the clipboard still holds what the plugin put there.
- Auto-type request, password generator (`keepassxc-cli generate`), lock, and
  open/focus, all reachable by keyboard.
- Recently searched sites as one-click rows, opt-out via settings.
- Widget settings for database path, clipboard timeout, refresh interval,
  generator length and character set, and search memory.
- IPC target `christestet.keepassxc` with `toggle`, `lock`, `refresh`, `status`
  for Hyprland keybindings.
- Test suite with a stand-in KeePassXC that speaks the real protocol, plus
  crypto vectors checked against libsodium where it is installed.

### Changed

- Entry point is `Panel.qml`; `BarWidget.qml` is gone.
- `launch-keepassxc` now delegates to the helper and stays only for existing
  keybindings.
- The database path moved into the widget settings. An existing `config` file
  is still read when the setting is empty.

### Security

- The master password is never handled: KeePassXC owns the vault and authorizes
  every request, and the connection can be revoked in its Browser Integration
  settings.
- Passwords never reach the QML side. The helper fetches and copies them, and
  reports only that a copy happened.

## 1.1.0

- Renamed the plugin id to `christestet.keepassxc`.

## 1.0.0

- Bar button that opens or focuses KeePassXC with an optional database path.
