# Changelog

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
