import QtQuick
import QtQuick.Effects
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// KeePassXC in the Omarchy bar.
//
// The widget never sees a master password and never opens the database file.
// Everything goes through KeePassXC's browser-integration socket, the same one
// the browser extension uses: KeePassXC stays in charge of the vault, asks the
// user before handing anything over, and can revoke this client at any time
// from Settings > Browser Integration.
//
// Passwords do not enter QML either. `search` returns titles, usernames and
// UUIDs; `copy` re-fetches the entry inside the helper and pipes the value
// straight into wl-copy. What reaches this file is a "copied" flag.
//
// Unlocking is KeePassXC's own job as well. The panel asks the helper to raise
// the application's unlock dialog and then waits for the state push; there is
// no password field here, and there is no longer a reason for one.
Panel {
  id: root
  moduleName: "christestet.keepassxc"
  ipcTarget: moduleName
  manageIpc: false

  // --- theme ---------------------------------------------------------------
  // Resolved once at the root so a theme change re-evaluates one binding
  // rather than one per visible row.
  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color barForeground: bar ? bar.barForeground : Commons.Color.foreground
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.45)
  readonly property color faint: Qt.darker(foreground, 1.7)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family

  // --- settings ------------------------------------------------------------
  readonly property string databasePath: String(setting("databasePath", ""))
  readonly property int clipboardClearSec: boundedInt(setting("clipboardClearSec", 25), 0, 300)
  readonly property int refreshIntervalSec: boundedInt(setting("refreshIntervalSec", 60), 10, 600)
  readonly property int generatorLength: boundedInt(setting("generatorLength", 20), 8, 128)
  readonly property bool generatorSpecial: boolSetting("generatorSpecial", true)
  readonly property bool rememberSearches: boolSetting("rememberSearches", true)

  // --- state ---------------------------------------------------------------
  // One token rather than a set of booleans that could disagree:
  // "unknown" | "stopped" | "locked" | "unlocked" | "error".
  property string vaultState: "unknown"
  property bool associated: false
  property string associationName: ""
  property string appVersion: ""
  property string lastError: ""

  property var entries: []
  property var recent: []
  property string filterText: ""
  // The term the current `entries` belong to. `copy` re-runs the same lookup
  // in the helper, so it has to be the term that produced the row — not
  // whatever the user has typed since.
  property string queriedTerm: ""
  property string searchedTerm: ""
  property int selectedIndex: 0
  property bool cursorActive: false
  property bool caretOn: true

  // What the last `unlock` reported: "" | "launched" | "requested". The dialog
  // belongs to KeePassXC, so the panel names what it is waiting for and lets
  // the state push say when the vault actually opened.
  property string unlockPhase: ""
  // A term typed while the vault was shut. `runSearch` refuses to run before
  // KeePassXC is open, so Enter parks the term here and the unlocked push
  // replays it — the user types it once, not twice.
  property string pendingTerm: ""

  // Where the helper says org.freedesktop.secrets lives, and how many entries
  // it indexed there. An older helper reports neither: "" and -1 mean "not
  // reported", and the panel then says nothing about it at all.
  property string secretServiceOwner: ""
  property int secretServiceIndexed: -1

  property bool helperMissing: false

  property string notice: ""
  property bool noticeIsError: false
  property int clipboardSecondsLeft: 0
  property string pendingAction: ""

  readonly property bool ready: vaultState === "unlocked" && associated
  readonly property bool busy: actionProc.running
  readonly property bool searching: searchProc.running
  readonly property bool showRecent: ready && rememberSearches && filterText === "" && recent.length > 0
  // One list. The helper merges its Secret Service hits into the same ranked
  // `search` reply, so where a row came from is a label on it, not a second
  // model with its own lifetime.
  readonly property var rows: showRecent ? recent : entries
  // The one bad state the panel can act on by itself: KeePassXC is shut, and a
  // key press can ask it to open. Everything else is either usable or broken.
  readonly property bool needsUnlock: vaultState === "locked" || vaultState === "stopped"
  // Titles reach the search only while KeePassXC owns org.freedesktop.secrets
  // itself; any other owner on that bus name is somebody else's store.
  readonly property bool titlesIndexed: secretServiceOwner === "keepassxc"
  readonly property string helperPath: decodeURIComponent(String(Qt.resolvedUrl("bin/keepassxc-bridge")).replace(/^file:\/\//, ""))

  // A bar surface exists per monitor, so this widget is live once per screen —
  // and a daemon per screen would be one resident helper per screen holding the
  // same connection. The instance on the first screen owns it; the others read
  // the state their own fallback poll brings in. Unknown screen means no daemon
  // rather than a duplicate: the poll still keeps the icon right.
  readonly property var ownScreen: button.QsWindow.window ? button.QsWindow.window.screen : null
  readonly property bool serveOwner: {
    var screens = Quickshell.screens
    if (!ownScreen || !screens || screens.length === 0) return false
    return String(ownScreen.name || "") === String(screens[0].name || "")
  }
  readonly property string searchUrl: filterText.indexOf("://") >= 0 ? filterText : "https://" + filterText

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  // --- helpers -------------------------------------------------------------

  // `omarchy bar set` writes plain strings unless it is given --json, so a
  // checkbox in the settings UI and the same value typed on the command line
  // arrive as different types. Both mean the same thing here.
  function boolSetting(name, fallback) {
    var value = setting(name, fallback)
    if (typeof value === "boolean") return value
    var text = String(value).trim().toLowerCase()
    if (text === "true" || text === "1" || text === "yes") return true
    if (text === "false" || text === "0" || text === "no") return false
    return fallback === true
  }

  function boundedInt(value, low, high) {
    var number = parseInt(String(value), 10)
    if (!isFinite(number)) number = low
    return Math.max(low, Math.min(high, number))
  }

  function parsePayload(raw) {
    try {
      var value = JSON.parse(String(raw || "{}"))
      return value && typeof value === "object" && !Array.isArray(value) ? value : ({})
    } catch (_) { return ({}) }
  }

  function stateLabel() {
    if (vaultState === "stopped") return "Not running"
    if (vaultState === "locked") return "Locked"
    if (vaultState === "error") return "Unavailable"
    if (vaultState === "unlocked") return associated ? "Unlocked" : "Not connected"
    return "Checking…"
  }

  function tooltip() {
    var label = "KeePassXC · " + stateLabel()
    return associationName !== "" && ready ? label + " · " + associationName : label
  }

  // --- status --------------------------------------------------------------

  function refresh() {
    if (statusProc.running) return
    statusProc.command = [helperPath, "status"]
    statusProc.running = true
  }

  function applyStatus(payload) {
    vaultState = String(payload.state || "error")
    appVersion = String(payload.appVersion || "")
    associated = payload.associated === true
    associationName = String(payload.associationName || "")
    recent = Array.isArray(payload.recent) ? payload.recent : []
    applySecretService(payload.secretService)
    // Rows built from a stale unlock are meaningless once the vault closes.
    if (!ready) clearResults()
    if (showRecent) selectedIndex = Math.min(selectedIndex, Math.max(0, recent.length - 1))
    // The dialog was answered, or it is gone: nothing left to wait for.
    if (!needsUnlock) unlockPhase = ""
    // The vault opened — replay whatever was typed while it was shut.
    if (ready && pendingTerm !== "") runPendingSearch()
  }

  // New in the v4 helper, and optional. A missing field is not an error and not
  // a "no": it is a helper that cannot answer yet, so the panel stays quiet
  // about the Secret Service rather than guessing on the user's behalf.
  function applySecretService(value) {
    if (!value || typeof value !== "object") return
    secretServiceOwner = String(value.owner || "")
    secretServiceIndexed = typeof value.indexed === "number" ? value.indexed : -1
  }

  function applyStatusPayload(payload, fallbackError) {
    if (payload.ok === true) {
      applyStatus(payload)
      lastError = ""
      return
    }
    vaultState = "error"
    associated = false
    clearResults()
    lastError = String(payload.error || fallbackError || "Could not reach KeePassXC").trim()
  }

  function clearResults() {
    entries = []
    queriedTerm = ""
    searchedTerm = ""
    selectedIndex = 0
  }

  // --- unlock --------------------------------------------------------------
  // The panel has no password field. `unlock` asks KeePassXC to raise its own
  // dialog — for a stopped vault that means launching it — and what comes back
  // is a state, never a secret. The vault opening is announced on the state
  // stream like any other change, so nothing here polls for it.

  function requestUnlock() {
    if (!needsUnlock || busy) return
    // What is in the field belongs to the search this unlock makes possible.
    pendingTerm = filterText.trim()
    runAction("unlock", ["unlock"])
  }

  function unlockLabel() {
    if (busy && pendingAction === "unlock") return "Asking KeePassXC…"
    return vaultState === "stopped" ? "Start KeePassXC" : "Unlock KeePassXC"
  }

  function unlockHint() {
    if (unlockPhase !== "") {
      var waiting = unlockPhase === "launched"
        ? "KeePassXC is starting and will ask for the master password."
        : "KeePassXC is asking for the master password."
      return pendingTerm === "" ? waiting : waiting + " The search runs as soon as it opens."
    }
    if (vaultState === "stopped") return "KeePassXC is not running. Starting it brings up its own unlock dialog."
    return "KeePassXC asks for the master password in its own window — the panel never sees it."
  }

  // --- secret service ------------------------------------------------------
  // Entries without a URL are found through KeePassXC's own Secret Service
  // collection, which only exists while KeePassXC owns that bus name. When
  // something else owns it, saying so beats a search that quietly finds less
  // than the user expects.

  function secretServiceHint() {
    if (secretServiceOwner === "" || titlesIndexed) return ""
    var owner = secretServiceOwner === "none" ? "nothing"
      : secretServiceOwner === "other" ? "another application"
      : secretServiceOwner
    return "Searching by title needs KeePassXC's Secret Service integration; right now "
      + owner + " owns org.freedesktop.secrets."
  }

  // --- search --------------------------------------------------------------

  function setFilter(value) {
    filterText = String(value)
    caretOn = true
    selectedIndex = 0
    cursorActive = false
    if (filterText.trim().length < 2) {
      searchDebounce.stop()
      clearResults()
      return
    }
    searchDebounce.restart()
  }

  function runSearch() {
    var term = filterText.trim()
    if (!ready || term.length < 2 || searchProc.running) return
    searchedTerm = term
    lastError = ""
    var command = [helperPath, "search", term]
    if (rememberSearches) command.push("--remember")
    searchProc.command = command
    searchProc.running = true
  }

  // The term Enter parked before asking for the unlock. The user may have kept
  // typing in the meantime, and the newer term is the one they want.
  function runPendingSearch() {
    var term = pendingTerm
    pendingTerm = ""
    if (!ready || term.length < 2) return
    if (filterText.trim() === "") filterText = term
    searchDebounce.stop()
    runSearch()
  }

  // --- actions -------------------------------------------------------------

  function runAction(name, args) {
    if (actionProc.running) return
    pendingAction = name
    lastError = ""
    actionProc.command = [helperPath].concat(args)
    actionProc.running = true
  }

  // An index hit copies exactly like a protocol hit: the helper resolves the
  // uuid back through KeePassXC, so the secret still comes from the vault and
  // still needs the term the row was found under.
  function copyField(entry, field) {
    if (!entry || !entry.uuid) return
    if (queriedTerm === "") return
    if (field === "totp" && !entry.hasTotp) {
      showNotice("This entry has no TOTP", true)
      return
    }
    runAction("copy:" + field, [
      "copy", queriedTerm,
      "--uuid", String(entry.uuid),
      "--field", field,
      "--clear-after", String(clipboardClearSec)
    ])
  }

  function requestAutotype() {
    var term = filterText.trim() || queriedTerm
    if (!ready || term === "") return
    // Auto-type lands in whatever window has focus, so the panel has to be out
    // of the way first; the helper waits out the compositor's focus handover.
    close()
    runAction("autotype", ["autotype", term, "--delay", "0.35"])
  }

  function generatePassword() {
    var args = ["generate", "--length", String(generatorLength), "--clear-after", String(clipboardClearSec)]
    if (generatorSpecial) args.push("--special")
    runAction("generate", args)
  }

  function lockVault() {
    if (vaultState === "unlocked") runAction("lock", ["lock"])
  }
  function connectVault() { runAction("associate", ["associate"]) }
  function openApp() { runAction("open", ["open", "--database", databasePath]) }

  function forgetTerm(term) {
    if (!term) return
    recent = recent.filter(function(value) { return value !== term })
    runAction("forget", ["forget", term])
  }

  function openSearchUrl() {
    if (filterText.trim() === "") return
    Qt.openUrlExternally(searchUrl)
    close()
  }

  // --- feedback ------------------------------------------------------------

  function showNotice(text, isError) {
    notice = String(text)
    noticeIsError = isError === true
    clipboardSecondsLeft = 0
    noticeTimeout.restart()
  }

  function startClipboardCountdown(seconds, label) {
    notice = label
    noticeIsError = false
    clipboardSecondsLeft = seconds
    noticeTimeout.stop()
    if (seconds > 0) countdown.restart()
  }

  function noticeText() {
    if (notice === "") return ""
    if (clipboardSecondsLeft > 0) return notice + " · clears in " + clipboardSecondsLeft + " s"
    return notice
  }

  function fieldLabel(field) {
    if (field === "username") return "Username copied"
    if (field === "totp") return "TOTP copied"
    return "Password copied"
  }

  // --- rows ----------------------------------------------------------------

  function selectedEntry() {
    if (showRecent || selectedIndex < 0 || selectedIndex >= rows.length) return null
    var row = rows[selectedIndex]
    return row && typeof row === "object" ? row : null
  }

  function move(delta) {
    if (rows.length === 0) return
    cursorActive = true
    selectedIndex = Math.max(0, Math.min(rows.length - 1, selectedIndex + delta))
    resultList.positionViewAtIndex(selectedIndex, ListView.Contain)
  }

  function activate() {
    // A shut vault has nothing to activate, so Enter spends itself on the one
    // thing that helps: asking KeePassXC to open.
    if (needsUnlock) { requestUnlock(); return }
    if (showRecent) {
      if (selectedIndex < recent.length) setFilter(recent[selectedIndex])
      return
    }
    copyField(selectedEntry(), "password")
  }

  // --- keyboard ------------------------------------------------------------

  function handleKey(event) {
    var ctrl = (event.modifiers & Qt.ControlModifier) !== 0
    var shift = (event.modifiers & Qt.ShiftModifier) !== 0

    if (ctrl && event.key === Qt.Key_R) { refresh(); event.accepted = true; return }
    if (ctrl && event.key === Qt.Key_G) { generatePassword(); event.accepted = true; return }
    if (ctrl && event.key === Qt.Key_L) { lockVault(); event.accepted = true; return }
    if (ctrl && event.key === Qt.Key_O) { openApp(); event.accepted = true; return }
    if (ctrl && event.key === Qt.Key_T) { copyField(selectedEntry(), "totp"); event.accepted = true; return }
    if (ctrl && event.key === Qt.Key_B) { openSearchUrl(); event.accepted = true; return }

    if (event.key === Qt.Key_Tab || event.key === Qt.Key_Backtab) {
      switchPanel(shift || event.key === Qt.Key_Backtab ? -1 : 1)
      event.accepted = true
      return
    }

    if (event.key === Qt.Key_Escape) {
      if (filterText !== "") setFilter(""); else close()
      event.accepted = true
      return
    }

    if (Util.editsFilter(event, filterText)) {
      setFilter(Util.editedFilter(event, filterText)); event.accepted = true; return
    }

    if (event.key === Qt.Key_Up) { move(-1); event.accepted = true; return }
    if (event.key === Qt.Key_Down) { move(1); event.accepted = true; return }

    if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
      if (ctrl) requestAutotype()
      else if (shift) copyField(selectedEntry(), "username")
      else activate()
      event.accepted = true
      return
    }

    // Everything printable belongs to the search term. Plain letters must not
    // become shortcuts here — the panel is a text field first.
    if (event.text && event.text.length === 1
        && event.text.charCodeAt(0) >= 32 && event.text.charCodeAt(0) !== 127
        && (event.modifiers === Qt.NoModifier || event.modifiers === Qt.ShiftModifier)) {
      setFilter(filterText + event.text); event.accepted = true
    }
  }

  // --- icon ----------------------------------------------------------------

  // KeePassXC ships monochrome icons with a distinct locked variant, so the
  // bar can show vault state in the glyph itself rather than in color alone.
  // The icons are read from the system rather than bundled: the plugin already
  // requires KeePassXC, and its logo is not ours to redistribute.
  //
  // Icon-theme lookup deliberately comes last. Freedesktop name resolution
  // drops one dash-separated segment at a time when a name is missing from the
  // theme index, so `keepassxc-monochrome-light-locked` silently degrades to
  // plain `keepassxc` — a locked vault would then paint the unlocked logo, and
  // nothing would look broken. The files KeePassXC installs are checked first,
  // and a Nerd Font glyph closes the chain for an install somewhere else.
  readonly property var iconRoots: [
    "/usr/share/icons/hicolor/scalable/apps/",
    "/usr/local/share/icons/hicolor/scalable/apps/",
    "/var/lib/flatpak/exports/share/icons/hicolor/scalable/apps/"
  ]

  function iconCandidates(locked) {
    var names = locked
      ? ["keepassxc-monochrome-light-locked", "keepassxc-locked"]
      : ["keepassxc-monochrome-light", "keepassxc"]
    var sources = []
    for (var i = 0; i < names.length; i++)
      for (var r = 0; r < iconRoots.length; r++)
        sources.push("file://" + iconRoots[r] + names[i] + ".svg")
    for (var n = 0; n < names.length; n++) {
      var themed = Quickshell.iconPath(names[n], true)
      if (themed) sources.push(themed)
    }
    return sources
  }

  component VaultIcon: Item {
    id: vaultIcon
    property color tint: root.foreground
    property bool locked: false
    property real glyphSize: Style.font.icon

    readonly property var candidates: root.iconCandidates(locked)
    property int candidateIndex: 0
    readonly property bool usable: image.status === Image.Ready

    // A different state means a different candidate list; start over rather
    // than keeping an index that points into the previous one.
    onCandidatesChanged: candidateIndex = 0

    implicitWidth: glyphSize
    implicitHeight: glyphSize

    Image {
      id: image
      anchors.fill: parent
      source: vaultIcon.candidateIndex < vaultIcon.candidates.length
        ? vaultIcon.candidates[vaultIcon.candidateIndex] : ""
      fillMode: Image.PreserveAspectFit
      // Decode at physical pixels; the logical size leaves the SVG soft on
      // HiDPI displays.
      sourceSize.width: Math.round(Math.min(width, height) * Screen.devicePixelRatio)
      sourceSize.height: Math.round(Math.min(width, height) * Screen.devicePixelRatio)
      visible: false
      layer.enabled: true
      onStatusChanged: if (status === Image.Error) vaultIcon.candidateIndex += 1
    }

    // The shipped monochrome icon is near-white, so recoloring it to the bar
    // foreground is what keeps it visible on a light theme.
    MultiEffect {
      anchors.fill: image
      source: image
      visible: vaultIcon.usable
      colorization: 1.0
      colorizationColor: vaultIcon.tint
    }

    OpticalGlyph {
      anchors.fill: parent
      visible: !vaultIcon.usable
      text: vaultIcon.locked ? "󰌾" : "󰌆"
      fontFamily: "Symbols Nerd Font Mono"
      fontSize: vaultIcon.glyphSize
      color: vaultIcon.tint
    }
  }

  // --- lifecycle -----------------------------------------------------------

  Component.onCompleted: refresh()

  // Ownership is only known once the widget has a window, and it changes when
  // monitors come and go.
  onServeOwnerChanged: serveProc.running = serveOwner

  onOpenedChanged: if (opened) {
    unlockPhase = ""
    pendingTerm = ""
    filterText = ""
    clearResults()
    cursorActive = false
    caretOn = true
    notice = ""
    refresh()
    Qt.callLater(function() { keys.forceActiveFocus() })
  }

  // Fallback only: the daemon carries state changes. This catches the case
  // where it died between restarts, and costs one short-lived process a minute.
  Timer {
    interval: (root.opened ? 5 : root.refreshIntervalSec) * 1000
    repeat: true
    running: true
    onTriggered: root.refresh()
  }

  Timer { id: searchDebounce; interval: 260; onTriggered: root.runSearch() }
  Timer { id: noticeTimeout; interval: 4000; onTriggered: root.notice = "" }

  Timer {
    id: countdown
    interval: 1000
    repeat: true
    running: root.clipboardSecondsLeft > 0
    onTriggered: {
      root.clipboardSecondsLeft -= 1
      if (root.clipboardSecondsLeft <= 0) root.notice = "Clipboard cleared"
      if (root.clipboardSecondsLeft <= 0) noticeTimeout.restart()
    }
  }

  // The caret only blinks while the panel is on screen.
  Timer {
    interval: 530
    repeat: true
    running: root.opened
    onTriggered: root.caretOn = !root.caretOn
  }

  // --- processes -----------------------------------------------------------

  Process {
    id: statusProc
    stdout: StdioCollector { id: statusOut; waitForEnd: true }
    stderr: StdioCollector { id: statusErr; waitForEnd: true }
    onExited: function(code) {
      // A helper that was never built produces no output at all, which is a
      // different problem from a vault that will not answer.
      root.helperMissing = code !== 0 && String(statusOut.text).trim() === ""
      if (root.helperMissing) {
        root.vaultState = "error"
        root.lastError = "Helper not built — run ./scripts/build-helper in the plugin directory"
        return
      }
      root.applyStatusPayload(root.parsePayload(statusOut.text), statusErr.text)
    }
  }

  // KeePassXC announces lock and unlock on its socket, so the bar icon can
  // follow the vault instead of catching up on the next poll. `serve` keeps
  // that one connection parked and answers the panel's other commands over a
  // socket of its own; it is the only long-lived piece of this plugin. Its
  // stdout is what `watch` printed before: one JSON state line per change.
  Process {
    id: serveProc
    // setpriv ties the daemon's life to the shell's, the way the shell's own
    // clipboard watchers are wired; a shell that dies cannot leave one behind.
    command: ["setpriv", "--pdeathsig", "TERM", root.helperPath, "serve"]
    stdout: SplitParser {
      onRead: function(line) { root.applyStatusPayload(root.parsePayload(line), "") }
    }
    onExited: if (root.serveOwner) serveRestart.restart()
  }

  // The daemon can end for good reasons (KeePassXC quit, a plugin reload) and
  // bad ones. Either way the panel wants it back, without a tight respawn loop.
  Timer {
    id: serveRestart
    interval: 4000
    onTriggered: if (root.serveOwner && !serveProc.running) serveProc.running = true
  }

  Process {
    id: searchProc
    stdout: StdioCollector { id: searchOut; waitForEnd: true }
    stderr: StdioCollector { id: searchErr; waitForEnd: true }
    onExited: function(code) {
      var payload = root.parsePayload(searchOut.text)
      if (payload.ok === true) {
        root.entries = Array.isArray(payload.entries) ? payload.entries : []
        root.queriedTerm = root.searchedTerm
        root.selectedIndex = 0
        root.lastError = ""
      } else {
        root.entries = []
        root.queriedTerm = ""
        if (payload.state === "locked" || payload.state === "stopped") root.refresh()
        root.lastError = String(payload.error || searchErr.text || "Search failed").trim()
      }
      // The term may have moved on while the helper was running.
      if (root.filterText.trim() !== root.searchedTerm) searchDebounce.restart()
    }
  }

  Process {
    id: actionProc
    stdout: StdioCollector { id: actionOut; waitForEnd: true }
    stderr: StdioCollector { id: actionErr; waitForEnd: true }
    onExited: function(code) {
      var payload = root.parsePayload(actionOut.text)
      var action = root.pendingAction
      root.pendingAction = ""

      if (payload.ok !== true) {
        var message = String(payload.error || actionErr.text || "Action failed").trim()
        root.showNotice(message, true)
        if (payload.state === "locked" || payload.state === "stopped" || payload.state === "unassociated") root.refresh()
        return
      }

      if (action.indexOf("copy:") === 0) {
        var label = root.fieldLabel(action.substring(5))
        if (payload.sensitive === false) label += " (clipboard history may keep it)"
        root.startClipboardCountdown(root.clipboardClearSec, label)
      } else if (action === "generate") {
        root.startClipboardCountdown(root.clipboardClearSec, "Generated " + payload.length + " characters")
      } else if (action === "associate") {
        root.showNotice("Connected as " + String(payload.associationName || "Omarchy"), false)
        root.refresh()
      } else if (action === "unlock") {
        // "launched" and "unlock-requested" both mean the dialog is now the
        // user's problem, not the panel's: it says so and waits for the push.
        var unlockState = String(payload.state || "")
        if (unlockState === "launched" || unlockState === "unlock-requested") {
          root.unlockPhase = unlockState === "launched" ? "launched" : "requested"
        } else {
          // Already open — the panel simply had a stale idea of the state.
          root.unlockPhase = ""
          root.refresh()
        }
      } else if (action === "lock") {
        root.refresh()
      } else if (action === "autotype") {
        root.refresh()
      } else if (action === "open") {
        root.close()
      } else if (action === "forget") {
        root.refresh()
      }
    }
  }

  Commons.ShellIpc {
    target: root.ipcTarget
    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    function lock(): string { root.lockVault(); return "ok" }
    function refresh(): string { root.refresh(); return "ok" }
    function status(): string { return root.tooltip() }
  }

  // --- bar button ----------------------------------------------------------

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    active: root.vaultState === "unlocked"
    useActiveColor: false
    dimmed: root.vaultState === "stopped" || root.vaultState === "unknown"
    tooltipText: root.tooltip()
    iconComponent: Component {
      VaultIcon {
        anchors.centerIn: parent
        glyphSize: Style.bar.iconFont
        locked: root.vaultState !== "unlocked"
        tint: root.vaultState === "error" ? root.urgent : root.barForeground
      }
    }
    onPressed: function(code) {
      if (code === Qt.RightButton) root.refresh()
      else root.toggle()
    }
  }

  // --- panel ---------------------------------------------------------------

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keys
    contentWidth: panel.fittedContentWidth(Style.space(400))
    contentHeight: panel.fittedContentHeight(content.implicitHeight, Style.space(560))

    Item {
      id: keys
      anchors.fill: parent
      focus: true
      Keys.onPressed: function(event) { root.handleKey(event) }

      Flickable {
        anchors.fill: parent
        contentWidth: width
        contentHeight: content.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
          id: content
          width: parent.width
          spacing: Style.space(12)

          PanelHero {
            id: hero
            width: parent.width
            title: "KeePassXC"
            meta: root.stateLabel()
            foreground: root.foreground
            fontFamily: root.fontFamily
            iconComponent: Component {
              VaultIcon {
                glyphSize: Style.font.display
                locked: root.vaultState !== "unlocked"
                tint: root.vaultState === "error" ? root.urgent : root.foreground
              }
            }
          }

          // One line for everything the panel wants to say back: a copy that
          // is counting down, an error from the helper, a denied request.
          Text {
            id: noticeText
            visible: root.noticeText() !== "" || root.lastError !== ""
            width: parent.width
            textFormat: Text.PlainText
            text: root.noticeText() !== "" ? root.noticeText() : root.lastError
            color: root.noticeText() !== "" ? (root.noticeIsError ? root.urgent : root.foreground) : root.urgent
            font.family: root.fontFamily
            font.pixelSize: Style.font.bodySmall
            wrapMode: Text.WordWrap
          }

          // --- unlock ---------------------------------------------------------
          // A shut vault is something the user can fix from here, so it gets a
          // control rather than a sentence. It carries the keyboard cursor
          // because Enter is what runs it — but not the focus: the key catcher
          // has to keep that, or typing would stop reaching the search field.
          Column {
            visible: root.needsUnlock
            width: parent.width
            spacing: Style.space(4)

            Button {
              width: parent.width
              text: root.unlockLabel()
              iconText: root.vaultState === "stopped" ? "󰏌" : "󰌾"
              tooltipText: root.vaultState === "stopped"
                ? "Start KeePassXC and let it ask for the master password  (Enter)"
                : "Ask KeePassXC to raise its own unlock dialog  (Enter)"
              bordered: true
              hasCursor: !root.busy
              foreground: root.foreground
              enabled: !root.busy
              onClicked: root.requestUnlock()
            }

            Text {
              width: parent.width
              textFormat: Text.PlainText
              text: root.unlockHint()
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              horizontalAlignment: Text.AlignHCenter
              wrapMode: Text.WordWrap
            }
          }

          // --- search ---------------------------------------------------------
          // Painted like a focused text field rather than a hint strip: typing
          // anywhere in the panel lands here, and there is no real editor to
          // focus without stealing the arrow keys the list needs. It stays on
          // screen while the vault is shut: a term typed there is what Enter
          // hands to the search once the unlock lands.
          BorderSurface {
            id: search
            visible: root.ready || root.needsUnlock
            width: parent.width
            height: Math.max(Style.spacing.controlHeight, searchLabel.implicitHeight + Style.spacing.inputPaddingY * 2)
            radius: Style.cornerRadius
            color: Style.controlFill(root.filterText !== "", searchMouse.containsMouse, root.foreground, Commons.Color.accent)
            borderSpec: Border.controlSpec(root.filterText !== "" ? "focus" : "normal", root.foreground, Commons.Color.accent)

            MouseArea {
              id: searchMouse
              anchors.fill: parent
              hoverEnabled: true
              acceptedButtons: Qt.NoButton
              cursorShape: Qt.IBeamCursor
            }

            Text {
              id: searchGlyph
              textFormat: Text.PlainText
              anchors.left: parent.left
              anchors.leftMargin: Style.spacing.controlPaddingX
              anchors.verticalCenter: parent.verticalCenter
              text: "󰍉"
              color: root.filterText ? root.foreground : root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.iconSmall
            }

            PanelActionButton {
              id: openUrlButton
              anchors.right: clearButton.visible ? clearButton.left : parent.right
              anchors.rightMargin: Style.spacing.sm
              anchors.verticalCenter: parent.verticalCenter
              visible: root.filterText.trim() !== ""
              iconText: "󰖟"
              tooltipText: "Open " + root.searchUrl + "  (Ctrl+B)"
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.iconSmall
              size: Style.space(20)
              onClicked: root.openSearchUrl()
            }

            PanelActionButton {
              id: clearButton
              anchors.right: parent.right
              anchors.rightMargin: Style.spacing.sm
              anchors.verticalCenter: parent.verticalCenter
              visible: root.filterText !== ""
              iconText: "󰅖"
              tooltipText: "Clear search"
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.iconSmall
              size: Style.space(20)
              onClicked: root.setFilter("")
            }

            Row {
              id: searchLabel
              anchors.left: searchGlyph.right
              anchors.leftMargin: Style.spacing.lg
              anchors.right: openUrlButton.visible ? openUrlButton.left : parent.right
              anchors.rightMargin: Style.spacing.lg
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.spacing.xxs

              Text {
                id: searchText
                textFormat: Text.PlainText
                width: Math.min(implicitWidth, parent.width - caret.width - parent.spacing)
                text: root.filterText || (root.titlesIndexed ? "Site, path or title, e.g. github.com" : "Site or path, e.g. github.com")
                color: root.filterText ? root.foreground : root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                elide: Text.ElideLeft
              }

              Rectangle {
                id: caret
                width: Math.max(1, Style.space(1))
                height: Math.round(searchText.font.pixelSize * 1.1)
                anchors.verticalCenter: parent.verticalCenter
                color: root.foreground
                opacity: root.caretOn ? 0.85 : 0
                Behavior on opacity { NumberAnimation { duration: 90 } }
              }
            }
          }

          PanelSectionHeader {
            visible: root.showRecent
            width: parent.width
            text: "Recent searches"
            foreground: root.foreground
            fontFamily: root.fontFamily
          }

          // --- results --------------------------------------------------------

          ListView {
            id: resultList
            visible: root.ready && root.rows.length > 0
            width: parent.width
            height: contentHeight
            interactive: false
            model: root.rows
            spacing: Style.space(4)

            delegate: CursorSurface {
              id: row
              required property var modelData
              required property int index
              readonly property bool isRecent: root.showRecent

              width: resultList.width
              implicitHeight: rowContent.implicitHeight + Style.space(14)
              foreground: root.foreground
              hasCursor: root.cursorActive && root.selectedIndex === index

              Row {
                id: rowContent
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.leftMargin: Style.space(10)
                anchors.rightMargin: Style.space(6)
                spacing: Style.space(8)

                Column {
                  width: parent.width - rowActions.width - parent.spacing
                  anchors.verticalCenter: parent.verticalCenter
                  spacing: Style.space(2)

                  Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: row.isRecent ? String(row.modelData) : String(row.modelData.title || "Untitled")
                    color: !row.isRecent && row.modelData.expired ? root.urgent : root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    elide: Text.ElideRight
                  }

                  Text {
                    visible: !row.isRecent && text !== ""
                    width: parent.width
                    textFormat: Text.PlainText
                    // "indexed" marks a row the Secret Service index found by
                    // title. It behaves like every other row — the badge is a
                    // note about where it came from, not a warning.
                    text: {
                      if (row.isRecent) return ""
                      var parts = [String(row.modelData.login || ""), String(row.modelData.group || "")]
                      if (String(row.modelData.source || "") === "index") parts.push("indexed")
                      return parts.filter(function(part) { return part !== "" }).join(" · ")
                    }
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    elide: Text.ElideRight
                  }
                }

                Row {
                  id: rowActions
                  anchors.verticalCenter: parent.verticalCenter
                  spacing: Style.space(2)

                  PanelActionButton {
                    visible: row.isRecent
                    iconText: "󰅖"
                    tooltipText: "Forget this search"
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    fontSize: Style.font.iconSmall
                    size: Style.space(24)
                    onClicked: root.forgetTerm(String(row.modelData))
                  }

                  PanelActionButton {
                    visible: !row.isRecent && String(row.modelData.login || "") !== ""
                    iconText: "󰀄"
                    tooltipText: "Copy username  (Shift+Enter)"
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    fontSize: Style.font.iconSmall
                    size: Style.space(24)
                    onClicked: root.copyField(row.modelData, "username")
                  }

                  PanelActionButton {
                    visible: !row.isRecent
                    iconText: "󰅌"
                    tooltipText: "Copy password  (Enter)"
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    fontSize: Style.font.iconSmall
                    size: Style.space(24)
                    onClicked: root.copyField(row.modelData, "password")
                  }

                  PanelActionButton {
                    visible: !row.isRecent && row.modelData.hasTotp === true
                    iconText: "󰔟"
                    tooltipText: "Copy TOTP  (Ctrl+T)"
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    fontSize: Style.font.iconSmall
                    size: Style.space(24)
                    onClicked: root.copyField(row.modelData, "totp")
                  }
                }
              }

              HoverHandler {
                onHoveredChanged: if (hovered) { root.cursorActive = true; root.selectedIndex = index }
              }

              TapHandler {
                onTapped: {
                  root.selectedIndex = index
                  root.activate()
                }
              }
            }
          }

          // --- empty states ---------------------------------------------------

          Text {
            visible: root.ready && root.rows.length === 0
            width: parent.width
            textFormat: Text.PlainText
            text: {
              if (root.searching) return "Searching…"
              if (root.filterText.trim().length < 2)
                return root.titlesIndexed
                  ? "Type a site — github.com — an entry path — Servers/NAS — or a title."
                  : "Type a site — github.com — or an entry path — Servers/NAS.\nThe browser protocol matches on URL and path, never on title alone."
              if (root.queriedTerm !== "")
                return root.titlesIndexed
                  ? "Nothing for “" + root.queriedTerm + "”.\nTitles, URLs and paths were all searched."
                  : "Nothing for “" + root.queriedTerm + "”.\nKeePassXC only finds an entry by its URL or its full Group/Title path. For an entry without a URL, try the path — or use Auto-type, which searches titles."
              return "Keep typing…"
            }
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
          }

          // Locked and stopped have their own control above; what is left here
          // is the state nothing on screen can act on.
          Text {
            visible: !root.ready && !root.needsUnlock && root.vaultState !== "unknown"
            width: parent.width
            textFormat: Text.PlainText
            text: root.vaultState === "unlocked"
              ? "KeePassXC does not know this widget yet. Connect once; KeePassXC will ask you to name it and can revoke it later."
              : "KeePassXC could not be reached. Check that browser integration is on in Settings > Browser Integration."
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
          }

          Button {
            visible: root.vaultState === "unlocked" && !root.associated
            width: parent.width
            text: root.busy && root.pendingAction === "associate" ? "Waiting for KeePassXC…" : "Connect to this database"
            iconText: "󰌆"
            bordered: true
            foreground: root.foreground
            enabled: !root.busy
            onClicked: root.connectVault()
          }

          // --- action bar -----------------------------------------------------

          PanelSeparator { width: parent.width; foreground: root.foreground }

          Grid {
            width: parent.width
            columns: 2
            columnSpacing: Style.space(6)
            rowSpacing: Style.space(6)
            readonly property real cellWidth: (width - columnSpacing) / 2

            Button {
              width: parent.cellWidth
              text: "Generate"
              iconText: "󰌆"
              tooltipText: "Generate a password and copy it  (Ctrl+G)"
              bordered: true
              foreground: root.foreground
              enabled: !root.busy
              onClicked: root.generatePassword()
            }

            Button {
              width: parent.cellWidth
              text: "Auto-type"
              iconText: "󰌌"
              tooltipText: "Let KeePassXC type into the last focused window  (Ctrl+Enter)"
              bordered: true
              foreground: root.foreground
              enabled: root.ready && !root.busy && (root.filterText.trim() !== "" || root.queriedTerm !== "")
              onClicked: root.requestAutotype()
            }

            Button {
              width: parent.cellWidth
              text: "Lock"
              iconText: "󰌾"
              tooltipText: "Lock the database  (Ctrl+L)"
              bordered: true
              foreground: root.foreground
              enabled: root.vaultState === "unlocked" && !root.busy
              onClicked: root.lockVault()
            }

            Button {
              width: parent.cellWidth
              text: "Window"
              iconText: "󰏌"
              tooltipText: "Open or focus KeePassXC  (Ctrl+O)"
              bordered: true
              foreground: root.foreground
              enabled: !root.busy
              onClicked: root.openApp()
            }
          }

          // Not a warning, and not always there: one line, only while the
          // search is quietly narrower than the user would expect.
          Text {
            visible: root.secretServiceHint() !== ""
            width: parent.width
            textFormat: Text.PlainText
            text: root.secretServiceHint()
            color: root.faint
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
          }

          Text {
            visible: root.appVersion !== ""
            width: parent.width
            textFormat: Text.PlainText
            text: {
              var parts = ["KeePassXC " + root.appVersion]
              if (root.associationName !== "") parts.push("connected as " + root.associationName)
              if (root.titlesIndexed && root.secretServiceIndexed >= 0)
                parts.push(root.secretServiceIndexed + " indexed")
              return parts.join(" · ")
            }
            color: root.faint
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            horizontalAlignment: Text.AlignHCenter
            elide: Text.ElideRight
          }
        }
      }
    }
  }
}
