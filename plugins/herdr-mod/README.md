# Hyphae Native Herdr Mod (`hyphae-pane` + `hyphae-panel`)

Native GPUI pane header status pills and expandable thread inspector for [Herdr](https://herdr.dev) terminals — works across **every coding harness** running inside Herdr (Claude Code, Codex, OpenCode, Antigravity CLI, Gemini, shells) on both **local** and **remote SSH** spaces.

## What's Included

| Mod | Role | Placement |
|---|---|---|
| `mods/hyphae-pane/` | Drop-in replacement for Herdr's shipped `mods/pane` header with a right-aligned Hyphae live status pill (`pill.js`). Hidden on plain shells. | `pane.header.content.mod = "hyphae-pane"` |
| `mods/hyphae-panel/` | Expandable **Hyphae Thread Inspector** (`Subs`, `Queue`, `Rules`, `Mesh`, `KV`, Focus Mode & Mute All toggles, metadata-only quarantine alert). | Dedicated `hyphae-panel` column, legacy `panel-body` dock, floating window (`cmd-shift-h`), or split/tab pane |
| `keys.json` | Global shortcut `"cmd-shift-h": "mod.open:hyphae-panel"` (merged only if unbound). | `~/.config/herdr-app/keys.json` |

Press `5` in the inspector to browse KV namespaces and keys. Select a key to request its preview, then select **Copy** to copy the displayed text.

When a shell is viewing an enrolled terminal through `hc attach <terminal-id>`, the inspector shows that session with a `via <terminal-id>` badge. Use the directly enrolled terminal for session controls. The inspector follows explicit terminal IDs on the same Herdr core, including nested attachments.

## Snapshot Architecture

- **Local panes:** Watches `~/.config/hyphae/ui/` (or `<stateDir>/ui` from `node.json`, with `~/.config/hyphae/state/ui` fallback) using Herdr's native `watchFolder` + `readTextFile("state.json")` — immediate watch updates plus a snapshot reread on the existing 10-second timer to recover missed events; zero subprocess spawns.
- **Remote SSH spaces (`maple-relay/t4g`):** The pane and inspector share a snapshot and in-flight fetch per machine. When `jq` is available on that machine, `hyp inspect --all --json` is filtered there to session candidates for live terminal IDs. The filter keeps every verified binding on each candidate. The cache refreshes when the machine's live terminal IDs or creation pins change, and failed fetches use exponential backoff.
- **Attached views:** The inspector checks `hc get --json` on the shell's own core using its existing refresh timer. It confirms the foreground client's socket peer with `ss` on Linux or `lsof` on macOS and retains only terminal IDs and creation timestamps. A direct session takes precedence.
- **Strict metadata boundary:** Neither `ui/state.json` nor the Herdr mods ever read or render message bodies, CloudEvent `data`, wakeup `note`s, quarantined payloads, or secrets. Quarantined alerts direct you to `hyp gate review` in your terminal.

## Install

### Option 1 — Via `hyp` CLI (Recommended)

```sh
hyp setup --harness herdr --mod
```

By default, `hyp` copies both mods into `~/.config/herdr-app/mods/`, merges `cmd-shift-h` into `keys.json` (if unbound), and **never** mutates symlinked layouts, shipped layouts (`main`, `terminals`, `win98`), or custom pane headers without explicit opt-in (`--patch-layout`, `--clone-layout <name>`, or `--force-layout`).

### Option 2 — Standalone Script

```sh
sh plugins/herdr-mod/scripts/install.sh
# Clone shipped `main` layout into a personal layout with pane header + dock panel:
sh plugins/herdr-mod/scripts/install.sh --clone-layout herdr-hyphae
```

## Composing `pill.js` Into a Custom Pane Header

Because Herdr (`gpui-shell`) sandboxes JavaScript module imports to each mod's own directory (`../` imports are rejected by `herdr-app check`), custom pane headers can compose the Hyphae pill cleanly by copying five files from `mods/hyphae-pane/` into their own mod folder:

```sh
cp ~/.config/herdr-app/mods/hyphae-pane/pill.js ~/.config/herdr-app/mods/my-pane/
cp ~/.config/herdr-app/mods/hyphae-pane/shared-client.js ~/.config/herdr-app/mods/my-pane/
cp ~/.config/herdr-app/mods/hyphae-pane/kv-view.js ~/.config/herdr-app/mods/my-pane/
cp ~/.config/herdr-app/mods/hyphae-pane/ui-snapshot.js ~/.config/herdr-app/mods/my-pane/
cp ~/.config/herdr-app/mods/hyphae-pane/hyphae.svg ~/.config/herdr-app/mods/my-pane/
```

Then render the pill beside your own pane-header widgets:

```js
import { createHyphaeClient } from "./shared-client.js";
import { renderHyphaePill } from "./pill.js";

// Inside render(cx):
const { entry } = this.hyphaeClient.resolveTerminal(p.terminal);
const pill = renderHyphaePill({
  theme: t,
  paneId: p.pane,
  terminal: p.terminal,
  entry,
  compact: this.width < 360,
  iconPath: "mods/my-pane/hyphae.svg",
});
```

## Dedicated Hyphae Column (Herdr 0.1.18)

Custom layouts can keep Files and Changes in the legacy `panel` and place Hyphae
in a sibling column with id `hyphae-panel` containing a descendant block with id
`hyphae` and `content.mod = "hyphae-panel"`. For example, add this alongside the
existing `panel` in your own layout:

```json
{
  "id": "hyphae-panel",
  "type": "column",
  "hidden": true,
  "children": [
    { "id": "hyphae", "type": "block", "content": { "mod": "hyphae-panel" } }
  ]
}
```

Pill clicks update the selected terminal/session and show this column first.
Closing it hides only `hyphae-panel`, keeping Files and Changes visible. Legacy
`panel-body` layouts still select the Hyphae tab; their close button is available
only while Hyphae is active. A floating inspector always closes its own overlay
first, even when a dock exists. Only a `panel-body` actually containing Hyphae
registers it in `workspace.panels`.

Optionally bind a shortcut in your custom layout configuration to
`layout.toggle:hyphae-panel` (for example, use that action for `cmd-shift-h` in
`keys.json`). This action requires the dedicated column; the default remains
`mod.open:hyphae-panel` for floating inspectors in every layout. Install/update
preserves existing bindings and does not create or replace custom columns. Keep
custom header composition in your own layout; symlink and custom-header safety
rules still apply.

## Verification

```sh
node --check plugins/herdr-mod/mods/hyphae-pane/shared-client.js
node --check plugins/herdr-mod/mods/hyphae-pane/pill.js
node --check plugins/herdr-mod/mods/hyphae-pane/main.js
node --check plugins/herdr-mod/mods/hyphae-panel/main.js
node plugins/herdr-mod/test/mod.test.mjs
herdr-app check plugins/herdr-mod/mods/hyphae-pane
herdr-app check plugins/herdr-mod/mods/hyphae-panel
sh -n plugins/herdr-mod/scripts/install.sh
```
