// Pure-JS Hyphae UI state client shared by `hyphae-pane` and `hyphae-panel`.
//
// Security invariant: consumes strictly metadata-only snapshots (`ui/state.json`
// locally via `watchFolder` + `readTextFile`, and `hyp inspect --all --json` on
// remote SSH machines via `exec(..., { on: machine })`). Never renders or retains
// message bodies, CloudEvent `data`, wakeup `note`s, quarantined text, or secrets.

import { parseKvInspection } from "./kv-view.js";
import {
  parseSnapshotMetadata,
  resolveUiStateCandidates as resolveSnapshotPaths,
  sanitizeControlValue as stripControlChars,
  sanitizeUiText,
} from "./ui-snapshot.js";
export { sanitizeControlValue as stripControlChars, sanitizeUiText } from "./ui-snapshot.js";

const LOCAL_RECOVERY_MS = 10_000;
const REMOTE_REFRESH_MS = 10_000;
const REMOTE_MAX_BACKOFF_MS = 60_000;
const REMOTE_CACHE_KEY = "hyphae.remoteCache";
const REMOTE_INFLIGHT_KEY = "hyphae.remoteInFlight";
const SCOPED_REMOTE_CACHE_KEY = "hyphae.scopedRemoteCache";
const SCOPED_REMOTE_INFLIGHT_KEY = "hyphae.scopedRemoteInFlight";
const CONTROL_TIMEOUT_MS = 10_000;
const REMOTE_INSPECT_TIMEOUT_MS = 8_000;
const REMOTE_INFLIGHT_TTL_MS = REMOTE_INSPECT_TIMEOUT_MS + 4_000;

// Limit history before Herdr has to parse and share the remote snapshot. Keep
// all candidates for live terminal IDs, including competing or unenrolled ones.
// On hosts without jq, use the regular Hyphae command.
const INSPECT_REMOTE_TERMINALS = `
  if ! command -v jq >/dev/null 2>&1; then
    exec hyp inspect --all --json
  fi
  snapshot=$(hyp inspect --all --json) || exit $?
  printf '%s\\n' "$snapshot" | jq -c --arg machine "$1" --argjson ids "$2" '
    def trim: gsub("^\\\\s+|\\\\s+$"; "");
    def in_view:
      if type == "string" then
        (trim | split("/") | map(trim)) as $parts |
        ($parts | length) as $len |
        if $len == 1 or ($len == 2 and $parts[0] == $machine) then
          $parts[-1] as $id | $ids | has($id)
        else false end
      else false end;
    if .ok == true and (.data.sessions | type) == "array" then
      .data.sessions |= map(select(
        if has("herdrTerminals") then
          (.herdrTerminals | if type == "array" then any(.[]; .terminalId? | in_view) else false end)
        else (.herdrTerminalId | in_view)
        end
      )) |
      .data.byHerdrTerminal |= (if type == "object" then with_entries(select(.key | in_view)) else . end)
    else . end'
`;

function remoteTerminalScope(terminals, machine) {
  const bindings = terminals
    .filter((term) => term?.state === "live")
    .map((term) => ({ ...parseTerminalAddress(term.address), pin: term.created_ms }))
    .filter((term) => term.machine === machine && term.rawTid)
    .map(({ rawTid, pin }) => [rawTid, Number.isSafeInteger(pin) && pin > 0 ? pin : null]);
  return JSON.stringify(Object.fromEntries(bindings.sort()));
}

async function inspectRemote(host, machine, scope) {
  const options = { on: machine, timeout: REMOTE_INSPECT_TIMEOUT_MS };
  if (scope === null) return host.exec("hyp", ["inspect", "--all", "--json"], options);
  const startedAt = Date.now();
  try {
    return await host.exec("sh", ["-c", INSPECT_REMOTE_TERMINALS, "hyphae-inspect", machine, scope], options);
  } catch (error) {
    const remaining = REMOTE_INSPECT_TIMEOUT_MS - (Date.now() - startedAt);
    if (remaining <= 0) throw error;
    return host.exec("hyp", ["inspect", "--all", "--json"], { ...options, timeout: remaining });
  }
}

/**
 * Qualifies a channel target as `<hostNode>/<channel>` so `hyp session leave`
 * targets the exact host node and never resolves bare `#channel` to a default Hub.
 */
export function qualifyChannelTarget(hostNode, channel, fallbackNodeId = "local") {
  const cleanChannel = stripControlChars(channel);
  if (!cleanChannel) return "";
  if (cleanChannel.includes("/")) return cleanChannel;
  const cleanHost = stripControlChars(hostNode) || stripControlChars(fallbackNodeId) || "local";
  return `${cleanHost}/${cleanChannel}`;
}

/**
 * Consistently computes `max(session.counts.quarantined, daemon.quarantinedGlobal)`
 * across Herdr pane pills and the inspector panel.
 */
export function getEffectiveQuarantinedCount(entry, daemonOrSnapshot = null) {
  const sessionCount = Math.max(0, Number(entry?.counts?.quarantined) || 0);
  const globalCount = Math.max(
    0,
    Number(
      daemonOrSnapshot?.quarantinedGlobal ??
        daemonOrSnapshot?.daemon?.quarantinedGlobal ??
        0
    ) || 0
  );
  return Math.max(sessionCount, globalCount);
}

/**
 * Appends a 2-digit hex alpha suffix only when `color` is a plain `#rrggbb` value.
 */
export function withAlpha(color, hexAlpha) {
  if (typeof color === "string" && /^#[0-9a-fA-F]{6}$/.test(color)) {
    return `${color}${hexAlpha}`;
  }
  return color;
}

/**
 * Parses a Herdr terminal address into `{ machine, rawTid, address }`.
 * - `"t4g"` -> `{ machine: null, rawTid: "t4g", address: "t4g" }`
 * - `"maple-relay/t4g"` -> `{ machine: "maple-relay", rawTid: "t4g", address: "maple-relay/t4g" }`
 */
export function parseTerminalAddress(terminal) {
  if (typeof terminal !== "string") {
    return { machine: null, rawTid: null, address: null };
  }
  const trimmed = terminal.trim();
  if (!trimmed) {
    return { machine: null, rawTid: null, address: null };
  }
  const slash = trimmed.indexOf("/");
  if (slash === -1) {
    return { machine: null, rawTid: trimmed, address: trimmed };
  }
  const machine = trimmed.slice(0, slash).trim();
  const rawTid = trimmed.slice(slash + 1).trim();
  if (!machine || !rawTid) {
    return { machine: null, rawTid: rawTid || trimmed, address: trimmed };
  }
  return { machine, rawTid, address: `${machine}/${rawTid}` };
}

/**
 * Resolves ordered candidate `<state_dir>/ui` directories and `state.json` paths,
 * faithful to `crates/hyp-cli/src/config_file.rs` (`resolve_state_dir`).
 *
 * Default `state_dir` is `~/.config/hyphae` -> `~/.config/hyphae/ui/state.json`.
 * If `node.json` specifies `stateDir`, `<stateDir>/ui` takes highest precedence.
 * Also includes `~/.config/hyphae/state/ui` as a fallback for custom layouts.
 */
export function resolveUiStateCandidates(homeDir, nodeJsonText = null) {
  return resolveSnapshotPaths(homeDir, null, nodeJsonText);
}

/**
 * Parses either a raw `<state_dir>/ui/state.json` snapshot or a `hyp inspect --all --json`
 * CLI envelope (`{ ok: true, data: { ... } }`), returning a normalized metadata-only snapshot.
 */
export function parseSnapshotJson(rawText) {
  const root = parseSnapshotMetadata(rawText);
  if (!root) return null;

  const sessions = Array.isArray(root.sessions)
    ? root.sessions.filter((s) => s && typeof s === "object")
    : root.session && typeof root.session === "object"
      ? [root.session]
      : [];

  const byHerdrTerminal =
    root.byHerdrTerminal && typeof root.byHerdrTerminal === "object" && !Array.isArray(root.byHerdrTerminal)
      ? { ...root.byHerdrTerminal }
      : {};

  return {
    schemaVersion: Number(root.schemaVersion) || 1,
    rev: Number(root.rev) || 0,
    updatedAt: Number(root.updatedAt) || 0,
    daemon: root.daemon && typeof root.daemon === "object" ? root.daemon : null,
    sessions,
    byHerdrTerminal,
    kv: parseKvInspection(root.kv),
  };
}

/**
 * Finds a layout tree node by `id` (e.g. `"hyphae"`, `"panel-body"`, `"panel"`).
 */
export function findLayoutNode(node, id) {
  if (!node || typeof node !== "object") return null;
  if (node.id === id) return node;
  const children = Array.isArray(node.children) ? node.children : [];
  for (const child of children) {
    const found = findLayoutNode(child, id);
    if (found) return found;
  }
  return null;
}

/** Resolve only columns that own Hyphae; unrelated sibling nodes are not hosts. */
export function resolveHyphaeDock(root) {
  const dedicated = findLayoutNode(root, "hyphae-panel");
  const panel = dedicated && findLayoutNode(dedicated, "hyphae")
    ? dedicated
    : findLayoutNode(root, "panel");
  if (!panel) return null;
  const body = findLayoutNode(panel, "panel-body");
  const stack = body && findLayoutNode(body, "hyphae") ? body : null;
  if (panel !== dedicated && !stack) return null;
  return { panel, stack };
}

/** Header and close share this ownership/active-tab check. */
export function hyphaeCloseTarget(root, overlay) {
  if (overlay) return { overlay };
  const dock = resolveHyphaeDock(root);
  if (!dock || dock.panel.hidden) return null;
  if (dock.stack && dock.stack.active !== "hyphae") return null;
  return { panel: dock.panel.id };
}

function createdMsMatches(expectedCreatedMs, sessionCreatedMs) {
  if (!Number.isFinite(expectedCreatedMs) || !Number.isFinite(sessionCreatedMs)) {
    return true;
  }
  return expectedCreatedMs === sessionCreatedMs;
}

function compareCandidateRank(a, b, expectedCreatedMs) {
  const aExact = Number.isFinite(expectedCreatedMs) && a.herdrCreatedMs === expectedCreatedMs ? 1 : 0;
  const bExact = Number.isFinite(expectedCreatedMs) && b.herdrCreatedMs === expectedCreatedMs ? 1 : 0;
  if (aExact !== bExact) return aExact - bExact;

  const aSeen = Number(a.lastSeen) || 0;
  const bSeen = Number(b.lastSeen) || 0;
  if (aSeen !== bSeen) return aSeen - bSeen;

  const aEnrolled = a.enrolled ? 1 : 0;
  const bEnrolled = b.enrolled ? 1 : 0;
  if (aEnrolled !== bEnrolled) return aEnrolled - bEnrolled;

  const aLive = a.hasLiveTransport ? 1 : 0;
  const bLive = b.hasLiveTransport ? 1 : 0;
  if (aLive !== bLive) return aLive - bLive;

  const aId = String(a.sessionId ?? "");
  const bId = String(b.sessionId ?? "");
  // Tie-break deterministically to match Rust `sess.id < prev_sess.id`.
  if (aId !== bId) return aId < bId ? 1 : -1;
  return 0;
}

/**
 * Resolves the active Hyphae session for a raw Herdr terminal ID (`"t4g"`),
 * honoring `byHerdrTerminal` and anti-recycle `expectedCreatedMs` pinning.
 */
export function resolveSessionForTerminal(snapshot, rawTid, expectedCreatedMs = null, machine = null) {
  if (!snapshot || !rawTid) return null;
  const sessions = Array.isArray(snapshot.sessions) ? snapshot.sessions : [];
  const matchesTerminal = (terminalId) => {
    const parsed = parseTerminalAddress(terminalId);
    return parsed.rawTid === rawTid && (!parsed.machine || parsed.machine === machine);
  };

  // Connection-owned identities are authoritative for a session, including an
  // empty list after its last connection closes. Never substitute its wake target.
  const bound = sessions.filter((sess) => Array.isArray(sess.herdrTerminals) &&
    sess.herdrTerminals.some((binding) => binding && matchesTerminal(binding.terminalId) &&
      Number.isFinite(expectedCreatedMs) && binding.createdMs === expectedCreatedMs));
  if (bound.length > 0) {
    // Two native sessions claiming the same machine/terminal incarnation are
    // ambiguous. Neither recency nor the legacy winner map can establish ownership.
    return bound.length === 1 ? bound[0] : null;
  }
  if (sessions.some((sess) => Array.isArray(sess.herdrTerminals) &&
    sess.herdrTerminals.some((binding) => binding && matchesTerminal(binding.terminalId)))) {
    return null;
  }

  const legacy = sessions.filter((sess) => !Object.hasOwn(sess, "herdrTerminals") &&
    matchesTerminal(sess.herdrTerminalId) && createdMsMatches(expectedCreatedMs, sess.herdrCreatedMs));
  const mappedId = snapshot.byHerdrTerminal?.[machine ? `${machine}/${rawTid}` : rawTid] ??
    snapshot.byHerdrTerminal?.[rawTid];
  const mapped = legacy.find((sess) => sess.sessionId === mappedId);
  if (mapped) return mapped;

  let best = null;
  for (const sess of legacy) {
    if (!best || compareCandidateRank(sess, best, expectedCreatedMs) > 0) best = sess;
  }
  return best;
}

/**
 * Resolves a session by exact `sessionId`.
 */
export function resolveSessionById(snapshot, sessionId) {
  if (!snapshot || !sessionId) return null;
  const sessions = Array.isArray(snapshot.sessions) ? snapshot.sessions : [];
  return sessions.find((s) => s.sessionId === sessionId) ?? null;
}

/**
 * Computes crisp, metadata-only display metrics for the pane header pill.
 * Returns `{ visible: false, ... }` when the terminal is unenrolled and has
 * zero bridges, subscriptions, queued items, and quarantined items (zero visual clutter).
 */
export function formatPillMetrics(entry, daemonOrSnapshot = null) {
  if (!entry || typeof entry !== "object") {
    return {
      visible: false,
      enrolled: false,
      handle: null,
      subs: 0,
      bridges: 0,
      bridgeLabels: [],
      bridgeSummary: null,
      queued: 0,
      unnotified: 0,
      quarantined: 0,
      mutedRules: 0,
      channels: 0,
      focusMode: false,
      mutedAll: false,
      tone: "idle",
      chip: null,
      compactLabel: "",
      mediumLabel: "",
      wideLabel: "",
      alertLabel: null,
    };
  }

  const counts = entry.counts && typeof entry.counts === "object" ? entry.counts : {};
  const subs = Math.max(0, Number(counts.subscriptions) || 0);
  const compactBridges = Array.isArray(entry.bridges)
    ? entry.bridges.map((b) => sanitizeUiText(b, 48)).filter(Boolean)
    : [];
  const detailBridges = Array.isArray(entry.details?.bridges)
    ? entry.details.bridges
        .map((b) =>
          sanitizeUiText(
            b?.label || (b?.plugin && b?.target ? `${b.plugin}:${b.target}` : b?.plugin || ""),
            48
          )
        )
        .filter(Boolean)
    : [];
  const bridgeLabels = compactBridges.length > 0 ? compactBridges : detailBridges;
  const bridges = Math.max(0, Number(counts.bridges) || 0, bridgeLabels.length);
  const bridgeSummary =
    bridgeLabels.length > 0
      ? bridgeLabels.length === 1
        ? bridgeLabels[0]
        : `${bridgeLabels[0]} +${bridgeLabels.length - 1}`
      : bridges > 0
        ? bridges === 1
          ? "1 bridge"
          : `${bridges} bridges`
        : null;

  const queued = Math.max(0, Number(counts.queued) || 0);
  const unnotified = Math.max(0, Number(counts.unnotified) || 0);
  const kvUnread = Math.max(0, Number(entry.unreadBreakdown?.kv) || 0);
  const quarantined = getEffectiveQuarantinedCount(entry, daemonOrSnapshot);
  const mutedRules = Math.max(0, Number(counts.mutedRules) || 0);
  const channels = Math.max(0, Number(counts.channels) || 0);

  const enrolled = Boolean(entry.enrolled);
  const focusMode = Boolean(entry.focusMode);
  const mutedAll = Boolean(entry.mutedAll);
  const handle = entry.handle ? sanitizeUiText(entry.handle, 32) : null;

  const visible = enrolled || subs > 0 || bridges > 0 || queued > 0 || quarantined > 0;
  if (!visible) {
    return {
      visible: false,
      enrolled: false,
      handle,
      subs,
      bridges,
      bridgeLabels,
      bridgeSummary,
      queued,
      unnotified,
      quarantined,
      mutedRules,
      channels,
      focusMode,
      mutedAll,
      tone: "idle",
      chip: null,
      compactLabel: "",
      mediumLabel: "",
      wideLabel: "",
      alertLabel: null,
    };
  }

  let tone = "active";
  if (quarantined > 0) tone = "alert";
  else if (queued > 0) tone = "queued";
  else if (focusMode) tone = "focus";
  else if (mutedAll) tone = "muted";

  const chip = mutedAll ? "muted" : focusMode ? "focus" : null;
  const alertLabel = quarantined > 0 ? `⚠ ${quarantined}` : null;

  let compactLabel;
  if (queued > 0) {
    compactLabel = `${subs + bridges}·${queued}`;
  } else if (bridgeSummary && subs === 0) {
    compactLabel = bridgeLabels[0]
      ? sanitizeUiText(bridgeLabels[0].split(":")[0], 14)
      : `${bridges}b`;
  } else if (subs > 0 && bridges > 0) {
    compactLabel = `${bridges}b·${subs}s`;
  } else if (subs > 0) {
    compactLabel = `${subs}s`;
  } else {
    compactLabel = handle ? `@${handle}` : "0s";
  }

  const medParts = [];
  if (bridgeSummary) medParts.push(bridgeSummary);
  if (focusMode) medParts.push("focus");
  if (mutedAll) medParts.push("muted");
  if (subs > 0 || (!bridgeSummary && queued === 0)) medParts.push(`${subs}s`);
  if (queued > 0) medParts.push(`${queued}q`);
  if (kvUnread > 0) medParts.push(String(kvUnread) + " KV");
  const mediumLabel = medParts.join(" · ");

  const wideParts = [];
  if (handle) wideParts.push(`@${handle}`);
  if (bridgeSummary) wideParts.push(bridgeSummary);
  if (focusMode) wideParts.push("FOCUS");
  if (mutedAll) wideParts.push("muted*");
  if (subs > 0 || !bridgeSummary) {
    wideParts.push(subs === 1 ? "1 sub" : `${subs} subs`);
  }
  if (queued > 0) wideParts.push(`${queued} queued`);
  if (kvUnread > 0) wideParts.push(String(kvUnread) + " KV");
  const wideLabel = wideParts.join(" · ");

  return {
    visible: true,
    enrolled,
    handle,
    subs,
    bridges,
    bridgeLabels,
    bridgeSummary,
    queued,
    unnotified,
    quarantined,
    mutedRules,
    channels,
    focusMode,
    mutedAll,
    tone,
    chip,
    compactLabel,
    mediumLabel,
    wideLabel,
    alertLabel,
  };
}

/**
 * Formats a past epoch millisecond timestamp as a short relative age (`now`, `12s`, `4m`, `2h`, `3d`).
 */
export function formatRelativeAge(tsMs, nowMs = Date.now()) {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "";
  const deltaSec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
  if (deltaSec < 5) return "now";
  if (deltaSec < 60) return `${deltaSec}s`;
  const mins = Math.floor(deltaSec / 60);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return `${hrs}h`;
  return `${Math.floor(hrs / 24)}d`;
}

/**
 * Builds deterministic `hyp session <subcmd>` CLI argv for local or remote quick controls.
 */
export function buildSessionControlArgs(action, target, payload = {}) {
  // The inspector already validated terminal incarnation and native ownership.
  // Resolving the terminal again can select a different session's wake metadata.
  if (!target?.sessionId) throw new Error("No active Hyphae session selected.");
  const targetArgs = ["--session", String(target.sessionId)];

  const pushPositional = (arr, val) => {
    const s = String(val);
    if (s.startsWith("-")) arr.push("--", s);
    else arr.push(s);
  };

  switch (action) {
    case "focus":
      return ["session", "focus", ...targetArgs, payload.enabled ? "on" : "off", "--json"];
    case "mute": {
      const args = ["session", "mute", ...targetArgs];
      if (payload.scope === "connector") args.push("--scope", "connector");
      args.push("--json");
      pushPositional(args, payload.pattern);
      return args;
    }
    case "unmute": {
      const args = ["session", "unmute", ...targetArgs];
      if (payload.scope === "connector") args.push("--scope", "connector");
      args.push("--json");
      pushPositional(args, payload.pattern);
      return args;
    }
    case "rule": {
      const args = ["session", "rule", ...targetArgs, "--json"];
      pushPositional(args, payload.target);
      args.push(String(payload.delivery));
      return args;
    }
    case "unsubscribe": {
      const args = ["session", "unsubscribe", ...targetArgs, "--json"];
      pushPositional(args, payload.id ?? payload.key ?? "");
      return args;
    }
    case "leave": {
      const args = ["session", "leave", ...targetArgs, "--json"];
      pushPositional(args, payload.channel);
      return args;
    }
    default:
      throw new Error(`Unsupported session control action: ${action}`);
  }
}

/**
 * Executes a session quick control command via `host.exec` locally or on a remote SSH machine.
 */
export async function executeSessionControl(host, action, target, payload = {}) {
  const args = buildSessionControlArgs(action, target, payload);
  const opts = { timeout: CONTROL_TIMEOUT_MS };
  if (target?.machine) opts.on = target.machine;
  const res = await host.exec("hyp", args, opts);
  let parsed = null;
  try {
    parsed = JSON.parse(res.stdout || "null");
  } catch {
    parsed = null;
  }
  if (res.code !== 0 || (parsed && parsed.ok === false)) {
    const msg =
      parsed?.error?.message ||
      (typeof parsed?.error === "string" ? parsed.error : null) ||
      res.stderr?.trim() ||
      `hyp session ${action} failed (exit ${res.code})`;
    return { ok: false, error: sanitizeUiText(msg, 180), result: parsed };
  }
  return { ok: true, error: null, result: parsed };
}

/**
 * Stateful per-mod-instance Hyphae client handling:
 * - Local `watchFolder(<state_dir>/ui)` + bounded snapshot recovery on the host timer
 * - Explicit `watch.cancel()` cleanup via `dispose()` (called from `async close(cx)`)
 * - Deduplicated remote SSH machine cache with backoff
 */
export function createHyphaeClient(host, { compactRemote = false } = {}) {
  const remoteCacheKey = compactRemote ? SCOPED_REMOTE_CACHE_KEY : REMOTE_CACHE_KEY;
  const remoteInFlightKey = compactRemote ? SCOPED_REMOTE_INFLIGHT_KEY : REMOTE_INFLIGHT_KEY;
  let localSnapshot = null;
  let localUiDirs = [];
  let activeWatchDir = null;
  let activeWatch = null;
  let watchRunning = false;
  let disposed = false;
  let localLoadInFlight = false;
  let localLoadedAt = null;
  const remoteInFlight = new Map();

  async function resolveLocalDirs() {
    if (localUiDirs.length > 0) return localUiDirs;
    const h = host.home();
    let cfgText = await host.readTextFile(`${h}/.config/hyphae/node.json`).catch(() => null);
    if (!cfgText) {
      cfgText = await host.readTextFile(`${h}/.config/hyphae/connector.json`).catch(() => null);
    }
    const { dirs } = resolveUiStateCandidates(h, cfgText);
    localUiDirs = dirs;
    return localUiDirs;
  }

  async function loadLocalOnce() {
    if (disposed || localLoadInFlight) return localSnapshot;
    localLoadInFlight = true;
    try {
      const dirs = await resolveLocalDirs();
      for (const dir of dirs) {
        const text = await host.readTextFile(`${dir}/state.json`).catch(() => null);
        if (text !== null) {
          const snap = parseSnapshotJson(text);
          if (snap) {
            localSnapshot = snap;
            activeWatchDir = dir;
            return localSnapshot;
          }
        }
      }
      if (!activeWatchDir && dirs.length > 0) {
        activeWatchDir = dirs[0];
      }
      localSnapshot = null;
      return null;
    } finally {
      localLoadedAt = Date.now();
      localLoadInFlight = false;
    }
  }

  function startLocalWatch(cx) {
    if (disposed || watchRunning) return;
    watchRunning = true;
    cx.spawn(async (spawnCx) => {
      try {
        await loadLocalOnce();
        if (disposed) return;
        spawnCx.notify();

        while (!disposed) {
          const targetDir = activeWatchDir || (await resolveLocalDirs())[0];
          if (!targetDir) break;
          let watch;
          try {
            watch = host.watchFolder(targetDir);
            activeWatch = watch;
            const changed = await watch;
            activeWatch = null;
            if (disposed) break;
            if (Array.isArray(changed) && changed.length === 0) {
              // Cancelled or reclaimed watch: reload once then exit if disposed.
              if (disposed) break;
            }
            await loadLocalOnce();
            if (!disposed) spawnCx.notify();
          } catch {
            activeWatch = null;
            // Directory may not exist yet (daemon not started); stop tight loop and let gentle timer retry.
            break;
          }
        }
      } finally {
        watchRunning = false;
      }
    });
  }

  function getRemoteCache() {
    const raw = host.shared(remoteCacheKey);
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  }

  function updateRemoteCache(machine, entry) {
    const prev = getRemoteCache();
    host.setShared(remoteCacheKey, { ...prev, [machine]: entry });
  }

  function getScope(machine) {
    return compactRemote ? remoteTerminalScope(host.terminals?.() ?? [], machine) : null;
  }

  function getSnapshot(machine = null) {
    if (!machine) return localSnapshot;
    return getRemoteStatus(machine)?.snapshot ?? null;
  }

  function getRemoteStatus(machine) {
    if (!machine) return null;
    const cached = getRemoteCache()[machine];
    if (compactRemote && cached?.scope !== getScope(machine)) return null;
    return cached ?? null;
  }

  function getRemoteInFlight() {
    const raw = host.shared(remoteInFlightKey);
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  }

  function isRemoteInFlightShared(machine, now) {
    const startedAt = Number(getRemoteInFlight()[machine]) || 0;
    return startedAt > 0 && now - startedAt < REMOTE_INFLIGHT_TTL_MS;
  }

  function setRemoteInFlightShared(machine, startedAt) {
    const prev = getRemoteInFlight();
    if (startedAt === null) {
      if (!(machine in prev)) return;
      const next = { ...prev };
      delete next[machine];
      host.setShared(remoteInFlightKey, next);
      return;
    }
    host.setShared(remoteInFlightKey, { ...prev, [machine]: startedAt });
  }

  function ensureRemoteFresh(machine, cx, force = false) {
    if (!machine || disposed || remoteInFlight.has(machine)) return;
    const now = Date.now();
    // Cross-pane deduplication: check shared in-flight timestamp lock BEFORE spawning exec
    // so multiple panes on the same SSH host share ONE remote fetch.
    if (isRemoteInFlightShared(machine, now)) {
      return;
    }
    const scope = getScope(machine);
    const cached = getRemoteCache()[machine];
    const minInterval = cached?.backoffMs || REMOTE_REFRESH_MS;
    if (!force && (!compactRemote || cached?.scope === scope) &&
      cached?.fetchedAt && now - cached.fetchedAt < minInterval) {
      return;
    }

    const lockToken = now;
    remoteInFlight.set(machine, lockToken);
    setRemoteInFlightShared(machine, lockToken);
    cx.spawn(async (spawnCx) => {
      try {
        const res = await inspectRemote(host, machine, scope);
        if (disposed || getRemoteInFlight()[machine] !== lockToken) return;
        if (res.code === 0) {
          const snap = parseSnapshotJson(res.stdout);
          if (snap) {
            updateRemoteCache(machine, {
              snapshot: snap,
              scope,
              fetchedAt: Date.now(),
              backoffMs: REMOTE_REFRESH_MS,
              error: null,
            });
            spawnCx.notify();
            return;
          }
        }
        const prev = getRemoteCache()[machine];
        const nextBackoff = Math.min(
          REMOTE_MAX_BACKOFF_MS,
          (prev?.backoffMs || REMOTE_REFRESH_MS) * 2
        );
        updateRemoteCache(machine, {
          snapshot: compactRemote ? null : prev?.snapshot ?? null,
          scope,
          fetchedAt: Date.now(),
          backoffMs: nextBackoff,
          error: sanitizeUiText(res.stderr || `hyp inspect failed (${res.code})`, 140),
        });
        spawnCx.notify();
      } catch (err) {
        if (disposed || getRemoteInFlight()[machine] !== lockToken) return;
        const prev = getRemoteCache()[machine];
        const nextBackoff = Math.min(
          REMOTE_MAX_BACKOFF_MS,
          (prev?.backoffMs || REMOTE_REFRESH_MS) * 2
        );
        updateRemoteCache(machine, {
          snapshot: compactRemote ? null : prev?.snapshot ?? null,
          scope,
          fetchedAt: Date.now(),
          backoffMs: nextBackoff,
          error: sanitizeUiText(String(err), 140),
        });
        spawnCx.notify();
      } finally {
        remoteInFlight.delete(machine);
        if (!disposed && getRemoteInFlight()[machine] === lockToken) {
          setRemoteInFlightShared(machine, null);
        }
      }
    });
  }

  function resolveTerminal(terminalAddress) {
    const parsed = parseTerminalAddress(terminalAddress);
    if (!parsed.rawTid) return { ...parsed, entry: null, snapshot: null };
    const snapshot = getSnapshot(parsed.machine);
    let expectedCreatedMs = null;
    if (typeof host.terminals === "function") {
      const matches = host.terminals().filter((x) => x?.address === parsed.address);
      const [term] = matches;
      if (matches.length > 1 || (compactRemote && parsed.machine && term?.state !== "live")) {
        return { ...parsed, entry: null, snapshot };
      }
      if (term?.state && term.state !== "live") return { ...parsed, entry: null, snapshot };
      if (term && Number.isFinite(term.created_ms)) {
        expectedCreatedMs = term.created_ms;
      }
    }
    const entry = resolveSessionForTerminal(snapshot, parsed.rawTid, expectedCreatedMs, parsed.machine);
    return { ...parsed, entry, snapshot };
  }

  function ensureLocal(cx) {
    if (disposed) return;
    if (!watchRunning) {
      startLocalWatch(cx);
    } else if (!localLoadInFlight &&
      (localLoadedAt === null || Date.now() - localLoadedAt >= LOCAL_RECOVERY_MS)) {
      // A missed folder event must not keep an acknowledged queue row cached forever.
      // Reuse the pane/panel timer; watches still provide immediate updates.
      cx.spawn(async (spawnCx) => {
        await loadLocalOnce();
        if (!disposed) spawnCx.notify();
      });
    }
  }

  async function refreshNow(machine, cx) {
    if (disposed) return;
    if (!machine) {
      localUiDirs = [];
      await loadLocalOnce();
      if (!watchRunning && !disposed) startLocalWatch(cx);
      if (!disposed) cx.notify();
    } else {
      ensureRemoteFresh(machine, cx, true);
    }
  }

  function dispose() {
    disposed = true;
    for (const [machine, lockToken] of remoteInFlight) {
      if (getRemoteInFlight()[machine] === lockToken) setRemoteInFlightShared(machine, null);
    }
    remoteInFlight.clear();
    if (activeWatch && typeof activeWatch.cancel === "function") {
      try {
        activeWatch.cancel();
      } catch {
        // Ignore already-settled watch cancellation.
      }
    }
    activeWatch = null;
  }

  return {
    ensureLocal,
    ensureRemoteFresh,
    getSnapshot,
    getRemoteStatus,
    resolveTerminal,
    refreshNow,
    dispose,
  };
}
