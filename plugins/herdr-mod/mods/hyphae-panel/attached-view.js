import { parseTerminalAddress, resolveSessionForTerminal } from "./shared-client.js";

const REFRESH_MS = 10_000;
const GET_TIMEOUT_MS = 2_000;
const MAX_HOPS = 4;
const TERMINAL_ID = /^t[1-9][0-9bcdfghjkmnpqrstvwxyz]*$/;
const HC_BINARY = /^(?:hc|herdr-core)(?:\.exe)?$/;

// Herdr mods have a bounded JS execution budget. Filter busy hosts' socket
// tables before returning them to the mod. Capture ss's exit status separately
// so a missing or failed ss still falls back to lsof.
const FILTER_UNIX_SOCKETS = `
  sockets=$(ss -H -O -x -n -p state established) || exit $?
  printf '%s\\n' "$sockets" | awk -v pids="$1" '$0 ~ (",pid=(" pids "),fd=")'
`;

function livePin(address, terminals) {
  const matches = terminals.filter((term) => term?.address === address);
  const [term] = matches;
  return matches.length === 1 && term.state === "live" &&
    Number.isSafeInteger(term.created_ms) && term.created_ms > 0
    ? { address, createdMs: term.created_ms }
    : null;
}

function pinnedSession(snapshot, pin) {
  const { machine, rawTid } = parseTerminalAddress(pin.address);
  // Keep the native ownership checks. Older snapshots can only identify a
  // mirrored session when their legacy binding has an exact creation pin.
  const sessions = snapshot.sessions.filter((session) =>
    Object.hasOwn(session, "herdrTerminals") || session.herdrCreatedMs === pin.createdMs);
  const resolve = (candidates) => resolveSessionForTerminal(
    { ...snapshot, sessions: candidates }, rawTid, pin.createdMs, machine);
  const session = resolve(sessions);
  if (!session?.enrolled) return null;
  if (!Object.hasOwn(session, "herdrTerminals") && resolve(sessions.filter((other) => other !== session))) {
    return null;
  }
  return session;
}

function explicitAttachTarget(foreground) {
  if (!Number.isSafeInteger(foreground?.pid) || foreground.pid <= 0 || !Array.isArray(foreground.argv)) {
    return null;
  }
  const [program, ...commandLine] = foreground.argv;
  if (commandLine[0] === "--json") commandLine.shift();
  const [command, ...args] = commandLine;
  if (!HC_BINARY.test(foreground.name) || typeof program !== "string" ||
      !HC_BINARY.test(program.split(/[/\\]/).pop()) || command !== "attach") return null;

  // Accept a canonical ID on this core. A name can be reassigned, and a
  // machine alias on another core does not identify a machine in this app.
  let target = null;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (typeof arg !== "string") return null;
    if (arg === "--") {
      const id = args[i + 1];
      return !target && i === args.length - 2 && typeof id === "string" && TERMINAL_ID.test(id) ? id : null;
    }
    if (arg === "--observe" || arg === "--json" || /^--history=[0-9]+$/.test(arg)) continue;
    if (arg === "--history" && typeof args[i + 1] === "string" && /^[0-9]+$/.test(args[i + 1])) {
      i++;
      continue;
    }
    if (target || !TERMINAL_ID.test(arg)) return null;
    target = arg;
  }
  return target;
}

function unixSocketPeers(stdout) {
  return stdout.split("\n").flatMap((line) => {
    // ss -H -O -x -n -p state established: Unix stream, queues, local
    // address/inode, peer address/inode, and the processes holding the fd.
    const row = /^u_str\s+\d+\s+\d+\s+(.+)\s+users:(.+)$/.exec(line.trim());
    if (!row) return [];
    const [, addresses, users] = row;
    // The attach client is unnamed (*). Anchor to it on either end so a
    // named server socket may contain spaces and numbers. Older ss prints
    // the kernel's unsigned inode using signed decimal notation.
    const endpoints = /^\*\s+(-?\d+)\s+.+\s+(-?\d+)$/.exec(addresses.trimEnd()) ??
      /^.+\s+(-?\d+)\s+\*\s+(-?\d+)$/.exec(addresses.trimEnd());
    if (!endpoints) return [];
    const [, id, peer] = endpoints;
    const pids = [...users.matchAll(/,pid=(\d+),fd=\d+\)/g)].map((pid) => Number(pid[1]));
    return [{ id, peer, pids }];
  });
}

function darwinSocketPeers(stdout) {
  const sockets = [];
  let pid = null;
  let socket = null;
  for (const token of stdout.split("\0")) {
    const field = token.replace(/^\n/, "");
    if (field.startsWith("p")) {
      pid = Number(field.slice(1));
      socket = null;
    } else if (field.startsWith("f")) {
      socket = { id: null, peer: null, pids: [pid] };
      sockets.push(socket);
    } else if (socket && /^d0x[0-9a-f]+$/.test(field)) {
      socket.id = field.slice(1);
    } else if (socket && /^n->0x[0-9a-f]+$/.test(field)) {
      socket.peer = field.slice(3);
    }
  }
  return sockets;
}

async function connectedToCore(host, machine, clients) {
  const options = { on: machine, timeout: GET_TIMEOUT_MS };
  const status = await host.exec("hc", ["server", "status", "--json"], options);
  if (status.code !== 0) return false;
  const corePid = JSON.parse(status.stdout).pid;
  if (!Number.isSafeInteger(corePid) || corePid <= 0 || clients.includes(corePid)) return false;

  // A bare ID in argv alone cannot distinguish another core selected by
  // HC_SOCKET or HC_SESSION. Compare live Unix socket endpoints to the PID of
  // the core we queried. A platform that cannot report peers yields no match.
  const pids = [corePid, ...clients];
  const ss = await host.exec("sh", ["-c", FILTER_UNIX_SOCKETS, "hyphae-attachment", pids.join("|")], options).catch(() => null);
  let sockets;
  if (ss?.code === 0) {
    sockets = unixSocketPeers(ss.stdout);
  } else {
    const lsof = await host.exec("lsof", ["-nP", "-a", "-p", pids.join(","), "-U", "-F0pfdn"], options);
    if (lsof.code !== 0) return false;
    sockets = darwinSocketPeers(lsof.stdout);
  }

  return clients.every((pid) => {
    const outgoing = sockets.filter((socket) => socket.id && socket.peer && socket.pids.includes(pid));
    const [client] = outgoing;
    // The attach client may duplicate its fd. Distinct connections are ambiguous.
    if (!client || outgoing.some((socket) => socket.id !== client.id || socket.peer !== client.peer)) return false;
    return sockets.some((socket) => socket.id === client.peer && socket.pids.includes(corePid) &&
      (ss?.code !== 0 || socket.peer === client.id));
  });
}

async function probe(host, origin, snapshot, isCurrent) {
  const path = [origin];
  const clients = [];
  let current = origin;
  for (let hop = 0; hop < MAX_HOPS; hop++) {
    const { machine, rawTid } = parseTerminalAddress(current.address);
    const result = await host.exec("hc", ["get", "--json", rawTid], { on: machine, timeout: GET_TIMEOUT_MS });
    if (!isCurrent() || result.code !== 0) return null;
    const facts = JSON.parse(result.stdout);
    if (facts.address !== rawTid || facts.state !== "live" || facts.created_ms !== current.createdMs) return null;
    const target = explicitAttachTarget(facts.foreground);
    if (!target) return null;
    const address = machine ? `${machine}/${target}` : target;
    if (path.some((pin) => pin.address === address)) return null;
    current = livePin(address, host.terminals());
    if (!current) return null;
    path.push(current);
    clients.push(facts.foreground.pid);
    if (pinnedSession(snapshot, current)) {
      return await connectedToCore(host, machine, clients) ? path : null;
    }
  }
  return null;
}

export function createAttachedView(host) {
  let observation = null;
  return {
    resolve(address, snapshot) {
      if (!snapshot || observation?.origin.address !== address || !observation.path ||
          Date.now() - observation.checkedAt >= REFRESH_MS + GET_TIMEOUT_MS) return null;
      const terminals = host.terminals();
      if (observation.path.some((pin) => livePin(pin.address, terminals)?.createdMs !== pin.createdMs)) return null;
      for (const target of observation.path.slice(1)) {
        const entry = pinnedSession(snapshot, target);
        if (entry) return { via: target.address, entry };
      }
      return null;
    },

    refresh(address, snapshot, cx, force = false) {
      const rawTid = parseTerminalAddress(address).rawTid;
      const origin = snapshot && rawTid && TERMINAL_ID.test(rawTid) ? livePin(address, host.terminals()) : null;
      if (!origin) {
        observation = null;
        return;
      }
      if (observation?.origin.address !== address || observation.origin.createdMs !== origin.createdMs) {
        observation = { origin, checkedAt: null, path: null, probing: false };
      }
      const current = observation;
      if (current.probing || (!force && current.checkedAt !== null && Date.now() - current.checkedAt < REFRESH_MS)) return;
      current.probing = true;
      const startedAt = Date.now();
      cx.spawn(async (spawnCx) => {
        let path = null;
        const isCurrent = () => observation === current;
        try {
          path = await probe(host, origin, snapshot, isCurrent);
        } catch {
          // hc output can include process arguments. Keep only terminal pins.
        }
        if (!isCurrent()) return;
        current.path = path;
        current.checkedAt = startedAt;
        current.probing = false;
        spawnCx.notify();
      });
    },

    clear() {
      observation = null;
    },
  };
}
