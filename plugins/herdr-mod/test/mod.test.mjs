// Zero-dependency Node 24 test suite for plugins/herdr-mod.
// Verifies terminal address parsing, state_dir resolution, session matching &
// anti-recycle pinning, pill formatting, anti-body-leakage invariants,
// quick-control argv generation, local watcher lifecycle, remote cache dedup,
// pill.js composition rendering, and Herdr mod quality gates.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import moduleApi from "node:module";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  buildSessionControlArgs,
  createHyphaeClient,
  findLayoutNode,
  formatPillMetrics,
  formatRelativeAge,
  getEffectiveQuarantinedCount,
  parseSnapshotJson,
  parseTerminalAddress,
  qualifyChannelTarget,
  resolveSessionById,
  resolveSessionForTerminal,
  resolveUiStateCandidates,
  sanitizeUiText,
  stripControlChars,
  withAlpha,
} from "../mods/hyphae-pane/shared-client.js";
import { createAttachedView } from "../mods/hyphae-panel/attached-view.js";
import { createHyphaeClient as createInspectorClient } from "../mods/hyphae-panel/shared-client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MOD_ROOT = path.resolve(__dirname, "..");

test("parseTerminalAddress handles local, remote SSH, and empty inputs", () => {
  assert.deepEqual(parseTerminalAddress("t4g"), {
    machine: null,
    rawTid: "t4g",
    address: "t4g",
  });
  assert.deepEqual(parseTerminalAddress("maple-relay/t4g"), {
    machine: "maple-relay",
    rawTid: "t4g",
    address: "maple-relay/t4g",
  });
  assert.deepEqual(parseTerminalAddress("  cedar-desk/t12  "), {
    machine: "cedar-desk",
    rawTid: "t12",
    address: "cedar-desk/t12",
  });
  assert.deepEqual(parseTerminalAddress(""), {
    machine: null,
    rawTid: null,
    address: null,
  });
  assert.deepEqual(parseTerminalAddress(null), {
    machine: null,
    rawTid: null,
    address: null,
  });
});

test("resolveUiStateCandidates mirrors hyp-cli default and custom stateDir paths", () => {
  const def = resolveUiStateCandidates("/Users/alice", null);
  assert.deepEqual(def.dirs, [
    "/Users/alice/.config/hyphae/ui",
    "/Users/alice/.config/hyphae/state/ui",
  ]);
  assert.equal(def.files[0], "/Users/alice/.config/hyphae/ui/state.json");

  const customAbs = resolveUiStateCandidates(
    "/Users/alice",
    JSON.stringify({ stateDir: "/var/lib/hyphae" })
  );
  assert.equal(customAbs.dirs[0], "/var/lib/hyphae/ui");
  assert.equal(customAbs.dirs[1], "/Users/alice/.config/hyphae/ui");

  const customTilde = resolveUiStateCandidates(
    "/Users/alice",
    JSON.stringify({ stateDir: "~/custom-hyp" })
  );
  assert.equal(customTilde.dirs[0], "/Users/alice/custom-hyp/ui");

  const customRel = resolveUiStateCandidates(
    "/Users/alice",
    JSON.stringify({ stateDir: "state" })
  );
  assert.equal(customRel.dirs[0], "/Users/alice/.config/hyphae/state/ui");
  assert.equal(customRel.dirs[1], "/Users/alice/.config/hyphae/ui");
  assert.equal(customRel.dirs.length, 2);

  // Malformed node.json safely falls back to defaults.
  const malformed = resolveUiStateCandidates("/Users/alice", "{not json");
  assert.deepEqual(malformed.dirs, def.dirs);
});

test("resolveSessionForTerminal resolves byHerdrTerminal and rejects recycled created_ms", () => {
  const snapshot = {
    schemaVersion: 1,
    rev: 12,
    sessions: [
      {
        sessionId: "claude:old",
        harness: "claude",
        enrolled: true,
        handle: "old-agent",
        herdrTerminalId: "t4g",
        herdrCreatedMs: 1000,
        lastSeen: 1500,
        hasLiveTransport: false,
      },
      {
        sessionId: "codex:live",
        harness: "codex",
        enrolled: true,
        handle: "alice",
        herdrTerminalId: "t4g",
        herdrCreatedMs: 2000,
        lastSeen: 2500,
        hasLiveTransport: true,
      },
    ],
    byHerdrTerminal: {
      t4g: "claude:old",
    },
  };

  // Without created_ms, follows byHerdrTerminal.
  assert.equal(resolveSessionForTerminal(snapshot, "t4g")?.sessionId, "claude:old");

  // With new recycled terminal created_ms=2000, rejects stale claude:old and picks codex:live!
  assert.equal(resolveSessionForTerminal(snapshot, "t4g", 2000)?.sessionId, "codex:live");

  // With brand-new created_ms=3000 matching neither pinned session, returns null!
  assert.equal(resolveSessionForTerminal(snapshot, "t4g", 3000), null);

  assert.equal(resolveSessionById(snapshot, "codex:live")?.handle, "alice");
});

for (const surface of ["hyphae-pane", "hyphae-panel"]) {
  test(`${surface}: display identities support concurrent resumes without changing the wake target`, async () => {
    const { resolveSessionForTerminal: resolve, parseSnapshotJson: parse } =
      await import(`../mods/${surface}/shared-client.js`);
    const native = {
      sessionId: "claude:native", handle: "pm", hasLiveTransport: true,
      herdrTerminalId: "t-old", herdrCreatedMs: 1000,
      herdrTerminals: [
        { terminalId: "t-old", createdMs: 1000 },
        { terminalId: "t-new", createdMs: 2000 },
      ],
    };
    const snapshot = parse(JSON.stringify({ sessions: [native], byHerdrTerminal: { "t-old": native.sessionId } }));
    const entry = snapshot.sessions[0];
    assert.equal(resolve(snapshot, "t-old", 1000)?.sessionId, native.sessionId);
    assert.equal(resolve(snapshot, "t-new", 2000)?.sessionId, native.sessionId);
    assert.equal(entry.herdrTerminalId, "t-old", "display lookup preserves the wake identity");
    assert.equal(resolve(snapshot, "t-new", 3000), null, "recycled terminal cannot use an old connection");
    assert.equal(resolve(snapshot, "t-new"), null, "connection evidence requires terminal incarnation metadata");
    for (const [closed, pin] of [["t-old", 1000], ["t-new", 2000]]) {
      entry.herdrTerminals = native.herdrTerminals.filter((binding) => binding.terminalId !== closed);
      assert.equal(resolve(snapshot, closed, pin), null, "closed connections cannot fall back to the wake target");
      const remaining = entry.herdrTerminals[0];
      assert.equal(resolve(snapshot, remaining.terminalId, remaining.createdMs)?.sessionId, native.sessionId);
    }
    entry.herdrTerminals = [];
    assert.equal(resolve(snapshot, "t-old", 1000), null);
  });

  test(`${surface}: quick controls retain the validated display session over a stale terminal claimant`, async () => {
    const { resolveSessionForTerminal: resolve, executeSessionControl: execute } =
      await import(`../mods/${surface}/shared-client.js`);
    // Reuse the reviewer's conflicting display/wake fixture. A legacy terminal
    // selector would choose the more recently seen stale native session.
    const native = { sessionId: "claude:concurrent", herdrTerminalId: "t-old", herdrCreatedMs: 1000,
      herdrTerminals: [{ terminalId: "t-new", createdMs: 2000 }] };
    const stale = { sessionId: "claude:stale-control", herdrTerminalId: "t-new", herdrCreatedMs: 1,
      lastSeen: 99999 };
    const snapshot = { sessions: [native, stale], byHerdrTerminal: { "t-new": native.sessionId } };
    const entry = resolve(snapshot, "t-new", 2000);
    assert.equal(entry, native);
    const calls = [];
    const host = { exec: async (...args) => { calls.push(args); return { code: 0, stdout: '{"ok":true}' }; } };
    for (const machine of [null, "remote-host"]) {
      await execute(host, "focus", { rawTid: "t-new", sessionId: entry.sessionId, machine }, { enabled: true });
      const [command, args, opts] = calls.at(-1);
      assert.equal(command, "hyp");
      assert.deepEqual(args, ["session", "focus", "--session", native.sessionId, "on", "--json"]);
      assert.equal(opts.on ?? null, machine);
    }
    for (const target of [null, {}, { rawTid: "t-new" }, { handle: "stale-control" }]) {
      await assert.rejects(execute(host, "focus", target, { enabled: true }), /session/i);
    }
    assert.equal(calls.length, 2, "unresolved controls never invoke the CLI or fall back to caller identity");
    assert.equal(native.herdrTerminalId, "t-old");
    assert.equal(native.herdrCreatedMs, 1000);
  });

  test(`${surface}: terminal reuse and machine collisions fail closed`, async () => {
    const { resolveSessionForTerminal: resolve, createHyphaeClient: create } =
      await import(`../mods/${surface}/shared-client.js`);
    const old = { sessionId: "claude:old", herdrTerminals: [{ terminalId: "t1", createdMs: 1000 }] };
    const fresh = { sessionId: "claude:fresh", herdrTerminals: [{ terminalId: "t1", createdMs: 2000 }] };
    const snapshot = { sessions: [old, fresh], byHerdrTerminal: { t1: old.sessionId } };
    assert.equal(resolve(snapshot, "t1", 2000)?.sessionId, fresh.sessionId);
    old.herdrTerminals[0].createdMs = 2000;
    assert.equal(resolve(snapshot, "t1", 2000), null, "recency and winner maps cannot disambiguate native sessions");
    old.herdrTerminals[0].terminalId = "other-host/t1";
    assert.equal(resolve(snapshot, "t1", 2000, "remote-host")?.sessionId, fresh.sessionId);
    assert.equal(resolve({ sessions: [old] }, "t1", 2000), null);
    assert.equal(resolve({ sessions: [old] }, "t1", 2000, "other-host")?.sessionId, old.sessionId);
    assert.equal(resolve({ sessions: [{ sessionId: "claude:wrong", herdrTerminalId: "t2" }],
      byHerdrTerminal: { t1: "claude:wrong" } }, "t1"), null, "legacy maps cannot alias unrelated terminals");

    const other = { sessions: [{ sessionId: "claude:other", herdrTerminals: [{ terminalId: "t1", createdMs: 2000 }] }] };
    const cache = { "remote-host": { snapshot: { sessions: [fresh] } }, "other-host": { snapshot: other } };
    const client = create({
      shared: () => cache,
      terminals: () => [{ address: "t1", created_ms: 9999 },
        { address: "other-host/t1", created_ms: 2000 }, { address: "remote-host/t1", created_ms: 2000 }],
    });
    assert.equal(client.resolveTerminal("remote-host/t1").entry?.sessionId, fresh.sessionId);
    assert.equal(client.resolveTerminal("other-host/t1").entry?.sessionId, "claude:other");
    assert.equal(client.resolveTerminal("t1").entry, null);
    client.dispose();
  });
}

function attachedViewFixture({
  darwin = false, signedInodes = false, socketPath = "/test/socket", runSocketFilter,
} = {}) {
  const terms = new Map();
  const processes = new Map();
  const coreOwners = new Map();
  const corePid = 900;
  const tasks = [];
  const lookups = [];
  const cx = { spawn(fn) { tasks.push(fn(cx)); }, notify() {} };
  const addTerminal = (address, created_ms) => {
    terms.set(address, { address, state: "live", created_ms });
  };
  const attach = (address, ...args) => {
    processes.set(address, { pid: terms.get(address).created_ms, name: "hc", argv: ["/bin/hc", "attach", ...args] });
  };
  const host = {
    terminals: () => [...terms.values()],
    async exec(command, args, { on }) {
      if (command === "hc" && args[0] === "server") {
        assert.deepEqual(args, ["server", "status", "--json"]);
        return { code: 0, stdout: JSON.stringify({ pid: corePid }) };
      }
      if (command === "sh" || command === "lsof") {
        if (command === "sh" && darwin) return { code: 127 };
        const connections = [...processes].filter(([address, process]) =>
          (on ? address.startsWith(`${on}/`) : !address.includes("/")) && process.pid);
        const stdout = connections.flatMap(([address, { pid }]) => {
          const owner = coreOwners.get(address) ?? corePid;
          const direction = signedInodes ? -1 : 1;
          const clientSocket = direction * pid * 10;
          const coreSocket = clientSocket + direction;
          if (command === "lsof") {
            const client = `0x${clientSocket.toString(16)}`;
            const core = `0x${coreSocket.toString(16)}`;
            return [
              `p${pid}\0\nf3\0d${client}\0n->${core}\0\nf4\0d${client}\0n->${core}\0`,
              `p${owner}\0\nf5\0d${core}\0n/test/socket\0`,
            ];
          }
          return [
            `u_str 0 0 * ${clientSocket} * ${coreSocket} users:(("hc",pid=${pid},fd=3))`,
            `u_str 0 0 ${socketPath} ${coreSocket} * ${clientSocket} users:(("herdr-core",pid=${owner},fd=4))`,
          ];
        }).join("\n");
        return command === "sh" && runSocketFilter ? runSocketFilter(args, stdout) : { code: 0, stdout };
      }
      assert.equal(command, "hc");
      assert.deepEqual(args.slice(0, 2), ["get", "--json"]);
      const tid = args[2];
      const address = on ? `${on}/${tid}` : tid;
      lookups.push(address);
      return { code: 0, stdout: JSON.stringify({
        ...terms.get(address), address: tid, foreground: await processes.get(address),
      }) };
    },
  };
  return { terms, processes, coreOwners, lookups, tasks, cx, addTerminal, attach, view: createAttachedView(host) };
}

test("attached views follow one enrolled session across detach and retarget on the correct machine", async (t) => {
  const { view, cx, terms, processes, coreOwners, addTerminal, attach, lookups, tasks } = attachedViewFixture();
  const native = { sessionId: "claude:ops", enrolled: true, handle: "ops",
    herdrTerminals: [{ terminalId: "t1cq", createdMs: 300 }], herdrTerminalId: "t-old" };
  const legacy = { sessionId: "claude:legacy", enrolled: true, herdrTerminalId: "t2", herdrCreatedMs: 400 };
  const snapshot = { sessions: [native, legacy] };
  const a = "remote-user/t1hk";
  const b = "remote-user/t1kd";
  const inner = "remote-user/t1cq";
  addTerminal(a, 100);
  addTerminal(b, 200);
  addTerminal(inner, 300);
  addTerminal("remote-user/t2", 400);
  addTerminal("t1cq", 300);
  addTerminal("other-user/t1cq", 300);
  attach(a, "t1cq");
  attach(b, "--observe", "t1cq", "--history", "10");

  let now = 100_000;
  t.mock.method(Date, "now", () => now);
  const refresh = async (address) => {
    view.refresh(address, snapshot, cx);
    await Promise.all(tasks.splice(0));
    return view.resolve(address, snapshot);
  };
  assert.deepEqual(await refresh(a), { via: inner, entry: native });
  assert.deepEqual(await refresh(b), { via: inner, entry: native });
  assert.equal(native.herdrTerminalId, "t-old", "wake target is preserved");
  assert.equal(native.enrolled, true);
  assert.deepEqual(lookups, [a, b]);

  coreOwners.set(b, 901);
  now += 10_000;
  assert.equal(await refresh(b), null, "a client connected to another core cannot borrow the same bare ID");
  coreOwners.delete(b);

  processes.delete(b);
  terms.get(b).title = "hc attach t1cq";
  terms.get(b).argv = ["hc", "attach", "t1cq"];
  now += 10_000;
  assert.equal(await refresh(b), null, "detach clears the view despite matching title and launch command");
  attach(b, "t2");
  now += 10_000;
  assert.deepEqual(await refresh(b), { via: "remote-user/t2", entry: legacy });
  terms.get("remote-user/t2").created_ms += 1;
  assert.equal(view.resolve(b, snapshot), null, "a recycled target immediately invalidates the association");
  now += 10_000;
  assert.equal(await refresh(b), null, "the stale legacy binding does not follow the recycled terminal");

  attach(b, "other-user/t1cq");
  now += 10_000;
  assert.equal(await refresh(b), null, "a machine-qualified target on the remote core is not an app alias");
  attach(b, "t1cq");
  terms.delete(inner);
  now += 10_000;
  assert.equal(await refresh(b), null, "other cores' live terminals with the same ID and timestamp cannot stand in");
});

test("Linux attachment accepts signed inode output and a socket path containing spaces and numbers", async () => {
  const { view, cx, addTerminal, attach, tasks } = attachedViewFixture({
    signedInodes: true, socketPath: "/test/build 123 socket/core.sock",
  });
  const session = { sessionId: "claude:fixture", enrolled: true, herdrTerminalId: "t2", herdrCreatedMs: 200 };
  const snapshot = { sessions: [session] };
  addTerminal("t1", 100);
  addTerminal("t2", 200);
  attach("t1", "--", "t2");
  view.refresh("t1", snapshot, cx);
  await Promise.all(tasks);
  assert.deepEqual(view.resolve("t1", snapshot), { via: "t2", entry: session });
});

test("Linux attachment limits a busy host's socket table before parsing in the mod", {
  skip: process.platform === "win32",
}, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hyphae-attachment-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, "ss"), "#!/bin/sh\n/bin/cat \"$HYP_TEST_SOCKET_TABLE\"\n", { mode: 0o700 });
  const table = path.join(dir, "sockets");
  const irrelevant = 'u_str 0 0 * 10000 * 10001 users:(("other",pid=9000,fd=3))\n';
  let shellResult;
  let relevantRows;
  const { view, cx, addTerminal, attach, tasks } = attachedViewFixture({
    runSocketFilter(args, stdout) {
      relevantRows = stdout;
      fs.writeFileSync(table, irrelevant.repeat(20_000) + stdout);
      shellResult = spawnSync("sh", args, {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${dir}${path.delimiter}${process.env.PATH}`,
          HYP_TEST_SOCKET_TABLE: table,
        },
      });
      return { code: shellResult.status, stdout: shellResult.stdout };
    },
  });
  const session = { sessionId: "claude:fixture", enrolled: true, herdrTerminalId: "t2", herdrCreatedMs: 200 };
  const snapshot = { sessions: [session] };
  addTerminal("t1", 100);
  addTerminal("t2", 200);
  attach("t1", "t2");
  view.refresh("t1", snapshot, cx);
  await Promise.all(tasks);
  assert.equal(shellResult?.status, 0);
  assert.equal(shellResult.stdout.trimEnd(), relevantRows);
  assert.deepEqual(view.resolve("t1", snapshot), { via: "t2", entry: session });
});

test("the pane and inspector share scoped snapshots across restarts and remote tab switches", {
  skip: process.platform === "win32" || spawnSync("jq", ["--version"]).status !== 0,
}, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hyphae-inspector-snapshot-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, "hyp"), "#!/bin/sh\n/bin/cat \"$HYP_TEST_SNAPSHOT\"\n", { mode: 0o700 });
  const snapshotFile = path.join(dir, "snapshot");
  const lead = { sessionId: "lead", enrolled: true, counts: { subscriptions: 6 },
    herdrTerminalId: "t1d", herdrCreatedMs: 100, herdrTerminals: [] };
  const ops = { sessionId: "ops", enrolled: true,
    herdrTerminalId: "t1mm", herdrCreatedMs: 200, herdrTerminals: [] };
  const competing = { sessionId: "competing", herdrTerminals: [{ terminalId: "t1mm", createdMs: 300 }] };
  const other = { sessionId: "other", herdrTerminalId: " t1mm ", herdrCreatedMs: 300 };
  const wrongMachine = { ...competing, herdrTerminals: [{ terminalId: "other/t1mm", createdMs: 300 }] };
  const writeSnapshot = (sessions) => fs.writeFileSync(snapshotFile, JSON.stringify({
    ok: true, data: { sessions, byHerdrTerminal: { t1d: "lead", t1mm: "ops", t1cq: "ops" } },
  }));
  writeSnapshot([lead, ops]);
  const tasks = [];
  const requests = [];
  const store = new Map();
  const terms = [
    { address: "remote/t1d", state: "live", created_ms: 100 },
    { address: "remote/t1mm", state: "live", created_ms: 300 },
    { address: "other/t1mm", state: "live", created_ms: 300 },
  ];
  const cx = { spawn(fn) { tasks.push(fn(cx)); }, notify() {} };
  const host = {
    shared: (key) => store.get(key),
    setShared: (key, value) => store.set(key, value),
    terminals: () => terms,
    exec: async (command, args, { on }) => {
      requests.push([on, JSON.parse(args.at(-1))]);
      const { status, stdout, stderr } = spawnSync(command, args, {
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: dir + path.delimiter + process.env.PATH,
          HYP_TEST_SNAPSHOT: snapshotFile,
        },
      });
      return { code: status, stdout, stderr };
    },
  };
  const pane = createHyphaeClient(host, { compactRemote: true });
  const panel = createInspectorClient(host, { compactRemote: true });
  t.after(() => { pane.dispose(); panel.dispose(); });
  pane.ensureRemoteFresh("remote", cx);
  panel.ensureRemoteFresh("remote", cx);
  await Promise.all(tasks.splice(0));
  assert.deepEqual(requests, [["remote", { t1d: 100, t1mm: 300 }]]);
  for (const client of [pane, panel]) {
    assert.equal(client.resolveTerminal("remote/t1d").entry, null, "an exact wake pin cannot replace a closed binding");
    assert.equal(client.resolveTerminal("remote/t1mm").entry, null, "the ops wake pin describes the old incarnation");
  }

  lead.herdrTerminals = [{ terminalId: "t1d", createdMs: 100 }];
  ops.herdrTerminals = [{ terminalId: "t1cq", createdMs: 200 }, { terminalId: "remote/t1mm", createdMs: 300 }];
  writeSnapshot([lead, ops, wrongMachine]);
  panel.ensureRemoteFresh("remote", cx, true);
  await Promise.all(tasks.splice(0));
  for (const client of [pane, panel]) {
    const snapshot = client.getSnapshot("remote");
    assert.deepEqual(snapshot.sessions, [lead, ops], "keep every binding on the selected session");
    assert.equal(Object.hasOwn(snapshot.byHerdrTerminal, "t1cq"), false);
    assert.equal(client.resolveTerminal("remote/t1d").entry?.counts.subscriptions, 6);
    assert.equal(client.resolveTerminal("remote/t1mm").entry?.sessionId, "ops");
  }

  writeSnapshot([other]);
  pane.ensureRemoteFresh("other", cx);
  await Promise.all(tasks.splice(0));
  assert.equal(panel.resolveTerminal("other/t1mm").entry?.sessionId, "other");
  assert.equal(panel.resolveTerminal("remote/t1mm").entry?.sessionId, "ops");

  const delayed = Promise.withResolvers();
  const closingPane = createHyphaeClient({ ...host, exec: () => delayed.promise }, { compactRemote: true });
  closingPane.ensureRemoteFresh("remote", cx, true);
  const oldFetch = tasks.pop();
  closingPane.dispose();
  writeSnapshot([lead, ops]);
  panel.ensureRemoteFresh("remote", cx, true);
  await Promise.all(tasks.splice(0));
  assert.equal(requests.length, 4, "a remounted view can refresh after the old fetch owner closes");
  delayed.resolve({ code: 0, stdout: '{"ok":true,"data":{"sessions":[]}}' });
  await oldFetch;
  assert.equal(panel.resolveTerminal("remote/t1mm").entry?.sessionId, "ops", "a closed pane cannot overwrite the new snapshot");

  writeSnapshot([lead, ops, competing]);
  panel.ensureRemoteFresh("remote", cx, true);
  await Promise.all(tasks.splice(0));
  assert.equal(pane.resolveTerminal("remote/t1mm").entry, null, "keep competing claims even if unenrolled");
  const start = requests.length;
  terms[1].created_ms = 400;
  assert.equal(panel.getSnapshot("remote"), null, "recycling an ID invalidates a prior scope");
  pane.ensureRemoteFresh("remote", cx);
  await Promise.all(tasks.splice(0));
  assert.deepEqual(requests.slice(start), [["remote", { t1d: 100, t1mm: 400 }]]);
  assert.equal(panel.resolveTerminal("remote/t1mm").entry, null);
  assert.equal(panel.resolveTerminal("other/t1mm").entry?.sessionId, "other");
});

test("nested attachments require exact, unique live pins and discard superseded probes", async () => {
  const { view, cx, addTerminal, attach, processes, coreOwners, tasks } = attachedViewFixture({ darwin: true });
  const session = { sessionId: "claude:inner", enrolled: true, herdrTerminalId: "t3", herdrCreatedMs: 300 };
  const snapshot = { sessions: [session] };
  addTerminal("t1", 100);
  addTerminal("t2", 200);
  addTerminal("t3", 300);
  attach("t1", "t2");
  attach("t2", "t3");
  processes.get("t1").argv.splice(1, 0, "--json");
  const refresh = async (data = snapshot) => {
    view.refresh("t1", data, cx, true);
    await Promise.all(tasks.splice(0));
    return view.resolve("t1", data);
  };
  assert.deepEqual(await refresh(), { via: "t3", entry: session });
  coreOwners.set("t2", 901);
  assert.equal(await refresh(), null, "a nested link to a different core fails on Darwin too");
  coreOwners.delete("t2");
  assert.equal(await refresh({ sessions: [session, { ...session, sessionId: "claude:duplicate" }] }), null);
  assert.equal(await refresh({ sessions: [{ ...session, herdrCreatedMs: undefined }] }), null);
  assert.equal(await refresh({ sessions: [{ ...session, herdrTerminals: [] }] }), null);
  attach("t2", "t1");
  assert.equal(await refresh(), null, "a cycle has no attached session");

  const pending = Promise.withResolvers();
  processes.set("t1", pending.promise);
  view.refresh("t1", snapshot, cx, true);
  view.refresh("t3", snapshot, cx, true);
  pending.resolve({ pid: 123, name: "hc", argv: ["hc", "attach", "t3"] });
  await Promise.all(tasks);
  assert.equal(view.resolve("t1", snapshot), null, "a late reply cannot restore the old selection");
});

test("panel selection cannot bypass terminal incarnation or native-session ambiguity checks", async () => {
  const hooks = moduleApi.registerHooks({
    resolve(specifier, context, nextResolve) {
      if (["herdr", "gpui-kit", "gpui-base"].includes(specifier)) {
        return { url: `hyphae-target:${specifier}`, shortCircuit: true };
      }
      return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
      const sources = {
        "hyphae-target:gpui-kit": "export class View {} export const div=()=>null, svg=()=>null, image=()=>null;",
        "hyphae-target:gpui-base": "export class InputState {} export class Input {} export class ScrollHandle {} export const v_flex=()=>null, h_flex=()=>null;",
        "hyphae-target:herdr": `
          export const state={focus:{tab:"lead",terminal:"remote-host/t1"},selection:null};
          export const focused=()=>state.focus, terminals=()=>[],
            layout=()=>null, props=()=>null, run=()=>null, theme=()=>null, home=()=>null,
            readTextFile=()=>null, watchFolder=()=>null, closeOverlay=()=>null,
            shared=()=>state.selection, setShared=()=>null, checking=()=>false, nextCommand=()=>null;
          export const calls=[];
          export const exec=async (...args)=>{calls.push(args); return {code:0, stdout:'{"ok":true}'};};
        `,
      };
      if (sources[url]) return { format: "module", shortCircuit: true, source: sources[url] };
      return nextLoad(url, context);
    },
  });
  try {
    const { default: Panel } = await import("../mods/hyphae-panel/main.js?terminal-identity");
    const panel = new Panel();
    panel.lastFocusedTab = "lead";
    panel.lastFocusedTerminal = "remote-host/t1";
    panel.overrideTerminal = "remote-host/t1";
    panel.overrideSessionId = "claude:stale";
    const snapshot = { daemon: { online: true }, sessions: [{ sessionId: "claude:stale", herdrTerminalId: "t1" }] };
    panel.client = { resolveTerminal: () => ({ machine: "remote-host", address: "remote-host/t1", rawTid: "t1", entry: null, snapshot }) };
    assert.equal(panel.resolveTarget().sessionId, null, "a stale pinned selection cannot re-enable session controls");
    const { calls, state } = await import("hyphae-target:herdr");
    const tasks = [];
    const cx = { notify() {}, spawn(fn) { tasks.push(fn(this)); } };
    panel.runAction("focus", { enabled: true }, "Focused", cx);
    assert.equal(tasks.length, 0, "an unresolved terminal must not schedule a control");
    assert.equal(calls.length, 0);
    assert.equal(panel.statusError, "No active Hyphae session selected.");
    const entry = { sessionId: "claude:current", herdrTerminals: [{ terminalId: "t1", createdMs: 2000 }] };
    panel.client.resolveTerminal = () => ({ machine: "remote-host", address: "remote-host/t1", rawTid: "t1", entry, snapshot });
    assert.equal(panel.resolveTarget().sessionId, entry.sessionId);
    panel.client.refreshNow = async () => {};
    const actions = [
      ["focus", { enabled: true }], ["mute", { pattern: "*" }],
      ["unmute", { pattern: "*" }], ["rule", { target: "bob/rev", delivery: "notify" }],
      ["unsubscribe", { id: "sub_01" }], ["leave", { channel: "#ops" }],
    ];
    for (const [action, payload] of actions) {
      panel.runAction(action, payload, "Done", cx);
      await tasks.at(-1);
      const [command, args, opts] = calls.at(-1);
      assert.equal(command, "hyp");
      assert.deepEqual(args.slice(0, 4), ["session", action, "--session", entry.sessionId]);
      assert.equal(args.includes("--herdr-terminal"), false);
      assert.equal(opts.on, "remote-host", "native session selectors stay scoped to the selected machine");
      assert.equal(panel.statusError, null);
    }

    const fixture = attachedViewFixture();
    fixture.addTerminal("remote-host/t1", 2000);
    fixture.addTerminal("remote-host/t2", 1000);
    fixture.attach("remote-host/t1", "t2");
    snapshot.sessions.push({ sessionId: "claude:mirrored", enrolled: true, herdrTerminalId: "t2", herdrCreatedMs: 1000 });
    panel.attachedView = fixture.view;
    fixture.view.refresh("remote-host/t1", snapshot, fixture.cx);
    await Promise.all(fixture.tasks);
    panel.overrideSessionId = null;
    assert.equal(panel.resolveTarget().sessionId, entry.sessionId, "direct enrollment takes precedence");
    panel.client.resolveTerminal = () => ({ machine: "remote-host", address: "remote-host/t1", rawTid: "t1", entry: null, snapshot });
    assert.equal(panel.resolveTarget().sessionId, "claude:mirrored");
    assert.equal(panel.resolveTarget().via, "remote-host/t2");
    for (const [action, payload] of actions) panel.runAction(action, payload, "Done", cx);
    assert.equal(calls.length, actions.length, "no mirrored action reaches the exec boundary");
    panel.overrideSessionId = "claude:stale";
    assert.equal(panel.resolveTarget().sessionId, null, "a stale session pin cannot select a mirrored session");

    panel.lastSelectedAt = 0;
    state.selection = { terminal: "remote-host/t2", sessionId: "claude:mirrored",
      tab: "lead", focusedTerminal: "remote-host/t1", at: 1 };
    panel.syncExternalSelection();
    assert.equal(panel.overrideTerminal, "remote-host/t2", "a click on a sibling pane can select it");
    state.focus = { tab: "ops", terminal: "remote-host/t3" };
    panel.resolveTarget();
    assert.equal(panel.overrideTerminal, null, "switching tabs clears the prior pill selection");
    state.focus = { tab: "other", terminal: "other-host/t1" };
    const remounted = new Panel();
    remounted.lastSelectedAt = 0;
    remounted.syncExternalSelection();
    assert.equal(remounted.overrideTerminal, undefined, "a remounted dock ignores another tab's saved pill selection");
  } finally {
    hooks.deregister();
  }
});

test("formatPillMetrics hides plain shells and formats enrolled, queued, focus, muted, and quarantined states", () => {
  // Unenrolled with 0 subs & 0 queued -> hidden (zero visual clutter)
  const plain = formatPillMetrics({
    enrolled: false,
    handle: null,
    counts: { subscriptions: 0, queued: 0, quarantined: 0 },
  });
  assert.equal(plain.visible, false);
  assert.equal(formatPillMetrics(null).visible, false);

  // Enrolled idle
  const idle = formatPillMetrics({
    enrolled: true,
    handle: "alice",
    focusMode: false,
    mutedAll: false,
    counts: { subscriptions: 3, queued: 0, quarantined: 0 },
  });
  assert.equal(idle.visible, true);
  assert.equal(idle.tone, "active");
  assert.equal(idle.compactLabel, "3s");
  assert.equal(idle.mediumLabel, "3s");
  assert.equal(idle.wideLabel, "@alice · 3 subs");
  assert.equal(idle.alertLabel, null);

  // Queued + Focus Mode
  const queuedFocus = formatPillMetrics({
    enrolled: true,
    handle: "alice",
    focusMode: true,
    mutedAll: false,
    counts: { subscriptions: 3, queued: 2, quarantined: 0 },
  });
  assert.equal(queuedFocus.visible, true);
  assert.equal(queuedFocus.tone, "queued");
  assert.equal(queuedFocus.chip, "focus");
  assert.equal(queuedFocus.compactLabel, "3·2");
  assert.equal(queuedFocus.mediumLabel, "focus · 3s · 2q");
  assert.equal(queuedFocus.wideLabel, "@alice · FOCUS · 3 subs · 2 queued");

  // Quarantined alert overrides tone and sets ⚠ N badge
  const quarantined = formatPillMetrics({
    enrolled: true,
    handle: "alice\u001b[31m\x07",
    focusMode: false,
    mutedAll: true,
    counts: { subscriptions: 1, queued: 0, quarantined: 2 },
  });
  assert.equal(quarantined.tone, "alert");
  assert.equal(quarantined.chip, "muted");
  assert.equal(quarantined.alertLabel, "⚠ 2");
  assert.equal(quarantined.handle, "alice");
  assert.ok(!quarantined.wideLabel.includes("\u001b"));

  // U3: daemon.quarantinedGlobal surfaces on the pill even when session.counts.quarantined === 0
  const globalQuarantined = formatPillMetrics(
    {
      enrolled: true,
      handle: "alice",
      counts: { subscriptions: 1, queued: 0, quarantined: 0 },
    },
    { quarantinedGlobal: 4 }
  );
  assert.equal(globalQuarantined.visible, true);
  assert.equal(globalQuarantined.quarantined, 4);
  assert.equal(globalQuarantined.tone, "alert");
  assert.equal(globalQuarantined.alertLabel, "⚠ 4");
  assert.equal(
    getEffectiveQuarantinedCount({ counts: { quarantined: 1 } }, { daemon: { quarantinedGlobal: 3 } }),
    3
  );
  assert.equal(
    getEffectiveQuarantinedCount({ counts: { quarantined: 5 } }, { daemon: { quarantinedGlobal: 2 } }),
    5
  );

  // U15: linked bridges surface in the Herdr pane pill across density modes
  const bridged = formatPillMetrics({
    enrolled: true,
    handle: "integration-tests",
    bridges: ["telegram:\u001b[31mpersonal\u001b[0m"],
    counts: { bridges: 1, subscriptions: 0, queued: 0, quarantined: 0 },
  });
  assert.equal(bridged.visible, true);
  assert.equal(bridged.bridges, 1);
  assert.equal(bridged.bridgeSummary, "telegram:personal");
  assert.equal(bridged.compactLabel, "telegram");
  assert.equal(bridged.mediumLabel, "telegram:personal");
  assert.equal(bridged.wideLabel, "@integration-tests · telegram:personal");
  assert.ok(!bridged.wideLabel.includes("\u001b"));

  const multiBridged = formatPillMetrics({
    enrolled: false,
    handle: null,
    bridges: ["telegram:personal", "slack:ops"],
    counts: { bridges: 2, subscriptions: 1, queued: 0, quarantined: 0 },
  });
  assert.equal(multiBridged.visible, true);
  assert.equal(multiBridged.bridgeSummary, "telegram:personal +1");
  assert.equal(multiBridged.compactLabel, "2b·1s");
  assert.equal(multiBridged.mediumLabel, "telegram:personal +1 · 1s");
  assert.equal(multiBridged.wideLabel, "telegram:personal +1 · 1 sub");
});

test("anti-body-leakage invariant: parseSnapshotJson strips body/text/payload/secret keys", () => {
  const dirty = JSON.stringify({
    ok: true,
    command: "inspect",
    data: {
      schemaVersion: 1,
      rev: 7,
      updatedAt: 1795588123456,
      daemon: {
        online: true,
        nodeId: "alice@mac",
        secret: "SUPER_SECRET_KEY",
      },
      sessions: [
        {
          sessionId: "claude:1",
          enrolled: true,
          handle: "alice",
          token: "hp2p1_never_leak",
          counts: { subscriptions: 1, queued: 1, quarantined: 0 },
          details: {
            queuedItems: [
              {
                receipt: "rcpt_1",
                kind: "message",
                source: "bob/rev",
                body: "SECRET_MESSAGE_BODY",
                text: "SECRET_TEXT",
                payload: { leak: true },
              },
            ],
          },
        },
      ],
      byHerdrTerminal: { t4g: "claude:1" },
    },
  });

  const snap = parseSnapshotJson(dirty);
  assert.ok(snap);
  const serialized = JSON.stringify(snap);
  for (const sentinel of [
    "SUPER_SECRET_KEY",
    "hp2p1_never_leak",
    "SECRET_MESSAGE_BODY",
    "SECRET_TEXT",
  ]) {
    assert.ok(!serialized.includes(sentinel), `Leaked sentinel: ${sentinel}`);
  }
  assert.equal(snap.sessions[0].details.queuedItems[0].source, "bob/rev");
});

test("sanitizeUiText, stripControlChars, and qualifyChannelTarget preserve long control values without truncation (U2 & U9)", () => {
  assert.equal(sanitizeUiText("\u001b[1;31malice\u001b[0m\r\n\t"), "alice");
  assert.equal(sanitizeUiText("\u001b]8;;https://evil.test\u0007click\u001b]8;;\u0007"), "click");
  assert.equal(withAlpha("#33aa66", "26"), "#33aa6626");
  assert.equal(withAlpha("#33aa6680", "26"), "#33aa6680");

  // Long patterns (>120 chars) keep full length under stripControlChars while stripping ANSI/BiDi
  const longPattern = `#very-long-channel-${"a".repeat(140)}`;
  assert.equal(stripControlChars(`\u001b[31m${longPattern}\u202e\u001b[0m`), longPattern);
  assert.ok(!stripControlChars(longPattern).includes("…"));
  assert.ok(sanitizeUiText(longPattern, 64).endsWith("…"));

  // U2: qualifyChannelTarget always qualifies local & remote channels without double-prefixing
  assert.equal(qualifyChannelTarget("alice@macbook", "#ops", "alice@macbook"), "alice@macbook/#ops");
  assert.equal(qualifyChannelTarget("local", "#ops", "alice@macbook"), "local/#ops");
  assert.equal(qualifyChannelTarget("", "#ops", "alice@macbook"), "alice@macbook/#ops");
  assert.equal(qualifyChannelTarget("", "#ops", ""), "local/#ops");
  assert.equal(qualifyChannelTarget("acme-hub", "#release", "alice@macbook"), "acme-hub/#release");
  assert.equal(qualifyChannelTarget("local", "acme-hub/#release", "alice@macbook"), "acme-hub/#release");
  assert.equal(qualifyChannelTarget("local", longPattern, "alice@macbook"), `local/${longPattern}`);
});

test("buildSessionControlArgs generates exact hyp session CLI argv", () => {
  assert.deepEqual(
    buildSessionControlArgs("focus", { sessionId: "claude:abc" }, { enabled: true }),
    ["session", "focus", "--session", "claude:abc", "on", "--json"]
  );
  assert.deepEqual(
    buildSessionControlArgs("mute", { sessionId: "claude:abc" }, { pattern: "*", scope: "session" }),
    ["session", "mute", "--session", "claude:abc", "--json", "*"]
  );
  assert.deepEqual(
    buildSessionControlArgs("unmute", { sessionId: "claude:abc" }, { pattern: "-weird", scope: "connector" }),
    ["session", "unmute", "--session", "claude:abc", "--scope", "connector", "--json", "--", "-weird"]
  );
  assert.deepEqual(
    buildSessionControlArgs("rule", { sessionId: "claude:abc" }, { target: "bob/rev", delivery: "interrupt" }),
    ["session", "rule", "--session", "claude:abc", "--json", "bob/rev", "interrupt"]
  );
  assert.deepEqual(
    buildSessionControlArgs("unsubscribe", { sessionId: "claude:abc" }, { id: "sub_01" }),
    ["session", "unsubscribe", "--session", "claude:abc", "--json", "sub_01"]
  );
  assert.deepEqual(
    buildSessionControlArgs("leave", { sessionId: "claude:abc" }, { channel: "#ops" }),
    ["session", "leave", "--session", "claude:abc", "--json", "#ops"]
  );
});

test("relative age formatting", () => {
  const now = 1_700_000_000_000;
  assert.equal(formatRelativeAge(now - 2000, now), "now");
  assert.equal(formatRelativeAge(now - 15_000, now), "15s");
  assert.equal(formatRelativeAge(now - 180_000, now), "3m");
});

test("createHyphaeClient cancels watchFolder cleanly on dispose and deduplicates remote fetches", async () => {
  let cancelled = 0;
  let resolveWatch;
  const watchPromise = new Promise((resolve) => {
    resolveWatch = resolve;
  });
  watchPromise.cancel = () => {
    cancelled += 1;
    resolveWatch([]);
  };

  const sharedStore = {};
  let execCalls = 0;
  let localPresent = true;
  const host = {
    home: () => "/Users/alice",
    readTextFile: async (p) => {
      if (localPresent && p.endsWith("/ui/state.json")) {
        return JSON.stringify({
          schemaVersion: 1,
          rev: 3,
          sessions: [{ sessionId: "claude:1", enrolled: true, handle: "alice", herdrTerminalId: "t4g" }],
          byHerdrTerminal: { t4g: "claude:1" },
        });
      }
      return null;
    },
    watchFolder: () => watchPromise,
    exec: async (_cmd, _args, opts) => {
      execCalls += 1;
      assert.equal(opts.on, "maple-relay");
      return {
        code: 0,
        stdout: JSON.stringify({
          ok: true,
          data: {
            schemaVersion: 1,
            rev: 9,
            sessions: [{ sessionId: "codex:r1", enrolled: true, handle: "remote-bob", herdrTerminalId: "t2" }],
            byHerdrTerminal: { t2: "codex:r1" },
          },
        }),
        stderr: "",
      };
    },
    shared: (k) => sharedStore[k],
    setShared: (k, v) => {
      sharedStore[k] = v;
    },
    terminals: () => [{ address: "t4g", created_ms: 100 }],
  };

  const pendingTasks = [];
  const fakeCx = {
    notify: () => {},
    spawn: (fn) => {
      pendingTasks.push(fn(fakeCx));
    },
  };

  const client = createHyphaeClient(host);
  client.ensureLocal(fakeCx);
  // Wait a microtask tick for loadLocalOnce() to populate localSnapshot.
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(client.resolveTerminal("t4g").entry?.handle, "alice");

  // Trigger two concurrent remote refreshes -> must dedup to 1 exec call!
  client.ensureRemoteFresh("maple-relay", fakeCx, false);
  client.ensureRemoteFresh("maple-relay", fakeCx, false);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(execCalls, 1);
  assert.equal(client.resolveTerminal("maple-relay/t2").entry?.handle, "remote-bob");

  localPresent = false;
  await client.refreshNow(null, fakeCx);
  assert.equal(client.getSnapshot(), null);

  // Dispose must call watch.cancel() cleanly.
  client.dispose();
  await Promise.allSettled(pendingTasks);
  assert.equal(cancelled, 1);
});

for (const modName of ["hyphae-pane", "hyphae-panel"]) {
  test(`${modName}: timer recovers a delivered row after a missed folder notification`, async (t) => {
    const { createHyphaeClient: makeClient } = await import(`../mods/${modName}/shared-client.js`);
    let now = 1_700_000_000_000;
    t.mock.method(Date, "now", () => now);
    const session = {
      sessionId: "claude:lead",
      herdrTerminalId: "t1",
      herdrCreatedMs: 100,
      counts: { queued: 1 },
      details: { queuedItems: [{
        receipt: "receipt-1", source: "node/builder", receivedAt: now - 3_600_000,
      }] },
    };
    let disk = { rev: 1, sessions: [session], byHerdrTerminal: { t1: session.sessionId } };
    let reads = 0;
    let watchCalls = 0;
    let settleWatch;
    const tasks = [];
    const cx = { notify() {}, spawn(fn) { tasks.push(fn(cx)); } };
    const tick = () => new Promise((resolve) => setImmediate(resolve));
    const client = makeClient({
      home: () => "/sanitized",
      readTextFile: async (file) => {
        if (!file.endsWith("/ui/state.json")) return null;
        reads += 1;
        return JSON.stringify(disk);
      },
      watchFolder: () => {
        watchCalls += 1;
        const watch = new Promise((resolve) => { settleWatch = resolve; });
        watch.cancel = () => settleWatch([]);
        return watch;
      },
      terminals: () => [{ address: "t1", created_ms: 100 }],
    });
    try {
      client.ensureLocal(cx);
      await tick();
      const stale = client.resolveTerminal("t1").entry;
      assert.equal(stale.counts.queued, 1);
      assert.equal(formatRelativeAge(stale.details.queuedItems[0].receivedAt, now), "1h");

      // The daemon acknowledges the row and replaces its projection, but the
      // pending folder watch never resolves. Selection and terminal identity stay fixed.
      disk = { ...disk, rev: 2, sessions: [{ ...session, counts: { queued: 0 }, details: { queuedItems: [] } }] };
      now += 9_999;
      client.ensureLocal(cx);
      await tick();
      assert.equal(reads, 1, "renders before the recovery interval must not reread disk");
      now += 1;
      client.ensureLocal(cx);
      client.ensureLocal(cx);
      await tick();
      assert.equal(client.resolveTerminal("t1").entry.counts.queued, 0);
      assert.deepEqual(client.resolveTerminal("t1").entry.details.queuedItems, []);
      assert.deepEqual(client.getSnapshot(), parseSnapshotJson(JSON.stringify(disk)));
      assert.equal(reads, 2, "concurrent recovery requests share the in-flight read");
      assert.equal(watchCalls, 1, "recovery preserves the pending watcher");

      // Healthy notifications still refresh immediately, before the next timer.
      disk = { ...disk, rev: 3, sessions: [session] };
      settleWatch(["/sanitized/.config/hyphae/ui/state.json"]);
      await tick();
      assert.deepEqual(client.getSnapshot(), parseSnapshotJson(JSON.stringify(disk)));
      assert.equal(client.resolveTerminal("t1").entry.counts.queued, 1);
    } finally {
      client.dispose();
      await Promise.all(tasks);
    }
    now += 10_000;
    const readsAtDispose = reads;
    client.ensureLocal(cx);
    await tick();
    assert.equal(reads, readsAtDispose, "disposed clients must not schedule recovery");
  });
}

test("U5: multiple pane clients sharing shared() deduplicate in-flight remote SSH fetches via hyphae.remoteInFlight", async () => {
  const sharedStore = {};
  let execCalls = 0;
  let resolveExec;
  const execPromise = new Promise((resolve) => {
    resolveExec = resolve;
  });

  const makeHost = () => ({
    home: () => "/Users/alice",
    readTextFile: async () => null,
    watchFolder: () => {
      const p = new Promise(() => {});
      p.cancel = () => {};
      return p;
    },
    exec: async (_cmd, _args, opts) => {
      execCalls += 1;
      assert.equal(opts.on, "maple-relay");
      return execPromise;
    },
    shared: (k) => sharedStore[k],
    setShared: (k, v) => {
      sharedStore[k] = v;
    },
    terminals: () => [],
  });

  const pendingTasks = [];
  const fakeCx = {
    notify: () => {},
    spawn: (fn) => {
      pendingTasks.push(fn(fakeCx));
    },
  };

  // Simulate 3 separate panes on SSH host `maple-relay` starting up simultaneously!
  const paneA = createHyphaeClient(makeHost());
  const paneB = createHyphaeClient(makeHost());
  const paneC = createHyphaeClient(makeHost());

  paneA.ensureRemoteFresh("maple-relay", fakeCx, false);
  // Lock MUST be written synchronously BEFORE exec completes so panes B & C dedup immediately!
  assert.equal(typeof sharedStore["hyphae.remoteInFlight"]?.["maple-relay"], "number");

  paneB.ensureRemoteFresh("maple-relay", fakeCx, false);
  paneC.ensureRemoteFresh("maple-relay", fakeCx, false);
  assert.equal(execCalls, 1, "3 panes on the same SSH host must share ONE in-flight exec");

  resolveExec({
    code: 0,
    stdout: JSON.stringify({
      ok: true,
      data: {
        schemaVersion: 1,
        rev: 15,
        daemon: { online: true, nodeId: "maple-relay", quarantinedGlobal: 0 },
        sessions: [{ sessionId: "claude:r1", enrolled: true, handle: "remote-alice", herdrTerminalId: "t2" }],
        byHerdrTerminal: { t2: "claude:r1" },
      },
    }),
    stderr: "",
  });
  await Promise.allSettled(pendingTasks);

  // Lock must be released after completion, and all panes resolve the shared cached snapshot.
  assert.equal(sharedStore["hyphae.remoteInFlight"]?.["maple-relay"], undefined);
  assert.equal(paneA.resolveTerminal("maple-relay/t2").entry?.handle, "remote-alice");
  assert.equal(paneB.resolveTerminal("maple-relay/t2").entry?.handle, "remote-alice");
  assert.equal(paneC.resolveTerminal("maple-relay/t2").entry?.handle, "remote-alice");

  // Stale in-flight lock older than TTL must automatically recover instead of deadlocking!
  sharedStore["hyphae.remoteCache"] = {};
  sharedStore["hyphae.remoteInFlight"] = { "maple-relay": Date.now() - 30_000 };
  paneB.ensureRemoteFresh("maple-relay", fakeCx, false);
  assert.equal(execCalls, 2, "expired stale in-flight lock must allow a fresh remote fetch");

  paneA.dispose();
  paneB.dispose();
  paneC.dispose();
});

test("Herdr pill and inspector integrate with the layout", async (t) => {
  const calls = { setShared: [], run: [], openOverlay: [], closeOverlay: [] };
  const runtime = {};
  let mockProps = {};
  let mockLayout = {
    id: "root",
    children: [
      {
        id: "panel",
        hidden: true,
        children: [{ id: "panel-body", active: "files", children: [{ id: "files" }] }],
      },
    ],
  };

  // Register lightweight in-memory hooks for virtual Herdr modules in Node 24.
  const hooks = moduleApi.registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === "gpui-kit" || specifier === "gpui-base" || specifier === "herdr") {
        return { url: `hyphae-mock:${specifier}`, shortCircuit: true };
      }
      return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
      if (url === "hyphae-mock:gpui-kit") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            function makeEl(tag, extra = {}) {
              const node = { tag, props: { ...extra }, nodes: [], handlers: {} };
              const proxy = new Proxy(node, {
                get(target, prop) {
                  if (prop in target) return target[prop];
                  if (prop === "when") return (cond, fn) => (cond ? fn(proxy) : proxy);
                  if (prop === "child") return (c) => { target.nodes.push(c); return proxy; };
                  if (prop === "children") return (arr) => { target.nodes.push(...arr); return proxy; };
                  if (prop === "on_click") return (fn) => { target.handlers.click = fn; return proxy; };
                  if (prop === "on_mouse_down") return (_b, fn) => { target.handlers.mouseDown = fn; return proxy; };
                  return (...args) => { target.props[prop] = args; return proxy; };
                }
              });
              return proxy;
            }
            export class View {}
            export const div = () => makeEl("div");
            export const svg = (p) => makeEl("svg", { path: p });
            export const image = (p) => makeEl("image", { path: p });
          `,
        };
      }
      if (url === "hyphae-mock:gpui-base") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            import { div } from "gpui-kit";
            export const h_flex = () => div();
            export const v_flex = () => div();
            export const InputState = { new: () => ({ on() {} }) };
            export const Input = {};
            export const ScrollHandle = { new: () => ({}) };
          `,
        };
      }
      if (url === "hyphae-mock:herdr") {
        return {
          format: "module",
          shortCircuit: true,
          source: `
            export const layout = () => globalThis.__hyphaeTestMock.getLayout();
            export const props = () => globalThis.__hyphaeTestMock.getProps();
            export const closeOverlay = (id) => globalThis.__hyphaeTestMock.calls.closeOverlay.push(id);
            export const shared = () => ["files", "changes"];
            export const checking = () => false;
            const runtime = () => globalThis.__hyphaeTestMock.runtime;
            export const focused = () => runtime().focused ?? null;
            export const panes = () => runtime().panes ?? [];
            export const terminals = () => runtime().terminals ?? [];
            export const theme = () => ({});
            export const home = () => runtime().home ?? "/unused";
            export const readTextFile = (file) => runtime().readTextFile(file);
            export const watchFolder = (dir) => runtime().watchFolder(dir);
            export const exec = () => null;
            export const nextCommand = () => runtime().nextCommand;
            export const run = (cmd, args) => globalThis.__hyphaeTestMock.calls.run.push({ cmd, args });
            export const openOverlay = (spec) => globalThis.__hyphaeTestMock.calls.openOverlay.push(spec);
            export const setShared = (k, v) => globalThis.__hyphaeTestMock.calls.setShared.push({ k, v });
          `,
        };
      }
      return nextLoad(url, context);
    },
  });

  globalThis.__hyphaeTestMock = {
    getLayout: () => mockLayout,
    getProps: () => mockProps,
    calls,
    runtime,
  };

  try {
    const pillMod = await import("../mods/hyphae-pane/pill.js");
    const theme = {
      foreground: "#ffffff",
      muted: "#aaaaaa",
      dim: "#777777",
      border: "#333333",
      hover: "#222222",
      raised: "#1a1a1a",
      surface: "#111111",
      accent: "#5599ff",
      done: "#44bb77",
      blocked: "#ee9933",
      ansi1: "#ee4444",
      ansi2: "#44bb77",
      ansi3: "#ee9933",
    };

    // Unenrolled empty -> returns null
    const hidden = pillMod.renderHyphaePill({
      theme,
      paneId: "p1",
      terminal: "t4g",
      entry: { enrolled: false, counts: { subscriptions: 0, queued: 0, quarantined: 0 } },
    });
    assert.equal(hidden, null);

    // Enrolled queued -> returns pill element and opens floating overlay when layout has no hyphae block
    const el = pillMod.renderHyphaePill({
      theme,
      paneId: "p1",
      terminal: "maple-relay/t4g",
      entry: {
        sessionId: "claude:1",
        enrolled: true,
        handle: "alice",
        focusMode: true,
        counts: { subscriptions: 3, queued: 2, quarantined: 0 },
      },
      compact: true,
    });
    assert.ok(el);
    let stopped = false;
    el.handlers.click({}, { stop_propagation: () => { stopped = true; } });
    assert.equal(stopped, true);
    assert.equal(calls.setShared[0].k, "hyphae.selected");
    assert.equal(calls.setShared[0].v.machine, "maple-relay");
    assert.equal(calls.setShared[0].v.rawTid, "t4g");
    assert.equal(calls.openOverlay.length, 1);
    assert.equal(calls.openOverlay[0].mod, "hyphae-panel");
    assert.equal(calls.run.length, 0);

    // When active layout has a `hyphae` child in `panel-body`, clicking selects & shows dock panel instead!
    mockLayout.children[0].children[0].children.push({ id: "hyphae" });
    el.handlers.click({}, { stop_propagation: () => {} });
    assert.equal(calls.run.length, 2);
    assert.deepEqual(calls.run[0], { cmd: "layout.select", args: { stack: "panel-body", child: "hyphae" } });
    assert.deepEqual(calls.run[1], { cmd: "layout.show", args: { id: "panel" } });

    const { default: HyphaePanel } = await import("../mods/hyphae-panel/main.js");
    const panelView = new HyphaePanel();
    const findElement = (el, id) => {
      if (!el || typeof el !== "object") return null;
      if (el.props.id?.[0] === id) return el;
      for (const child of el.nodes) {
        const found = findElement(child, id);
        if (found) return found;
      }
      return null;
    };
    const headerClose = () => findElement(panelView.renderHeader(theme, {}, {}), "hyphae-close");
    const resetCalls = () => Object.values(calls).forEach((list) => { list.length = 0; });
    const clickPill = () => el.handlers.click({}, { stop_propagation() {} });
    const legacy = mockLayout.children[0];
    const body = legacy.children[0];
    const dedicated = { id: "hyphae-panel", hidden: true, children: [
      { id: "wrapper", children: [{ id: "hyphae", content: { mod: "hyphae-panel" } }] },
    ] };
    // A valid dedicated column wins even if a legacy Hyphae tab is also present.
    mockLayout.children.push(dedicated);
    for (const active of ["files", "changes"]) {
      body.active = active;
      legacy.hidden = false;
      dedicated.hidden = true;
      resetCalls();
      clickPill();
      assert.deepEqual(calls.run, [{ cmd: "layout.show", args: { id: "hyphae-panel" } }]);
      assert.equal(calls.setShared[0].v.sessionId, "claude:1");
      assert.equal(calls.setShared[0].v.terminal, "maple-relay/t4g");
      assert.equal(calls.setShared[0].v.pinned, true);
      dedicated.hidden = false; // Apply the host command before rendering/closing.
      resetCalls();
      headerClose().handlers.click();
      assert.deepEqual(calls.run, [{ cmd: "layout.hide", args: { id: "hyphae-panel" } }]);
      assert.equal(body.active, active);
      assert.equal(legacy.hidden, false, `${active} remains visible`);
    }
    resetCalls();
    clickPill();
    assert.deepEqual(calls.run, [], "already visible dedicated column only updates target");
    panelView.panelsRegistered = false;
    panelView.ensureDockPanelRegistered();
    assert.equal(panelView.panelsRegistered, false, "dedicated column does not register in legacy workspace.panels");

    mockProps = { overlay: "floating-id" };
    resetCalls();
    headerClose().handlers.click();
    assert.deepEqual(calls.closeOverlay, ["floating-id"]);
    assert.deepEqual(calls.run, [], "floating overlay closes before a visible dock");
    mockProps = {};

    mockLayout.children.pop();
    for (const active of ["files", "changes"]) {
      body.active = active;
      legacy.hidden = false;
      resetCalls();
      assert.equal(headerClose(), null, `no close affordance for inactive Hyphae beside ${active}`);
      panelView.closePanel();
      assert.deepEqual(calls.run, [], `close cannot hide ${active}`);
      clickPill();
      assert.deepEqual(calls.run, [{ cmd: "layout.select", args: { stack: "panel-body", child: "hyphae" } }]);
      body.active = "hyphae";
      resetCalls();
      headerClose().handlers.click();
      assert.deepEqual(calls.run, [{ cmd: "layout.hide", args: { id: "panel" } }]);
    }
    resetCalls();
    panelView.ensureDockPanelRegistered();
    assert.deepEqual(calls.setShared, [{ k: "workspace.panels", v: ["files", "changes", "hyphae"] }]);
    mockProps = { overlay: "legacy-overlay" };
    resetCalls();
    headerClose().handlers.click();
    assert.deepEqual(calls.closeOverlay, ["legacy-overlay"]);
    assert.deepEqual(calls.run, []);
    mockProps = {};

    legacy.hidden = true;
    resetCalls();
    assert.equal(headerClose(), null, "hidden legacy dock has no close affordance");
    panelView.closePanel();
    assert.deepEqual(calls.run, []);

    const attached = { via: "remote-user/t1cq", entry: { handle: "ops" } };
    const header = panelView.renderHeader(theme, attached, {});
    const labels = (el) => typeof el === "string" ? [el]
      : (Array.isArray(el.nodes) ? el.nodes : el.children).flatMap(labels);
    assert.ok(labels(header).includes("@ops"));
    assert.ok(labels(header).includes("via t1cq"));
    assert.equal(findElement(panelView.renderQuickControls(theme, attached), "hyphae-btn-focus"), null);
    assert.ok(findElement(panelView.renderQuickControls(theme, { entry: attached.entry }), "hyphae-btn-focus"));

    // A dedicated column may itself host the shared panel-body stack.
    // Only that actual host stack should be selected/registered.
    body.id = "files-body";
    body.active = "changes";
    const dedicatedBody = { id: "panel-body", active: "other", children: [{ id: "hyphae" }] };
    dedicated.children = [dedicatedBody];
    dedicated.hidden = true;
    mockLayout.children.push(dedicated);
    resetCalls();
    clickPill();
    assert.deepEqual(calls.run, [
      { cmd: "layout.select", args: { stack: "panel-body", child: "hyphae" } },
      { cmd: "layout.show", args: { id: "hyphae-panel" } },
    ]);
    panelView.panelsRegistered = false;
    resetCalls();
    panelView.ensureDockPanelRegistered();
    assert.deepEqual(calls.setShared, [{ k: "workspace.panels", v: ["files", "changes", "hyphae"] }]);
    dedicated.hidden = false;
    dedicatedBody.active = "hyphae";
    headerClose().handlers.click();
    assert.deepEqual(calls.run, [{ cmd: "layout.hide", args: { id: "hyphae-panel" } }]);
    assert.equal(body.active, "changes");
    mockLayout.children.pop();
    body.id = "panel-body";
    legacy.hidden = false;

    // Neither a similarly named empty column nor a Hyphae node in another
    // subtree grants ownership of Files/Changes (or a close button).
    body.children = [{ id: "files" }, { id: "changes" }];
    mockLayout.children.push({ id: "hyphae-panel", children: [] }, { id: "hyphae" });
    resetCalls();
    assert.equal(headerClose(), null);
    panelView.closePanel();
    clickPill();
    assert.deepEqual(calls.run, []);
    assert.equal(calls.openOverlay.length, 1);
    mockProps = { overlay: "standalone" };
    headerClose().handlers.click();
    assert.deepEqual(calls.closeOverlay, ["standalone"]);

    await t.test("rendering again recovers both local queues before another timer tick", async (subtest) => {
      const { default: HyphaePane } = await import("../mods/hyphae-pane/main.js");
      const tempHome = fs.mkdtempSync(path.join(os.tmpdir(), "hyp-herdr-render-"));
      subtest.after(() => fs.rmSync(tempHome, { recursive: true, force: true }));
      const configDir = path.join(tempHome, ".config", "hyphae");
      const uiDir = path.join(configDir, "fixture-state", "ui");
      fs.mkdirSync(uiDir, { recursive: true });
      fs.writeFileSync(path.join(configDir, "node.json"), JSON.stringify({ stateDir: "fixture-state" }));
      const statePath = path.join(uiDir, "state.json");
      let now = 1_800_000_000_000;
      subtest.mock.method(Date, "now", () => now);
      const session = {
        sessionId: "claude:fixture",
        enrolled: true,
        handle: "fixture",
        herdrTerminals: [{ terminalId: "t4k", createdMs: 100 }],
      };
      const queuedItems = [31, 32, 34, 35].map((hours) => ({
        receipt: `fixture-${hours}`, source: `node/sender-${hours}`,
        receivedAt: now - hours * 3_600_000, kind: "message",
      }));
      const writeSnapshot = (rev, items) => {
        const next = {
          rev, byHerdrTerminal: { t4k: session.sessionId }, sessions: [{
            ...session, counts: { queued: items.length },
            unreadBreakdown: { messages: items.length }, details: { queuedItems: items },
          }],
        };
        fs.writeFileSync(statePath + ".tmp", JSON.stringify(next));
        fs.renameSync(statePath + ".tmp", statePath);
      };
      writeSnapshot(10, queuedItems);

      const tasks = [];
      const ready = Promise.withResolvers();
      let loaded = 0;
      const cx = {
        focus_handle: () => ({}),
        notify() { if (++loaded === 2) ready.resolve(); },
        spawn(fn) { tasks.push(fn(cx)); },
        timer: { every() {} }, // No tick is delivered while the views are hidden.
      };
      let stopCommands;
      const nextCommand = new Promise((_, reject) => { stopCommands = reject; });
      nextCommand.catch(() => {});
      Object.assign(runtime, {
        home: tempHome,
        focused: { terminal: "t4k" },
        panes: [{ pane: "p1", terminal: "t4k" }],
        terminals: [{ address: "t4k", state: "live", created_ms: 100 }],
        readTextFile: (file) => fs.promises.readFile(file, "utf8"),
        watchFolder: (dir) => {
          assert.equal(dir, uiDir);
          let cancel;
          const watch = new Promise((resolve) => { cancel = () => resolve([]); });
          watch.cancel = cancel;
          return watch;
        },
        nextCommand,
      });
      mockProps = { pane: "p1" };
      const localPanel = new HyphaePanel();
      const localPane = new HyphaePane();
      const labels = (el) => typeof el === "string" ? [el] : (el?.nodes ?? []).flatMap(labels);
      try {
        localPanel.init(mockProps, cx);
        localPane.init(mockProps, cx);
        // The two watch tasks announce their first successful read before waiting.
        await ready.promise;
        const startupTasks = tasks.length;
        localPanel.tab = "queue";
        const oldPanelText = labels(localPanel.render(cx));
        assert.ok(oldPanelText.includes("Queue (4)"));
        assert.ok(queuedItems.every(({ source }) => oldPanelText.includes(source)));
        assert.ok(labels(localPane.render(cx)).some((label) => label.includes("4q")));

        writeSnapshot(11, []);
        now += 10_000;
        // The atomic replacement produces no folder event in this fixture.
        localPanel.render(cx);
        localPane.render(cx);
        await Promise.all(tasks.slice(startupTasks));
        const panelText = labels(localPanel.render(cx));
        assert.ok(panelText.includes("Queue (0)"), panelText.join(" | "));
        assert.ok(queuedItems.every(({ source }) => !panelText.includes(source)));
        assert.ok(labels(localPane.render(cx)).every((label) => !label.includes("4q")));
      } finally {
        await localPanel.close(cx);
        await localPane.close(cx);
        stopCommands(new Error("fixture closed"));
        await Promise.allSettled(tasks);
      }
    });
  } finally {
    delete globalThis.__hyphaeTestMock;
    hooks.deregister();
  }
});

test("static Herdr mod quality gates & file parity", () => {
  const paneClient = fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-pane/shared-client.js"), "utf8");
  const panelClient = fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-panel/shared-client.js"), "utf8");
  assert.equal(paneClient, panelClient, "shared-client.js must stay byte-identical across both mods");

  const paneSvg = fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-pane/hyphae.svg"), "utf8");
  const panelSvg = fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-panel/hyphae.svg"), "utf8");
  assert.equal(paneSvg, panelSvg, "hyphae.svg must stay byte-identical across both mods");

  const jsFiles = [
    "mods/hyphae-pane/shared-client.js",
    "mods/hyphae-pane/pill.js",
    "mods/hyphae-pane/main.js",
    "mods/hyphae-panel/shared-client.js",
    "mods/hyphae-panel/main.js",
  ];
  for (const rel of jsFiles) {
    const src = fs.readFileSync(path.join(MOD_ROOT, rel), "utf8");
    assert.ok(!/\bsetTimeout\s*\(/.test(src), `${rel} must never call setTimeout`);
    assert.ok(!/\bsetInterval\s*\(/.test(src), `${rel} must never call setInterval`);
    assert.ok(!/from\s+["']\.\.\//.test(src), `${rel} must not use ../ imports (Herdr per-mod sandbox)`);
  }

  for (const modMain of ["mods/hyphae-pane/main.js", "mods/hyphae-panel/main.js"]) {
    const src = fs.readFileSync(path.join(MOD_ROOT, modMain), "utf8");
    assert.ok(src.includes("if (checking()) return;"), `${modMain} must guard init() with if (checking()) return;`);
    assert.ok(src.includes("async close("), `${modMain} must implement async close(cx)`);
    assert.ok(src.includes("this.client.dispose()"), `${modMain} must dispose watchFolder handle in close()`);
  }

  // U2 & U9 static guard: hyphae-panel must qualify leave channels & avoid truncated display values in actions
  const panelSrc = fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-panel/main.js"), "utf8");
  assert.ok(panelSrc.includes("qualifyChannelTarget("), "hyphae-panel must qualify channel targets before leave");
  assert.ok(panelSrc.includes("rawPattern || pattern"), "hyphae-panel must pass untruncated rawPattern to unmute");
  assert.ok(panelSrc.includes("rawSource || source"), "hyphae-panel must pass untruncated rawSource to mute");
  assert.ok(panelSrc.includes("rawRuleTarget || ruleTarget"), "hyphae-panel must pass untruncated rawRuleTarget to rule");

  // Validate JSON metadata files
  const keys = JSON.parse(fs.readFileSync(path.join(MOD_ROOT, "keys.json"), "utf8"));
  assert.equal(keys.global["cmd-shift-h"], "mod.open:hyphae-panel");
  const paneMod = JSON.parse(fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-pane/mod.json"), "utf8"));
  assert.equal(paneMod.place, "none");
  const panelMod = JSON.parse(fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-panel/mod.json"), "utf8"));
  assert.equal(panelMod.focusable, true);
  assert.equal(panelMod.overlay.kind, "window");

  assert.equal(findLayoutNode({ id: "root", children: [{ id: "hyphae" }] }, "hyphae")?.id, "hyphae");
});

test("KV snapshots and cursor navigation keep values behind an explicit preview", async () => {
  const { KvBrowser, buildKvCommandArgs, parseKvInspection } = await import("../mods/hyphae-panel/kv-view.js");
  const key = "-draft/alpha\u202e";
  const entry = { key, version: 2, updatedBy: "alice", updatedAt: 2, expiresAt: null, sizeBytes: 24, value: "NOT_METADATA" };
  const raw = { namespaces: [{ name: "shared", originNode: "laptop", entryCount: 1, entries: [entry] }] };
  const snapshot = parseSnapshotJson(JSON.stringify({ kv: raw }));
  assert.equal(snapshot.kv.namespaces[0].entries[0].key, key);
  assert.ok(!JSON.stringify(snapshot).includes("NOT_METADATA"));
  assert.match(formatPillMetrics({ enrolled: true, unreadBreakdown: { kv: 2 } }).wideLabel, /2 KV/);
  assert.equal(buildKvCommandArgs("preview", { originNode: "laptop", namespace: "shared", key: "bad\nkey" }), null);
  const previewArgs = (key) => buildKvCommandArgs("preview", { originNode: "laptop", namespace: "shared", key });
  assert.equal(previewArgs("nested/./key"), null);
  assert.equal(previewArgs("é".repeat(129)), null);
  assert.equal(previewArgs("folder\\key").at(-1), "--key=folder\\key");
  assert.equal(previewArgs("é".repeat(128)).at(-1), "--key=" + "é".repeat(128));

  const browser = new KvBrowser();
  const calls = [];
  const run = async (args) => {
    calls.push(args);
    if (args[1] === "keys") return { entries: [entry], nextAfter: key };
    return { text: "\u001b[31mvisible\u202e\n" + "x".repeat(5000), version: 2 };
  };
  await browser.open(parseKvInspection(raw).namespaces[0], run);
  assert.equal(browser.preview, null);
  assert.deepEqual(calls[0], ["kv", "keys", "--node=laptop", "--ns=shared", "--json"]);
  await browser.turnPage(true, run);
  assert.equal(calls[1].at(-1), "--after=" + key);
  await browser.show(key, run, sanitizeUiText);
  assert.deepEqual(calls[2], ["kv", "preview", "--node=laptop", "--ns=shared", "--json", "--key=" + key]);
  assert.ok(browser.preview.text.startsWith("visible\n"));
  assert.ok(browser.preview.text.length <= 4096);
  assert.equal(browser.preview.truncated, true);
  assert.ok(!browser.preview.text.includes("\u001b"));
  assert.ok(!browser.preview.text.includes("\u202e"));
  let finishPreview;
  const pending = browser.show(key, () => new Promise((resolve) => { finishPreview = resolve; }), sanitizeUiText);
  browser.reset();
  finishPreview({ text: "late preview" });
  await pending;
  assert.equal(browser.preview, null);
});

test("snapshot clients agree on metadata, envelope failures, and path precedence", async () => {
  const claude = await import("../../claude-code/hooks/state.ts");
  const opencode = await import("../../opencode/tui.mjs");
  const record = {
    rev: 5,
    daemon: { nodeId: "laptop", online: true, body: "private daemon text" },
    sessions: [
      {
        sessionId: "claude:test",
        enrolled: true,
        handle: "alice",
        details: {
          queuedItems: [{ kind: "event", source: "topic", data: "private event data" }],
        },
      },
    ],
  };
  const projection = (snapshot) => ({
    rev: snapshot.rev,
    nodeId: snapshot.daemon.nodeId,
    sessions: snapshot.sessions.map(({ sessionId, handle }) => [sessionId, handle]),
  });
  const expected = { rev: 5, nodeId: "laptop", sessions: [["claude:test", "alice"]] };
  for (const parse of [parseSnapshotJson, claude.parseSnapshotJson, opencode.parseSnapshotJson]) {
    for (const shape of [record, { ok: true, data: record }, { ok: true, result: record }]) {
      const snapshot = parse(JSON.stringify(shape));
      assert.deepEqual(projection(snapshot), expected);
      assert.doesNotMatch(JSON.stringify(snapshot), /private (?:daemon|event)/);
    }
    assert.equal(parse('{"ok":false}'), null);
    assert.equal(parse("[]"), null);
  }
  const config = '{"stateDir":"./custom"}';
  const home = "/Users/alice";
  const paths = resolveUiStateCandidates(home, config);
  assert.deepEqual(claude.resolveUiStateCandidates(home, null, config), paths);
  assert.deepEqual(opencode.resolveUiStateCandidates(home, null, config), paths);
});

for (const backend of ["node", "python3"]) {
  test(`standalone installer preserves dedicated layouts and shortcuts (${backend})`, {
    skip: process.platform === "win32" || (backend === "python3" && !fs.existsSync("/usr/bin/python3")),
  }, () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "hyphae-herdr-installer-"));
    try {
      const bin = path.join(temp, backend + "-bin");
      fs.mkdirSync(bin);
      for (const command of ["dirname", "mkdir", "rm", "cp"]) {
        const source = [`/bin/${command}`, `/usr/bin/${command}`].find((p) => fs.existsSync(p));
        fs.symlinkSync(source, path.join(bin, command));
      }
      const runtime = backend === "node" ? process.execPath : "/usr/bin/python3";
      fs.symlinkSync(runtime, path.join(bin, backend));
      for (const header of ["hyphae-pane", "custom-pane"]) {
        const home = path.join(temp, backend, header);
        fs.mkdirSync(path.join(home, "layouts"), { recursive: true });
        const layout = JSON.stringify({ id: "root", children: [
          { id: "main", content: { tab: "active", pane: { header: { content: { mod: header } } } } },
          { id: "panel", hidden: false, children: [{ id: "panel-body", active: "changes", children: [
            { id: "files" }, { id: "changes" },
          ] }] },
          { id: "hyphae-panel", hidden: true, children: [{ id: "wrapper", children: [
            { id: "hyphae", type: "block", content: { mod: "hyphae-panel" } },
          ] }] },
        ] }, null, 2);
        const layoutPath = path.join(home, "layouts", "custom.json");
        fs.writeFileSync(layoutPath, layout);
        const shared = JSON.stringify({ layout: "custom", "sidebar.width": 280 });
        fs.writeFileSync(path.join(home, "shared.json"), shared);
        const keys = { global: { "cmd-shift-h": "layout.toggle:hyphae-panel", "cmd-t": "tab.new" } };
        fs.writeFileSync(path.join(home, "keys.json"), JSON.stringify(keys));
        for (let update = 0; update < 2; update++) {
          const result = spawnSync("/bin/sh", [path.join(MOD_ROOT, "scripts/install.sh"),
            "--herdr-home", home, "--skip-check"], {
            env: { PATH: bin, HOME: temp }, encoding: "utf8",
          });
          assert.equal(result.status, 0, `${backend}: ${result.stdout} ${result.stderr}`);
          assert.equal(fs.readFileSync(layoutPath, "utf8"), layout);
          assert.equal(fs.readFileSync(path.join(home, "shared.json"), "utf8"), shared);
          assert.deepEqual(JSON.parse(fs.readFileSync(path.join(home, "keys.json"), "utf8")), keys);
          assert.equal(fs.readFileSync(path.join(home, "mods/hyphae-pane/pill.js"), "utf8"),
            fs.readFileSync(path.join(MOD_ROOT, "mods/hyphae-pane/pill.js"), "utf8"));
        }
      }
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });
}
