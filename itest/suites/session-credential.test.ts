/** Real Claude Bash launch, offline loopback LLM, isolated HOME, dummy credentials only. */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { HypCli } from "../lib/hyp-cli.ts";
import { ClaudeHarness, resolveClaudeBin } from "../lib/harnesses/claude.ts";
import { LlmShimServer, callTool, emitText } from "../lib/llm-shim/index.ts";
import { withSandbox } from "../lib/sandbox.ts";

const quote = (value: string): string => `'${value.replaceAll("'", "'\\''")}'`;

test("Real Claude Bash launcher carries only the session credential path in argv/env", async (t) => {
  const claudeBin = resolveClaudeBin();
  if (!claudeBin || process.platform === "win32") {
    t.skip("requires a real Claude CLI and POSIX process inspection");
    return;
  }
  await withSandbox("session-credential-launcher", async (sandbox) => {
    const hyp = new HypCli(sandbox);
    await hyp.onboard({ nodeId: "credential-itest@local", noSkills: true, noCommands: true });
    await hyp.startDaemon();
    const shim = await LlmShimServer.start({ sandbox, auditors: { allowedRoles: ["credential"] } });
    const resultPath = path.join(sandbox.paths.workspaceDir, "probe-result.json");
    const probePath = path.join(sandbox.paths.workspaceDir, "probe.mjs");
    // The probe keeps all captured argv/env and the disposable capability in memory.
    // Only booleans/counts leave the process, including on failure.
    fs.writeFileSync(probePath, `
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
const result = { rawAbsent: false, filePresent: false, sessionMatches: false,
  argvClean: true, envClean: true, pathInLauncherArgv: false, inspected: 0 };
try {
  result.rawAbsent = !Object.hasOwn(process.env, 'HYPHAE_SESSION_TOKEN');
  const file = process.env.HYPHAE_SESSION_TOKEN_FILE;
  result.filePresent = Boolean(file && fs.existsSync(file));
  const credential = JSON.parse(fs.readFileSync(file, 'utf8'));
  result.sessionMatches = credential.sessionId === process.env.HYPHAE_SESSION_ID;
  let pid = process.pid;
  for (let n = 0; n < 4 && pid > 1; n++) {
    const args = execFileSync('/bin/ps', ['-ww', '-p', String(pid), '-o', 'command='], { encoding: 'utf8' });
    const env = execFileSync('/bin/ps', ['eww', '-p', String(pid), '-o', 'command='], { encoding: 'utf8' });
    result.argvClean &&= !args.includes(credential.token);
    result.envClean &&= !env.includes(credential.token) && !env.includes('HYPHAE_SESSION_TOKEN=');
    result.pathInLauncherArgv ||= args.includes(file);
    result.inspected++;
    pid = Number(execFileSync('/bin/ps', ['-p', String(pid), '-o', 'ppid='], { encoding: 'utf8' }).trim());
  }
} catch { result.probeFailed = true; }
fs.writeFileSync(${JSON.stringify(resultPath)}, JSON.stringify(result));
console.log('credential probe completed');
`);
    const command = `${quote(process.execPath)} ${quote(probePath)}; true`;
    shim.script("credential", [
      { name: "bash-probe", once: true, when: () => true,
        do: (req) => callTool(req, "Bash", { command, description: "Check disposable session credential handoff" }) },
      { name: "done", when: () => true, do: () => emitText("probe complete") },
    ]);
    const claude = await ClaudeHarness.create({ sandbox, hyp, shim, claudeBin, role: "credential" });
    const result = await claude.runPrint("RUN_CREDENTIAL_PROBE", { tools: "Bash", maxTurns: 3 });
    assert.equal(result.exitCode, 0, "isolated Claude run failed");
    assert.ok(fs.existsSync(resultPath), "Claude did not execute the real Bash tool");
    const probe: Record<string, unknown> = JSON.parse(fs.readFileSync(resultPath, "utf8"));
    assert.equal(probe.probeFailed, undefined, "process inspection failed");
    for (const key of ["rawAbsent", "filePresent", "sessionMatches", "argvClean", "envClean", "pathInLauncherArgv"]) {
      assert.equal(probe[key], true, key);
    }
    assert.ok(Number(probe.inspected) >= 2, "must inspect both child and Bash launcher");
    // Scan captured Claude output and requests without ever exposing the value.
    const credentialDirs = fs.readdirSync(path.join(claude.configDir, "session-env"), { recursive: true });
    const credentialName = credentialDirs.find((entry) => String(entry).endsWith(".json") && String(entry).includes(".hyphae-session-credentials"));
    assert.ok(credentialName, "SessionStart did not persist its credential");
    const credential: { token: string } = JSON.parse(fs.readFileSync(path.join(claude.configDir, "session-env", String(credentialName)), "utf8"));
    assert.ok(!result.stdout.includes(credential.token) && !result.stderr.includes(credential.token), "credential reached Claude output");
    await shim.close();
  });
});
