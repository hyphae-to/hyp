// One-off hosted diagnostic; this branch is never merged.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { withSandbox } from "../lib/sandbox.ts";
import { HypCli } from "../lib/hyp-cli.ts";
import { LlmShimServer } from "../lib/llm-shim/index.ts";
import { OpenClawHarness } from "../lib/harnesses/openclaw.ts";
import { loadVersionsLock, resolveToolBinary } from "./provision.mjs";

const out = path.resolve("itest/artifacts/openclaw-startup");
fs.mkdirSync(out, { recursive: true, mode: 0o700 });
const summary = {
  node: process.version,
  platform: process.platform,
  diagnosticBudgetMs: 120_000,
  runId: process.env.GITHUB_RUN_ID ?? null,
  runAttempt: process.env.GITHUB_RUN_ATTEMPT ?? null,
  sourceSha: process.env.GITHUB_SHA ?? null,
  sourceRef: process.env.GITHUB_REF ?? null,
  repairSha: "dc4f4f9a72cc6f058ea67b42ad626b004baef4ed",
};
try {
  await withSandbox("openclaw-cold-start-diagnostic", async (sandbox) => {
    const bin = resolveToolBinary("openclaw", { useHostBins: false, probeVersion: false }).path;
    if (!bin) throw new Error("pinned OpenClaw toolchain missing");
    let dir = path.dirname(fs.realpathSync(bin));
    let pkg;
    while (dir !== path.dirname(dir)) {
      const file = path.join(dir, "package.json");
      if (fs.existsSync(file)) {
        const candidate = JSON.parse(fs.readFileSync(file, "utf8"));
        if (candidate.name === "openclaw") { pkg = candidate; break; }
      }
      dir = path.dirname(dir);
    }
    if (pkg?.version !== loadVersionsLock().lock.tools.openclaw.version) throw new Error("OpenClaw pin mismatch");
    summary.openclawVersion = pkg.version;
    const hyp = new HypCli(sandbox);
    summary.hypVersion = (await hyp.exec(["version", "--json"])).json;
    summary.hypBinarySha256 = crypto.createHash("sha256").update(fs.readFileSync(hyp.bin)).digest("hex");
    const shim = await LlmShimServer.start({ sandbox });
    let oc;
    try {
      oc = await OpenClawHarness.create({ sandbox, hyp, shim, openclawBin: bin });
      await hyp.startDaemon();
      const start = performance.now();
      const originalFetch = globalThis.fetch;
      globalThis.fetch = async (...args) => {
        try {
          const response = await originalFetch(...args);
          const body = await response.clone().text();
          fs.appendFileSync(path.join(out, "probes.jsonl"), JSON.stringify({ elapsedMs: performance.now() - start, status: response.status, body }) + "\n");
          return response;
        } catch (error) {
          fs.appendFileSync(path.join(out, "probes.jsonl"), JSON.stringify({ elapsedMs: performance.now() - start, error: String(error) }) + "\n");
          throw error;
        }
      };
      const bound = setTimeout(() => sandbox.reaper.forceKillAllSync(), 125_000);
      try {
        await oc.startGateway(summary.diagnosticBudgetMs);
        summary.result = "child-attributed-ready";
        summary.elapsedMs = performance.now() - start;
        summary.withinRepairBudget = summary.elapsedMs < (process.platform === "darwin" ? 60_000 : 30_000);
      } finally {
        clearTimeout(bound);
        globalThis.fetch = originalFetch;
        summary.elapsedMs ??= performance.now() - start;
      }
    } finally {
      summary.llmTurns = shim.getTurns().length;
      try {
        for (const proc of sandbox.reaper.list()) {
          let log = proc.stdout + "\n" + proc.stderr;
          if (oc) log = log.replaceAll(oc.gatewayToken, "[redacted-test-token]");
          fs.writeFileSync(path.join(out, proc.label + ".log"), log);
        }
        await oc?.stopGateway();
      } finally {
        await shim.close();
      }
    }
  });
  summary.cleanupAndHostCanary = "passed";
} catch (error) {
  summary.result = "failed";
  summary.error = String(error);
  process.exitCode = 1;
} finally {
  fs.writeFileSync(path.join(out, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
  console.log(JSON.stringify(summary));
}
