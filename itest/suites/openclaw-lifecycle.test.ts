/** Startup admission is a protocol contract, independent of logs or CLI cold-start cost. */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { OpenClawHarness } from "../lib/harnesses/openclaw.ts";
import { HypCli } from "../lib/hyp-cli.ts";
import { LlmShimServer } from "../lib/llm-shim/index.ts";
import { withSandbox } from "../lib/sandbox.ts";

const fixture = fileURLToPath(new URL("../fixtures/openclaw-gateway.mjs", import.meta.url));

for (const scenario of ["ready", "retry", "starting", "false-ready", "malformed", "hang", "partial-body", "exit"]) {
  test(`OpenClaw boot admission: ${scenario}`, { timeout: 10_000 }, async () => {
    await withSandbox(`openclaw-boot-${scenario}`, async (sandbox) => {
      const attempts = path.join(sandbox.paths.rootDir, "probes.log");
      sandbox.env.ITEST_GATEWAY_SCENARIO = scenario;
      sandbox.env.ITEST_GATEWAY_ATTEMPTS = attempts;
      const hyp = new HypCli(sandbox);
      const shim = await LlmShimServer.start({ sandbox });
      const oc = await OpenClawHarness.create({ sandbox, hyp, shim, openclawBin: fixture });
      try {
        if (scenario === "ready" || scenario === "retry") {
          const proc = await oc.startGateway(2_000);
          assert.equal(proc.exited, false);
          assert.doesNotMatch(proc.stdout + proc.stderr, /\[gateway\] ready/);
        } else {
          await assert.rejects(
            oc.startGateway(800),
            scenario === "exit" ? /exited prematurely.*23/ : /did not become healthy/,
          );
        }
        if (scenario !== "exit") {
          const paths = fs.readFileSync(attempts, "utf8").trim().split("\n");
          assert.ok(paths.length > 0, "must actually probe the gateway");
          if (scenario === "retry") assert.ok(paths.length >= 2, "must retry pending readiness");
          assert.deepEqual([...new Set(paths)], ["/readyz"], "liveness alone cannot admit work");
        }
      } finally {
        await oc.stopGateway();
        await shim.close();
      }
    });
  });
}
