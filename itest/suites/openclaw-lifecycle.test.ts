/** Startup requires child attribution AND protocol readiness, without another CLI cold start. */
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { OpenClawHarness } from "../lib/harnesses/openclaw.ts";
import { HypCli } from "../lib/hyp-cli.ts";
import { LlmShimServer } from "../lib/llm-shim/index.ts";
import { withSandbox } from "../lib/sandbox.ts";

const fixture = fileURLToPath(new URL("../fixtures/openclaw-gateway.mjs", import.meta.url));

for (const scenario of ["ready", "ready-stderr", "retry", "no-marker", "starting", "false-ready", "status-ready", "malformed", "hang", "partial-body", "exit"]) {
  test(`OpenClaw boot admission: ${scenario}`, { timeout: 10_000 }, async () => {
    await withSandbox(`openclaw-boot-${scenario}`, async (sandbox) => {
      const attempts = path.join(sandbox.paths.rootDir, "probes.log");
      sandbox.env.ITEST_GATEWAY_SCENARIO = scenario;
      sandbox.env.ITEST_GATEWAY_ATTEMPTS = attempts;
      const hyp = new HypCli(sandbox);
      const shim = await LlmShimServer.start({ sandbox });
      const oc = await OpenClawHarness.create({ sandbox, hyp, shim, openclawBin: fixture });
      try {
        if (scenario === "ready" || scenario === "ready-stderr" || scenario === "retry") {
          const proc = await oc.startGateway(2_000);
          assert.equal(proc.exited, false);
          assert.match(scenario === "ready-stderr" ? proc.stderr : proc.stdout, /\[gateway\] ready/);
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

// pickFreePort releases the port before spawn. Public readiness from an unrelated
// gateway must not admit work while our intended child is still starting.
test("OpenClaw boot admission: foreign-ready collision", { timeout: 10_000 }, async () => {
  await withSandbox("openclaw-boot-collision", async (sandbox) => {
    const attempts = path.join(sandbox.paths.rootDir, "probes.log");
    sandbox.env.ITEST_GATEWAY_SCENARIO = "collision";
    sandbox.env.ITEST_GATEWAY_ATTEMPTS = attempts;
    const hyp = new HypCli(sandbox);
    const shim = await LlmShimServer.start({ sandbox });
    const oc = await OpenClawHarness.create({ sandbox, hyp, shim, openclawBin: fixture });
    let probes = 0;
    const foreign = http.createServer((req, res) => {
      probes += 1;
      fs.appendFileSync(attempts, `${req.url}\n`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ready: true }));
    });
    try {
      await new Promise<void>((resolve, reject) => {
        foreign.once("error", reject);
        foreign.listen(oc.gatewayPort, "127.0.0.1", resolve);
      });
      await assert.rejects(oc.startGateway(2_000), /exited prematurely.*23/);
      assert.ok(probes >= 2, "foreign readiness must be reached before child exit");
      assert.deepEqual([...new Set(fs.readFileSync(attempts, "utf8").trim().split("\n"))], ["/readyz"]);
    } finally {
      await oc.stopGateway();
      foreign.closeAllConnections();
      await new Promise<void>((resolve) => foreign.close(() => resolve()));
      await shim.close();
    }
  });
});
