#!/usr/bin/env node
// Controlled process/HTTP peer for OpenClawHarness startup contract tests.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

if (process.argv[2] !== "gateway" || process.argv[3] !== "run") {
  throw new Error("startup must not depend on spawning a second OpenClaw CLI");
}
const scenario = process.env.ITEST_GATEWAY_SCENARIO;
if (scenario === "exit") process.exit(23);
const port = Number(process.argv[process.argv.indexOf("--port") + 1]);
const attempts = process.env.ITEST_GATEWAY_ATTEMPTS;
if (scenario === "collision") {
  // Never bind: a foreign listener owns this port. Exit only after repeated
  // probes so the first public ready response cannot race the child exit.
  const exitAfterProbes = () => {
    if (fs.existsSync(attempts) && fs.readFileSync(attempts, "utf8").trim().split("\n").length >= 2) {
      process.exit(23);
    }
  };
  fs.watch(path.dirname(attempts), exitAfterProbes);
  exitAfterProbes();
} else {
  let probes = 0;
  const server = http.createServer((req, res) => {
    fs.appendFileSync(attempts, `${req.url}\n`);
    if (scenario === "hang") return;
    if (req.url !== "/readyz") {
      res.writeHead(200).end(JSON.stringify({ ok: true }));
      return;
    }
    if (scenario === "partial-body") {
      res.writeHead(200, { "content-type": "application/json" });
      res.write('{"ready":');
      return;
    }
    if (scenario === "malformed") {
      res.writeHead(200).end("<html>Control UI</html>");
      return;
    }
    probes += 1;
    const ready = ["ready", "ready-stderr", "no-marker", "status-ready"].includes(scenario) || (scenario === "retry" && probes > 1);
    res.writeHead(scenario === "starting" || scenario === "status-ready" || (scenario === "retry" && !ready) ? 503 : 200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ready, failing: ready ? [] : ["startup-sidecars"] }));
  });
  server.listen(port, "127.0.0.1", () => {
    // A ready-looking log must never override a failed protocol readiness check.
    if (scenario === "ready-stderr") console.error("[gateway] ready");
    else if (scenario !== "no-marker") console.log("[gateway] ready");
  });
}
