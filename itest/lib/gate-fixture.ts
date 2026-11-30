import fs from "node:fs";
import path from "node:path";

/**
 * Writes a tiny deterministic JSON-RPC 2.0 NDJSON Security Gate subprocess filter
 * that quarantines any payload containing `triggerToken` and allows everything else.
 */
export function writeSubprocessGateFilter(dir: string, triggerToken: string): string {
  const scriptPath = path.join(dir, "parity-gate-filter.mjs");
  fs.writeFileSync(
    scriptPath,
    [
      'import readline from "node:readline";',
      "const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });",
      "rl.on('line', (line) => {",
      "  const trimmed = line.trim();",
      "  if (!trimmed) return;",
      "  let req;",
      "  try { req = JSON.parse(trimmed); } catch { process.exit(1); }",
      "  const body = String(req?.params?.body ?? '');",
      `  const flagged = body.includes(${JSON.stringify(triggerToken)});`,
      "  const resp = {",
      '    jsonrpc: "2.0",',
      "    id: req.id ?? 1,",
      "    result: flagged",
      '      ? { decision: "quarantine", confidence: 0.99, categories: ["prompt_injection"], reason: "parity_gate_trigger" }',
      '      : { decision: "allow", confidence: 0.99, categories: [], reason: "clean" },',
      "  };",
      "  process.stdout.write(JSON.stringify(resp) + '\\n');",
      "  process.exit(0);",
      "});",
    ].join("\n") + "\n",
    { mode: 0o700 },
  );
  return scriptPath;
}
