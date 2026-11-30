/** Focused real-CLI proof for parity's passkey/filter fixtures, without a harness install. */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { writeSubprocessGateFilter } from "../lib/gate-fixture.ts";
import { HypCli } from "../lib/hyp-cli.ts";
import { TestPasskeyAdmin } from "../lib/passkey-admin.ts";
import { withSandbox } from "../lib/sandbox.ts";
import { waitForCondition } from "../lib/util.ts";

test("parity gate: fresh signed policy operations, real quarantine, PTY release and no preapproval delivery", async () => {
  await withSandbox("parity-passkey-gate", async (sandbox) => {
    const hyp = new HypCli(sandbox);
    await hyp.onboard({ nodeId: "parity-fixture@local", noSkills: true, noCommands: true });
    await hyp.startDaemon();
    const admin = await TestPasskeyAdmin.enroll(hyp);
    const marker = "PARITY_QUARANTINE_FIXTURE_6006";
    const filter = writeSubprocessGateFilter(sandbox.paths.binDir, marker);
    const args = ["gate", "init", "--adapter", "subprocess", "--id", "parity-guard", "--command", process.execPath, "--arg", filter];
    const first = await admin.approve(args, "gate.apply");
    assert.equal(first.data.approved, true);
    assert.equal(first.data.authorityKid, admin.kid);
    const config = fs.readFileSync(hyp.nodeConfigPath, "utf8");
    const unauthenticated = await hyp.exec([...args, "--local", "--no-open", "--ttl", "1", "--state-dir", sandbox.paths.hyphaeStateDir, "--json"], { allowFailure: true });
    assert.notEqual(unauthenticated.exitCode, 0, "prior seal must not authorize another policy operation");
    assert.equal(unauthenticated.json.error.code, "APPROVAL_TIMEOUT", "must reach fresh ceremony, not an unrelated guard");
    assert.equal(fs.readFileSync(hyp.nodeConfigPath, "utf8"), config);
    await assert.rejects(admin.approve(args, "gate.apply", (action) => {
      action.nonce = "nonce_from_another_ceremony";
    }), /Signed Passkey approval.*nonce.*does not match/, "a real signed approval for another ceremony must fail closed");
    assert.equal(fs.readFileSync(hyp.nodeConfigPath, "utf8"), config);
    const second = await admin.approve(args, "gate.apply", (action) => {
      assert.equal(action.sealSeq, first.data.sealSeq + 1);
    });
    assert.equal(second.data.sealSeq, first.data.sealSeq + 1);

    const peer = await hyp.openPeer("fixture-reader");
    try {
      await peer.client.callTool("hyp_stream", { action: "subscribe", topic: "local.schedule" });
      const clean = await hyp.emit(["--topic", "schedule", "--label", "clean", "--note", "CLEAN_FILTER_CONTROL"]);
      assert.equal(clean.exitCode, 0, "valid filter response must allow clean input");
      await waitForCondition(async () => JSON.stringify(await peer.inbox({ ack: true })).includes("CLEAN_FILTER_CONTROL"), 5_000, "clean control delivery");
      const flagged = await hyp.emit(["--topic", "schedule", "--label", "flagged", "--note", marker], { allowFailure: true });
      assert.equal(flagged.json.error.code, "GATE_QUARANTINED");
      const review = await hyp.gate(["review"]);
      assert.equal(JSON.stringify(review.json).includes(marker), false);
      assert.equal(review.json.data.items.length, 1);
      const item = review.json.data.items[0];
      assert.equal(item.reason, "parity_gate_trigger", "reject infrastructure errors masquerading as meaningful quarantine");
      assert.equal(JSON.stringify(await peer.inbox({ ack: false })).includes(marker), false);
      const rejected = await hyp.inboxCli(["approve", item.receipt], { allowFailure: true });
      assert.equal(rejected.json.error.code, "INTERACTIVE_TTY_REQUIRED");
      assert.equal(JSON.stringify(await peer.inbox({ ack: false })).includes(marker), false);
      const approved = await hyp.approveQuarantinedPty(item.receipt);
      assert.equal(approved.exitCode, 0, approved.output);
      const matchingRecords = (inbox: { items: { text: string }[] }) =>
        inbox.items.filter(record => record.text.includes(marker)).length;
      let delivered = 0;
      await waitForCondition(async () => {
        delivered += matchingRecords(await peer.inbox({ ack: true }));
        return delivered > 0;
      }, 5_000, "approved event delivery");
      delivered += matchingRecords(await peer.inbox({ ack: true }));
      assert.equal(delivered, 1, "count all matching records, including duplicates in the first ack batch");
      const log = await hyp.gate(["log"]);
      const rows: { receiptId: string; decision: string; stage: string; reviewer?: string }[] = log.json.data.entries;
      assert.ok(rows.some(row => row.receiptId === item.receipt && row.decision === "quarantine"));
      assert.ok(rows.some(row => row.receiptId === item.receipt && row.stage === "human_review" && row.reviewer === "itest-human"));
      // The reaper must retain ceremony output for protocol handling without persisting capabilities.
      const ceremonies = sandbox.reaper.list().filter(proc => proc.label.startsWith("passkey-"));
      assert.ok(ceremonies.length >= 4);
      assert.ok(ceremonies.every(proc => !fs.existsSync(proc.logPath)));
      const forensics = await sandbox.writeForensics();
      try {
        const output = fs.readFileSync(path.join(forensics, "harness-stdout.log"), "utf8");
        assert.equal(/#(?:enroll|drop)=/.test(output), false, "forensics must exclude ceremony capabilities");
      } finally {
        fs.rmSync(forensics, { recursive: true, force: true });
      }
    } finally {
      await peer.mesh({ action: "leave" });
      await peer.close();
    }
  });
});
