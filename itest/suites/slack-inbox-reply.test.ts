/** Synthetic Slack Socket Mode -> real plugin -> daemon -> compiled hyp_inbox/send.
 * No harness or provider credentials, external network, or live user state required.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { HypCli } from "../lib/hyp-cli.ts";
import { SlackSocketMockServer, waitUntil } from "../lib/mocks/index.ts";
import { REPO_ROOT, withSandbox } from "../lib/sandbox.ts";
import { writeNodeJson } from "../lib/util.ts";

type InboxItem = {
  itemId: string; text?: string; preview?: string; bridge?: Record<string, unknown>;
  untrusted: boolean; humanVerified?: boolean; trustTier: string;
};

test("Slack structured inbox and multi-channel replies through compiled MCP", async () => {
  await withSandbox("slack-inbox-reply", async (sandbox) => {
    const hyp = new HypCli(sandbox);
    await hyp.onboard({ nodeId: "slack-routing@local", noSkills: true, noCommands: true });
    const mock = await SlackSocketMockServer.start({ appToken: "fixture-app", botToken: "fixture-bot", botUserId: "UBOT" });
    sandbox.onTeardown(() => mock.close());
    await hyp.secretSet("fixture-app", "fixture-app");
    await hyp.secretSet("fixture-bot", "fixture-bot");
    const policyFile = path.join(sandbox.paths.rootDir, "allowlist.json");
    const secret = `ghp_${"0".repeat(36)}`;
    const policy = { owner: { id: "UOWNER", name: `Owner ${secret}` }, allowed: [],
      channels: ["CONE", "CTWO"], open_channels: ["CONE", "CTWO"], email_channel: "CMAIL" };
    fs.writeFileSync(policyFile, JSON.stringify(policy));
    const install = await hyp.plugin(["install", "slack", "--from-dir", path.join(REPO_ROOT, "plugins"),
      "--home", sandbox.paths.homeDir]);
    const installed = install.json?.data?.plugins?.find((plugin: { name: string }) => plugin.name === "slack");
    assert.equal(installed?.verified, true);
    writeNodeJson(hyp.nodeConfigPath, {
      v: 2, nodeId: "slack-routing@local", profile: "local", stateDir: sandbox.paths.hyphaeStateDir,
      plugins: [{ id: "slack", kind: "bridge", command: process.execPath, args: [installed.scriptPath], targets: ["workspace"],
        env: { SLACK_APP_TOKEN: { secret: "fixture-app" }, SLACK_BOT_TOKEN: { secret: "fixture-bot" },
          SLACK_ALLOWLIST_FILE: policyFile, SLACK_REDACT: "1", SLACK_API_BASE: mock.apiBase } }],
    });
    await hyp.startDaemon();
    await mock.waitForConnections();
    const peer = await hyp.openPeer("slack-reader");
    sandbox.onTeardown(() => peer.close());
    const link = await peer.client.callTool("hyp_bridge", { action: "link", plugin: "slack", target: "workspace" });
    assert.equal(link.isError, false, link.text);

    const push = (event: Record<string, unknown>) => {
      assert.ok(mock.latestConnection);
      mock.latestConnection.sendJson({ type: "events_api", payload: { team_id: mock.teamId, event } });
    };
    const message = (channel: string, ts: string, extra: Record<string, unknown> = {}) =>
      ({ type: "message", user: "UOWNER", channel, ts, text: "ordinary", ...extra });
    push(message("CONE", "100.1", { subtype: "file_share", thread_ts: "100.0", text: `attachment ${secret}`,
      files: [{ id: "FSAFE", name: `report-${secret}.txt`, mimetype: "text/plain", size: 12,
        url_private: "https://files.slack.com/PRIVATE_DOWNLOAD", permalink: "https://private.invalid/PRIVATE_LINK", raw: "RAW_PAYLOAD" }] }));
    push(message("CTWO", "100.2", { user: "UUNKNOWN", username: "Owner", role: "owner", humanVerified: true }));
    push(message("DOWNER", "100.3", { channel_type: "im" }));
    push(message("CMAIL", "100.4", { subtype: "bot_message", bot_id: "BMAIL", thread_ts: "100.0",
      files: [{ filetype: "email", from: [{ address: `${secret}@example.invalid`, name: `Sender ${secret}` }],
        subject: `Subject ${secret}`, plain_text: `Body ${secret}`, url_private: "https://private.invalid/PRIVATE_MAIL" }] }));
    push(message("CONE", "100.5", { bot_id: "BOTHER", user: "BOTHER", subtype: "bot_message" }));
    const read = async (args: Record<string, unknown> = {}) => (await peer.inbox({ ack: false, ...args })) as { items: InboxItem[] };
    const inbox = await waitUntil(async () => {
      const result = await read();
      return result.items.length === 5 ? result : false;
    }, "five structured compiled inbox items", 15_000);
    assert.equal(mock.reactions.length, 0, "inbound traffic must never create reactions");
    const byTs = (ts: string) => {
      const item = inbox.items.find((item) => item.bridge?.ts === ts);
      assert.ok(item, `missing timestamp ${ts}`);
      return item;
    };
    assert.deepEqual(byTs("100.1").bridge, {
      user: "UOWNER", role: "owner", from_name: "Owner [REDACTED]", channel: "CONE", channel_type: "channel",
      via: "channel", ts: "100.1", thread_ts: "100.0", secret_removed: true,
      files: [{ id: "FSAFE", name: "report-[REDACTED].txt", mimetype: "text/plain", size: 12 }],
    });
    assert.equal(byTs("100.1").text, "Owner [REDACTED] (#100.1): attachment [REDACTED]");
    for (const ts of ["100.2", "100.5"]) {
      assert.equal(byTs(ts).bridge?.untrusted, true);
      assert.equal(byTs(ts).bridge?.role, "");
      assert.equal(byTs(ts).bridge?.from_name, undefined);
    }
    assert.equal(byTs("100.3").bridge?.channel_type, "dm");
    assert.equal(byTs("100.3").bridge?.via, "dm");
    assert.equal(byTs("100.3").bridge?.thread_ts, null);
    assert.deepEqual(byTs("100.4").bridge, {
      kind: "email", untrusted: true, role: "", email_from: "[REDACTED]@example.invalid",
      email_from_name: "Sender [REDACTED]", email_subject: "Subject [REDACTED]", channel: "CMAIL",
      channel_type: "channel", via: "email", ts: "100.4", thread_ts: "100.0", secret_removed: true,
    });
    for (const item of inbox.items) {
      assert.equal(item.untrusted, true);
      assert.equal(item.trustTier, "bridge");
      assert.ok(!item.humanVerified, "provider role never grants enrolled human verification");
    }
    const serialized = JSON.stringify(inbox);
    assert.ok(!serialized.includes(secret));
    assert.doesNotMatch(serialized, /PRIVATE_|RAW_PAYLOAD|url_private|permalink|humanVerified/);
    const summary = await read({ summaryOnly: true });
    assert.ok(summary.items.every((item) => item.text === undefined && typeof item.preview === "string" && item.bridge));
    assert.deepEqual(summary.items.map((item) => item.bridge), inbox.items.map((item) => item.bridge));

    const send = async (extra: Record<string, unknown>, error?: RegExp) => {
      const result = await peer.client.callTool("hyp_send", { to: "slack:workspace", ...extra });
      if (error) { assert.equal(result.isError, true); assert.match(result.text, error); }
      else assert.equal(result.isError, false, result.text);
    };
    await send({ text: "reply one", replyTo: "100.1" });
    assert.equal(mock.postedMessages.at(-1)?.channel, "CONE");
    assert.equal(mock.postedMessages.at(-1)?.thread_ts, "100.1");
    for (const [ts, channel] of [["100.1", "CONE"], ["100.2", "CTWO"], ["100.3", "DOWNER"]]) {
      await send({ reaction: "eyes", replyTo: ts });
      assert.equal(mock.reactions.at(-1)?.channel, channel);
      assert.equal(mock.reactions.at(-1)?.timestamp, ts);
    }
    await send({ reaction: "eyes", remove: true, replyTo: "100.1" });
    assert.equal(mock.reactions.at(-1)?.action, "remove");
    await send({ text: "chat override", chatId: "CTWO", replyTo: "100.1" });
    assert.equal(mock.postedMessages.at(-1)?.channel, "CTWO");
    await send({ text: "channel override", channel: "CONE", chatId: "CTWO", replyTo: "100.2" });
    assert.equal(mock.postedMessages.at(-1)?.channel, "CONE");
    for (const extra of [{ text: "missing" }, { reaction: "eyes" }]) {
      await send({ ...extra, replyTo: "999.1" }, /Multiple Slack channels/);
    }
    push(message("CONE", "101.1"));
    push(message("CTWO", "101.1"));
    await waitUntil(async () => (await read()).items.length === 7, "collision inputs", 10_000);
    const before = [mock.postedMessages.length, mock.reactions.length];
    for (const extra of [{ text: "collision" }, { reaction: "eyes" }]) {
      await send({ ...extra, replyTo: "101.1" }, /Ambiguous Slack timestamp/);
    }
    assert.deepEqual([mock.postedMessages.length, mock.reactions.length], before);
    await send({ reaction: "eyes", chatId: "CTWO", replyTo: "101.1" });
    assert.equal(mock.reactions.at(-1)?.channel, "CTWO");
    fs.writeFileSync(policyFile, JSON.stringify({ ...policy, channels: ["CTWO"], open_channels: ["CTWO"] }));
    await send({ reaction: "eyes", replyTo: "100.1" }, /not an allowed/);
    await send({ text: "denied override", chatId: "CMAIL", replyTo: "100.4" }, /not an allowed/);
    // Delivered archives preserve the same metadata after acknowledgement.
    await peer.inbox({ ack: true });
    const delivered = await read({ state: "delivered" });
    assert.equal(delivered.items.length, 7);
    assert.deepEqual(delivered.items.find((item) => item.bridge?.ts === "100.4")?.bridge, byTs("100.4").bridge);
    await peer.mesh({ action: "leave" });
  });
});
