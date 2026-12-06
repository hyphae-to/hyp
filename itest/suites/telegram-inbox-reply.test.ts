import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { HypCli } from "../lib/hyp-cli.ts";
import { TelegramMockServer, waitUntil } from "../lib/mocks/index.ts";
import { REPO_ROOT, withSandbox } from "../lib/sandbox.ts";
import { writeNodeJson } from "../lib/util.ts";

type InboxItem = {
  receipt: string;
  text: string;
  trustTier: string;
  untrusted: boolean;
  reply?: { to: string; replyToReceipt: string };
};

test("Telegram inbox receipts route colliding message IDs to their exact chats and topic", async (t) => {
  await withSandbox("telegram-inbox-reply", async (sandbox) => {
    const hyp = new HypCli(sandbox);
    const nodeId = "telegram-routing@local";
    await hyp.onboard({ nodeId, noSkills: true, noCommands: true });
    const botToken = "fixture-telegram-bot";
    const mock = await TelegramMockServer.start({ botToken });
    sandbox.onTeardown(() => mock.close());
    const install = await hyp.plugin(["install", "telegram", "--from-dir", path.join(REPO_ROOT, "plugins"),
      "--home", sandbox.paths.homeDir]);
    const installed = install.json?.data?.plugins?.find((plugin: { name: string }) => plugin.name === "telegram");
    assert.equal(installed?.verified, true, install.stderr);
    await hyp.secretSet("telegram-bot-token", botToken);
    const privateChat = 32101;
    const forumChat = -1009876543210;
    const target = "fixture_bot";
    const to = `telegram:${target}`;
    writeNodeJson(hyp.nodeConfigPath, {
      v: 2, nodeId, profile: "local", stateDir: sandbox.paths.hyphaeStateDir,
      gate: { stage1: {
        tier_policies: { bridge: {
          rate_limit: { max_burst: 30, refill_per_min: 30 }, max_payload_bytes: 16_384, default_action: "allow",
        } },
        require_e2ee_for_peers: true,
        outbound_dlp_enabled: true,
        enforce_transfer_attachment_guard: true,
        inbound_regex_denylist: ["^@same_sender \\(#77\\): blocked by inbound gate$"],
      } },
      plugins: [{ id: "telegram", kind: "bridge", command: process.execPath, args: [installed.scriptPath],
        targets: [target], env: {
          TELEGRAM_API_BASE: mock.baseUrl,
          TELEGRAM_BOT_TOKEN: { secret: "telegram-bot-token" },
          TELEGRAM_ALLOWED_CHATS: `${privateChat},${forumChat}`,
          TELEGRAM_ALLOWED_USERS: "90001",
          TELEGRAM_DEFAULT_CHAT: String(privateChat),
        } }],
    });
    await hyp.startDaemon();
    await mock.waitForGetUpdatesOffset(0);
    const owner = await hyp.openPeer("telegram-owner");
    sandbox.onTeardown(() => owner.close());
    const observer = await hyp.openPeer("telegram-observer");
    sandbox.onTeardown(() => observer.close());
    const outsider = await hyp.openPeer("telegram-outsider");
    sandbox.onTeardown(() => outsider.close());
    for (const [peer, readOnly] of [[owner, false], [observer, true]] as const) {
      const link = await peer.client.callTool("hyp_bridge", { action: "link", plugin: "telegram", target, readOnly });
      assert.equal(link.isError, false, link.text);
    }

    const sender = { userId: 90001, username: "same_sender", messageId: 77 };
    mock.enqueueMessage({ ...sender, chatId: privateChat, text: "private question" });
    mock.enqueueMessage({ ...sender, chatId: forumChat, chatType: "supergroup", messageThreadId: 451,
      edited: true, text: "forum question" });
    mock.enqueueMessage({ ...sender, chatId: 32102, text: "wrong chat" });
    const denied = mock.enqueueMessage({ ...sender, userId: 90002, chatId: forumChat, text: "wrong sender" });
    await mock.waitForGetUpdatesOffset(denied.updateId + 1);
    mock.enqueueMessage({ ...sender, chatId: forumChat, text: "blocked by inbound gate" });
    await waitUntil(async () => {
      const log = await hyp.gate(["log", "--decision", "blocked"]);
      return log.json?.data?.entries?.some((entry: { reason?: string }) =>
        entry.reason === "inbound_regex_denied:rule_0");
    }, "Telegram text blocked by inbound gate");
    const inbox = async (peer: typeof owner, args: Record<string, unknown> = {}) =>
      (await peer.inbox({ ack: false, ...args })) as { items: InboxItem[] };
    const received = await waitUntil(async () => {
      const result = await inbox(owner);
      return result.items.length >= 2 ? result.items : false;
    }, "two Telegram inbox messages");
    assert.deepEqual(received.map((item) => item.text).sort(), [
      "@same_sender (#77): forum question", "@same_sender (#77): private question",
    ]);
    const dm = received.find((item) => item.text.endsWith("private question"));
    const forum = received.find((item) => item.text.endsWith("forum question"));
    assert.ok(dm && forum);
    assert.notEqual(dm.receipt, forum.receipt);
    for (const item of [dm, forum]) {
      assert.deepEqual(item.reply, { to, replyToReceipt: item.receipt });
      assert.equal(item.trustTier, "bridge");
      assert.equal(item.untrusted, true);
    }
    assert.doesNotMatch(JSON.stringify(received), /"chat_id":|"message_thread_id":|"32101"|-1009876543210/);
    t.diagnostic(`Inbox reply arguments: ${JSON.stringify(received.map(({ text, reply }) => ({ text, reply })))}`);
    const tools = await owner.client.listTools();
    assert.equal(tools.find((tool) => tool.name === "hyp_send")?.inputSchema.properties.replyToReceipt.type, "string");

    const outsiderInbox = await inbox(outsider, { ids: [forum.receipt] });
    assert.deepEqual(outsiderInbox.items, []);
    const send = async (peer: typeof owner, args: Record<string, unknown>, error?: RegExp) => {
      const result = await peer.client.callTool("hyp_send", { to, text: "test reply", ...args });
      assert.equal(result.isError, error !== undefined, result.text);
      if (error) assert.match(result.text, error);
    };
    await send(outsider, { ...forum.reply }, /No replyable Telegram message/);
    const observerItem = (await inbox(observer)).items.find((item) => item.text.endsWith("forum question"));
    assert.ok(observerItem?.reply);
    await send(observer, { ...observerItem.reply }, /not_target_holder/);
    await send(owner, { ...forum.reply, to: "telegram:different_bot" }, /No replyable Telegram message/);
    await send(owner, { ...forum.reply, chatId: String(privateChat) }, /without destination overrides/);
    await send(owner, { replyTo: "77" }, /requires an explicit numeric chatId/);
    await send(owner, { replyTo: "77", chatId: "32102" }, /not in TELEGRAM_ALLOWED_CHATS/);
    await send(owner, { ...forum.reply, text: `ghp_${"0".repeat(36)}` }, /outbound_dlp_blocked/);
    assert.deepEqual(mock.sentMessages, []);

    await owner.inbox({ ack: true });
    const delivered = (await inbox(owner, { state: "delivered", ids: [forum.receipt] })).items[0];
    assert.deepEqual(delivered?.reply, forum.reply);
    await send(owner, { ...delivered.reply, text: "forum reply" });
    await send(owner, { ...dm.reply, text: "private reply", reaction: "👍" });
    const sends = mock.sentMessages.map((message) => message.raw);
    assert.deepEqual(sends, [
      { chat_id: String(forumChat), text: "forum reply", message_thread_id: 451,
        reply_parameters: { message_id: 77, allow_sending_without_reply: false } },
      { chat_id: String(privateChat), text: "private reply",
        reply_parameters: { message_id: 77, allow_sending_without_reply: false } },
    ]);
    t.diagnostic(`Telegram sendMessage requests: ${JSON.stringify(sends)}`);
    assert.deepEqual(mock.reactions.map((reaction) => reaction.raw), [
      { chat_id: String(privateChat), message_id: 77, reaction: [{ type: "emoji", emoji: "👍" }] },
    ]);
  });
});
