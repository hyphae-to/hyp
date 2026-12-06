import { execFile } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";
import { MeshPluginClient, PluginRpcError } from "../sdk/client.mjs";
import { envString, sha256Hex } from "../sdk/source-kit.mjs";

const exec = promisify(execFile);
class ConfigError extends Error {}

function resource(name, collection) {
  const value = envString(name);
  // Accept resource IDs, never a URL, query string or decoded path from a message.
  const pattern = new RegExp(`^projects/[a-zA-Z0-9][a-zA-Z0-9.:-]*/${collection}/[a-zA-Z][a-zA-Z0-9._~+%-]{2,254}$`);
  if (!pattern.test(value)) throw new ConfigError(`Invalid ${name} resource name`);
  return value;
}

function emulatorOrigin(host) {
  if (!/^(127\.0\.0\.1|localhost|\[::1\]):[0-9]{1,5}$/.test(host)) {
    throw new ConfigError("PUBSUB_EMULATOR_HOST requires a loopback host and port");
  }
  return new URL(`http://${host}`).origin;
}

// Use Google's own ADC resolver for attached identities, federation and local ADC.
// The supervisor passes GOOGLE_APPLICATION_CREDENTIALS when configured in plugins[].env.
// Neither helper output stream is forwarded to the supervisor or its log.
async function adcToken(signal) {
  const args = ["auth", "application-default", "print-access-token", "--quiet"];
  const windows = process.platform === "win32";
  const { stdout } = await exec(windows ? "cmd.exe" : "gcloud",
    windows ? ["/d", "/c", "gcloud.cmd", ...args] : args, {
      signal, timeout: 20_000, maxBuffer: 64 * 1024, windowsHide: true,
      env: { ...process.env, CLOUDSDK_CORE_DISABLE_FILE_LOGGING: "true", CLOUDSDK_CORE_DISABLE_USAGE_REPORTING: "true" },
    });
  const token = stdout.trim();
  if (!token || /\s/.test(token)) throw new Error("Invalid ADC token");
  return token;
}

async function readReply(response) {
  // One publish must fit the SDK's 64 KiB frame. Stop reading oversized pulls
  // before parsing or allocating the entire (potentially multi-MiB) message.
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 64 * 1024) throw new Error("Pub/Sub response exceeds plugin frame limit");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function run() {
  const subscription = resource("PUBSUB_SUBSCRIPTION", "subscriptions");
  const topic = resource("PUBSUB_TOPIC", "topics");
  const emulator = envString("PUBSUB_EMULATOR_HOST");
  const origin = emulator ? emulatorOrigin(emulator) : "https://pubsub.googleapis.com";
  const base = `${origin}/v1/${subscription.split("/").map(encodeURIComponent).join("/")}`;
  // Pub/Sub scopes message IDs to the publishing topic. Include the subscription
  // so two independent consumers can share one Hyphae target without collisions.
  const source = `urn:hyphae:gcp-pubsub:${sha256Hex(JSON.stringify([topic, subscription]))}`;
  const stop = new AbortController();
  const mesh = new MeshPluginClient({ onError: () => console.error("gcp-pubsub: plugin channel error") });
  const shutdown = () => {
    stop.abort();
    mesh.close();
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
  const { targets } = await mesh.ready;
  if (targets.length !== 1 || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(targets[0])) {
    throw new ConfigError("Configure exactly one Hyphae topic in targets");
  }
  let token;
  let refreshAt = 0;
  let stage;
  async function request(method, body) {
    stop.signal.throwIfAborted();
    const headers = { "content-type": "application/json" };
    if (!emulator) {
      if (Date.now() >= refreshAt) {
        stage = "ADC token acquisition";
        token = await adcToken(stop.signal);
        refreshAt = Date.now() + 45 * 60_000;
      }
      headers.authorization = `Bearer ${token}`;
    }
    stage = method;
    const response = await fetch(`${base}:${method}`, {
      method: "POST", headers, body: JSON.stringify(body), redirect: "error",
      signal: AbortSignal.any([stop.signal, AbortSignal.timeout(35_000)]),
    });
    if (!response.ok) {
      if (response.status === 401) refreshAt = 0;
      stage = `${method} HTTP ${response.status}`;
      await response.body?.cancel();
      throw new Error("Pub/Sub request failed");
    }
    return readReply(response);
  }

  let backoff = 1000;
  while (!stop.signal.aborted) {
    try {
      const reply = await request("pull", { maxMessages: 1 });
      const received = reply.receivedMessages ?? [];
      if (!Array.isArray(received) || received.length > 1) throw new Error("Invalid pull response");
      if (received.length) {
        const { ackId, message } = received[0];
        if (typeof ackId !== "string" || !ackId || typeof message?.messageId !== "string" || !message.messageId) {
          throw new Error("Invalid Pub/Sub delivery");
        }
        stop.signal.throwIfAborted();
        stage = "Hyphae publish";
        // Keep provider bytes (including binary) and attributes in untrusted data.
        // Ack IDs and deliveryAttempt change on redelivery and must stay out of the digest.
        await mesh.send(targets[0], {
          specversion: "1.0", type: "google.cloud.pubsub.topic.v1.messagePublished", source,
          id: message.messageId, time: message.publishTime, datacontenttype: "application/json",
          data: { topic, subscription, data: message.data ?? "", attributes: message.attributes ?? {}, orderingKey: message.orderingKey ?? "" },
        }, { timeoutMs: 10_000 });
        // send() resolves only for the correlated stored/duplicate response.
        await request("acknowledge", { ackIds: [ackId] });
        backoff = 1000;
        continue;
      }
    } catch (error) {
      if (stop.signal.aborted) break;
      const code = error instanceof PluginRpcError ? ` (RPC ${error.code})` : "";
      console.error(`gcp-pubsub: ${stage} failed${code}, retrying after backoff`);
    }
    // Empty long pulls can also return immediately. Pace both empty and failed pulls.
    await sleep(backoff + Math.floor(Math.random() * backoff / 4), undefined, { signal: stop.signal })
      .catch((error) => { if (!stop.signal.aborted) throw error; });
    backoff = Math.min(30_000, backoff * 2);
  }
  mesh.close();
}

run().catch((error) => {
  // Only surface local configuration diagnostics, never provider/helper response text.
  console.error(error instanceof ConfigError ? error.message : "gcp-pubsub: startup failed");
  process.exit(1);
});
