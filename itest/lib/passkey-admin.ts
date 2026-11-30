/** Black-box equivalent of Rust TestPasskeyAdmin: ephemeral signing keys stand in for
 * WebAuthn PRF output; enrollment, HPKE, signatures and each approval use real CLI APIs.
 * This exercises the passkey wire boundary, not a browser/hardware authenticator. */
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  derivePrfEd25519Seed, derivePrfX25519Keypair, ed25519KeypairFromSeed,
  jwkThumbprint, randomBytes, sealHumanDrop, signNodeCert, toCanonicalJson,
} from "../../site/drop/crypto.js";
import type { HypCli } from "./hyp-cli.ts";
import { waitForCondition } from "./util.ts";

type Jwk = { kty: string; crv: string; x: string };
export interface ApprovalAction {
  action: string;
  nodeId: string;
  [key: string]: unknown;
}
interface Fragment {
  nodeId: string;
  callbackUrl: string;
  csrfToken: string;
  nodeSignJwk: Jwk;
  nodeEncJwk: Jwk;
  encJwk: Jwk;
  relay: string;
  dropId: string;
  postCap: string;
  approval: ApprovalAction;
}

function requireLoopback(raw: string): string {
  const url = new URL(raw);
  assert.equal(url.protocol, "http:");
  assert.equal(url.hostname, "127.0.0.1", "fixture must never contact a remote relay");
  return raw;
}

export class TestPasskeyAdmin {
  private hyp: HypCli;
  private seed: Uint8Array;
  readonly humanId: string;
  readonly kid: string;
  private jwk: Jwk;
  private encJwk: Jwk;

  private constructor(hyp: HypCli, seed: Uint8Array, humanId: string, kid: string, jwk: Jwk, encJwk: Jwk) {
    this.hyp = hyp;
    this.seed = seed;
    this.humanId = humanId;
    this.kid = kid;
    this.jwk = jwk;
    this.encJwk = encJwk;
  }

  static async enroll(hyp: HypCli): Promise<TestPasskeyAdmin> {
    const humanId = "parity-admin";
    const prf = randomBytes(32);
    const seed = await derivePrfEd25519Seed(prf, humanId, 1);
    const ed = await ed25519KeypairFromSeed(seed);
    const enc = await derivePrfX25519Keypair(prf, humanId, 1);
    prf.fill(0);
    const admin = new TestPasskeyAdmin(hyp, seed, humanId, ed.kid, ed.publicJwk, enc.publicJwk);
    const result = await admin.ceremony([
      "auth", "init", "--web", "--human-id", humanId, "--label", "parity-passkey",
      "--no-open", "--port", "0", "--timeout", "20",
    ], "enroll", async (fragment) => {
      const now = Date.now();
      const cert = await signNodeCert({
        v: 1, nodeId: fragment.nodeId, signingJwk: fragment.nodeSignJwk,
        encryptionJwk: fragment.nodeEncJwk, humanId, humanKid: ed.kid, authEpoch: 1,
        issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 86_400_000).toISOString(),
      }, seed);
      const response = await fetch(requireLoopback(fragment.callbackUrl), {
        method: "POST", headers: {
          origin: "https://hyphae.to", "content-type": "application/json", "x-hyphae-csrf": fragment.csrfToken,
        }, body: JSON.stringify({
          v: 1, humanId, kid: ed.kid, jwk: admin.jwk, encJwk: admin.encJwk,
          nodeCert: cert.hcert1, label: "parity-passkey", credentialId: `cred-${ed.kid}`,
        }), signal: AbortSignal.timeout(5_000),
      });
      assert.equal(response.status, 200, "real web enrollment callback");
    });
    assert.equal(result.data.passkeyBacked, true);
    assert.equal(result.data.webEnrolled.role, "admin");
    assert.equal(result.data.secretName ?? null, null);
    return admin;
  }

  async approve(
    args: string[], kind: string,
    inspect: (action: ApprovalAction) => void | Promise<void> = () => {},
  ) {
    return this.ceremony([...args, "--local", "--no-open", "--ttl", "20"], "drop", async (fragment) => {
      assert.equal(fragment.approval.action, kind, "approval must bind this operation");
      assert.equal(fragment.approval.nodeId, fragment.nodeId);
      await inspect(fragment.approval);
      const now = Date.now();
      const { hdrop1 } = await sealHumanDrop({
        claim: {
          v: 1, kind: "approval", claimId: randomUUID(), humanId: this.humanId, humanKid: this.kid,
          authEpoch: 1, issuedAt: new Date(now).toISOString(),
          expiresAt: new Date(now + 60_000).toISOString(), dropId: fragment.dropId,
          audience: { nodeId: fragment.nodeId, nodeEncKid: await jwkThumbprint(fragment.encJwk) },
          body: toCanonicalJson(fragment.approval),
        }, humanSeed32: this.seed, recipientEncJwk: fragment.encJwk,
      });
      const response = await fetch(requireLoopback(`${fragment.relay}/v1/drops/${fragment.dropId}`), {
        method: "POST", headers: {
          origin: "https://hyphae.to", "content-type": "text/plain", "x-hyphae-drop-cap": fragment.postCap,
        }, body: hdrop1, signal: AbortSignal.timeout(5_000),
      });
      const reply: { error?: string } = await response.json();
      assert.equal(response.status, 201, `signed HPKE approval rejected: ${reply.error ?? response.status}`);
    });
  }

  private async ceremony(args: string[], fragmentName: string, respond: (fragment: Fragment) => Promise<void>) {
    const { sandbox } = this.hyp;
    const proc = sandbox.reaper.spawn(`passkey-${fragmentName}`, this.hyp.bin, [
      ...args, "--state-dir", sandbox.paths.hyphaeStateDir, "--json",
    ], { env: sandbox.env, stdio: ["ignore", "pipe", "pipe"], persistOutput: false });
    try {
      const pattern = new RegExp(`https://[^\\s]+#${fragmentName}=([A-Za-z0-9_-]+)`);
      await waitForCondition(() => {
        if (proc.exited) throw new Error(`Passkey ${fragmentName} exited before ceremony (code=${proc.exitCode})`);
        return pattern.test(proc.stderr);
      }, 10_000, `Passkey ${fragmentName} URL`, 25);
      const match = proc.stderr.match(pattern)!;
      const fragment: Fragment = JSON.parse(Buffer.from(match[1], "base64url").toString("utf8"));
      await respond(fragment);
      await waitForCondition(() => proc.exited, 10_000, `Passkey ${fragmentName} command completion`, 25);
      const result = JSON.parse(proc.stdout);
      assert.equal(proc.exitCode, 0, `Passkey command failed: ${JSON.stringify(result)}`);
      assert.equal(result.ok, true);
      return result;
    } finally {
      if (!proc.exited) await sandbox.reaper.kill(proc, 1_000);
    }
  }
}
