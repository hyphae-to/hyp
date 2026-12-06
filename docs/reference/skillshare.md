# Skillshare ownership during setup

When `skillshare` is executable on PATH, `hyp setup`, deterministic onboarding,
join auto-setup, skill refresh, and guided onboarding skill installation use it
for generated `hyp-mesh` and `hyp-setup` skills. Without the executable, the
existing direct installation remains available. A failed Skillshare operation
reports an error and does not switch to a direct installation.

An uninitialized manager is initialized noninteractively without importing other
skills or adding unrelated targets. Hyphae installs local generated skills into
stable per-destination collections, then synchronizes them. Existing target
naming, filters, and merge/copy modes remain in force. Full-directory symlink
mode cannot isolate harness-specific variants, so setup preserves it and reports
that merge or copy mode is required. Consequently, the exposed folder
can be `hyphae-<id>__hyp-mesh` under flat naming, while standard naming keeps
`hyp-mesh`. Onboarding reports the actual exposed path. Copy-mode updates retain Skillshare's normal ownership policy. Customized skills marked
`<!-- hyphae:unmanaged -->` are preserved, including edits through manager links.

Supported MCP registrations retain the `hyphae` name. Recognized existing direct
entries are normalized and adopted by Skillshare; native-only settings, other
servers, and tool approval namespaces remain in place. Skillshare refuses
conflicts rather than overwriting another registration.

| Integration | MCP ownership with Skillshare present |
| --- | --- |
| Claude Code, default profile or mapped account | Skillshare |
| Cursor, OpenCode JSON, Gemini | Skillshare |
| Claude Desktop | Skillshare when its `--ephemeral` launch is compatible with the source definition |
| Codex CLI/Desktop | Direct; Skillshare cannot express Codex-only optional environment forwarding in one shared server definition |
| Antigravity plugin | Direct; Skillshare's native MCP target writes a different global configuration file |
| OpenClaw, Herdr, T3 | Existing direct/native integration; no matching Skillshare MCP target |
| Unmapped Claude accounts or OpenCode JSONC | Explicit mapping or migration required |

Codex still forwards `CODEX_HOME` and `HYPHAE_SOCKET` dynamically. They are absent
from Codex's default MCP child environment. Skillshare represents forwarding as
portable environment references shared by every receiving client; it rejects
`options.codex.env_vars`. Removing forwarding or replacing it with setup-time
literal values would change working configurations, so setup reports this
ownership limitation explicitly.

Claude Code receives channel capability over a plain `hyp mcp` launch and controls
channel selection itself. Skillshare uses one shared `hyphae` command. If existing
arguments such as a legacy `--claude-channel` flag, a socket override, or Desktop
`--ephemeral` conflict with the shared source, setup preserves the registrations
and reports the conflict.
Customized portable MCP fields require explicit migration rather than silently
propagating one client's environment or credentials to every other client.

## Claude and Codex session hooks

With hook-capable Skillshare, setup and onboarding create **one hook entry named
`hyphae`**. Each selected Claude or Codex account gets a binding for
`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse` and `Stop`.
Adding Codex later extends the same entry. Inspect the bindings and native paths
with `skillshare hooks list -g --json`.

For a custom profile, declare its directory in Skillshare first, for example
`skillshare target add claude-work --agent claude --config-dir ~/.claude-work -g`.
Then run `hyp setup --harness claude --claude-config-dir ~/.claude-work`.
Codex accounts use `--agent codex` and select the directory through `CODEX_HOME`.
The saved bindings use the account name, so a sync outside the launcher reaches
the same files.

Setup adopts recognizable native registrations in place. If an event was
previously imported into its own Skillshare entry, setup transfers the Hyphae
registration and retains other registrations under the old name. The native
group and callback positions matter to Codex trust. A group that combines
Hyphae and Herdr **inside the same callbacks array** needs a manual split.
Record the matcher, handler order, timeouts and commands, split them under their
respective owners, and review the resulting registrations in Codex `/hooks`.
A shell wrapper that already runs the callback also needs an explicit migration.
For Codex, check inline `[hooks]` in `config.toml` as well as `hooks.json`.
Setup never approves commands. Review new or changed commands in the harness.

To opt out of publishing the group, run `skillshare hooks disable hyphae -g`
and `skillshare hooks sync -g`. Repeated setup respects the disabled source.
Without Skillshare hook support, setup uses the native hook files.

### Upgrading a Livery catalog

A deployed Skillshare bundle can refer to an entry by name in several
controller files. Make the migration in the Livery controller checkout.

1. Inspect `skillshare hooks list -g --json` for each affected environment.
   Record the enabled events, target accounts, native command order, and any
   host exclusions. Use an isolated copy for the first migration.
2. In `catalog/skillshare/config.yaml`, group the Hyphae registrations under
   `hooks.entries.hyphae.bindings.<account>.events`. Copy the complete matcher
   groups, including the original command, quoting, status message and timeout.
   For an imported entry that also owns Herdr groups, keep its name and its
   Herdr registrations. Retire only entries with no remaining callbacks.
3. In `profiles/*.toml` replace retired IDs in the `hooks` lists. Update
   `inventory.toml` host `add` and `remove` lists, including `hook:<id>`
   references. Check `env-overrides/<target>.yaml` for `local_hooks` that
   override catalog entries. Hosts that excluded the whole group must still
   exclude it. A host that selected only some events needs a local definition
   with that subset before it can inherit the new name.
4. Preview each affected host with `liv plan --target <id>`. Verify the
   rendered entries and ownership transfer in an isolated home. Where the old
   per-event entries still own native groups, release them with
   `skillshare hooks remove <old-id> --keep-files -g` before applying the
   grouped source, retaining definitions for all remaining owners. Inspect the
   entire `skillshare hooks sync --dry-run -g --json` plan. For exact native
   groups awaiting adoption, preview `skillshare hooks sync hyphae <residual-ids> --replace --dry-run -g --json`
   with only the IDs whose registrations you verified. Apply that command
   without `--dry-run` using the preview's `--revision <id>`. A named sync can
   also apply pending changes for other entries. Confirm two successive syncs
   preserve the exact effective commands and their positions before rolling out
   the reviewed configuration through the fleet owner.

## Backend selection from MCP initialization

Generated registrations use `hyp mcp` without `--backend`. The first MCP
`initialize` request can supply an exact transport hint from `clientInfo.name`:

| Verified client version | Name |
| --- | --- |
| [Codex 0.172.0](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/codex-mcp/src/rmcp_client.rs#L1396-L1400) | `codex-mcp-client` |
| [OpenCode 2.3.2](https://github.com/anomalyco/opencode/blob/v2.3.2/packages/server/src/routes.ts#L165-L168) | `opencode` |
| [OpenClaw 2026.11.10](https://github.com/openclaw/openclaw/blob/v2026.11.10/src/agents/agent-bundle-mcp-runtime.ts#L343-L354) | `openclaw-bundle-mcp` |
| Claude Code 2.1.332, installed client constructor | `claude-code` |
| Claude Desktop 7.37095.0, installed local server manager | `local-agent-mode-hyphae` |

The hint is latched before instructions or the normal daemon connection are sent.
An existing explicit `--backend` wins. Unknown names and malformed metadata do not
select a backend. No hint enables channel or ephemeral mode. Caller identity and
authority still require existing hook/session/call-token verification. Explicit
scratch mode retains its existing default Claude identity and rejects asserted
but unverifiable caller proof even when client metadata is unknown.

Verification used version-matched upstream source, installed constructors, and
isolated real-daemon differential tests. Older clients with different names keep
their existing explicit override; their handshake identities have not been
verified.

## Contract tests

The real-manager suite uses isolated homes. Grouped hook cases run against Skillshare v0.37.1:

```sh
cargo test -p hyp-cli --test skillshare_e2e -- --include-ignored --test-threads=1
```

The real-manager cases are opt-in because they require the external CLI. Ordinary
CI also exercises unavailable and failing manager paths without external tools.
