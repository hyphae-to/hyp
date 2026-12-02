# Supported Harnesses

One shared `hyp mcp` subprocess (~2.8 MB RSS) multiplexes concurrent threads across coding harnesses, backed by `CallRegistry` and per-session HMAC `sessionToken`s.

Run `hyp setup --harness auto` (or `--harness <comma-list>`) to wire MCP entries, lifecycle hooks, and orchestrator-aware tailored `hyp-mesh/SKILL.md` guides. Refresh managed skills after upgrades with `hyp setup --refresh-skills`.

## Support Matrix

| Tier | Harness | Caller Binding | Push / Wakeup Path | Status UI | Guide |
| --- | --- | --- | --- | --- | --- |
| **Full** | **Claude Code** (CLI & Desktop) | `PreToolUse` hook (`session_id` + `_meta["claudecode/toolUseId"]`) | `PostToolUse`/`Stop` drain + best-effort Claude Code channels / `hyp watch` / `hyp wait` | Native `hyphae-panel` + `/hyp` commands + optional `--statusline` | [claude-code.md](claude-code.md) |
| **Full** | **Antigravity** (Desktop / IDE / CLI) | `PreToolUse` hook (`conversationId` + single-use `_meshCall`) | `PreInvocation` / `PostToolUse` / `Stop` drain + `hyp wait` | Stacked `--statusline` + `hyp ui` | [antigravity.md](antigravity.md) |
| **Full** | **Herdr Core** | `--backend herdr` + `HC_TERMINAL_ID` verified via `hc get` (bare shells rejected) | Native `hc send` (`queue`) / `hc interrupt` (`interrupt`) | Native GPUI `hyphae-pane` pill + `hyphae-panel` dock (`--mod`) | [herdr.md](herdr.md) |
| **Full** | **Codex** (CLI & Desktop) | Thread rollout presence (`$CODEX_HOME/sessions/`) + hooks (`~/.codex/hooks.json`) | Native `codex queue --thread <uuid>` + hook drain | `hyp inspect` / `hyp ui` (or Herdr pill when inside Herdr) | [codex.md](codex.md) |
| **Full** | **OpenCode** | Real lifecycle plugin (`~/.config/opencode/plugins/hyphae.ts`) + single-use `_meshCall` | `tool.execute.after` drain + `session.idle` SDK prompt | `/hyp` command + optional zero-polling TUI widget (`tui.mjs`) | [opencode.md](opencode.md) |
| **Works with limits** | **Cursor** (IDE & Agent) | `beforeMCPExecution` hook (`conversation_id` + `_meshCall`) | `afterMCPExecution` drain + `stop` followup + `hyp wait` | `hyp inspect` / `hyp ui` | [cursor.md](cursor.md) |
| **Works with limits** | **Gemini CLI** | `BeforeTool` hook (`session_id` + `_meshCall`) | `AfterTool` drain + `AfterAgent` continuation + `hyp wait` | `hyp inspect` / `hyp ui` | [gemini-cli.md](gemini-cli.md) |
| **Experimental** | **OpenClaw** | Managed `openclaw.json` MCP (`hyp mcp`; verified native plugin calls) | Gateway webhook push (`openclaw-hooks-token`) + `hyp_inbox` turn fallback | `hyp inspect` / `hyp ui` | [openclaw.md](openclaw.md) |
| **Experimental** | **T3 Code** | Read-only `userdata/statev2.sqlite` projection verification | T3 v2 WebSocket RPC (`message.dispatch`) | `hyp inspect` / `hyp ui` | [t3-code.md](t3-code.md) |

## Status UI, Panels & Terminal Inspector

See [Status UI, Panels & TUI](status-ui.md) for the Claude Code native panel, Antigravity `statusLine`, Herdr GPUI mods (`hyphae-pane` / `hyphae-panel` + `pill.js`), and standalone `hyp inspect` / `hyp ui`.

## Restart and resume on the same native session

An ordinary MCP disconnect or harness process exit keeps the session's enrolled handle,
stream subscriptions and unread mailbox in SQLite. Resume the same native session and
use its normal hooks; no `hyp_mesh join` is required. A verified call resolves to the
existing session row. `hyp_mesh leave` explicitly removes enrollment; reconnecting never
recreates it. A new conversation/thread is a different session and cannot recover the
old handle merely by passing its ID in tool arguments or a scratch `clientId`.

| Harness | Resume identity and delivery boundary |
| --- | --- |
| Claude Code | `SessionStart` exports `HYPHAE_SESSION_ID` and `HYPHAE_SESSION_TOKEN_FILE` through `CLAUDE_ENV_FILE`; the capability stays in a private file. A fresh plain `hyp mcp` process can reattach its enrolled channel after normal initialization when it inherits both. A surviving shim retains a private capability from its last verified call across socket loss. The legacy `--claude-channel` override also works without backend metadata when the session capability verifies. Without either proof, the next verified `PreToolUse` call rebinds the channel. Tool calls still require their own caller verification. Channels remain best effort; unread receipts survive notices. Desktop/other entry points without hooks or an exported capability cannot gain identity from MCP client metadata alone. |
| Codex | The same `thread_id` in hooks resolves to the same `codex:` session; queue transport requires the installed queue API and valid rollout/target. Cold `--resume` remains opt-in. A new thread UUID does not inherit enrollment. |
| Antigravity | The same `conversationId` and verified tool token recover enrollment; `PreInvocation`, tool and stop hooks provide delivery. No standalone idle push without an armed waiter or orchestrator transport. |
| Cursor | The same `conversation_id` and host tool-call registration recover enrollment; tool/stop hooks or a new waiter provide delivery. No Claude channel reattachment. |
| Gemini | The same `session_id` and `BeforeTool` token recover enrollment; `AfterTool`/`AfterAgent` or a new waiter provide delivery. No standalone external idle push API. |
| OpenCode | The same native session and lifecycle plugin recover enrollment; tool hooks and the session-idle SDK prompt provide delivery while the plugin is running. |
| OpenClaw | Native plugin calls must preserve the canonical agent/session-key identity. A gateway plugin service reconnect supplies a fresh wake connection; unrelated agents, sessions and cron runs cannot borrow another mailbox. |
| Herdr | Native harness identity remains the owner; fresh hook transport hints can identify its current terminal. Explicit Herdr enrollment still verifies a live coding agent with `hc get`; bare shells are rejected. |
| T3 Code | Reuses the verified native/provider session and T3 thread projection. Delivery requires a reachable server and verified target; a thread ID assertion alone is insufficient. |

Wait/watch sockets are ephemeral and must be opened again by their owning process.
A stale socket's teardown removes only its own waiter/channel, so it cannot detach a
newly attached channel. `--ephemeral` is per-process scratch identity, not native session
resume. Resuming a closed native app cannot create an external push API that the app
does not support. See each harness guide above for its installed hooks and transport.
