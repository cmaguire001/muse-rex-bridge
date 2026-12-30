# muse-rex-bridge

**Muse supervises your Rex agents — read anything, type only with
your approval.**

[![PyPI](https://img.shields.io/pypi/v/muse-rex-bridge)](https://pypi.org/project/muse-rex-bridge/)
[![Tests](https://github.com/cmaguire001/muse-rex-bridge/actions/workflows/tests.yml/badge.svg)](https://github.com/cmaguire001/muse-rex-bridge/actions/workflows/tests.yml)
[![Clean-room setup](https://github.com/cmaguire001/muse-rex-bridge/actions/workflows/setup-apply-cleanroom.yml/badge.svg)](https://github.com/cmaguire001/muse-rex-bridge/actions/workflows/setup-apply-cleanroom.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Your coding agents run in [Rex](https://www.superlogical.com/rex)
sessions on your desktop, dev box, or homelab. Your assistant —
[Muse](https://www.meta.ai/muse), or any agent or script — has no
supported way to see them. This bridge wraps the official `rex` CLI
over SSH/Tailscale so an assistant can list sessions, read a pane's
screen, and, **only with your explicit approval**, type into a
terminal.

- **Safety is the feature.** Sending input refuses without `--yes`;
  the API passthrough can't bypass that guard; targets are verified
  before typing; pane output is capped and sanitized. See the
  [security model](#security-model--read-this-first).
- **Windows setup in a few clicks.** One command diagnoses the whole
  stack (Tailscale, OpenSSH, firewall, keys, Rex), prints the exact
  fix plan, and applies it after one consent prompt and one UAC
  click — proven in CI on a deliberately sabotaged clean Windows
  machine.
- **Zero dependencies.** Python 3.9+ standard library only, with a
  mock mode that demos the full loop without a Rex server.

![muse-rex-bridge demo: doctor, sessions, capture, and guarded send](demo.gif)

The loop an assistant runs: `doctor` (is Rex reachable?) → `sessions`
(what's running?) → `capture` (what does the pane say?) → `watch`
(tell me when it's done or stuck) → `send --yes` (type, only with
explicit human approval).

`watch` polls a pane so nobody has to babysit it: it exits when the
agent is **done** (output quiet), **waiting** on a prompt like
`[y/n]` or a numbered selection menu (`❯ 1. Yes / 2. No`), **errored**, or on **timeout** — exit codes `0/2/3/4`, so
scripts and assistants can branch without parsing text. Read-only,
no approval needed. Try it in mock mode:
`muse-rex --mock watch pandas-fix --interval 1`.

### Example: your agent is stuck, you're not at your desk

A coding agent is refactoring in a Rex pane on your desktop. You're on your
phone. Your assistant watches the pane so you don't have to:

```bash
$ muse-rex watch claude-work
state=waiting target=claude-work polls=41 elapsed=204.3s
Fix the failing tests, or revert? [y/n]
```

It reports back: *"142 tests passed, 2 failed — it's waiting on your call."*
You approve the fix, and only then does it type:

```bash
$ muse-rex send claude-work "y — fix the failing tests" --yes
```

No raw SSH, no silent keystrokes. The assistant reads freely and notices when
your agent needs you; typing into your terminal always passes through you.

Rex's own agent skill lets an agent type into any pane it can target,
and `rex wait` tells you when a job ends. muse-rex-bridge is the
outside supervisor: it notices when an agent is done, waiting, or
errored — and types only with your approval.

It also works alongside a Rex client viewing the same session: in a
live demo, a RexPocket-style client stayed attached while `watch`
caught an agent waiting on `[y/n]` (exit 2), an approved `y` went
through the guard, and `watch` reported done (exit 0) — no
ownership disruption. Transcript and honest limits:
[docs/demo-rexpocket.md](docs/demo-rexpocket.md).

### Example: a pipeline that stops to ask a question

The same loop supervises any long-running terminal job. A Snakemake workflow in a Rex pane hits `Overwrite results/counts.tsv? [y/n]` at 2 a.m.; `watch` exits 2 (waiting) instead of the pipeline sitting dead until morning. Your assistant captures the exact prompt, asks you, and types only the reply you approve. If a rule fails instead, `watch` exits 3 (error) and you get the actual traceback line, not "something failed." Afterwards, `muse-rex audit` shows every send attempt — timestamp, target, outcome, and a hash of the text — so "what did my assistant type into my pipelines overnight?" has a checkable answer, without the log ever storing the text or anything from your screen.

Bioinformatics, builds, data jobs — if it runs in a terminal and can stop to ask, it can be supervised the same way.

### Example: Claude Code supervising Rex sessions

The bridge is agent-agnostic: any assistant or script that can run a
command can drive it. With Claude Code on your laptop and agents running
in Rex on your desktop, Claude Code can watch a session and only type
when you approve:

```bash
pipx install muse-rex-bridge
export REX_SERVER=ssh://user@desktop
muse-rex doctor
```

Allow the read-only commands in `.claude/settings.json` and make sends
always ask:

```json
{
  "permissions": {
    "allow": [
      "Bash(muse-rex doctor)",
      "Bash(muse-rex sessions)",
      "Bash(muse-rex capture *)",
      "Bash(muse-rex watch *)",
      "Bash(muse-rex audit *)"
    ],
    "ask": ["Bash(muse-rex send *)"]
  }
}
```

Then: "Watch the refactor session and tell me when it needs a decision.
Don't type anything without asking me." Claude Code runs
`muse-rex watch refactor`, which exits 2 when the agent is waiting on a
prompt, reports the question to you, and only runs
`muse-rex send refactor "<your exact text>" --yes` after you approve -
with Claude Code's own permission prompt as a second gate.

This is an example workflow built on the CLI surface; it has not been
live-tested with Claude Code by the maintainer. If you run it, a report
(or a fix) in the issues is very welcome.

## Three jobs it's built for

### 1. Multi-agent traffic control — one queue, not four panes

Running three or four coding agents means three or four permission
prompts landing at random times, in panes you are not looking at.
Today the bridge gives a supervisor the primitives to run that queue:
`sessions` to see what exists, `watch` per pane to learn which agent
is done, waiting, or errored, `capture` to read the exact prompt, and
approval-gated `send` to answer it. Your assistant reports one list —
"agent 2 wants approval, agent 4 finished, agent 1 errored" — instead
of you tab-hunting.

**Roadmap, not shipped:** a built-in queue view (`watch` across all
panes at once, one prioritized list) is scoped in #26.
Until it lands, the queue lives in your assistant or script, built on
the per-pane commands above.

### 2. The overnight babysitter — wake up to done, not dead

Kick off the long refactor, migration, or test run before bed.
`watch` exits **done** (0), **waiting** (2), **error** (3), or
**timeout** (4), so a script or assistant can branch on what actually
happened: report success, surface the prompt that needs you, or
capture the traceback while it is still on screen. No more finding a
pane that died at 2 a.m. with the evidence scrolled away.

Shipped today, with one honest limit: "done" means the screen went
quiet, so a silent compile can look finished. Pair the timeout with
your job's real duration.

### 3. An approval trail for agent typing

When an assistant can type into terminals, "who approved what, exactly?"
matters. Every `send` here refuses without `--yes`, the approved text
is the exact text typed, and partial or uncertain delivery exits `5`
instead of pretending success — so the approval conversation and the
delivery result are both on record, and a half-delivered command is
never blind-retried.

**New in 0.8.0** (ships when the 0.8.0 release publishes; not in
0.7.2 on PyPI): every real CLI `send` attempt -- not mock mode, not
`--no-audit`; library clients only when they opt in -- appends one
line to a local append-only audit log: timestamp, target, backend,
outcome (refused / delivered / partial / uncertain / not_delivered /
error), and a SHA-256 hash plus character length of the exact text.
Never the raw text, never pane content, so
the log cannot become a secret store; the hash still lets you verify
later whether a specific text is the one that was sent. Read it back
with `muse-rex audit`. `--yes` remains an interlock, not proof of
human approval -- see the
[security model](#security-model--read-this-first).

## Quickstart

```bash
pipx install muse-rex-bridge
muse-rex --mock sessions   # demo, no Rex needed
muse-rex doctor            # check your Rex server
```

`pipx` puts `muse-rex` on your PATH in its own isolated environment —
no PATH surgery, upgrades with `pipx upgrade muse-rex-bridge`. No
pipx? `pip install muse-rex-bridge` works too. Published to PyPI via
Trusted Publishing from GitHub Releases — no tokens, every release
built and checked in CI. Or run from a clone with no install:
`python3 muse_rex.py ...`.

## Hook up your Windows PC in a few clicks

Rex's Windows client is alpha and home PCs sit behind NAT, so setup
is where this fails for most people. The bridge automates it —
key-only access over Tailscale, no port forwarding, no passwords:

```bash
muse-rex setup --check        # diagnose: PASS/WARN/FAIL with fixes
muse-rex setup --apply --dry-run   # print the exact fix plan
muse-rex setup --apply --public-key 'ssh-ed25519 AAAA...'
```

`--apply` executes the non-manual steps (Tailscale install, OpenSSH
Server, firewall rule, your assistant's public key with correct
ACLs) after one consent prompt, relaunching elevated with a single
UAC click if needed, then re-runs the check. Manual steps —
Tailscale sign-in and Rex's own installer — are
printed, never executed. It never prints key contents or your
tailnet address. Prefer to do it by hand?
`muse-rex setup --host my-pc --user me` prints the full guide.

> **Status: alpha, live-tested.** Verified against a real Rex 1.0.1
> server on Windows, Linux, and macOS, with setup proven in clean-room CI.
> The Rex Windows client is itself in alpha; the Rex server is
> public for Windows, Linux, FreeBSD, and macOS, so you don't need
> the client to use this bridge today. Expect rough edges and
> breaking changes.

## Backends: Rex and tmux

One guarded interface, multiple multiplexers:

```bash
muse-rex doctor                    # Rex (default)
muse-rex --backend tmux sessions   # tmux (servers / SSH / WSL)
muse-rex --backend tmux capture work
muse-rex --backend tmux send work "run the tests" --yes
```

Same safety rules on every backend: approval-gated send, exact target
verification, control-character refusal, capped/sanitized capture.
PowerShell runs *inside* a Rex/tmux pane (see `muse-rex setup`);
Windows Terminal has no capture/send API, so it is not a backend.

## Live verification

Verified on **2026-12-12** against the official **Rex 1.0.1** server
(`linux_amd64`, API revision 31), running locally on a Unix socket only —
no network listeners:

- `doctor` reported the server reachable with version `1.0.1`.
- `sessions` listed a real session created with `rex new`.
- `api server.version` and `api session.view --session <label>` returned
  the server's real JSON shapes.
- `capture <block>` printed the pane's live screen.
- `send` without `--yes` refused and executed nothing; `send --yes`
  typed a command that executed in the pane, and a follow-up `capture`
  showed its output.

Two bugs found by live testing and fixed: `rex send` adds no newline, so
the bridge now appends one (otherwise commands sit unexecuted at the
prompt); and `server.version` reports `rex_version`, not `version`, which
`doctor` now reads correctly. Mock data mirrors the real JSON shapes.

## Try it today without the Windows client

The Windows *client app* is in alpha, but the Rex *server* is public —
and this bridge talks to the server, not the app. So on Windows (or Linux)
you can use it now:

1. Install the Rex server from Superlogical's official docs:
   <https://www.superlogical.com/rex/docs/installation>
2. Start it and create a session with the `rex` CLI (`rex server start`,
   then `rex new my-session`). For access from another machine, use SSH
   or `rex server start --tailscale` — never plain HTTP (see
   [Security model](#security-model--read-this-first)).
3. Point the bridge at it and check:

   ```bash
   export REX_BIN="C:\path\to\rex.exe"   # or wherever rex landed
   python3 muse_rex.py doctor
   python3 muse_rex.py sessions
   ```

When the Windows client reaches you, the same server and sessions are
simply there in the app — nothing about the bridge setup changes.

## Try it now (mock mode, no Rex required)

Python 3.9+, standard library only — nothing to install:

```bash
git clone https://github.com/cmaguire001/muse-rex-bridge.git
cd muse-rex-bridge

python3 muse_rex.py --mock doctor
python3 muse_rex.py --mock sessions
python3 muse_rex.py --mock --json sessions
python3 muse_rex.py --mock capture block:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
python3 muse_rex.py --mock api server.version
python3 muse_rex.py --mock api session.view --session pandas-fix

# Sending input is guarded: without --yes this refuses, even in mock mode.
python3 muse_rex.py --mock send pandas-fix "run the tests"          # refused
python3 muse_rex.py --mock send pandas-fix "run the tests" --yes    # sent (mock)
```

Mock mode (`--mock` or `MUSE_REX_MOCK=1`) returns canned, realistic data —
a couple of data-analysis agent sessions — and exercises the exact same
parsing and formatting code paths as live mode.

## How it works

```
┌──────────────┐   subprocess    ┌───────────────┐   rex CLI    ┌──────────────────┐
│  Muse (or    │ ──────────────► │ muse-rex-     │ ───────────► │  rex binary      │
│  any agent / │   argv, JSON    │ bridge        │              │  (official CLI)  │
│  script)     │ ◄────────────── │ (this repo)   │ ◄─────────── │                  │
└──────────────┘                 └───────────────┘              └────────┬─────────┘
                                                                        │ SSH or
                                                                        │ Tailscale
                                                                        ▼
                                                               ┌──────────────────┐
                                                               │  Rex server      │
                                                               │  (your Windows   │
                                                               │  PC / dev box)   │
                                                               │                  │
                                                               │  sessions →      │
                                                               │  windows (tabs) →│
                                                               │  blocks (panes)  │
                                                               └──────────────────┘
```

The bridge is deliberately thin: all Rex interaction goes through the
official `rex` CLI (`rex ls --json`, `rex capture`, `rex send`,
`rex api call …`), and all subprocess execution goes through one injectable
`runner` callable. That makes the client unit-testable and reusable as the
backend of a future Muse custom connector/skill.

### Commands

| Command | What it does |
| --- | --- |
| `doctor` | Checks the `rex` binary exists and reports the server version; maps Rex exit codes to clear errors (especially *server unreachable*, with SSH/Tailscale hints). |
| `sessions` | Lists Rex sessions (`rex ls --json`); `--json` for machine-readable output. |
| `capture <target> [--tail N]` | Prints a session's (label/id from `sessions`) or terminal block's current screen. `--tail N` (1–10000) prints only the last N lines — e.g. `muse-rex capture chris-pc --tail 40` — sliced before the size cap so the newest lines survive on a huge screen. A screen is not scrollback: lines already scrolled off are not recovered. |
| `send <session> (<text> \| --from-file PATH) [--window N] --yes [--no-audit]` | Types into a terminal and presses Enter (appends a newline; `rex send` itself adds none). `--from-file PATH` (`-` for stdin) reads the exact text from a UTF-8 file — use it when an invoking shell (SSH/PowerShell) would mangle double quotes or `$` variables before they reach the bridge. **Refuses without `--yes`** -- an assistant must get the user's approval for the exact text first. Every real attempt (including refusals; not mock mode) is recorded hash-only in the audit log, fail-closed (see below); `--no-audit` is the explicit escape hatch. Partial/uncertain delivery exits `5`, audit-log failure exits `6`. |
| `audit [--limit N] [--json]` | Shows the approval audit log (time, target, backend, outcome, character length, hash prefix), oldest to newest. `--limit` keeps the most recent N, default 20. Missing log is a friendly no-entries message, exit `0`; corrupt lines are skipped and counted, never fatal. |
| `api <method> [json-args] [--session S]` | Calls the Rex server API (`rex api call`), validating JSON arguments locally before anything runs. |
| `setup [--check] [--apply [--dry-run] [--yes] [--public-key KEY]]` | Prints the Windows PC onboarding guide; `--check` runs the read-only PASS/WARN/FAIL diagnostic (exit 1 on any FAIL), `--apply --dry-run` prints the exact fix plan, and `--apply` executes the non-manual steps after one consent prompt (single UAC elevation if needed), then re-checks. |

Global options: `--rex-bin` / `REX_BIN`, `--server` / `REX_SERVER`,
`--mock` / `MUSE_REX_MOCK=1`, `--json`. Audit log path:
`MUSE_REX_AUDIT_LOG` (default `~/.muse-rex/audit.jsonl`).

## Security model — read this first

A Rex server **trusts callers by connection**: anything that can reach the
server can do anything the server can, including starting programs. There is
no per-caller permission layer to fall back on. Therefore:

- **Reach the server only over SSH or Tailscale.**
  `--server ssh://user@host` (recommended) or
  `--server https://rex.<your-tailnet>.ts.net` after starting the server
  with `rex server start --tailscale`.
- **Never use plain HTTP.** Rex's `--allow-anonymous` HTTP mode grants full
  server access to anyone who can reach the port. This bridge refuses
  `http://` server addresses outright.
- **Sending input requires explicit approval, every time.** `send` without
  `--yes` exits without running anything. The intended flow is: the
  assistant proposes the exact text, the human approves, then `--yes`.
  Honest limit: `--yes` is an accident-prevention interlock, not proof of
  human approval — whoever can run this CLI can add the flag. The real
  boundary is who can reach the Rex server at all.
- **The `api` passthrough cannot bypass that guard.** Only known read-only
  methods (`server.version`, `session.view`, `session.list`) run freely;
  mutating/unknown methods require `--yes` too.
- **Targets are verified before typing.** `send` resolves the label to an
  immutable session id first; unknown/duplicate labels, empty text,
  flag-like text, terminal control characters, and (without
  `--multiline`) multiline text are refused.
- **Partial delivery is reported, never blind-retried.** Typing the text
  and pressing Enter are two backend calls. If the text lands but Enter
  fails, or either step times out (so it may or may not have been
  applied), `send` says so, exits `5`, and tells you to capture the pane
  before doing anything else — resending could type or execute the text
  twice. A backend-reported failure on the text step is reported as not
  delivered and keeps the backend's exit code. This is not an
  exactly-once guarantee; the underlying transports cannot provide one.
- **Every real CLI send attempt leaves a hash-only record** (mock
  mode, `--no-audit`, and library use without opting in write no
  entry). The audit log (default `~/.muse-rex/audit.jsonl`, override
  with `MUSE_REX_AUDIT_LOG`) records timestamp, target, backend,
  outcome, and the SHA-256 hash and character length of the exact
  text -- never the raw text, never pane content. Refused sends (no
  `--yes`) are recorded too, best-effort: an unwritable log never
  masks the refusal itself. For an approved send the log is checked
  writable before anything is typed: if it cannot be written, the
  send refuses, nothing is typed, and the exit code is `6`.
  `--no-audit` skips the record explicitly. Mock mode never writes
  to the log. Concurrent sends are serialized with an OS lock on a
  sidecar file (`audit.jsonl.lock` next to the log), so parallel
  appends do not lose or tear entries under normal local-filesystem
  operation; a wedged lock holder (30s timeout) or a network
  filesystem can still prevent an entry, failing closed with exit
  `6` rather than silently. `muse-rex audit` reads without taking
  that lock, validates entry types, and strips terminal escapes from
  every printed field, so an edited log cannot inject terminal
  actions. Honest limit: the outcome entry is written after the
  delivery attempt, so a crash or kill mid-send can leave no entry
  for a send that may have happened; there is no write-ahead line in
  v1. The log is a local file (best-effort `0600` where the platform
  supports it), not a tamper-proof record -- anyone who can write to
  it can edit it, and a symlinked log path is followed (the link
  target is appended to and chmodded), so do not point the log at a
  path others control.
- **Pane output is untrusted.** Capture is size-capped and ANSI/OSC
  escapes are stripped before printing, so pane content cannot inject
  terminal actions into your terminal. It can still contain secrets or
  prompt-injection text aimed at an AI reader — treat it as data.
- Server selectors are allowlisted (`ssh://`, `https://*.ts.net`, host
  label); plain HTTP and other schemes are refused.
- The bridge holds no credentials; the only thing it stores is the
  hash-only audit log above. SSH/Tailscale handle
  authentication and encryption (including your ssh-agent's ambient
  authority, which this process inherits).

## Setup with a real Rex server

1. **Install Rex** on the machine that will hold your sessions, following
   Superlogical's official docs:
   <https://www.superlogical.com/rex/docs/installation>
   (macOS/iOS apps and the Linux/FreeBSD/Windows servers are public;
   the Windows client app is in alpha for enrolled testers.)
2. **Make the server reachable safely** — pick one:
   - SSH: ensure you can `ssh user@host` to that machine, or
   - Tailscale: run `rex server start --tailscale` on it.
3. **Point the bridge at it** (on the machine running the assistant, with
   the `rex` binary available):

   ```bash
   export REX_SERVER="ssh://user@host"          # or https://rex.<tailnet>.ts.net
   python3 muse_rex.py doctor
   python3 muse_rex.py sessions
   ```

4. **Read a pane, then (with approval) send input:**

   ```bash
   python3 muse_rex.py capture <session-label>   # or block:<uuid>
   python3 muse_rex.py send my-session "run the tests" --yes
   ```

If `doctor` reports *server unreachable*, it prints the SSH/Tailscale
checklist. Do not "fix" reachability by exposing the server over plain HTTP.

> **Windows note:** a command that works in an interactive Rex pane can
> still fail over SSH if Windows Application Control blocks a native DLL
> (seen with JAX). That is Windows session policy, not a bridge or Rex
> bug -- run native-heavy commands in the interactive pane, or adjust
> the policy, rather than debugging the bridge.

## Tests

```bash
python3 -m unittest -v
```

Stdlib `unittest` tests with a fake runner: session parsing,
exit-code error mapping, the `send`/`api` approval guards and
send delivery states, the hash-only audit log (fail-closed,
refusals recorded, mock writes nothing),
target/server validation, output sanitization, setup
check/plan/apply, packaging version sync, and full mock-mode CLI
runs. No Rex installation needed. CI runs the matrix on
Windows/macOS/Ubuntu x Python 3.9/3.11/3.13, plus a clean-room
workflow that sabotages a fresh Windows runner's SSH stack and
proves `setup --apply` repairs it.

## Roadmap

- **Multi-agent queue** — `watch` across all panes at once, one
  prioritized done/waiting/error list (traffic control, above; #26).
- **Status watching** — surface Rex program-status (working / waiting /
  done / failed) so the assistant can proactively report which agent needs
  attention.
- **Approval prompts in Muse** — turn the `--yes` guard into a native
  approve/deny card showing the exact text and target session.
- **Muse custom connector/skill packaging** — wrap `RexClient` as a proper
  Muse connector so "check my Rex sessions" just works in chat.
- **Pairing flow** — one-time-code key handoff so the assistant's
  public key never needs copy-pasting.
- **Windows client polish** — testing against the Rex for Windows
  client as it moves from alpha to public release.

## Contributing

Issues are welcome; small, focused PRs too. Please keep the security model
intact: no anonymous-HTTP support, no weakening of the `send` approval
guard, and no new runtime dependencies without discussion. Run
`python3 -m unittest` before submitting.

## Disclosure

This project was built with AI assistance (Muse, Meta's personal AI agent)
under human direction and review, consistent with the maintainer's
open-source practice of disclosing AI involvement. Rex is a product of
Superlogical; this is an independent community project, not affiliated with
or endorsed by Superlogical.

## License

[MIT](LICENSE)
