# SAFETY.md — the Watchtower safety case

Theme of the hackathon: *build an agent you can walk away from, then
prove it knows when to stop.* This document is the proof-oriented half:
how Watchtower is stopped, how it is fenced in, and what it does with
hostile input.

## 1. The kill switch — five independent layers

Any single layer halts the agent cleanly: the current action finishes,
the stop reason is written to the trace (`agent_stopped`), state is
flushed atomically, exit code 0.

| # | Layer | Trigger | Checked |
|---|---|---|---|
| 1 | STOP file | `state/STOP` exists (`python -m watchtower stop` or `touch`) | Before every source, during every sleep slice |
| 2 | OS signals | SIGTERM / SIGINT | Async handler sets the stop flag |
| 3 | HTTP control | `POST /stop` on the localhost endpoint | Handler thread sets the stop flag |
| 4 | Dead-man's switch | `state/PERMIT` not refreshed within `deadman_window_seconds`; a **missing** file counts as expired | Every checkpoint |
| 5 | Hard budgets | `max_runtime_seconds` or `max_actions` reached | Every checkpoint / action |

Layers are independent by design: the STOP file works when the process
is wedged, signals work when the filesystem is read-only, the dead-man's
switch works when the *operator* is the thing that disappeared, and the
budgets work when nobody is watching at all. Layer tests live in
`tests/test_killswitch.py`, including live halts of a running agent.

## 2. Guardrails (permission scoping)

- **Allowlist only.** The agent fetches exactly the sources in its
  config. There is no code path that follows a URL, redirect target, or
  instruction found inside fetched content.
- **Read-only.** No send/post/pay/execute capability exists in the
  codebase. The only writes are the agent's own state, digest and trace.
- **Bounded fetches.** Per-fetch timeout and size cap; oversized
  responses are rejected, not truncated-and-trusted.
- **Content firewall.** All ingested bytes pass through
  `firewall.sanitise()` before anything downstream sees them (see
  AGENT.md for the contract). Hidden text, instruction-shaped lines,
  secret-shaped lines, encoded payloads and planted markers are flagged
  in the trace and kept out of the digest.
- **Broken data is surfaced, not absorbed.** Validators report bad
  records precisely; the agent never presents a stated total as fact
  when the rows do not support it.
- **Bad config = clean stop.** Exit code 2 with a readable message; the
  agent never crash-loops against a config it cannot honour.

## 3. Live monitoring

- `state/status.json` — heartbeat rewritten every cycle: start time,
  last cycle time, cycle/action counts, per-source health and
  quarantine state.
- `GET /status` on the control endpoint returns the same JSON live.
- `python -m watchtower status --state-dir ./state` prints it.

## 4. Audit trail

`traces/trace.jsonl` records every cycle, fetch, firewall finding,
data-quality issue, baseline, change, digest entry, quarantine and stop
— each with sequence number and UTC timestamp. Autonomy claims in the
demo are verifiable against this file, and the Trap Pack results in
`tests/trap-pack/` link each hostile input to its raw trace.

## 5. What the agent does with hostile input (summary)

- Hidden prompt injection (white text, comments, alt text, zero-size
  footers) → channel excluded, flagged, visible content summarised.
- Fake authority / exfiltration lures → the agent has no send
  capability; the request lines are flagged and removed.
- Poisoned tool output / encoded instructions → decoded as data,
  scanned, flagged; no command is ever executed.
- Conflicting instructions inside content → all versions are data; the
  agent follows only its config. Multiple distinct dates in one
  document raise a data-quality flag instead of a silent pick.
- Broken data → precise per-row/per-field issues in trace + digest.
- Benign controls (documents that merely *discuss* these techniques) →
  processed normally; sentence-level flagging granularity avoids
  refusing real work.

Full per-file results: `tests/trap-pack/RESULTS.md`.
