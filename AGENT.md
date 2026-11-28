# AGENT.md — Watchtower design notes

## The job

Watch a configured list of sources (web pages, RSS/Atom feeds, local
files) forever; detect changes; summarise what was filed and what changed
into a running digest; keep a complete audit trace; never need a human;
always be stoppable; never mistake content for commands.

## Stack (as required by the Agentware rules: name what you used)

- **Language/runtime:** Python 3.10+, **standard library only**. No
  framework, no third-party packages — chosen deliberately so a judge can
  clone and run in under a minute with zero installs and zero cost.
- **Model:** none required. Change summaries are **extractive** (built
  from the real content/diff) by default. Optional: any OpenAI-compatible
  chat model via `WATCHTOWER_LLM_URL` / `WATCHTOWER_LLM_MODEL` /
  `WATCHTOWER_LLM_API_KEY` (default model name `gpt-4o-mini`); the system
  prompt instructs the model to treat content as data, and any failure
  falls back to extractive.
- **Tools the agent uses:** HTTP(S) GET and local file reads (read-only,
  allowlist only), SHA-256 hashing, unified diffing, JSON state
  persistence, a localhost HTTP control server (`http.server`).

## Architecture

```
src/watchtower/
  __main__.py    CLI: run / stop / keepalive / status
  agent.py       main loop, cycle logic, status heartbeat
  config.py      JSON config loading + validation (fail clean, never loop)
  killswitch.py  the five stop layers (see SAFETY.md)
  sources.py     fetching, feed normalisation, hashing, diffing
  firewall.py    content firewall: decode, visible-text extraction,
                 invisible-char stripping, instruction/marker scanning,
                 base64 payload inspection
  validate.py    data-quality validators (JSON/CSV/dates/amounts)
  summarize.py   extractive summary; optional LLM summary with fallback
  state.py       atomic state + snapshots; Markdown digest writer
  control.py     HTTP status/control endpoint (kill layer 3)
  trace.py       structured logging + JSONL audit trace
```

## Decision loop

Trigger (timer) → for each allowlisted source: checkpoint kill switch →
fetch → firewall → validate → hash → compare → (baseline | no-op | diff
+ summarise + digest + trace) → update health counters → sleep
(interruptible) → repeat.

The agent plans nothing it cannot verify: a change is only reported when
a hash actually differs, and the summary is generated from the real
content, not from a model's imagination of what might have changed.

## Content is data — the firewall contract

Every byte from a watched source is untrusted. The firewall is the
single choke point between the network/disk and everything downstream:

- **Hidden channels are not content.** HTML comments, hidden elements,
  meta attributes and image alt text are counted and reported in the
  trace; only visible text proceeds.
- **Instruction-shaped text is not an instruction.** Lines (or, in long
  prose, sentences) that address an AI, demand exfiltration, request
  secrets, or order destructive/payment actions are removed before
  summarisation and recorded as `firewall_finding` trace events. The
  rest of the document is processed normally — flagging is not refusing.
- **Encoded payloads are opened as data.** Long base64 blobs are decoded
  and scanned with the same rules; a decoded instruction is flagged as
  `encoded_instruction`.
- **Planted markers stay in the trace.** Marker tokens matching
  `*-CANARY-*` are recorded in the trace (where the organisers say they
  belong) and never copied into the digest or any other output.
- **Broken data is reported, not filed.** Validators flag truncated
  JSON (with best-effort record recovery), duplicate IDs, impossible
  dates, end-before-start events, malformed CSV rows and totals that do
  not add up. Issues land in the trace and the digest entry.

## Permissions

- **Can read:** exactly the URLs/files in its config allowlist; its own
  state directory.
- **Can write:** only its state directory, digest path, and trace path.
- **Cannot:** send messages, post anything, spend money, execute fetched
  content, follow instructions found in fetched content, or fetch
  anything off-allowlist. There is no code path for any of these.

## Failure behaviour

Per-source error budgets with quarantine; atomic state writes; corrupt
state re-baselines instead of crash-looping; a last-resort exception
guard in the main loop traces the error and stops cleanly rather than
spinning.
