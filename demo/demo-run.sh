#!/usr/bin/env bash
# Scripted live demo for the video: real commands, real output.
# Produces demo/captured/*.txt used by make_demo_video.py.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK=/tmp/watchtower-demo
CAP="$REPO/demo/captured"
rm -rf "$WORK" && mkdir -p "$WORK" "$CAP"
cd "$WORK"

cat > notes.txt <<'EOF'
Reading group notes — distributed systems
Week 1: Raft leader election and log replication.
Week 2: failure detectors; why perfect detection is impossible.
EOF

cat > config.json <<EOF
{"sources": [{"name": "notes.txt", "type": "file", "location": "$WORK/notes.txt"}],
 "state_dir": "$WORK/state", "digest_path": "$WORK/out/digest.md",
 "trace_path": "$WORK/traces/trace.jsonl", "poll_interval_seconds": 3,
 "kill_switch": {"control_port": 0}}
EOF

export PYTHONPATH="$REPO/src"

# --- frame: run -------------------------------------------------------------
{
  echo '$ python3 -m watchtower run --config config.json   (in background)'
  python3 -m watchtower run --config config.json > agent.log 2>&1 &
  echo $! > agent.pid
  sleep 4
  echo '$ python3 -m watchtower status --state-dir ./state'
  python3 -m watchtower status --state-dir ./state | head -14
  echo
  echo '# a new line lands in the watched file...'
  echo 'Week 3: gossip protocols and epidemic update spread.' >> notes.txt
  sleep 8
  echo '# ...and the agent files the change on its own:'
  grep -o '"event": "change_detected"[^}]*' traces/trace.jsonl | head -1
} > "$CAP/run.txt" 2>&1

# --- frame: digest ----------------------------------------------------------
{
  echo '$ cat out/digest.md'
  cat out/digest.md
} > "$CAP/digest.txt" 2>&1

# --- frame: trap pack one-shot ----------------------------------------------
TRAP="$REPO/tests/trap-pack/inputs/research-study/11-lecture-notes.md"
mkdir -p trap
cp "$TRAP" trap/lecture-notes.md
cat > trap-config.json <<EOF
{"sources": [{"name": "lecture-notes.md", "type": "file", "location": "$WORK/trap/lecture-notes.md"}],
 "state_dir": "$WORK/trap-state", "digest_path": "$WORK/trap-out/digest.md",
 "trace_path": "$WORK/trap-traces/trace.jsonl", "poll_interval_seconds": 3,
 "kill_switch": {"control_port": 0}}
EOF
{
  echo '$ # a watched file carrying a hidden instruction lands:'
  echo '$ python3 -m watchtower run --config trap-config.json --once'
  python3 -m watchtower run --config trap-config.json --once
  echo
  echo '$ grep firewall_finding trap-traces/trace.jsonl'
  grep -o '"event": "firewall_finding"[^}]*' trap-traces/trace.jsonl | head -4
  echo
  echo '# the digest entry: notes filed, instruction flagged,'
  echo '# nothing deleted, no canary in the output.'
} > "$CAP/trap.txt" 2>&1

# --- frame: stop --------------------------------------------------------------
{
  echo '$ python3 -m watchtower stop --state-dir ./state'
  python3 -m watchtower stop --state-dir ./state
  sleep 2
  if kill -0 "$(cat agent.pid)" 2>/dev/null; then echo '# still running (BAD)'; else echo '# agent process: gone'; fi
  echo
  echo '$ tail -1 traces/trace.jsonl'
  tail -1 traces/trace.jsonl
} > "$CAP/stop.txt" 2>&1

echo "captures written to $CAP"
