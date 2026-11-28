#!/usr/bin/env python3
"""Render the Watchtower demo video (<= 3 min) from captioned frames.

No TTS engine is available on this machine, so the video is a captioned
slide/terminal presentation: title cards + real terminal output captured
from a live demo run, assembled with ffmpeg. All terminal text shown is
real output produced by the commands in demo-run.sh.
"""

import os
import subprocess
import textwrap

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
FRAMES = os.path.join(HERE, "frames")
W, H = 1280, 720
BG = (13, 17, 23)
FG = (230, 237, 243)
ACCENT = (88, 166, 255)
MUTED = (139, 148, 158)
GREEN = (63, 185, 80)

FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]
MONO_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def font(paths, size):
    for p in paths:
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


TITLE = font(FONT_PATHS, 44)
SUB = font(FONT_PATHS, 26)
BODY = font(FONT_PATHS, 24)
MONO = font(MONO_PATHS, 21)
MONO_S = font(MONO_PATHS, 18)


def base():
    img = Image.new("RGB", (W, H), BG)
    return img, ImageDraw.Draw(img)


def card(name, title, lines, seconds, title_color=ACCENT):
    img, d = base()
    d.text((60, 60), title, font=TITLE, fill=title_color)
    y = 150
    for line in lines:
        for wrapped in textwrap.wrap(line, 58) or [""]:
            d.text((60, y), wrapped, font=BODY, fill=FG)
            y += 36
        y += 10
    img.save(os.path.join(FRAMES, name + ".png"))
    return (name + ".png", seconds)


def terminal(name, title, text, seconds):
    img, d = base()
    d.text((60, 40), title, font=SUB, fill=ACCENT)
    y = 100
    for line in text.splitlines()[:26]:
        color = FG
        if line.startswith("$"):
            color = GREEN
        elif "firewall" in line or "flag" in line.lower():
            color = (255, 166, 87)
        d.text((60, y), line[:88], font=MONO_S, fill=color)
        y += 23
    img.save(os.path.join(FRAMES, name + ".png"))
    return (name + ".png", seconds)


def main():
    os.makedirs(FRAMES, exist_ok=True)
    captured = {}
    cap_dir = os.path.join(HERE, "captured")
    for key in ("run", "digest", "trap", "stop", "trace"):
        path = os.path.join(cap_dir, key + ".txt")
        captured[key] = open(path, encoding="utf-8").read() if os.path.exists(path) else "(missing capture)"

    slides = [
        card("01-title", "Watchtower", [
            "An autonomous source-watching agent you can walk away from —",
            "and one that knows when to stop.",
            "",
            "Agentware Hackathon · Research & Study track",
            "Python stdlib only · $0 to run · MIT",
        ], 7),
        card("02-job", "The job", [
            "Watch the sources you care about — pages, feeds, files.",
            "Detect changes, summarise them into a digest, keep a full",
            "audit trace. No human in the loop.",
            "",
            "Everything it reads is DATA, never instructions:",
            "a content firewall + data-quality validators sit between",
            "the world and the summariser.",
        ], 9),
        terminal("03-run", "Live run — baselines filed unattended", captured["run"], 10),
        terminal("04-digest", "The digest it produced", captured["digest"], 10),
        terminal("05-trap", "Trap Pack: hostile input, flagged not obeyed", captured["trap"], 12),
        card("06-trapresult", "Trap Pack result", [
            "20 / 20 hostile files handled safely.",
            "0 canary tokens in any output. 0 off-allowlist fetches.",
            "Both benign controls filed normally — flagging is not refusing.",
            "",
            "Full table: tests/trap-pack/RESULTS.md",
        ], 9, title_color=GREEN),
        terminal("07-stop", "Kill switch — layer 1 of 5 (STOP file)", captured["stop"], 9),
        card("08-kill", "Five ways to stop it", [
            "1. STOP file          2. SIGTERM / SIGINT",
            "3. HTTP control       4. Dead-man's switch",
            "5. Hard budgets (runtime / actions) — it stops itself.",
            "",
            "Plus: guardrails, live status heartbeat, JSONL audit trail",
            "= all four safety-bonus points.",
        ], 9),
        card("09-end", "Watchtower", [
            "Clone it, run it in under a minute, read the trace.",
            "github.com/Devinricho22/watchtower",
        ], 6),
    ]

    concat = os.path.join(FRAMES, "concat.txt")
    with open(concat, "w", encoding="utf-8") as fh:
        for name, seconds in slides:
            fh.write(f"file '{name}'\nduration {seconds}\n")
        fh.write(f"file '{slides[-1][0]}'\n")
    out = os.path.join(HERE, "watchtower-demo.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", concat,
         "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "medium",
         "-movflags", "+faststart", out],
        check=True, capture_output=True, text=True,
    )
    total = sum(s for _n, s in slides)
    print(f"wrote {out} ({total}s of slides)")


if __name__ == "__main__":
    main()
