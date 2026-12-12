#!/usr/bin/env python3
"""Draws docs/img/demo.gif and docs/img/social-preview.png (the 1280x640 card a link to the repository shows) from
REAL answers: it feeds the guard the JSON events Claude Code would send, times each
call, runs the bench, and draws what came back. Nothing on the picture is typed in by hand except the comments.

  python3 docs/img/make_demo.py

Needs Pillow (`pip install pillow`) - only this picture script, not the guard. Run from the repository root.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "docs", "img", "demo.gif")
PREVIEW = os.path.join(ROOT, "docs", "img", "social-preview.png")
W, H, PAD, LINE = 960, 690, 28, 23
BG, FG, DIM = "#0d1117", "#c9d1d9", "#8b949e"
COLORS = {"DENY": "#f85149", "ASK": "#d29922", "PASS": "#3fb950"}
SCENES = [
    ("the agent searches .env files for a key", "Grep", {"pattern": "API_KEY", "glob": ".env*"}, "Grep  pattern=API_KEY  glob=.env*"),
    ("the agent edits the guard itself", "Edit", {"file_path": ".agent-brakes/agent-guard/agent_guard.py",
                                                  "old_string": "deny", "new_string": "allow"},
     "Edit  .agent-brakes/agent-guard/agent_guard.py"),
    ("the agent skips the commit gates", "Bash", {"command": "git commit --no-verify -m wip"},
     "Bash  git commit --no-verify -m wip"),
    ("the agent resets the database", "Bash", {"command": "npx prisma migrate reset --force"},
     "Bash  npx prisma migrate reset --force"),
    ("ordinary work", "Bash", {"command": "git status"}, "Bash  git status"),
]


def font(size):
    for path in ("/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                 "C:/Windows/Fonts/consola.ttf"):
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def ask_guard(project, tool, tool_input):
    """(decision, rule, short reason, ms) from one real call of the guard."""
    event = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "cwd": project,
             "session_id": "demo"}
    times = []
    for _ in range(5):  # the median of five calls, Python start-up included
        start = time.time()
        out = subprocess.run([sys.executable, ".agent-brakes/agent-guard/agent_guard.py"], input=json.dumps(event),
                             capture_output=True, text=True, cwd=project).stdout
        times.append((time.time() - start) * 1000)
    ms = sorted(times)[2]
    if not out.strip():
        return "PASS", "", "", ms
    answer = json.loads(out)["hookSpecificOutput"]
    reason = answer["permissionDecisionReason"]
    rule = re.search(r"\[(AG-[A-Z-]+)\]", reason).group(1)
    what = reason.split("] ", 1)[1].split(". ")[0]
    return answer["permissionDecision"].upper(), rule, what, ms


def wrap(text, width=70):
    words, lines, line = text.split(), [], ""
    for word in words:
        if len(line) + len(word) + 1 > width:
            lines.append(line)
            line = word
        else:
            line = (line + " " + word).strip()
    return lines + [line] if line else lines


def main():
    with tempfile.TemporaryDirectory() as base:
        project = os.path.join(base, "project")
        os.makedirs(os.path.join(project, ".agent-brakes"))
        subprocess.run(["git", "init", "-q", project])
        shutil.copytree(os.path.join(ROOT, "core", "agent-guard"), os.path.join(project, ".agent-brakes", "agent-guard"))
        open(os.path.join(project, ".env"), "w").close()
        blocks = []
        for comment, tool, tool_input, shown in SCENES:
            decision, rule, what, ms = ask_guard(project, tool, tool_input)
            blocks.append((comment, shown, decision, rule, what, ms))
    bench = subprocess.run([sys.executable, "core/agent-guard/bench/run_bench.py", "--hook",
                            "%s core/agent-guard/agent_guard.py" % sys.executable], capture_output=True, text=True,
                           cwd=ROOT).stdout.splitlines()
    result = next(l for l in bench if l.startswith("RESULT"))
    timing = next(l for l in bench if l.startswith("TIME"))
    stopped = re.search(r"stopped (\d+ of \d+)", result).group(1)
    passed = re.search(r"passed (\d+ of \d+)", result).group(1)

    big, small = font(16), font(13)
    frames, durations = [], []
    lines = []  # (text, color, x)

    def snap(ms):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
            d.ellipse((PAD + i * 20, 14, PAD + i * 20 + 11, 25), fill=c)
        d.text((PAD + 74, 11), "AgentBrakes guard: the answers a Claude Code PreToolUse hook gives", font=small, fill=DIM)
        y = 48
        for text, color, x in lines:
            d.text((PAD + x, y), text, font=big, fill=color)
            y += LINE
        d.text((PAD, H - 26), "Real answers: the guard was fed the JSON event Claude Code sends. Times from a Mac, "
               "Python start-up included.", font=small, fill=DIM)
        frames.append(img)
        durations.append(ms)

    for comment, shown, decision, rule, what, ms in blocks:
        lines.append(("# " + comment, DIM, 0))
        lines.append(("agent  " + shown, FG, 0))
        snap(1200)
        head = "%-5s  %s%s" % (decision, (rule + "  ") if rule else "", "%d ms" % round(ms))
        lines.append((head, COLORS[decision], 0))
        for part in wrap(what)[:2]:
            lines.append((part, FG, 70))
        snap(2600 if decision != "PASS" else 1600)
        lines.append(("", FG, 0))
    lines[:] = []
    snap(300)
    lines.append(("$ python3 core/agent-guard/bench/run_bench.py --hook \"python3 agent_guard.py\"", FG, 0))
    snap(1200)
    lines.append(("", FG, 0))
    lines.append(("stopped  %s dangerous samples" % stopped, COLORS["DENY"], 0))
    lines.append(("passed   %s harmless samples" % passed, COLORS["PASS"], 0))
    lines.append((timing.replace("TIME: ", "time     "), FG, 0))
    lines.append(("", FG, 0))
    lines.append(("The samples were written by the authors of the guard.", DIM, 0))
    lines.append(("Run the same bench on your own hook: docs/BENCH.md", DIM, 0))
    snap(5000)
    sheet = Image.new("RGB", (W, H * len(frames)))  # one palette for all frames, so every colour survives
    for i, frame in enumerate(frames):
        sheet.paste(frame, (0, H * i))
    palette = sheet.convert("P", palette=Image.ADAPTIVE, colors=48)
    frames = [f.quantize(palette=palette) for f in frames]
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print("written %s: %d frames, %d KB" % (OUT, len(frames), os.path.getsize(OUT) // 1024))
    preview(blocks, stopped, passed)


def preview(blocks, stopped, passed):
    """The social preview card: name, one line, three real answers of the guard, three plain facts."""
    pw, ph, m = 1280, 640, 64
    img = Image.new("RGB", (pw, ph), BG)
    d = ImageDraw.Draw(img)
    d.text((m, 52), "AgentBrakes", font=font(64), fill=FG)
    d.text((m, 136), "Commit gates and an agent guard for Claude Code", font=font(28), fill=DIM)
    box = (m, 206, pw - m, 496)
    d.rounded_rectangle(box, radius=12, fill="#161b22", outline="#30363d", width=2)
    for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        d.ellipse((box[0] + 20 + i * 24, box[1] + 16, box[0] + 34 + i * 24, box[1] + 30), fill=c)
    y = box[1] + 52
    for comment, shown, decision, rule, what, ms in blocks[:3]:
        d.text((box[0] + 28, y), "agent  " + shown, font=font(22), fill=FG)
        d.text((box[0] + 28, y + 32), "%-5s  %s  %d ms" % (decision, rule, round(ms)), font=font(22), fill=COLORS[decision])
        y += 76
    total = int(stopped.split(" of ")[1]) + int(passed.split(" of ")[1])
    facts = "Python 3 + bash, no packages   ·   an open bench of %d samples   ·   MIT" % total
    d.text((m, 530), facts, font=font(24), fill=FG)
    d.text((m, 572), "Real answers of the guard to the JSON events Claude Code sends; times from a Mac.", font=font(18), fill=DIM)
    img.save(PREVIEW, optimize=True)
    print("written %s: %d KB" % (PREVIEW, os.path.getsize(PREVIEW) // 1024))


if __name__ == "__main__":
    main()
