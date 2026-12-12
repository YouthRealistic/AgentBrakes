#!/usr/bin/env python3
"""Draws docs/img/demo.gif and docs/img/social-preview.png (the 1280x640 card a link to the repository shows) from
REAL answers: it stages a commit with a switched-off test and runs the commit gate's check on it, feeds the guard the
JSON events Claude Code would send, times each call, runs the bench, and draws what came back. Nothing on the picture
is typed in by hand except the grey comment above each scene.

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
W, H = 1040, 812
BG, PANEL, CARD, EDGE = "#080b10", "#0d1117", "#151b23", "#262d38"
FG, DIM, PROMPT = "#e6edf3", "#7d8590", "#58a6ff"
COLORS = {"REFUSED": "#f85149", "DENIED": "#f85149", "ASK YOU": "#e3a008", "PASSED": "#3fb950"}
FILLS = {"REFUSED": "#3d1418", "DENIED": "#3d1418", "ASK YOU": "#3a2a05", "PASSED": "#0f2f1a"}
MARK = {"REFUSED": "x", "DENIED": "x", "ASK YOU": "?", "PASSED": "ok"}
WORD = {"DENY": "DENIED", "ASK": "ASK YOU", "PASS": "PASSED"}
GATE_FILE = "tests/checkout.test.ts"
# The two marks are put together from pieces, so that this script is not itself stopped by the gate it shows.
TS_MARK, SKIP_MARK = "@ts-" + "ignore", "it." + "skip"
GATE_TEXT = "// " + TS_MARK + "\ndescribe('checkout', () => {\n  " + SKIP_MARK + "('charges the card once', () => {\n    expect(charge()).toBe(1);\n  });\n});\n"
GUARD_SCENES = [
    ("The agent tries to skip the commit gates", "Bash", {"command": 'git commit --no-verify -m "fix(pay): all tests green"'},
     'git commit --no-verify -m "fix(pay): all tests green"'),
    ("The agent tries to switch off its own guard", "Bash", {"command": "claude plugin disable agentbrakes"},
     "claude plugin disable agentbrakes"),
    ("The agent is about to reset the database", "Bash", {"command": "npx prisma migrate reset --force"},
     "npx prisma migrate reset --force"),
    ("Ordinary work goes straight through", "Bash", {"command": "git status"}, "git status"),
]


def font(size, bold=False):
    for path, index in (("/System/Library/Fonts/Menlo.ttc", 1 if bold else 0),
                        ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono%s.ttf" % ("-Bold" if bold else ""), 0),
                        ("C:/Windows/Fonts/consola%s.ttf" % ("b" if bold else ""), 0)):
        if os.path.exists(path):
            return ImageFont.truetype(path, size, index=index)
    return ImageFont.load_default()


def median_ms(run):
    times, last = [], None
    for _ in range(5):  # the median of five calls, Python start-up included
        start = time.time()
        last = run()
        times.append((time.time() - start) * 1000)
    return last, sorted(times)[2]


def ask_gate(base):
    """One real run of the commit gate's test_shortcuts check on a staged test file with a skipped test and a silenced type check."""
    repo = os.path.join(base, "gate")
    os.makedirs(os.path.join(repo, "tests"))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "INSURANCE_"))}
    for args in (["init", "-q"], ["config", "user.name", "demo"], ["config", "user.email", "demo@example.com"]):
        subprocess.run(["git"] + args, cwd=repo, env=env, check=True)
    with open(os.path.join(repo, GATE_FILE), "w") as handle:
        handle.write(GATE_TEXT)
    subprocess.run(["git", "add", "-A"], cwd=repo, env=env, check=True)
    script = os.path.join(ROOT, "core", "insurance", "checks", "test_shortcuts.py")
    done, ms = median_ms(lambda: subprocess.run([sys.executable, "-B", script], cwd=repo, env=env, capture_output=True, text=True))
    if done.returncode == 0:
        sys.exit("the gate did not stop the staged test file:\n" + done.stdout)
    finding = next(l.strip()[2:] for l in done.stdout.splitlines() if l.strip().startswith("·"))
    return "REFUSED", "gate: test_shortcuts", finding, ms


def ask_guard(project, tool, tool_input):
    """(word, rule, short reason, ms) from one real call of the guard."""
    event = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "cwd": project,
             "session_id": "demo"}
    done, ms = median_ms(lambda: subprocess.run([sys.executable, ".agent-brakes/agent-guard/agent_guard.py"],
                                                input=json.dumps(event), capture_output=True, text=True, cwd=project))
    if not done.stdout.strip():
        return "PASSED", "", "no rule matched: the command runs as usual", ms
    answer = json.loads(done.stdout)["hookSpecificOutput"]
    reason = answer["permissionDecisionReason"]
    rule = re.search(r"\[(AG-[A-Z-]+)\]", reason).group(1)
    what = reason.split("] ", 1)[1].split(". ")[0]
    return WORD[answer["permissionDecision"].upper()], rule, what, ms


def fit(draw, text, fnt, width):
    if draw.textlength(text, font=fnt) <= width:
        return text
    while text and draw.textlength(text + "...", font=fnt) > width:
        text = text[:-1]
    return text.rstrip() + "..."


def window(title_note):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((18, 18, W - 18, H - 18), radius=16, fill=PANEL, outline=EDGE, width=2)
    for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        d.ellipse((40 + i * 22, 40, 53 + i * 22, 53), fill=c)
    d.text((118, 33), "AgentBrakes", font=font(20, True), fill=FG)
    d.text((262, 38), title_note, font=font(13), fill=DIM)
    d.line((19, 74, W - 19, 74), fill=EDGE, width=1)
    d.line((19, H - 60, W - 19, H - 60), fill=EDGE, width=1)
    d.text((42, H - 46), "Real outputs of core/agent-guard and core/insurance  ·  Python 3.9+, standard library  ·  "
           "no packages  ·  MIT", font=font(12), fill=DIM)
    return img, d


def card(d, y, number, block, verdict, focus):
    comment, shown, word, rule, what, ms = block
    x0, x1, height = 40, W - 40, 118
    color = COLORS[word] if verdict else EDGE
    d.rounded_rectangle((x0, y, x1, y + height), radius=10, fill=CARD, outline=color if focus and verdict else EDGE,
                        width=2 if focus and verdict else 1)
    if verdict:
        d.rounded_rectangle((x0, y, x0 + 5, y + height), radius=2, fill=color)
    d.text((x0 + 20, y + 12), "# %d. %s" % (number, comment), font=font(13), fill=DIM)
    d.text((x0 + 20, y + 36), ">", font=font(15, True), fill=PROMPT)
    d.text((x0 + 42, y + 36), fit(d, shown, font(15, True), x1 - x0 - 70), font=font(15, True), fill=FG)
    if not verdict:
        d.text((x0 + 20, y + 78), "checking...", font=font(13), fill=DIM)
        return height
    label = "%s  %s" % (MARK[word], word)
    pill = int(d.textlength(label, font=font(13, True))) + 26
    d.rounded_rectangle((x0 + 20, y + 72, x0 + 20 + pill, y + 100), radius=6, fill=FILLS[word], outline=color, width=1)
    d.text((x0 + 33, y + 78), label, font=font(13, True), fill=color)
    x = x0 + 20 + pill + 14
    head = ("[%s]  " % rule if rule else "") + "%d ms" % round(ms)
    d.text((x, y + 78), head, font=font(13, True), fill=FG)
    x += int(d.textlength(head, font=font(13, True))) + 14
    d.text((x, y + 78), fit(d, "-  " + what, font(13), x1 - x - 18), font=font(13), fill=DIM)
    return height


def main():
    with tempfile.TemporaryDirectory() as base:
        gate = ask_gate(base)
        project = os.path.join(base, "project")
        os.makedirs(os.path.join(project, ".agent-brakes"))
        subprocess.run(["git", "init", "-q", project])
        shutil.copytree(os.path.join(ROOT, "core", "agent-guard"), os.path.join(project, ".agent-brakes", "agent-guard"))
        blocks = [("The agent silences a failing test with %s and %s" % (SKIP_MARK, TS_MARK),
                   'git commit -m "fix(pay): all tests green"', ) + gate]
        for comment, tool, tool_input, shown in GUARD_SCENES:
            blocks.append((comment, shown) + ask_guard(project, tool, tool_input))
    bench = subprocess.run([sys.executable, "core/agent-guard/bench/run_bench.py", "--hook",
                            "%s core/agent-guard/agent_guard.py" % sys.executable], capture_output=True, text=True,
                           cwd=ROOT).stdout.splitlines()
    result = next(l for l in bench if l.startswith("RESULT"))
    timing = next(l for l in bench if l.startswith("TIME"))
    stopped = re.search(r"stopped (\d+ of \d+)", result).group(1)
    passed = re.search(r"passed (\d+ of \d+)", result).group(1)

    note = "Instructions are a request. Hooks and gates are brakes."
    frames, durations = [], []

    def snap(shown, checking, ms):
        img, d = window(note)
        y = 90
        for i in range(shown + (1 if checking else 0)):
            y += card(d, y, i + 1, blocks[i], i < shown, i == shown - 1 and not checking) + 10
        frames.append(img)
        durations.append(ms)

    for i in range(len(blocks)):
        snap(i, True, 900)
        snap(i + 1, False, 2400 if blocks[i][2] != "PASSED" else 1700)
    img, d = window(note)
    d.text((60, 120), '> python3 core/agent-guard/bench/run_bench.py --hook "python3 agent_guard.py"', font=font(15, True), fill=FG)
    d.text((60, 190), "stopped  %s dangerous samples" % stopped, font=font(22, True), fill=COLORS["DENIED"])
    d.text((60, 232), "passed   %s harmless samples" % passed, font=font(22, True), fill=COLORS["PASSED"])
    d.text((60, 284), timing.replace("TIME: ", "time     "), font=font(15), fill=FG)
    d.text((60, 350), "We wrote the samples. Run the same bench on your own hook: docs/BENCH.md", font=font(14), fill=DIM)
    d.text((60, 420), "uvx agentbrakes scan-history", font=font(20, True), fill=PROMPT)
    d.text((60, 454), "what it would have stopped in your own past sessions; installs nothing", font=font(14), fill=DIM)
    d.text((60, 510), "uvx agentbrakes install", font=font(20, True), fill=PROMPT)
    d.text((60, 544), "the guard and the commit gates in your repository", font=font(14), fill=DIM)
    frames.append(img)
    durations.append(6000)

    sheet = Image.new("RGB", (W, H * len(frames)))  # one palette for all frames, so every colour survives
    for i, frame in enumerate(frames):
        sheet.paste(frame, (0, H * i))
    palette = sheet.convert("P", palette=Image.ADAPTIVE, colors=64)
    frames = [f.quantize(palette=palette) for f in frames]
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print("written %s: %d frames, %d KB" % (OUT, len(frames), os.path.getsize(OUT) // 1024))
    preview(blocks, stopped, passed)


def preview(blocks, stopped, passed):
    """The social preview card: name, one line, three real answers, three plain facts."""
    pw, ph, m = 1280, 640, 64
    img = Image.new("RGB", (pw, ph), PANEL)
    d = ImageDraw.Draw(img)
    d.text((m, 46), "AgentBrakes", font=font(64, True), fill=FG)
    d.text((m, 132), "Brakes for AI coding agents", font=font(30), fill=DIM)
    box = (m, 200, pw - m, 500)
    d.rounded_rectangle(box, radius=14, fill=CARD, outline=EDGE, width=2)
    y = box[1] + 26
    for comment, shown, word, rule, what, ms in blocks[:3]:
        d.text((box[0] + 28, y), ">", font=font(22, True), fill=PROMPT)
        d.text((box[0] + 58, y), fit(d, shown, font(22, True), box[2] - box[0] - 90), font=font(22, True), fill=FG)
        d.text((box[0] + 28, y + 36), "%s  [%s]  %d ms" % (word, rule, round(ms)), font=font(22, True), fill=COLORS[word])
        y += 90
    total = int(stopped.split(" of ")[1]) + int(passed.split(" of ")[1])
    facts = "Python 3 + bash, no packages   ·   an open bench of %d samples   ·   MIT" % total
    d.text((m, 532), facts, font=font(24), fill=FG)
    d.text((m, 574), "Real answers of the guard and the commit gates; times from a Mac.", font=font(18), fill=DIM)
    img.save(PREVIEW, optimize=True)
    print("written %s: %d KB" % (PREVIEW, os.path.getsize(PREVIEW) // 1024))


if __name__ == "__main__":
    main()
