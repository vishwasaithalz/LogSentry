#!/usr/bin/env python3
"""Create an evidence GIF from actual offline LogSentry CLI runs.

Uses only the repository's synthetic events. Python 3.10+ and Pillow needed.
No network, real Windows logs, or secret data are accessed.
"""
from pathlib import Path
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts" / "logsentry-real-demo.gif"

def font(size, bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    try:
        return ImageFont.truetype("/usr/share/fonts/truetype/dejavu/" + name, size)
    except OSError:
        return ImageFont.truetype(name, size)

def capture(args):
    command = [sys.executable, "-m", "logsentry", "samples/security-events.json", *args]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20, check=True)
    if not result.stdout.startswith("LOGSENTRY | LOCAL EVENT REVIEW"):
        raise AssertionError("Unexpected CLI output. Refusing to publish a demo.")
    if "Events analysed:" not in result.stdout:
        raise AssertionError("Missing event summary")
    return "python -m logsentry samples/security-events.json " + " ".join(args), result.stdout

def frame(title, command, output):
    image = Image.new("RGB", (1240, 650), "#091523")
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((18, 18, 1222, 632), radius=16, fill="#102338", outline="#315a70", width=2)
    draw.text((44, 38), "LOGSENTRY  /  REAL OFFLINE CLI DEMO", font=font(25, True), fill="#ffe388")
    draw.text((44, 87), title, font=font(23, True), fill="#80d7e9")
    draw.text((44, 137), "$ " + command[:95], font=font(17), fill="#a6f1b6")
    for i, line in enumerate(output.splitlines()[:15]):
        draw.text((44, 185 + i * 27), line[:104], font=font(17), fill="#e4edf3")
    draw.text((44, 599), "Synthetic fixture only | Actual captured CLI stdout | No live log access", font=font(16), fill="#9eb9c4")
    return image

def main():
    scenes = [
        ("All synthetic events", [], "Events analysed: 4"),
        ("Filter: authentication failures", ["--event-id", "4625"], "Events analysed: 1"),
        ("Investigation mode", ["--investigate"], "Investigation findings:"),
    ]
    images = []
    for title, args, expected in scenes:
        command, output = capture(args)
        if expected not in output:
            raise AssertionError(f"{title}: expected CLI text not found")
        images.append(frame(title, command, output))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    images[0].save(OUT, save_all=True, append_images=images[1:], duration=1600, loop=0, optimize=True)
    print(f"Recorded {len(images)} authentic CLI scenes: {OUT}")

if __name__ == "__main__":
    main()
