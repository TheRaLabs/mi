#!/usr/bin/env python3
"""Films mi's key dialog (macOS), and only that window: waits for it, then takes pictures of
it until it closes. The rest of the screen is never captured.

    python3 docs/demo/film_dialog.py OUT_DIR     # frames NNNN.png and times.txt (ffconcat)

The terminal app this runs under needs the Screen Recording permission, and the screen must
be unlocked.
"""

import json
import pathlib
import subprocess
import sys
import time

# osascript owns the dialog, and mi titles it "mi" (macOS may leave the title out)
FIND = """
ObjC.import("CoreGraphics");
const all = ObjC.deepUnwrap(ObjC.castRefToObject($.CGWindowListCopyWindowInfo(1, 0)));
JSON.stringify(all.filter(w => w.kCGWindowOwnerName === "osascript" && w.kCGWindowBounds.Height > 200
                          && (w.kCGWindowName || "mi") === "mi")
                  .map(w => w.kCGWindowNumber));
"""


def windows() -> list[int]:
    argv = ["osascript", "-l", "JavaScript", "-e", FIND]
    return json.loads(subprocess.run(argv, capture_output=True, text=True).stdout or "[]")


def main() -> int:
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    before, deadline = set(windows()), time.monotonic() + 300
    while not (new := [w for w in windows() if w not in before]):
        if time.monotonic() > deadline:
            print("no dialog opened", file=sys.stderr)
            return 1
        time.sleep(0.2)
    # One picture can take a second on a busy Mac, so start the next without waiting for it.
    shots = []
    while not shots or shots[max(0, len(shots) - 8)][0].poll() in (None, 0):
        frame = out / f"{len(shots):04}.png"
        argv = ["screencapture", "-x", "-o", f"-l{new[0]}", str(frame)]
        shots.append((subprocess.Popen(argv, stderr=subprocess.DEVNULL), frame, time.monotonic()))
        time.sleep(0.2)
    closed = [proc.wait() for proc, _, _ in shots]
    # a picture asked for after the dialog closed has no file
    taken = [(f.name, at) for (_, f, at), code in zip(shots, closed, strict=True)
             if code == 0 and f.exists()]  # fmt: skip
    ends = [at for _, at in taken[1:]] + [taken[-1][1] + 0.2] if taken else []
    lines = ["ffconcat version 1.0"]
    for (name, at), end in zip(taken, ends, strict=True):
        lines += [f"file {name}", f"duration {end - at:.3f}"]
    (out / "times.txt").write_text("\n".join(lines) + "\n")
    if not taken:
        print("the dialog opened, but macOS allowed no picture of it: is the screen locked, or "
              "Screen Recording off for this terminal?", file=sys.stderr)  # fmt: skip
        return 1
    print(f"{len(taken)} frames of the dialog in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
