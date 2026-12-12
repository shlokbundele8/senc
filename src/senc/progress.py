"""Live progress display for the terminal.

Two phases, because they behave differently:

1. Deriving the key with Argon2 takes a few seconds and gives no signal
   while it runs, so a spinner shows that work is happening.
2. Encrypting the file reports bytes as it goes, so a bar shows how far
   along it is, how fast, and how long is left.

The spinner runs on its own thread, because Argon2 blocks the main one.
Everything is written to standard error, so piping the output of senc to
another program is unaffected. If the output is not a terminal, nothing is
drawn at all.
"""

from __future__ import annotations

import itertools
import shutil
import sys
import threading
import time

SPIN_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
SPIN_FALLBACK = "|/-\\"
FRAME_SECONDS = 0.08
REDRAW_SECONDS = 0.05

FULL = "█"
EMPTY = "░"


def _supports_unicode(stream):
    try:
        for ch in SPIN_FRAMES:
            ch.encode(stream.encoding or "ascii")
        return True
    except (UnicodeEncodeError, LookupError, TypeError):
        return False


def human_bytes(size):
    size = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def human_time(seconds):
    if seconds < 1:
        return "under a second"
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes, seconds = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {seconds:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


class Progress:
    """A spinner, then a bar, then a final line. Safe to use when quiet."""

    def __init__(self, total=0, stream=None, enabled=True):
        self.total = max(int(total), 0)
        self.stream = stream or sys.stderr
        self.enabled = bool(enabled) and self.stream.isatty()
        self.frames = (
            SPIN_FRAMES if _supports_unicode(self.stream) else SPIN_FALLBACK
        )

        self._stop = threading.Event()
        self._thread = None
        self._label = ""
        self._width = 0
        self._started = None
        self._last_draw = 0.0

    # -- shared ------------------------------------------------------------

    def _write(self, text):
        # Pad to clear whatever the previous, possibly longer, line left.
        pad = max(self._width - len(text), 0)
        self._width = len(text)
        self.stream.write("\r" + text + " " * pad)
        self.stream.flush()

    def _columns(self):
        return shutil.get_terminal_size((80, 24)).columns

    # -- phase one, the spinner -------------------------------------------

    def start_spinner(self, label):
        self._label = label
        if not self.enabled:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def _spin(self):
        for frame in itertools.cycle(self.frames):
            if self._stop.is_set():
                return
            self._write(f" {frame}  {self._label}")
            self._stop.wait(FRAME_SECONDS)

    def stop_spinner(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
            self._thread = None

    # -- phase two, the bar ------------------------------------------------

    def update(self, done):
        """Called with the running byte count. Switches off the spinner."""
        if self._thread is not None:
            self.stop_spinner()
        if not self.enabled:
            return
        if self._started is None:
            self._started = time.monotonic()

        now = time.monotonic()
        finished = self.total and done >= self.total
        if not finished and now - self._last_draw < REDRAW_SECONDS:
            return
        self._last_draw = now

        elapsed = now - self._started
        # Early on, elapsed is so small that the division gives a silly
        # number like 900 GB/s. Wait until there is a real measurement.
        if elapsed < 0.15:
            speed, speed_text = 0, "measuring"
        else:
            speed = done / elapsed
            speed_text = f"{human_bytes(speed)}/s"

        if self.total:
            fraction = min(done / self.total, 1.0)
            left = (self.total - done) / speed if speed > 0 else 0
            # Space for: bar, " 100% ", speed, " 12m 00s left"
            room = max(self._columns() - 34, 10)
            cells = min(room, 28)
            filled = int(cells * fraction)
            bar = FULL * filled + EMPTY * (cells - filled)
            if fraction >= 1:
                tail = "done"
            elif speed > 0:
                tail = f"{human_time(left)} left"
            else:
                tail = ""
            self._write(f" {bar} {fraction * 100:3.0f}%  {speed_text}  {tail}")
        else:
            self._write(f" {human_bytes(done)}  {speed_text}")

    # -- the end -----------------------------------------------------------

    def finish(self, text=None):
        self.stop_spinner()
        if not self.enabled:
            if text:
                print(text, file=self.stream)
            return
        if text:
            self._write(text)
        self.stream.write("\n")
        self.stream.flush()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop_spinner()
        if self.enabled and self._width:
            self._write("")
            self.stream.write("\r")
            self.stream.flush()
        return False
