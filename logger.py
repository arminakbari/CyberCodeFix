"""Small colored console logger shared across the app, scanner, and translator."""
import sys
import time

# Windows consoles often default to a legacy codepage that mangles the box-drawing
# and checkmark characters below; force UTF-8 so colors/symbols render correctly.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"


def _timestamp():
    return time.strftime("%H:%M:%S")


def _emit(color, icon, msg):
    print(f"{Color.DIM}[{_timestamp()}]{Color.RESET} {color}{icon} {msg}{Color.RESET}", flush=True)


def step(msg):
    _emit(Color.CYAN, "→", msg)


def info(msg):
    _emit(Color.BLUE, "ℹ", msg)


def success(msg):
    _emit(Color.GREEN, "✓", msg)


def warn(msg):
    _emit(Color.YELLOW, "⚠", msg)


def error(msg):
    _emit(Color.RED, "✗", msg)


def banner(title):
    line = "─" * (len(title) + 4)
    print(f"\n{Color.MAGENTA}{Color.BOLD}┌{line}┐")
    print(f"│  {title}  │")
    print(f"└{line}┘{Color.RESET}\n")