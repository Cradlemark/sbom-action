"""Small helpers shared by every step: logging, step outputs, hashing, processes.

Everything here uses the Python standard library only, so the action runs in any
job or container that has Python 3.8 or newer, including the ESP-IDF and Zephyr
build images.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import subprocess
import sys
import uuid
from typing import Dict, Iterator, List, Optional, Sequence


class ActionError(Exception):
    """An error with a message written for the person reading the job log."""

    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


# --------------------------------------------------------------------------
# Logging with GitHub workflow commands
# --------------------------------------------------------------------------

def _escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _on_github() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


def info(message: str) -> None:
    print(message, flush=True)


def notice(message: str) -> None:
    if _on_github():
        print(f"::notice::{_escape_data(message)}", flush=True)
    else:
        print(f"NOTICE: {message}", flush=True)


def warning(message: str) -> None:
    if _on_github():
        print(f"::warning::{_escape_data(message)}", flush=True)
    else:
        print(f"WARNING: {message}", file=sys.stderr, flush=True)


def error(message: str) -> None:
    if _on_github():
        print(f"::error::{_escape_data(message)}", flush=True)
    else:
        print(f"ERROR: {message}", file=sys.stderr, flush=True)


@contextlib.contextmanager
def group(title: str) -> Iterator[None]:
    if _on_github():
        print(f"::group::{title}", flush=True)
    else:
        print(f"--- {title}", flush=True)
    try:
        yield
    finally:
        if _on_github():
            print("::endgroup::", flush=True)


# --------------------------------------------------------------------------
# Step outputs and job summary
# --------------------------------------------------------------------------

def set_output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    value = "" if value is None else str(value)
    if not path:
        info(f"output {name}={value}")
        return
    with open(path, "a", encoding="utf-8") as handle:
        if "\n" in value:
            delimiter = f"cradlemark_{uuid.uuid4().hex}"
            handle.write(f"{name}<<{delimiter}\n{value}\n{delimiter}\n")
        else:
            handle.write(f"{name}={value}\n")


def append_summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        info(markdown)
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(markdown)
        if not markdown.endswith("\n"):
            handle.write("\n")


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------

def get_input(name: str, default: str = "") -> str:
    """Read an action input passed as INPUT_<NAME> in the step environment.

    Inputs are always passed through the environment, never pasted into the
    shell script, so a value cannot inject commands.
    """
    key = "INPUT_" + name.upper().replace("-", "_").replace(" ", "_")
    value = os.environ.get(key, "")
    value = value.strip()
    return value if value else default


def get_bool_input(name: str, default: bool) -> bool:
    raw = get_input(name, "true" if default else "false").lower()
    if raw in ("true", "yes", "1", "on"):
        return True
    if raw in ("false", "no", "0", "off"):
        return False
    raise ActionError(f'Input "{name}" must be true or false, got "{raw}".')


# --------------------------------------------------------------------------
# Files and processes
# --------------------------------------------------------------------------

def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def slugify(value: str) -> str:
    slug = _SLUG_RE.sub("-", value.strip()).strip("-.")
    return slug or "firmware"


def run(
    cmd: Sequence[str],
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    check: bool = True,
    capture: bool = False,
) -> subprocess.CompletedProcess:
    """Run a command, echoing it to the log first."""
    printable = " ".join(_quote(part) for part in cmd)
    info(f"$ {printable}" + (f"    (in {cwd})" if cwd else ""))
    try:
        result = subprocess.run(
            list(cmd),
            cwd=cwd,
            env=env,
            check=False,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            universal_newlines=True,
        )
    except FileNotFoundError as exc:
        raise ActionError(f"Command not found: {cmd[0]}") from exc
    if check and result.returncode != 0:
        details = ""
        if capture:
            details = (result.stderr or result.stdout or "").strip()[-2000:]
        raise ActionError(
            f"Command failed with exit code {result.returncode}: {printable}"
            + (f"\n{details}" if details else "")
        )
    return result


def _quote(part: str) -> str:
    if "\n" in part:
        return f"'<script, {part.count(chr(10)) + 1} lines>'"
    if part and re.fullmatch(r"[A-Za-z0-9_./:=@%+,-]+", part):
        return part
    return "'" + part.replace("'", "'\\''") + "'"


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def parse_cmake_cache(path: str) -> Dict[str, str]:
    """Parse CMakeCache.txt into {name: value}, ignoring the type annotation."""
    values: Dict[str, str] = {}
    if not os.path.isfile(path):
        return values
    for line in read_text(path).splitlines():
        if not line or line.startswith(("#", "//")):
            continue
        match = re.match(r"^([^:=]+)(?::[A-Z]+)?=(.*)$", line)
        if match:
            values[match.group(1)] = match.group(2)
    return values


def unique(items: List[str]) -> List[str]:
    seen = set()
    result = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result
