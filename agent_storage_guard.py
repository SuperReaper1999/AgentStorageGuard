#!/usr/bin/env python3
"""A non-deleting workspace storage guard for Linux and other POSIX builds."""
import argparse
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path, PurePosixPath

API_VERSION = 1
CONFIG = ".agentstorageguard.json"
STOPPED = 73
UNITS = {unit: 1024**i for i, unit in enumerate(("B", "KiB", "MiB", "GiB", "TiB"))}
DEFAULT_COMMANDS = [["cmake"], ["ninja"], ["make"], ["cargo", "build"], ["npm", "run", "build"]]
RULE = ("Use AgentStorageGuard for build/dependency commands in this workspace. "
        "Stop on a quota error. Inspect only known, rebuildable outputs before proposing cleanup. "
        "Do not move outputs elsewhere to avoid the limit or delete source, saves, or unknown files.")


def byte_count(value, *, allow_zero=False):
    if type(value) is int:
        count = value
    elif isinstance(value, str):
        match = re.fullmatch(r"([0-9]+)\s*(B|KiB|MiB|GiB|TiB)", value.strip())
        if not match:
            raise ValueError("Use bytes or a size such as '8 GiB'")
        count = int(match[1]) * UNITS[match[2]]
    else:
        raise ValueError("Size must be an integer or a size with a unit")
    if count < int(not allow_zero):
        raise ValueError("Size is below the allowed minimum")
    return count


def human(count):
    for unit, unit_size in reversed(tuple(UNITS.items())):
        if count >= unit_size:
            return f"{count / unit_size:.2f} {unit}" if unit != "B" else f"{count} B"
    return "0 B"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate configuration key: {key!r}")
        result[key] = value
    return result


def policy_at(root, path=None):
    path = root / CONFIG if path is None else Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular policy file: {path}")
    with path.open(encoding="utf-8") as source:
        return parse_policy(json.load(source, object_pairs_hook=unique_object))


def validate_interval(interval):
    if type(interval) not in (int, float) or not 0.05 <= interval <= 30:
        raise ValueError("poll_seconds must be between 0.05 and 30")


def parse_policy(raw):
    """Validate both file policies and settings supplied by a project adapter."""
    allowed = {"directories", "total_limit", "min_free", "min_available_memory",
               "hardlink_scope", "poll_seconds", "build_commands"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise ValueError("Unexpected policy field; see the example configuration")
    specs = raw.get("directories")
    if not isinstance(specs, dict) or not specs:
        raise ValueError("Configure at least one directory")
    limits = {}
    for name, limit in specs.items():
        if not isinstance(name, str) or "\x00" in name:
            raise ValueError("Directory names must be valid strings")
        parts = PurePosixPath(name)
        if not parts.parts or parts.is_absolute() or ".." in parts.parts or name != parts.as_posix():
            raise ValueError(f"Directory must be a normal relative path: {name!r}")
        if any(parts == other or parts in other.parents or other in parts.parents for other in limits):
            raise ValueError(f"Directory budgets cannot overlap: {name!r}")
        limits[parts] = byte_count(limit)
    interval = raw.get("poll_seconds", 1.0)
    validate_interval(interval)
    scope = raw.get("hardlink_scope", "workspace")
    if scope not in ("workspace", "directory"):
        raise ValueError("hardlink_scope must be workspace or directory")
    commands = raw.get("build_commands", DEFAULT_COMMANDS)
    if not isinstance(commands, list) or any(
        not isinstance(prefix, list) or not prefix
        or any(not isinstance(word, str) or not word or "\x00" in word for word in prefix)
        for prefix in commands
    ):
        raise ValueError("build_commands must be a list of non-empty argument prefixes")
    return {
        "limits": limits,
        "total": byte_count(raw["total_limit"]) if "total_limit" in raw else None,
        "free": byte_count(raw.get("min_free", 0), allow_zero=True),
        "memory": byte_count(raw.get("min_available_memory", 0), allow_zero=True),
        "hardlink_scope": scope,
        "interval": interval,
        "commands": commands,
    }


def nearest_root(cwd):
    cwd = Path(cwd).resolve(strict=True)
    return next((p for p in (cwd, *cwd.parents) if os.path.lexists(p / CONFIG)), None)


def disk_usage(root, directory, device, shared):
    """Measure allocated blocks. Never follow symlinks or enter another device."""
    path = root
    for part in directory.parts:
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            return 0, 0
        if not stat.S_ISDIR(info.st_mode) or info.st_dev != device or os.path.ismount(path):
            raise ValueError(f"Budget directory must be a local, unaliased directory: {directory}")
    directory_usage = counted_shared = 0
    local_links = set()
    stack = [path]
    while stack:
        entry = stack.pop()
        try:
            info = entry.lstat()
            if info.st_dev != device:
                raise ValueError(f"Another filesystem under a budget directory: {entry.relative_to(root)}")
            is_directory = stat.S_ISDIR(info.st_mode)
            blocks = info.st_blocks * 512 if hasattr(info, "st_blocks") else info.st_size
            # Only non-directory hard links can be visited through multiple names.
            if not is_directory and info.st_nlink > 1:
                key = (info.st_dev, info.st_ino)
                if key not in local_links:
                    directory_usage += blocks
                    local_links.add(key)
                if key not in shared:
                    counted_shared += blocks
                    shared.add(key)
            else:
                directory_usage += blocks
                counted_shared += blocks
            if is_directory:
                with os.scandir(entry) as children:
                    stack.extend(Path(child.path) for child in children)
        except FileNotFoundError:
            # Builders can rename completed outputs while a scan is in progress.
            continue
    return directory_usage, counted_shared


def usage(path):
    """Allocated bytes for an independent capture, including its root directory."""
    path = Path(path).absolute()
    if not path.name:
        raise ValueError("An output directory is required")
    parent = path.parent.resolve()
    try:
        device = parent.stat().st_dev
    except FileNotFoundError:
        return 0
    return disk_usage(parent, PurePosixPath(path.name), device, set())[0]


def available_memory():
    """Linux host MemAvailable, including reclaimable cache. No guessed fallback."""
    if not sys.platform.startswith("linux"):
        raise ValueError("min_available_memory requires Linux MemAvailable")
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"MemAvailable:\s+([0-9]+)\s+kB", line)
        if match:
            return int(match[1]) * 1024
    raise ValueError("Cannot read MemAvailable from /proc/meminfo")


def snapshot(root, policy):
    totals = {}
    shared = set()
    combined = 0
    device = root.stat().st_dev
    problems = []
    for name, limit in policy["limits"].items():
        allocated, shared_addition = disk_usage(root, name, device, shared)
        combined += allocated if policy["hardlink_scope"] == "directory" else shared_addition
        totals[str(name)] = {"used_bytes": allocated, "limit_bytes": limit}
        if allocated >= limit:
            problems.append(f"{name}: {human(allocated)} used / {human(limit)} limit")
    if policy["total"] is not None and combined >= policy["total"]:
        problems.append(f"Combined: {human(combined)} used / {human(policy['total'])} limit")
    free = shutil.disk_usage(root).free
    if free < policy["free"]:
        problems.append(f"Free space: {human(free)} remaining / {human(policy['free'])} reserve")
    result = {
        "directories": totals,
        "total_used_bytes": combined,
        "total_limit_bytes": policy["total"],
        "free_bytes": free,
        "min_free_bytes": policy["free"],
        "violations": problems,
    }
    if policy["memory"]:
        available = available_memory()
        result["available_memory_bytes"] = available
        result["min_available_memory_bytes"] = policy["memory"]
        if available < policy["memory"]:
            problems.append(f"Available memory: {human(available)} / {human(policy['memory'])} reserve")
    return result


def stop_group(process, grace=1.0):
    # start_new_session gives this child its own process group.
    # Do not signal the agent's shell or other builds.
    group = process.pid
    try:
        os.killpg(group, signal.SIGTERM)
    except ProcessLookupError:
        process.wait()
        return
    until = time.monotonic() + grace
    while time.monotonic() < until:
        process.poll()
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            break
        time.sleep(0.025)
    try:
        os.killpg(group, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


class Interrupted(KeyboardInterrupt):
    def __init__(self, signum):
        super().__init__(f"received signal {signum}")
        self.signum = signum


def supervise(command, check, interval, *, cwd=None, grace=1.0):
    """Check must raise to refuse work. Return the foreground child's raw status."""
    if os.name != "posix":
        raise ValueError("'run' requires POSIX process groups; Windows build supervision is not implemented")
    validate_interval(interval)
    pending = None
    previous = {}

    def request_stop(signum, frame):
        # A signal during Popen or cleanup must not strand a new session.
        nonlocal pending
        pending = signum

    def checkpoint():
        if pending:
            raise Interrupted(pending)
        check()
        if pending:
            raise Interrupted(pending)

    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous[sig] = signal.signal(sig, request_stop)
        checkpoint()
        process = subprocess.Popen(command, cwd=cwd, start_new_session=True)
        try:
            next_scan = time.monotonic() + interval
            while process.poll() is None:
                if pending:
                    raise Interrupted(pending)
                remaining = next_scan - time.monotonic()
                if remaining <= 0:
                    checkpoint()
                    next_scan = time.monotonic() + interval
                    continue
                try:
                    process.wait(timeout=min(remaining, 0.2))
                except subprocess.TimeoutExpired:
                    pass
        finally:
            stop_group(process, grace=grace if process.poll() is None else 0.1)
        # Include writes from short jobs and from helpers while they shut down.
        checkpoint()
        return process.returncode
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


class BudgetExceeded(ValueError):
    pass


def guarded_run(root, policy, command):
    def check():
        status = snapshot(root, policy)
        if status["violations"]:
            raise BudgetExceeded(status)

    try:
        code = supervise(command, check, policy["interval"])
        return code if code >= 0 else 128 - code
    except BudgetExceeded as error:
        return tell_stopped(error.args[0], "Build stopped or rejected")
    except Interrupted as error:
        return 128 + error.signum


def tell_stopped(status, prefix):
    print(f"AgentStorageGuard: {prefix}: {'; '.join(status['violations'])}. Nothing deleted.",
          file=sys.stderr)
    return STOPPED


def starts_build(command, prefixes):
    try:
        words = shlex.split(command)
    except (TypeError, ValueError):
        return False
    if not words:
        return False
    words[0] = Path(words[0]).name
    return any(words[:len(prefix)] == prefix for prefix in prefixes)


def hook():
    event = json.load(sys.stdin)
    name = event.get("hook_event_name")
    cwd = event.get("cwd")
    if name not in {"SessionStart", "SubagentStart", "PreToolUse"} or not isinstance(cwd, str):
        return 0
    root = nearest_root(cwd)
    if root is None:
        return 0
    policy = policy_at(root)
    if name != "PreToolUse":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": name, "additionalContext": RULE}}))
        return 0
    if event.get("tool_name") not in {"Bash", "exec_command"}:
        return 0
    command = event.get("tool_input", {}).get("command", "")
    if not starts_build(command, policy["commands"]):
        return 0
    status = snapshot(root, policy)
    violations = "; ".join(status["violations"])
    example = f"python3 {shlex.quote(str(Path(__file__).resolve()))} run -- bash -c {shlex.quote(command)}"
    reason = (f"Storage budget reached: {violations}. Nothing deleted. {RULE}" if violations else
              f"Run the build under the storage guard instead: {example}")
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": name, "permissionDecision": "deny", "permissionDecisionReason": reason,
    }}))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, help=f"Workspace containing {CONFIG} (default: nearest parent)")
    parser.add_argument("--policy", type=Path, help="Use an external policy file with an explicit --root")
    subparsers = parser.add_subparsers(dest="action", required=True)
    subparsers.add_parser("check", help="report configured budgets as JSON")
    run = subparsers.add_parser("run", help="check and supervise one foreground command")
    run.add_argument("command", nargs=argparse.REMAINDER)
    subparsers.add_parser("hook", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.policy and (not args.root or args.action == "hook"):
            parser.error("--policy requires --root and check or run")
        if args.action == "hook":
            return hook()
        root = args.root.resolve(strict=True) if args.root else nearest_root(Path.cwd())
        if root is None or not Path.cwd().resolve().is_relative_to(root):
            raise ValueError("Run inside a configured workspace (see the example configuration)")
        policy = policy_at(root, args.policy)
        if args.action == "check":
            status = snapshot(root, policy)
            print(json.dumps(status, indent=2))
            return STOPPED if status["violations"] else 0
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command:
            parser.error("run requires a command after --")
        return guarded_run(root, policy, command)
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError, AttributeError) as error:
        print(f"AgentStorageGuard: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
