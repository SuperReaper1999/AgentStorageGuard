import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import agent_storage_guard as guard

SCRIPT = Path(guard.__file__).resolve()
LIMIT = "24 KiB"


class Workspace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.set_policy({"directories": {"build": LIMIT, "out/generated": LIMIT},
                         "total_limit": "40 KiB", "poll_seconds": 0.05})

    def set_policy(self, config):
        (self.root / guard.CONFIG).write_text(json.dumps(config))

    def cli(self, *args, cwd=None, input=None):
        return subprocess.run([sys.executable, SCRIPT, *args], cwd=cwd or self.root,
                              input=input, capture_output=True, text=True, timeout=6)

    def contents(self, path, size):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * size)
        return p

    def hook(self, event, tool=None, command=None, cwd=None):
        return self.cli("hook", input=json.dumps({"cwd": str(cwd or self.root),
            "hook_event_name": event, "tool_name": tool, "tool_input": {"command": command}}))

    def test_policy_and_command_cwd(self):
        d = self.root / "src"
        d.mkdir()
        check = self.cli("check", cwd=d)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(json.loads(check.stdout)["total_used_bytes"], 0)
        r = self.cli("run", "--", sys.executable, "-c", "from pathlib import Path; print(Path.cwd())", cwd=d)
        self.assertEqual(r.stdout.strip(), str(d))
        self.assertEqual(r.returncode, 0)

    def test_per_directory_violation_never_deletes(self):
        p = self.contents("build/output", 30000)
        result = self.cli("run", "--", sys.executable, "-c", "print('should not launch')")
        self.assertEqual(result.returncode, guard.STOPPED, result.stderr)
        self.assertNotIn("should not launch", result.stdout)
        self.assertIn("Nothing deleted", result.stderr)
        self.assertEqual(p.stat().st_size, 30000)

    def test_combined_three_paths_and_nested_directory(self):
        self.set_policy({"directories": {"a": "64 KiB", "b": "64 KiB", "out/generated": "64 KiB"},
                         "total_limit": "52 KiB"})
        for name in ["a/file", "b/file", "out/generated/file"]:
            self.contents(name, 19000)
        r = self.cli("check")
        self.assertEqual(r.returncode, guard.STOPPED)
        self.assertEqual(len(json.loads(r.stdout)["violations"]), 1)
        self.assertIn("Combined", r.stdout)

    def test_free_space_reserve(self):
        self.set_policy({"directories": {"out": "64 KiB"}, "min_free": "999 TiB"})
        r = self.cli("check")
        self.assertEqual(r.returncode, guard.STOPPED)
        self.assertIn("Free space", r.stdout)

    def test_hardlinks_count_once_in_combined_budget(self):
        self.set_policy({"directories": {"a": "64 KiB", "b": "64 KiB"}, "total_limit": "64 KiB"})
        p = self.contents("a/artifact", 30000)
        (self.root / "b").mkdir()
        os.link(p, self.root / "b/name")
        r = self.cli("check")
        data = json.loads(r.stdout)
        self.assertEqual(r.returncode, 0)
        self.assertLess(data["total_used_bytes"], sum(q["used_bytes"] for q in data["directories"].values()))

    def test_dont_follow_links_and_reject_budget_alias(self):
        other = self.contents("source/keep", 100000)
        (self.root / "build").mkdir()
        (self.root / "build/other").symlink_to(other.parent, target_is_directory=True)
        self.assertEqual(self.cli("check").returncode, 0)
        (self.root / "out").symlink_to(other.parent, target_is_directory=True)
        result = self.cli("check")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unalias", result.stderr)
        self.assertTrue(other.exists())

    def test_reject_unsafe_and_ambiguous_configuration(self):
        for dirs in ({"../other": LIMIT}, {"out": LIMIT, "out/generated": LIMIT},
                     {"build": True}, {"build": "14 GB"}, {"./build": LIMIT}):
            with self.subTest(dirs=dirs):
                self.set_policy({"directories": dirs})
                self.assertEqual(self.cli("check").returncode, 2)
        (self.root / guard.CONFIG).write_text('{"directories":{"build":10,"build":20}}')
        self.assertIn("Duplicate", self.cli("check").stderr)

    def test_preserve_child_return_code(self):
        r = self.cli("run", "--", sys.executable, "-c", "raise SystemExit(17)")
        self.assertEqual(r.returncode, 17)

    @unittest.skipUnless(os.name == "posix", "requires process groups")
    def test_two_commands_share_budget_and_stop_without_touching_sources(self):
        # Each writer fits the per-directory cap, but both together cannot fit.
        self.set_policy({"directories": {"a": "128 KiB", "b": "128 KiB"},
                         "total_limit": "60 KiB", "poll_seconds": 0.05})
        keep = self.contents("src/keep", 80)
        writer = """
import os, sys, time
from pathlib import Path
a,b = sys.argv[1:]
Path(a).mkdir()
Path(f'{a}/ready').touch()
deadline=time.monotonic() + 3
while not Path(f'{b}/ready').exists() and time.monotonic() < deadline:
    time.sleep(0.01)
with open(f'{a}/output','wb') as h:
    h.write(b'x'*37000); h.flush(); os.fsync(h.fileno())
time.sleep(4)
"""
        procs = [subprocess.Popen([sys.executable, SCRIPT, "run", "--", sys.executable,
                                   "-c", writer, a, b], cwd=self.root,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for a,b in (("a","b"), ("b","a"))]
        try:
            for p in procs:
                _, err = p.communicate(timeout=8)
                self.assertEqual(p.returncode, guard.STOPPED, err)
                self.assertIn("Combined", err)
            self.assertTrue(keep.exists())
            self.assertTrue((self.root / "a/output").exists())
            self.assertTrue((self.root / "b/output").exists())
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
                    p.communicate(timeout=2)

    @unittest.skipUnless(os.name == "posix", "requires process groups")
    def test_stops_term_ignoring_descendant_not_unrelated_process(self):
        unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
        self.addCleanup(unrelated.wait)
        self.addCleanup(unrelated.terminate)
        worker = ('import signal,time; from pathlib import Path; '
                  'signal.signal(signal.SIGTERM, signal.SIG_IGN); '
                  'Path("worker-ready").touch(); time.sleep(1.8); Path("escaped-marker").touch()')
        writer = """
import sys, subprocess, time
from pathlib import Path
subprocess.Popen([sys.executable,'-c',sys.argv[1]])
while not Path('worker-ready').exists(): time.sleep(0.01)
Path('build').mkdir()
Path('build/out').write_bytes(b'y'*32000)
time.sleep(4)
"""
        r = self.cli("run", "--", sys.executable, "-c", writer, worker)
        self.assertEqual(r.returncode, guard.STOPPED, r.stderr)
        self.assertIsNone(unrelated.poll())
        time.sleep(1)
        self.assertFalse((self.root / "escaped-marker").exists())
        self.assertEqual((self.root / "build/out").stat().st_size, 32000)

    def test_hook_events_and_both_bash_names(self):
        for event in ("SessionStart", "SubagentStart"):
            doc = json.loads(self.hook(event).stdout)["hookSpecificOutput"]
            self.assertEqual(doc["hookEventName"], event)
            self.assertIn("Do not move outputs", doc["additionalContext"])
        for tool in ("Bash", "exec_command"):
            response = self.hook("PreToolUse", tool, "cmake --build build")
            d = json.loads(response.stdout)["hookSpecificOutput"]
            self.assertEqual(d["permissionDecision"], "deny")
            self.assertIn("run -- bash -c", d["permissionDecisionReason"])
        self.assertEqual(self.hook("PreToolUse", "Bash", "git status --short").stdout, "")
        self.assertEqual(self.hook("PreToolUse", "Bash", "python3 guard.py run -- ninja").stdout, "")

    def test_hook_over_budget_and_unconfigured_workspace(self):
        self.contents("build/out", 32000)
        response = self.hook("PreToolUse", "Bash", "ninja -C build")
        reason = json.loads(response.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("Nothing deleted", reason)
        (self.root / guard.CONFIG).unlink()
        self.assertEqual(self.hook("PreToolUse", "Bash", "ninja").stdout, "")


if __name__ == "__main__":
    unittest.main()
