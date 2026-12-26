import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_external_policy_is_explicit_and_keeps_caller_cwd(self):
        folder = self.root / "sub folder"
        folder.mkdir()
        policy = self.root / "external file.json"
        policy.write_text('{"directories":{"cache":"40 KiB"}}')
        options = ["--root", str(self.root), "--policy", str(policy)]
        out = self.cli(*options, "check", cwd=folder)
        self.assertEqual(set(json.loads(out.stdout)["directories"]), {"cache"})
        job = self.cli(*options, "run", "--", sys.executable, "-c", "import os; print(os.getcwd())", cwd=folder)
        self.assertEqual(job.stdout.strip(), str(folder))
        self.assertEqual(self.cli("--policy", str(policy), "check").returncode, 2)
        self.assertEqual(self.cli(*options, "check", cwd=self.root.parent).returncode, 2)
        policy.unlink()
        self.assertEqual(self.cli(*options, "check").returncode, 2)
        policy.symlink_to(self.root / guard.CONFIG)
        self.assertEqual(self.cli(*options, "check").returncode, 2)

    def test_directory_hardlink_scope_and_exact_total(self):
        a = self.contents("a/output", 9000)
        os.link(a, self.root / "a/alias")
        (self.root / "b").mkdir()
        os.link(a, self.root / "b/alias")
        size = guard.usage(self.root / "a") + guard.usage(self.root / "b")
        policy = {"directories": {"a": "1 MiB", "b": "1 MiB"}, "total_limit": size}
        self.assertEqual(guard.usage(self.root / "absent"), 0)
        self.assertEqual(guard.usage(self.root / "a"), (a.stat().st_blocks + a.parent.stat().st_blocks) * 512)
        shared = guard.snapshot(self.root, guard.parse_policy(policy))
        self.assertEqual(shared["total_used_bytes"], size - a.stat().st_blocks * 512)
        self.assertFalse(shared["violations"])
        self.set_policy(dict(policy, hardlink_scope="directory"))
        r = self.cli("check")
        self.assertEqual(r.returncode, 73)
        self.assertEqual(json.loads(r.stdout)["total_used_bytes"], size)
        self.assertEqual(a.read_bytes(), b"x" * 9000)
        with self.assertRaises(ValueError):
            guard.parse_policy(dict(policy, hardlink_scope="typo"))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux memory reserve")
    def test_memory_reserve_refuses_launch_and_never_guesses(self):
        self.set_policy({"directories": {"build": LIMIT}, "min_available_memory": "999 TiB"})
        status = self.cli("check")
        self.assertEqual(status.returncode, 73)
        self.assertGreater(json.loads(status.stdout)["available_memory_bytes"], 0)
        result = self.cli("run", "--", sys.executable, "-c", "print('launched')")
        self.assertEqual(result.returncode, 73)
        self.assertNotIn("launched", result.stdout)
        self.assertIn("Available memory", result.stderr)
        with patch.object(Path, "read_text", return_value="MemFree: 1000000 kB"):
            with self.assertRaisesRegex(ValueError, "MemAvailable"):
                guard.available_memory()
        with self.assertRaises(ValueError):
            guard.parse_policy({"directories": {"build": LIMIT}, "min_available_memory": True})

    def test_reserve_drop_stops_running_job_without_filling_machine(self):
        policy = guard.parse_policy({"directories": {"build": LIMIT}, "poll_seconds": 0.05,
                                     "min_available_memory": "4 GiB"})
        ready = self.root / "ready"
        command = [sys.executable, "-c",
                   "import time,sys; from pathlib import Path; "
                   "Path(sys.argv[1]).touch(); time.sleep(2); Path(sys.argv[2]).touch()",
                   ready, self.root / "overrun"]
        with patch.object(guard, "available_memory", side_effect=lambda: 0 if ready.exists() else 5 << 30), \
             patch("sys.stderr", new_callable=io.StringIO) as log:
            self.assertEqual(guard.guarded_run(self.root, policy, command), guard.STOPPED)
        self.assertIn("Available memory", log.getvalue())
        self.assertTrue(ready.exists())
        self.assertFalse((self.root / "overrun").exists())

    def test_unreadable_directory_fails_before_spawn(self):
        # Simulate EACCES even if CI has elevated read access.
        (self.root / "build").mkdir()
        with patch.object(os, "scandir", side_effect=PermissionError("unreadable")), \
             patch.object(subprocess, "Popen") as popen:
            with self.assertRaises(PermissionError):
                guard.guarded_run(self.root, guard.policy_at(self.root), ["must-never-start"])
            popen.assert_not_called()

    def test_post_exit_and_signal_status(self):
        self.set_policy({"directories": {"build": LIMIT}, "poll_seconds": 30})
        status = self.cli("run", "--", sys.executable, "-c",
                          "import os,signal; os.kill(os.getpid(),signal.SIGTERM)")
        self.assertEqual(status.returncode, 128 + signal.SIGTERM)
        quick = self.cli("run", "--", sys.executable, "-c",
                         "from pathlib import Path; Path('build').mkdir(); "
                         "Path('build/out').write_bytes(b'x'*49000)")
        self.assertEqual(quick.returncode, 73)
        self.assertEqual((self.root / "build/out").stat().st_size, 49000)

    def test_cancel_wrapper_stops_child_even_with_long_poll(self):
        self.set_policy({"directories": {"out": LIMIT}, "poll_seconds": 30})
        child = ("from pathlib import Path; import time; Path('ready').touch(); "
                 "time.sleep(2); Path('escaped').touch()")
        p = subprocess.Popen([sys.executable, SCRIPT, "run", "--", sys.executable, "-c", child],
                             cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 4
            while not (self.root / "ready").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue((self.root / "ready").exists())
            p.terminate()
            # communicate waits on the child's inherited pipes as well.
            p.communicate(timeout=4)
            self.assertEqual(p.returncode, 128 + signal.SIGTERM)
            self.assertFalse((self.root / "escaped").exists())
        finally:
            if p.poll() is None:
                p.kill()
                p.communicate(timeout=4)

    def test_shutdown_write_cannot_escape_the_final_check(self):
        self.set_policy({"directories": {"build": LIMIT}, "poll_seconds": 30})
        worker = """import signal,time,sys
from pathlib import Path
def finish(*args):
    Path('build/last').write_bytes(b'x'*32768)
    sys.exit(0)
signal.signal(signal.SIGTERM,finish)
Path('ready').touch()
time.sleep(3)
"""
        job = """import subprocess,sys,time
from pathlib import Path
Path('build').mkdir()
subprocess.Popen([sys.executable, '-c',sys.argv[1]])
deadline = time.monotonic()+2
while not Path('ready').exists() and time.monotonic()<deadline: time.sleep(.01)
"""
        r = self.cli("run", "--", sys.executable, "-c", job, worker)
        self.assertEqual(r.returncode, 73, r.stderr)
        self.assertEqual((self.root / "build/last").stat().st_size, 32768)

    def test_adapter_raw_status_preflight_and_restored_handlers(self):
        saved = signal.getsignal(signal.SIGTERM)
        seen = []
        def check():
            seen.append("check")

        code = guard.supervise([sys.executable, "-c", "import os,signal; os.kill(os.getpid(),15)"],
                               check, 30, cwd=self.root)
        self.assertEqual(code, -signal.SIGTERM)
        self.assertEqual(seen, ["check", "check"])
        with self.assertRaises(FileNotFoundError):
            guard.supervise(["/not-an-executable/guard-test"], check, 1)
        self.assertIs(signal.getsignal(signal.SIGTERM), saved)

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
