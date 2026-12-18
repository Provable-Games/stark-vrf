#!/usr/bin/env python3
"""Tests of run.py itself, with a stub in place of scarb (seconds; no Cairo compiler needed).

    python3 -I tools/cairo-mutations/test_run.py

- An inherited SCARB_MANIFEST_PATH or SCARB_TARGET_DIR (as `scarb run` sets them) must not
  reach scarb, which must get the scratch copy's manifest.
- A scarb test that runs past --timeout is a timeout, never a caught mutation, even after it
  printed a failing test; and the run exits 1.
- A timeout, or SIGTERM to the runner, kills scarb's whole process group: a child that scarb
  started (as it starts the compiler and the test runner) never gets to write afterwards, and
  the scratch copy is gone. That holds for a SIGTERM while Popen is starting scarb, and for
  one between a timeout and the kill, too.

Python 3 standard library only.
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE / "run.py"
ROOT = HERE.parent.parent

# How long the stub's child waits before it writes its marker: longer than the runner's
# --timeout of 2 s in the timeout test, so that only a child left running writes it.
CHILD_DELAY = 4

# The stub records each call, passes the baseline and the build, and fails `test` when the
# copy's DST_BETA is dst-beta's mutated value. In "spawn" mode, every call first starts a child
# that writes STUB_MARKER CHILD_DELAY seconds later, unless it is killed first. In "timeout"
# mode, the failing `test` then starts a child, which writes the time into STUB_CHILD_READY and
# then STUB_MARKER CHILD_DELAY seconds later, unless it is killed first; once the child is
# ready, the stub writes STUB_STARTED and sleeps instead of exiting.
STUB = r'''#!/usr/bin/env python3
import json, os, subprocess, sys, time
from pathlib import Path
# First, before anything reads the scratch copy, which the runner may already have deleted.
if os.environ.get("STUB_MODE") == "spawn":
    subprocess.Popen([
        sys.executable, "-c",
        "import sys, time\n"
        "time.sleep(float(sys.argv[2]))\n"
        "open(sys.argv[1], 'w').write('x')\n",
        os.environ["STUB_MARKER"], os.environ["STUB_CHILD_DELAY"],
    ])
args = sys.argv[1:]
manifest = args[args.index("--manifest-path") + 1] if "--manifest-path" in args else None
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(json.dumps({
        "args": args,
        "cwd": os.getcwd(),
        "manifest": manifest,
        "SCARB_MANIFEST_PATH": os.environ.get("SCARB_MANIFEST_PATH"),
        "SCARB_TARGET_DIR": os.environ.get("SCARB_TARGET_DIR"),
    }) + "\n")
if "test" in args:
    src = (Path(manifest or "Scarb.toml").parent / "src" / "ecvrf.cairo").read_text()
    if "563203;" in src:
        print("test stark_vrf::tests::stub ... fail", flush=True)
        if os.environ.get("STUB_MODE") == "timeout":
            ready = Path(os.environ["STUB_CHILD_READY"])
            subprocess.Popen([
                sys.executable, "-c",
                "import sys, time\n"
                "open(sys.argv[3], 'w').write(repr(time.time()))\n"
                "time.sleep(float(sys.argv[2]))\n"
                "open(sys.argv[1], 'w').write('x')\n",
                os.environ["STUB_MARKER"], os.environ["STUB_CHILD_DELAY"], str(ready),
            ])
            deadline = time.time() + 20
            while not (ready.exists() and ready.read_text()) and time.time() < deadline:
                time.sleep(0.01)
            Path(os.environ["STUB_STARTED"]).write_text("x")
            time.sleep(30)
        sys.exit(1)
sys.exit(0)
'''


# Runs run.py (argv[1], with the rest of argv as its arguments) and sends SIGTERM to the runner
# at the point SIGNAL_AT names, from inside the call there:
# - "popen": once the first process has started, in Popen's constructor: the window between
#   the start of scarb and the runner's hold on it;
# - "killpg": in the first os.killpg, before it kills: the window between a timeout and the
#   kill of scarb's group.
SIGNAL_DRIVER = r'''
import os, runpy, signal, subprocess, sys
at = os.environ["SIGNAL_AT"]
if at == "popen":
    real_popen = subprocess.Popen
    class Popen(real_popen):
        started = 0
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            Popen.started += 1
            if Popen.started == 1:
                signal.raise_signal(signal.SIGTERM)
    subprocess.Popen = Popen
elif at == "killpg":
    real_killpg = os.killpg
    calls = []
    def killpg(pgid, sig):
        calls.append(pgid)
        if len(calls) == 1:
            signal.raise_signal(signal.SIGTERM)
        real_killpg(pgid, sig)
    os.killpg = killpg
else:
    sys.exit(f"SIGNAL_AT: {at!r}")
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
'''


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="cairo-mutations-test-"))
        self.stub = self.dir / "scarb"
        self.stub.write_text(STUB)
        self.stub.chmod(0o755)
        self.log = self.dir / "log.jsonl"
        self.marker = self.dir / "marker"
        self.started = self.dir / "started"
        self.child_ready = self.dir / "child_ready"

    def tearDown(self):
        for p in sorted(self.dir.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
        self.dir.rmdir()

    def runner_args(self, extra_env, timeout):
        env = dict(
            os.environ,
            STUB_LOG=str(self.log),
            STUB_MARKER=str(self.marker),
            STUB_STARTED=str(self.started),
            STUB_CHILD_READY=str(self.child_ready),
            STUB_CHILD_DELAY=str(CHILD_DELAY),
            **extra_env,
        )
        cmd = [sys.executable, "-I", str(RUN), "--scarb", str(self.stub), "--only", "dst-beta",
               "--timeout", timeout]
        return cmd, env

    def run_runner(self, extra_env, timeout="600"):
        cmd, env = self.runner_args(extra_env, timeout)
        return subprocess.run(
            cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120,
        )

    def assert_no_survivor(self):
        """The stub's child was killed: CHILD_DELAY (and a margin) after it was ready, no
        marker; and the scratch copy (scarb's working directory) is gone."""
        self.assertTrue(self.child_ready.exists(), "the stub's child never started")
        ready_at = float(self.child_ready.read_text())
        time.sleep(max(0.0, ready_at + CHILD_DELAY + 1.5 - time.time()))
        self.assertFalse(self.marker.exists(), "a child of scarb outlived the runner")
        for c in self.calls():
            self.assertFalse(Path(c["cwd"]).exists(), c["cwd"])

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_inherited_scarb_variables_do_not_reach_scarb(self):
        p = self.run_runner({
            "SCARB_MANIFEST_PATH": str(ROOT / "Scarb.toml"),
            "SCARB_TARGET_DIR": str(ROOT / "target"),
        })
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("1 of 1 mutations caught", p.stdout)
        calls = self.calls()
        self.assertEqual(len(calls), 3, calls)  # baseline test, build, test
        for c in calls:
            self.assertIsNone(c["SCARB_MANIFEST_PATH"])
            self.assertIsNone(c["SCARB_TARGET_DIR"])
            self.assertEqual(Path(c["manifest"]).resolve(), Path(c["cwd"]).resolve() / "Scarb.toml")
            self.assertNotEqual(Path(c["cwd"]).resolve(), ROOT)

    def test_a_timed_out_test_is_not_caught(self):
        p = self.run_runner({"STUB_MODE": "timeout"}, timeout="2")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("timeout  dst-beta", p.stdout)
        self.assertIn("0 of 1 mutations caught", p.stdout)
        self.assertTrue(self.started.exists(), p.stdout)
        self.assert_no_survivor()

    def test_sigterm_kills_scarb_and_its_children(self):
        cmd, env = self.runner_args({"STUB_MODE": "timeout"}, "600")
        p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            deadline = time.monotonic() + 60
            while not self.started.exists():
                self.assertLess(time.monotonic(), deadline, "the stub's test never started")
                self.assertIsNone(p.poll(), "the runner exited before the stub's test started")
                time.sleep(0.05)
            p.send_signal(signal.SIGTERM)
            out, _ = p.communicate(timeout=30)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        self.assertEqual(p.returncode, 2, out)
        self.assertIn("interrupted", out)
        self.assert_no_survivor()

    def run_with_signal_at(self, at, stub_mode, timeout):
        cmd, env = self.runner_args({"STUB_MODE": stub_mode, "SIGNAL_AT": at}, timeout)
        cmd = [cmd[0], "-I", "-c", SIGNAL_DRIVER] + cmd[2:]
        return subprocess.run(
            cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
        )

    def test_sigterm_while_scarb_starts_kills_it(self):
        p = self.run_with_signal_at("popen", "spawn", "600")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("interrupted (signal 15)", p.stdout)
        # Killed with its group, the stub (or the child it may have started) never writes.
        time.sleep(CHILD_DELAY + 1.5)
        self.assertFalse(self.marker.exists(), "scarb, or a child of it, outlived the runner")
        if self.log.exists():
            for c in self.calls():
                self.assertFalse(Path(c["cwd"]).exists(), c["cwd"])

    def test_sigterm_during_a_timeout_kills_scarb_and_its_children(self):
        p = self.run_with_signal_at("killpg", "timeout", "2")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("interrupted (signal 15)", p.stdout)
        self.assertTrue(self.started.exists(), p.stdout)
        self.assert_no_survivor()


if __name__ == "__main__":
    unittest.main()
