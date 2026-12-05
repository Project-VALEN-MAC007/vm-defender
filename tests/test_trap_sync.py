"""deploy/trap-sync.sh and its systemd units: account, hardening, lock path and the plan/logs modes."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
SCRIPT = DEPLOY / "trap-sync.sh"
DEFAULT_LOCK = "/var/log/trap/honeypot/.trap-sync.lock"


def unit(path: Path) -> dict:
    """systemd unit as {section: {key: [values]}} (keys may repeat, e.g. Environment)."""
    result, section = {}, None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = result.setdefault(line[1:-1], {})
            continue
        key, _, value = line.partition("=")
        section.setdefault(key.strip(), []).append(value.strip())
    return result


def covered(path: str, writable: list) -> bool:
    paths = [p for value in writable for p in value.split()]
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in paths)


class SyncUnitTests(unittest.TestCase):
    def test_logs_unit_runs_as_the_sync_account_with_hardening(self):
        service = unit(DEPLOY / "trap-sync-logs.service")["Service"]
        self.assertEqual(service["User"], ["trap-dashboard"])
        self.assertEqual(service["Group"], ["trap-dashboard"])
        env = dict(v.split("=", 1) for v in service["Environment"])
        self.assertEqual(env["HOME"], "/var/lib/trap/dashboard")
        self.assertEqual(env["TRAP_HONEYPOT"], "trapsync@10.10.10.2")
        self.assertEqual(env["TRAP_SYNC_KEY"], "/etc/trap/trapsync_ed25519")
        self.assertEqual(service["ProtectSystem"], ["strict"])
        self.assertEqual(service["ProtectHome"], ["true"])
        self.assertEqual(service["NoNewPrivileges"], ["true"])
        self.assertIn("trap-sync.sh logs", service["ExecStart"][0])
        self.assertTrue(covered("/var/log/trap/honeypot/cowrie.json", service["ReadWritePaths"]))

    def test_timer_every_five_seconds(self):
        timer = unit(DEPLOY / "trap-sync-logs.timer")["Timer"]
        self.assertEqual(timer["OnUnitActiveSec"], ["5s"])

    def test_lock_is_writable_for_every_unit_that_runs_the_script(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(DEFAULT_LOCK, text)
        self.assertNotIn("/run/lock", text.replace("/run/lock is read-only", ""))
        for name in ("trap-sync-logs.service", "trap-rabbit-planner.service"):
            service = unit(DEPLOY / name)["Service"]
            self.assertTrue(covered(DEFAULT_LOCK, service["ReadWritePaths"]), name)

    def test_lock_file_is_not_rotated(self):
        rotated = (DEPLOY / "logrotate/trap").read_text(encoding="utf-8")
        self.assertIn("/var/log/trap/*.jsonl", rotated)
        self.assertFalse(DEFAULT_LOCK.endswith(".jsonl"))

    def test_deploy_files_are_lf(self):
        files = [p for p in DEPLOY.rglob("*") if p.suffix in {".sh", ".service", ".timer", ".conf"}]
        self.assertTrue(files)
        for path in files:
            self.assertNotIn(b"\r", path.read_bytes(), path)

    @unittest.skipUnless((ROOT / ".git").exists() and shutil.which("git"), "needs the git checkout")
    def test_script_is_executable_in_git(self):
        out = subprocess.run(["git", "ls-files", "-s", "deploy/trap-sync.sh"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertTrue(out.startswith("100755"), out)


@unittest.skipUnless(shutil.which("sh") and os.name != "nt", "needs a POSIX shell")
class SyncScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        self.calls = self.dir / "rsync-calls"
        fake = bin_dir / "rsync"  # records its arguments instead of touching the network
        # FAKE_RSYNC_MISSING / FAKE_RSYNC_DENIED: argument text that makes the fake fail like the real one.
        fake.write_text(f"""#!/bin/sh
echo "$@" >> "{self.calls}"
case "$*" in
  *"${{FAKE_RSYNC_MISSING:-@none@}}"*)
    echo 'rsync: [sender] change_dir "/opt/trap/honeypot/snare-tanner/data/tanner" failed: No such file or directory (2)' >&2
    echo 'rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1987)' >&2
    exit 23 ;;
  *"${{FAKE_RSYNC_DENIED:-@none@}}"*)
    echo 'rsync: [sender] send_files failed to open "events.jsonl": Permission denied (13)' >&2
    exit 23 ;;
esac
exit 0
""", encoding="utf-8")
        fake.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "TRAP_PLAN": str(self.dir / "plan.json"), "TRAP_SYNC_LOCK": str(self.dir / "sync.lock"),
                    "TRAP_SYNC_LOG_DIR": str(self.dir / "honeypot"), "TRAP_SYNC_KEY": str(self.dir / "no-key"),
                    "TRAP_HONEYPOT": "trapsync@192.0.2.1"}

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args, env=None):
        return subprocess.run(["sh", str(SCRIPT), *args], env=env or self.env, capture_output=True,
                              text=True, timeout=30)

    def rsync_calls(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_plan_mode_pushes_both_copies_and_exits_zero(self):
        (self.dir / "plan.json").write_text("{}", encoding="utf-8")
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.rsync_calls()
        self.assertEqual(len(calls), 2)
        self.assertIn("trapsync@192.0.2.1:/var/lib/trap/rabbit-hole-plan.json", calls[0])
        self.assertIn("/var/lib/trap/cowrie-fs/rabbit-hole-plan.json", calls[1])
        self.assertTrue((self.dir / "sync.lock").exists())

    def test_plan_mode_without_a_plan_does_nothing(self):
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.rsync_calls(), [])

    def test_logs_mode_only_pulls(self):
        result = self.run_script("logs")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.rsync_calls()
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("--append-verify" in c for c in calls))
        self.assertTrue((self.dir / "honeypot").is_dir())

    def test_main_pull_ignores_missing_files(self):
        self.run_script("logs")
        self.assertIn("--ignore-missing-args", self.rsync_calls()[0])

    def test_missing_tanner_is_quiet_exits_zero_and_is_not_asked_again_soon(self):
        env = {**self.env, "FAKE_RSYNC_MISSING": "snare-tanner"}
        result = self.run_script("logs", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("rsync error", result.stderr)
        self.assertNotIn("No such file", result.stderr)
        self.assertTrue((self.dir / "honeypot/.missing-tanner-events.jsonl").exists())
        self.assertEqual(len(self.rsync_calls()), 2)
        result = self.run_script("logs", env=env)  # within the retry window: only the main pull
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(self.rsync_calls()), 3)
        self.assertNotIn("snare-tanner", self.rsync_calls()[-1])

    def test_tanner_is_asked_again_after_the_retry_window(self):
        env = {**self.env, "FAKE_RSYNC_MISSING": "snare-tanner"}
        self.run_script("logs", env=env)
        marker = self.dir / "honeypot/.missing-tanner-events.jsonl"
        old = marker.stat().st_mtime - 3600
        os.utime(marker, (old, old))
        self.run_script("logs")  # the file exists again
        self.assertIn("snare-tanner", self.rsync_calls()[-1])
        self.assertFalse(marker.exists())

    def test_other_tanner_errors_are_still_reported(self):
        result = self.run_script("logs", env={**self.env, "FAKE_RSYNC_DENIED": "snare-tanner"})
        self.assertEqual(result.returncode, 0)
        self.assertIn("Permission denied", result.stderr)
        self.assertFalse((self.dir / "honeypot/.missing-tanner-events.jsonl").exists())

    def test_tanner_can_be_switched_off(self):
        result = self.run_script("logs", env={**self.env, "TRAP_SYNC_TANNER": "off"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.rsync_calls()), 1)

    def test_unwritable_lock_warns_and_still_syncs(self):
        (self.dir / "plan.json").write_text("{}", encoding="utf-8")
        env = {**self.env, "TRAP_SYNC_LOCK": str(self.dir / "missing-dir/sync.lock")}
        result = self.run_script("plan", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cannot write lock", result.stderr)
        self.assertEqual(len(self.rsync_calls()), 2)

    @unittest.skipUnless(shutil.which("flock"), "needs flock")
    def test_second_run_waits_for_the_lock(self):
        (self.dir / "plan.json").write_text("{}", encoding="utf-8")
        lock = self.dir / "sync.lock"
        lock.touch()
        holder = subprocess.Popen(["flock", str(lock), "sleep", "2"])
        try:
            import time
            time.sleep(0.3)
            started = time.monotonic()
            result = self.run_script("plan")
            waited = time.monotonic() - started
        finally:
            holder.wait()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreater(waited, 1.0)
        self.assertEqual(len(self.rsync_calls()), 2)


if __name__ == "__main__":
    unittest.main()
