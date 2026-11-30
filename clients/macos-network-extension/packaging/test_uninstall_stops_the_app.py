"""The generated dsse-uninstall stops the app's own process and nothing else, in a disposable directory only."""
from pathlib import Path
import os
import signal
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name("build_macos_ne_pkg.sh").read_text()
START = 'cat > "$root/Library/Application Support/Dsse/bin/dsse-uninstall" <<UNINST\n'
BODY = SCRIPT[SCRIPT.index(START) + len(START):SCRIPT.index("\nUNINST\n", SCRIPT.index(START))]
EXEC = "FakeDsseAgent"


def rendered_uninstall():
    """The uninstall script as the package builder writes it, with the builder's own expansion."""
    expand = "app_id=jp.example.fixture; app_exec=%s; cat <<UNINST\n%s\nUNINST\n" % (EXEC, BODY)
    return subprocess.run(["/bin/sh", "-c", expand], capture_output=True, text=True, check=True).stdout


@unittest.skipUnless(sys.platform == "darwin", "the uninstaller runs on macOS and reads macOS ps output")
class UninstallStopsTheApp(unittest.TestCase):
    def test_the_rendered_script_parses(self):
        result = subprocess.run(["/bin/sh", "-n"], input=rendered_uninstall(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_app_process_is_stopped_and_nothing_else(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        app = root / ("%s.app" % EXEC)
        exe = app / "Contents" / "MacOS" / EXEC
        exe.parent.mkdir(parents=True)
        shutil.copy("/bin/sleep", exe)
        # The same executable name somewhere else, and a shell whose command line names the app's path: a
        # pattern would match both.
        other = root / "elsewhere" / EXEC
        other.parent.mkdir()
        shutil.copy("/bin/sleep", other)

        running = subprocess.Popen([str(exe), "300"])
        decoy = subprocess.Popen([str(other), "300"])
        naming = subprocess.Popen(["/bin/sh", "-c", "sleep 300; : %s" % exe], start_new_session=True)
        for p in (running, decoy):
            self.addCleanup(lambda p=p: (p.kill(), p.wait()))
        # The shell's own sleep is its child; the whole group goes, or it outlives the test holding its output.
        self.addCleanup(lambda: (os.killpg(naming.pid, signal.SIGKILL), naming.wait()))
        time.sleep(0.5)

        script = rendered_uninstall()
        block = script[script.index("app_pids() {"):script.index('echo "==> removing files"')]
        result = subprocess.run(["/bin/sh", "-c", 'set -eu\nAPP="$1"\n' + block, "dsse-uninstall", str(app)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("stopping the app (process %d)" % running.pid, result.stdout)
        self.assertIsNotNone(running.wait(timeout=5), "the app's process was not stopped")
        self.assertIsNone(decoy.poll(), "a process of the same name elsewhere was stopped")
        self.assertIsNone(naming.poll(), "a shell that names the app's path was stopped")

    def test_nothing_running_is_said_by_saying_nothing(self):
        script = rendered_uninstall()
        block = script[script.index("app_pids() {"):script.index('echo "==> removing files"')]
        result = subprocess.run(["/bin/sh", "-c", 'set -eu\nAPP="/nonexistent/%s.app"\n' % EXEC + block],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout + result.stderr, "")


    def run_block(self, app, prelude="", path=None):
        script = rendered_uninstall()
        block = script[script.index("app_pids() {"):script.index('echo "==> removing files"')]
        env = dict(os.environ)
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
        return subprocess.run(["/bin/sh", "-c", 'set -eu\nAPP="$1"\n' + prelude + block + 'echo "reason=[$app_not_confirmed_stopped]"\n',
                               "dsse-uninstall", str(app)], capture_output=True, text=True, timeout=60, env=env)

    def fake_app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = Path(tmp.name) / ("%s.app" % EXEC)
        exe = app / "Contents" / "MacOS" / EXEC
        exe.parent.mkdir(parents=True)
        shutil.copy("/bin/sleep", exe)
        return Path(tmp.name), app, exe

    # Found in the re-review of 2026-11-19: a failure of ps was read as "nothing is running".
    def test_a_process_list_that_cannot_be_read_is_not_an_empty_one(self):
        root, app, _ = self.fake_app()
        fakebin = root / "bin"
        fakebin.mkdir()
        (fakebin / "ps").write_text("#!/bin/sh\nexit 1\n")
        (fakebin / "ps").chmod(0o755)
        result = self.run_block(app, path=str(fakebin))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=[the list of processes could not be read]", result.stdout)

    # And an app that outlives both signals is not only warned about: the reason reaches the end of the script.
    def test_an_app_that_cannot_be_stopped_is_said_at_the_end(self):
        _, app, exe = self.fake_app()
        running = subprocess.Popen([str(exe), "300"])
        self.addCleanup(lambda: (running.kill(), running.wait()))
        time.sleep(0.5)
        result = self.run_block(app, prelude="kill() { :; }\nsleep() { :; }\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reason=[the app is still running (process %d)]" % running.pid, result.stdout)
        script = rendered_uninstall()
        tail = script[script.index('if [ -n "$app_not_confirmed_stopped" ]'):script.index('echo "dsse-uninstall: done."')]
        for removed, said in (("1", True), ("", False)):
            ended = subprocess.run(["/bin/sh", "-c", 'APP=/Applications/x.app\nconfiguration_removed="%s"\napp_not_confirmed_stopped="still running"\n' % removed + tail + 'echo unreachable\n'],
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(ended.returncode, 3)
            self.assertIn("could not be confirmed stopped", ended.stderr)
            self.assertNotIn("unreachable", ended.stdout)
            # It says the configuration is removed only when this run removed it (third review of 2026-11-19).
            self.assertEqual("Its configuration is removed" in ended.stderr, said, ended.stderr)

    # Found in the third review of 2026-11-19: the forced stop went to the numbers read a second earlier. When the
    # app has ended by then, nothing is signalled, whatever now has its number.
    def test_the_forced_stop_goes_only_to_what_is_the_app_now(self):
        root, app, _ = self.fake_app()
        fakebin = root / "bin"
        fakebin.mkdir()
        count = root / "ps-calls"
        # The app is listed until the forced stop is about to be sent, and is gone at that reading.
        (fakebin / "ps").write_text('#!/bin/sh\nn=$(cat "%s" 2>/dev/null || echo 0)\nn=$((n + 1))\necho "$n" > "%s"\n'
                                    'echo "    1 /sbin/launchd"\n[ "$n" -le 11 ] && echo "99999 %s/Contents/MacOS/%s"\nexit 0\n' % (count, count, app, EXEC))
        (fakebin / "ps").chmod(0o755)
        sent = root / "signals"
        result = self.run_block(app, prelude='kill() { echo "$*" >> "%s"; }\nsleep() { :; }\n' % sent, path=str(fakebin))
        self.assertEqual(result.returncode, 0, result.stderr)
        signals = sent.read_text()
        self.assertIn("-TERM 99999", signals)
        self.assertNotIn("-KILL", signals, "a forced stop was sent to a number the app no longer had")
        self.assertIn("reason=[]", result.stdout)


class UninstallRetiresTheUsedApproval(unittest.TestCase):
    """A Mac that holds an identity enrolled, so its approval is used. Left under its own name, the installer took
    the Mac to still hold one, and a new approval placed beside the package was not taken."""

    def survived(self, identity_kept):
        text = rendered_uninstall()
        start = text.index('echo "==> what survived"')
        end = text.index("\nfi\n", text.index("device identity: GONE", start)) + len("\nfi\n")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        sha = "ab" * 32
        (root / "enrolment_token.txt").write_text("the-approval-this-mac-enrolled-with")
        (root / "device_identity_pointer.json").write_text('{"certificate_sha256": "%s"}' % sha)
        if identity_kept:
            (root / "device-identity").mkdir()
            (root / "device-identity" / (sha + ".identity")).write_text("fixture")
        body = text[start:end].replace("/Library/Application Support/Dsse", str(root))
        # No keychain is touched: the identity is found, or not, by its file.
        harness = 'security() { echo "0 valid identities found"; }\nhostname() { echo fixture-mac; }\n' + body
        result = subprocess.run(["/bin/sh", "-c", harness], capture_output=True, text=True)
        return result, root

    def test_a_mac_that_keeps_its_identity_has_its_used_approval_retired(self):
        result, root = self.survived(identity_kept=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("device identity: KEPT", result.stdout)
        self.assertFalse((root / "enrolment_token.txt").exists(), "the used approval still looks like one this Mac holds")
        retired = list(root.glob("enrolment_token.retired-*.txt"))
        self.assertEqual(len(retired), 1)
        self.assertEqual(retired[0].read_text(), "the-approval-this-mac-enrolled-with")
        self.assertTrue((root / "device-identity").is_dir(), "the identity went with the approval")

    def test_a_mac_whose_identity_is_gone_still_has_it_retired(self):
        result, root = self.survived(identity_kept=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("device identity: GONE", result.stdout)
        self.assertFalse((root / "enrolment_token.txt").exists())
        self.assertEqual(len(list(root.glob("enrolment_token.retired-*.txt"))), 1)


if __name__ == "__main__":
    unittest.main()
