"""The login item holds the agent app and starts it again; install and uninstall reach every signed-in session.

Each script is rendered the way the package builder writes it and run with stand-ins for ps, launchctl and pkill
that only record what they were asked to do. Nothing on this machine is touched.
"""
from pathlib import Path
import os
import plistlib
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SCRIPT = (HERE / "build_macos_ne_pkg.sh").read_text()
APP_ID = "jp.example.fixture"
APP_EXEC = "FakeDsseAgent"

# Two people signed in (fast user switching), the login window's own root copy, and an unrelated process.
PS_OUTPUT = """    0 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow
  501 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow
  502 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow
  502 /Applications/Some.app/Contents/MacOS/loginwindow-helper
  501 /usr/bin/login
"""


def heredoc(start, end):
    i = SCRIPT.index(start) + len(start)
    return SCRIPT[i:SCRIPT.index(end, i)]


def rendered(start, end, quoted):
    body = heredoc(start, end)
    if quoted:  # <<'PRE' / <<'POST': the builder substitutes placeholders with sed afterwards
        return body.replace("__APP_EXEC__", APP_EXEC).replace("__APP_ID__", APP_ID)
    expand = "app_id=%s; app_exec=%s; root=/nonexistent; cat <<X_END\n%s\nX_END\n" % (APP_ID, APP_EXEC, body)
    return subprocess.run(["/bin/sh", "-c", expand], capture_output=True, text=True, check=True).stdout


class Recorder:
    """A PATH directory whose ps/launchctl/pkill/pgrep/stat/sleep only write down their arguments."""

    def __init__(self, test, console_uid="501"):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.log = self.dir / "calls"
        (self.dir / "ps.out").write_text(PS_OUTPUT)
        stubs = {
            "ps": 'cat "%s/ps.out"' % self.dir,
            "launchctl": 'echo "launchctl $*" >> "%s"' % self.log,
            "pkill": 'echo "pkill $*" >> "%s"' % self.log,
            "pgrep": "exit 1",
            "stat": "echo %s" % console_uid,
            "sleep": "exit 0",
            "open": 'echo "open $*" >> "%s"' % self.log,
        }
        for name, body in stubs.items():
            p = self.dir / name
            p.write_text("#!/bin/sh\n%s\n" % body)
            p.chmod(0o755)

    def run(self, script):
        env = dict(os.environ, PATH="%s:%s" % (self.dir, os.environ["PATH"]))
        r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, env=env, timeout=30)
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return r, calls


class TheLoginItem(unittest.TestCase):
    def test_it_runs_the_app_itself_and_starts_it_again_unless_it_ended_on_purpose(self):
        body = heredoc('cat > "$root/Library/LaunchAgents/${app_id}.plist" <<PLIST\n', "\nPLIST\n")
        text = body.replace("${app_id}", APP_ID).replace("${app_exec}", APP_EXEC)
        item = plistlib.loads(text.encode())
        self.assertEqual(item["ProgramArguments"], ["/Applications/%s.app/Contents/MacOS/%s" % (APP_EXEC, APP_EXEC)])
        self.assertEqual(item["KeepAlive"], {"SuccessfulExit": False})
        self.assertTrue(item["RunAtLoad"])


class EverySignedInSession(unittest.TestCase):
    def test_the_uninstaller_unloads_the_item_for_every_signed_in_person_before_stopping_the_app(self):
        script = rendered('cat > "$root/Library/Application Support/Dsse/bin/dsse-uninstall" <<UNINST\n', "\nUNINST\n", False)
        block = script[script.index('echo "==> stopping services"'):script.index("app_pids() {")]
        r, calls = Recorder(self).run("set -eu\n" + block)
        self.assertEqual(r.returncode, 0, r.stderr)
        boots = [c for c in calls if c.startswith("launchctl bootout gui/")]
        self.assertEqual(boots, ["launchctl bootout gui/501/%s" % APP_ID, "launchctl bootout gui/502/%s" % APP_ID])

    def test_the_uninstaller_still_reaches_the_console_user_when_the_session_list_is_empty(self):
        script = rendered('cat > "$root/Library/Application Support/Dsse/bin/dsse-uninstall" <<UNINST\n', "\nUNINST\n", False)
        block = script[script.index('echo "==> stopping services"'):script.index("app_pids() {")]
        rec = Recorder(self)
        (rec.dir / "ps.out").write_text("")
        r, calls = rec.run("set -eu\n" + block)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("launchctl bootout gui/501/%s" % APP_ID, calls)

    def test_the_preinstall_unloads_every_session_before_it_stops_the_app_and_never_asks_it_to_quit(self):
        script = rendered("cat > \"$scripts/preinstall\" <<'PRE'\n", "\nPRE\n", True)
        tail = script[script.index("# --- quit the running agent so its bundle can be replaced ---"):]
        self.assertNotIn("osascript", tail, "a quit request is refused by the app; it cannot be how the installer stops it")
        r, calls = Recorder(self).run("set -eu\n" + tail)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The steering guard first: it puts a login item back in a session it is missing from (2026-12-01).
        self.assertEqual(calls, ["launchctl bootout system /Library/LaunchDaemons/%s.steering-guard.plist" % APP_ID,
                                 "launchctl bootout gui/501/%s" % APP_ID, "launchctl bootout gui/502/%s" % APP_ID,
                                 "pkill -x %s" % APP_EXEC])

    def test_the_postinstall_reloads_the_item_for_every_session_and_starts_no_second_copy(self):
        script = rendered("cat > \"$scripts/postinstall\" <<'POST'\n", "\nPOST\n", True)
        start = script.index('uid="$(stat -f %u /dev/console)"')
        block = script[start:script.index("\nfi\n", script.index("for gui_uid in $gui_uids; do\n\t\tlaunchctl bootstrap")) + 4]
        prelude = 'APP="/Applications/%s.app"; LABEL="%s"; PLIST="/Library/LaunchAgents/%s.plist"\n' % (APP_EXEC, APP_ID, APP_ID)
        r, calls = Recorder(self).run("set -eu\n" + prelude + block)
        self.assertEqual(r.returncode, 0, r.stderr)
        opened = [c for c in calls if any(os.path.basename(word) == "open" for word in c.split())]
        self.assertFalse(opened, "the app is opened beside launchd's copy — every step-up would be answered twice")
        for uid in ("501", "502"):
            self.assertIn("launchctl bootout gui/%s/%s" % (uid, APP_ID), calls)
            self.assertIn("launchctl bootstrap gui/%s /Library/LaunchAgents/%s.plist" % (uid, APP_ID), calls)
            self.assertIn("launchctl kickstart gui/%s/%s" % (uid, APP_ID), calls)
        self.assertNotIn("launchctl bootout gui/0/%s" % APP_ID, calls)
        # Every session's item is unloaded before the app is stopped, and loaded again only after.
        kill = calls.index("pkill -x %s" % APP_EXEC)
        self.assertTrue(all(calls.index("launchctl bootout gui/%s/%s" % (u, APP_ID)) < kill for u in ("501", "502")))
        self.assertTrue(all(calls.index("launchctl bootstrap gui/%s /Library/LaunchAgents/%s.plist" % (u, APP_ID)) > kill
                            for u in ("501", "502")))


class TheRestartRequest(unittest.TestCase):
    """The postinstall asks for one restart of a running tunnel before any app starts; nothing else does."""

    def run_postinstall_tail(self, config_dir):
        script = rendered("cat > \"$scripts/postinstall\" <<'POST'\n", "\nPOST\n", True)
        start = script.index("# ★ ONE RESTART OF A RUNNING TUNNEL, ASKED FOR HERE")
        block = script[start:script.index("\nfi\n", script.index("for gui_uid in $gui_uids; do\n\t\tlaunchctl bootstrap")) + 4]
        rec = Recorder(self)
        request = config_dir / "tunnel_restart_requested"
        # launchctl notes whether the request was already there when it was asked to load or start an app.
        (rec.dir / "launchctl").write_text('#!/bin/sh\necho "launchctl $* request=$([ -f %s ] && echo yes || echo no)" >> "%s"\n'
                                           % (str(request).replace(" ", "\\ "), rec.log))
        prelude = ('CONFIG_DIR=%s; APP="/Applications/%s.app"; LABEL="%s"; PLIST="/Library/LaunchAgents/%s.plist"\n'
                   % (str(config_dir), APP_EXEC, APP_ID, APP_ID))
        return rec.run("set -eu\n" + prelude + block), request

    def test_it_is_written_root_readable_before_any_app_starts(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = Path(tmp.name)
        (r, calls), request = self.run_postinstall_tail(config)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(request.is_file(), "the install did not ask for the running tunnel to be restarted")
        self.assertEqual(request.stat().st_mode & 0o777, 0o644)
        starts = [c for c in calls if c.startswith("launchctl bootstrap") or c.startswith("launchctl kickstart")]
        self.assertTrue(starts)
        self.assertTrue(all(c.endswith("request=yes") for c in starts),
                        "an app started before the restart request was written; it would leave the old configuration running")

    def test_an_old_request_is_replaced_not_kept(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = Path(tmp.name)
        old = config / "tunnel_restart_requested"
        old.write_text("old\n")
        os.utime(old, (1_000_000_000, 1_000_000_000))
        (r, _), request = self.run_postinstall_tail(config)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertGreater(request.stat().st_mtime, 1_000_000_000, "the request keeps an old time, so no app restarts the tunnel")
        self.assertNotEqual(request.read_text(), "old\n")


if __name__ == "__main__":
    unittest.main()
