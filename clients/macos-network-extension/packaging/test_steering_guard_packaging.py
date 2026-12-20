"""The package carries the steering guard, keeps it running, and the uninstaller takes its rules out."""
from pathlib import Path
import plistlib
import subprocess
import unittest

SCRIPT = Path(__file__).with_name("build_macos_ne_pkg.sh").read_text()


def heredoc(start, end):
    i = SCRIPT.index(start) + len(start)
    return SCRIPT[i:SCRIPT.index(end, i)]


def rendered(start, end):
    """A heredoc the builder writes, with the builder's own expansion."""
    expand = "app_id=jp.example.fixture; app_exec=FakeDsseAgent; cat <<X\n%s\nX\n" % heredoc(start, end)
    return subprocess.run(["/bin/sh", "-c", expand], capture_output=True, text=True, check=True).stdout


class SteeringGuardPackaging(unittest.TestCase):
    def test_the_daemon_is_resident_and_serves(self):
        plist = plistlib.loads(rendered(
            'cat > "$root/Library/LaunchDaemons/${app_id}.steering-guard.plist" <<PLIST\n', "\nPLIST\n").encode())
        self.assertEqual(plist["Label"], "jp.example.fixture.steering-guard")
        self.assertEqual(plist["ProgramArguments"],
                         ["/Library/Application Support/Dsse/bin/dsse-steering-guard", "--serve",
                          "--agent-label", "jp.example.fixture"])
        self.assertIs(plist["KeepAlive"], True)
        self.assertIs(plist["RunAtLoad"], True)

    def test_it_is_built_stamped_and_signed(self):
        self.assertIn("./clients/macos/steeringguard/dsse-steering-guard", SCRIPT)
        self.assertIn('-i "${app_id}.steering-guard"', SCRIPT)
        self.assertIn('"./Library/Application Support/Dsse/bin/dsse-steering-guard"', SCRIPT)

    def test_postinstall_loads_it(self):
        post = heredoc("cat > \"$scripts/postinstall\" <<'POST'\n", "\nPOST\n")
        self.assertIn('GUARD_PLIST="/Library/LaunchDaemons/${LABEL}.steering-guard.plist"', post)
        self.assertIn('launchctl bootstrap system "$GUARD_PLIST"', post)

    def test_an_upgrade_stops_it_before_taking_the_app_out(self):
        pre = heredoc("cat > \"$scripts/preinstall\" <<'PRE'\n", "\nPRE\n")
        stopped = pre.index('launchctl bootout system "/Library/LaunchDaemons/__APP_ID__.steering-guard.plist"')
        app_out = pre.index('launchctl bootout "gui/$gui_uid/__APP_ID__"')
        self.assertLess(stopped, app_out, "the guard would put the app back halfway through the upgrade")

    def test_the_uninstaller_stops_it_after_the_extension_and_takes_its_rules_out(self):
        script = rendered('cat > "$root/Library/Application Support/Dsse/bin/dsse-uninstall" <<UNINST\n', "\nUNINST\n")
        removed = script.index("configuration_removed=1")
        stopped = script.index('launchctl bootout system "/Library/LaunchDaemons/jp.example.fixture.steering-guard.plist"')
        released = script.index('"/Library/Application Support/Dsse/bin/dsse-steering-guard" --release')
        plist_gone = script.index('"/Library/LaunchDaemons/jp.example.fixture.steering-guard.plist"\nrm -rf')
        # After the extension was told to stop (it says so to the guard, which then holds nothing), the guard is
        # stopped, and only then its rules are taken out: a guard still running could put them back.
        self.assertLess(removed, stopped)
        self.assertLess(stopped, released)
        self.assertLess(released, plist_gone)
        # And before the app is taken out of each session, which it would otherwise put back.
        self.assertLess(stopped, script.index('launchctl bootout "gui/$gui_uid/jp.example.fixture"'))


if __name__ == "__main__":
    unittest.main()


class ThePackageClosesTheMacItself(unittest.TestCase):
    """The package runs the guard it carries to close a Mac that fails closed, before it changes anything, and
    replaces nothing unless that succeeded. (2026-12-07: first asked of the installed guard and never checked;
    then done at the end of preinstall, which a profile beside the package never reached.)"""

    PRE = heredoc("cat > \"$scripts/preinstall\" <<'PRE'\n", "\nPRE\n")
    START = 'DSSE_OWN_GUARD="$(dirname "$0")/dsse-steering-guard"'
    END = 'echo "this Mac is held closed until version $AGENT_VERSION carries its traffic" >&2\nfi\n'

    def hold_block(self):
        start = self.PRE.index(self.START)
        return self.PRE[start:self.PRE.index(self.END, start) + len(self.END)]

    def run_block(self, extension_running=True, fail_open=False, guard_exit=0, closed_before=False, then="exit 0",
                  local_keys=None, profile="same"):
        """fail_open=True is the whole of it: both local keys and a profile that says fail-open, acknowledged.
        local_keys / profile set the two halves apart (profile: a dict, or None for no profile on this Mac)."""
        import base64, json, tempfile, textwrap
        if local_keys is None:
            local_keys = fail_open
        if profile == "same":
            profile = {"posture": "fail-open", "ack_failopen": True} if fail_open else {"posture": "fail-closed"}
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "agent_config.json").write_text(json.dumps({
                "network_extension_lab_fail_open_when_region_blocked": local_keys,
                "network_extension_fail_open_acknowledged": local_keys}))
            if profile is not None:
                Path(tmp, "install_profile.json").write_text(json.dumps(
                    {"payload_b64": base64.b64encode(json.dumps(profile).encode()).decode(), "signature": "x"}))
            guard = Path(tmp, "dsse-steering-guard")
            guard.write_text(textwrap.dedent("""\
                #!/bin/sh
                echo "$@" >> '%(tmp)s/asked'
                case "$1" in
                -status) %(status)s ;;
                -hold-for-upgrade) exit %(hold)d ;;
                esac
                exit 0
                """) % {"tmp": tmp, "hold": guard_exit,
                        "status": "echo 'rules: in place — refused'" if closed_before else "echo 'rules: not in place'"})
            guard.chmod(0o755)
            block = self.hold_block().replace("/usr/bin/pgrep", "dsse_test_pgrep")
            script = Path(tmp, "preinstall")
            script.write_text(textwrap.dedent("""\
                #!/bin/sh
                set -eu
                AGENT_VERSION="0.5.1+abc"
                CONFIG_DIR='%(tmp)s'
                CONFIG="$CONFIG_DIR/agent_config.json"
                DSSE_SAID=""
                launchctl() { echo "launchctl $*" >> '%(tmp)s/launchctl'; }
                dsse_test_pgrep() { %(pgrep)s; }
                """) % {"tmp": tmp, "pgrep": "return 0" if extension_running else "return 1"}
                + block + "\necho reached > '%s/reached'\n%s\n" % (tmp, then))
            script.chmod(0o755)
            done = subprocess.run([str(script)], capture_output=True, text=True)
            read = lambda n: Path(tmp, n).read_text() if Path(tmp, n).exists() else ""
            return done, read("asked").splitlines(), bool(read("reached")), read("launchctl")

    def test_a_mac_whose_extension_runs_and_fails_closed_is_closed_first(self):
        done, asked, reached, launchctl = self.run_block()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(asked, ["-status", "-hold-for-upgrade 0.5.1+abc"])
        self.assertTrue(reached)
        self.assertIn("bootout system /Library/LaunchDaemons/__APP_ID__.steering-guard.plist", launchctl,
                      "an installed guard still running could open what the package closed")

    def test_when_it_cannot_be_closed_nothing_is_replaced_and_the_installed_guard_is_put_back(self):
        done, asked, reached, launchctl = self.run_block(guard_exit=1)
        self.assertNotEqual(done.returncode, 0, "the upgrade went on although the Mac could not be held closed")
        self.assertFalse(reached)
        self.assertIn("REFUSING TO UPGRADE", done.stderr)
        self.assertIn('anchor "com.apple/*"', done.stderr)
        self.assertIn("bootstrap system /Library/LaunchDaemons/__APP_ID__.steering-guard.plist", launchctl)
        self.assertNotIn("-release", " ".join(asked), "nothing was held, so nothing is taken back")

    def test_a_mac_with_no_extension_running_is_not_closed(self):
        done, asked, reached, _ = self.run_block(guard_exit=1, extension_running=False)
        self.assertEqual(done.returncode, 0)
        self.assertEqual(asked, [])
        self.assertTrue(reached)

    def test_it_does_not_decide_whether_the_mac_fails_open(self):
        # 2026-12-07 (seventh and eighth reviews): what the running extension enforces comes from the profile its
        # configuration points to, its signature and its issue date, and a profile that says fail-closed
        # overrules the local keys. Twice this script approximated that and let a Mac its organization holds
        # closed through unheld. It holds every Mac whose extension is running.
        for name, (keys, profile) in {
            "local keys only": (True, {"posture": "fail-closed"}),
            "local keys and a profile at the default path saying fail-open, acknowledged":
                (True, {"posture": "fail-open", "ack_failopen": True}),
            "local keys and no profile": (True, None),
            "nothing says fail-open": (False, {"posture": "fail-closed"}),
        }.items():
            done, asked, reached, _ = self.run_block(local_keys=keys, profile=profile, guard_exit=1)
            self.assertNotEqual(done.returncode, 0, name + ": not held")
            self.assertIn("-hold-for-upgrade 0.5.1+abc", asked, name)
        block = self.hold_block()
        for read in ("fail_open", "install_profile", "posture"):
            self.assertNotIn(read, block.replace("NOT ASKED", ""), "the hold decides on " + read)

    def test_it_does_not_ask_whether_the_mac_has_enrolled(self):
        # The extension takes an identity from places this script cannot all see (a renewal's pointer, the
        # configuration, the keychain where MDM put it). A Mac it cannot place is held.
        block = self.hold_block()
        self.assertNotIn("device_identity_pointer", block)
        self.assertNotIn("dsse_this_mac_keeps_its_identity", block)

    def test_a_refusal_after_the_mac_was_closed_takes_the_hold_back(self):
        done, asked, reached, launchctl = self.run_block(then="echo 'REFUSING TO INSTALL: no configuration' >&2; exit 1")
        self.assertEqual(done.returncode, 1)
        self.assertTrue(reached)
        self.assertEqual(asked[-1], "-release", "a refused upgrade left the Mac closed for a version that will not come")
        self.assertIn("bootstrap system", launchctl)
        # Closed before the upgrade began (its extension had stopped): the rules stay, only the hold is forgotten.
        done, asked, _, _ = self.run_block(closed_before=True, then="exit 1")
        self.assertEqual(asked[-1], "-clear-upgrade-hold")
        # And an upgrade that goes ahead keeps the hold for the guard postinstall starts.
        done, asked, _, _ = self.run_block(then="exit 0")
        self.assertEqual(asked[-1], "-hold-for-upgrade 0.5.1+abc")

    def test_every_check_comes_before_the_hold_and_every_change_after_it(self):
        # 2026-12-07, tenth review: the hold sat at the top, so a profile beside the package without its signing
        # key, a signature that did not verify, or a configuration this build refuses closed the Mac for as long
        # as it took to refuse. Now: every check that can refuse, then the hold, then every change.
        import re
        pre = self.PRE
        held = pre.index(self.START)
        after = pre[pre.index(self.END, held) + len(self.END):]
        # No path finishes successfully before it: every `exit 0` is after.
        for m in re.finditer(r"^\s*exit 0\b", pre, re.M):
            self.assertGreater(m.start(), held, "a path through preinstall ends before the Mac is closed")
        self.assertGreaterEqual(len(re.findall(r"^\s*exit 0\b", pre, re.M)), 2,
                                "the profile path's own exit is no longer seen by this test")
        # Every check that can refuse comes before it.
        for check in ('dsse_decide_adoption "${1:-}"', "REFUSING TO INSTALL: this Mac was uninstalled",
                      "names no edge_url", "update_signing_keys", "network_extension_region_priority.$region = 0",
                      '"$DSSE_PROFILE_VERIFIER" -profile "$profile"', "dsse_copy_what_lies_beside \"$beside/$f\""):
            self.assertLess(pre.index(check), held, check + " is decided after the Mac is closed")
        # Nothing after it refuses: what follows only applies what was decided and stops the running version.
        for refusal in ('refuse "', "profile_adoption_refuse \"", "REFUSING", "\n\texit 1", "\nexit 1"):
            self.assertNotIn(refusal, after, "preinstall can still refuse after the Mac is closed: " + refusal)
        # Every change comes after it.
        for later in ("dsse_apply_adoption\n", 'rm -f "$INTENT" 2>/dev/null || true\nfi',
                      'launchctl bootout "gui/$gui_uid/__APP_ID__"', 'pkill -x "__APP_EXEC__"'):
            self.assertIn(later, after, later)
        above = pre[:held]
        for change in ('mv "$CONFIG', 'rm -f "$CONFIG', "> \"$CONFIG", 'mkdir -p "$CONFIG_DIR"',
                       "security delete-certificate", 'chmod 644 "$CONFIG', 'cp "$DSSE_STAGE'):
            body = above
            # Functions are defined above the hold and called after it: what a function that applies does is
            # not done above.
            for applying in ("dsse_apply_adoption() {", "dsse_apply_profile() {", "dsse_take_fresh_token() {"):
                i = body.find(applying)
                if i >= 0:
                    body = body[:i] + body[body.index("\n}\n", i):]
            self.assertNotIn(change, body, "preinstall changes this Mac before it is closed: " + change)
        # What was beside the package is read from a private copy, so what is applied is what was checked.
        decide = pre[pre.index("dsse_decide_adoption() {"):pre.index("dsse_apply_adoption() {")]
        self.assertIn('src="$DSSE_STAGE"', decide)
        self.assertNotRegex(decide.split('src="$DSSE_STAGE"', 1)[1], r'"\$beside/', "a file is read beside the package after it was copied")
        # The only hold is this one: the installed guard is not also told to close, which closed a Mac whose
        # upgrade this package then refused (walked 2026-12-07: about two seconds, on "nothing was changed").
        self.assertEqual(pre.count("-hold-for-upgrade"), 1)
        self.assertNotIn("upgrading to=", pre)
        self.assertNotIn("guard.sock", pre)

    def test_the_guard_travels_with_the_scripts_and_is_the_signed_one(self):
        signed = SCRIPT.index('-i "${app_id}.steering-guard"')
        copied = SCRIPT.index('cp "$root/Library/Application Support/Dsse/bin/dsse-steering-guard" "$scripts/dsse-steering-guard"')
        built = SCRIPT.index('pkgbuild --root "$root" --scripts "$scripts"')
        self.assertLess(signed, copied, "the copy beside the scripts would be the unsigned build")
        self.assertLess(copied, built)


class TheToolsFileGetsOnlyTheAnchorThatSignedTheInterceptionRoot(unittest.TestCase):
    """2026-12-07 (seventh review): the installer copied every authority the device uses to reach the deployment
    into the file every tool trusts for every site."""

    POST = heredoc("cat > \"$scripts/postinstall\" <<'POST'\n", "\nPOST\n")

    def function(self):
        start = self.POST.index("dsse_the_anchor_that_signed() {")
        return self.POST[start:self.POST.index("\n}\n", start) + 3]

    def test_only_the_signer_goes_in(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            def ssl(*args):
                subprocess.run(["/usr/bin/openssl", *args], cwd=tmp, check=True, capture_output=True)
            Path(tmp, "ca.ext").write_text("basicConstraints=critical,CA:TRUE\n")
            # The deployment's root, an organization's transport CA, and a second authority with the SAME NAME
            # as the deployment's root and another key.
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "dep.key", "-out", "dep.pem", "-days", "2", "-subj", "/CN=deployment root")
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "twin.key", "-out", "twin.pem", "-days", "2", "-subj", "/CN=deployment root")
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "door.key", "-out", "door.pem", "-days", "2", "-subj", "/CN=organization transport CA")
            ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "insp.key", "-out", "insp.csr", "-subj", "/CN=shared inspection CA")
            ssl("x509", "-req", "-in", "insp.csr", "-CA", "dep.pem", "-CAkey", "dep.key", "-CAcreateserial", "-out", "insp.pem", "-days", "2", "-extfile", "ca.ext")
            anchors = Path(tmp, "deployment-anchor.pem")
            anchors.write_text(Path(tmp, "twin.pem").read_text() + Path(tmp, "door.pem").read_text() + Path(tmp, "dep.pem").read_text())

            def chosen(child):
                script = self.function() + '\ndsse_the_anchor_that_signed "%s/%s" "%s"\n' % (tmp, child, anchors)
                out = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=True).stdout
                return out.count("BEGIN CERTIFICATE"), out

            def body(name):
                return "".join(Path(tmp, name).read_text().split("-----")[2].split())

            n, out = chosen("insp.pem")
            self.assertEqual(n, 1, "the tools' file was given %d authorities for one inspection CA" % n)
            got = "".join(out.split("-----")[2].split())
            self.assertEqual(got, body("dep.pem"), "not the certificate whose key signed the inspection CA")
            self.assertNotEqual(got, body("twin.pem"))
            # An organization's own root signed itself: nothing from the deployment goes in for it.
            self.assertEqual(chosen("door.pem")[0], 0)
            self.assertEqual(chosen("dep.pem")[0], 0)

    def test_the_installer_uses_it_and_no_longer_copies_the_whole_file(self):
        fn = self.POST[self.POST.index("install_the_trust_every_tool_actually_reads() {"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertIn('dsse_the_anchor_that_signed "$root" "$CONFIG_DIR/deployment-anchor.pem" >> "$tmp"', fn)
        self.assertNotIn('cat "$CONFIG_DIR/deployment-anchor.pem"', fn)


class TheToolsFileHoldsOnlyARootThisMacWasMadeToTrust(unittest.TestCase):
    """2026-12-07 (eighth review): when the keychain step failed, the installer still wrote the interception root
    and its parent into the file tools read."""

    POST = heredoc("cat > \"$scripts/postinstall\" <<'POST'\n", "\nPOST\n")

    def run_install(self, trusted):
        import tempfile
        start = self.POST.index("dsse_the_anchor_that_signed() {")
        fn_start = self.POST.index("install_the_trust_every_tool_actually_reads() {")
        fn = self.POST[start:self.POST.index("\n}\n", fn_start) + 3]
        # Everything after the file is in place (shell profiles, launchctl) is outside this test.
        cut = fn.index("\t# ★ THE VARIABLES, FOR SHELLS AND FOR GUI APPLICATIONS")
        fn = fn[:cut] + "}\n"
        with tempfile.TemporaryDirectory() as tmp:
            def ssl(*args):
                subprocess.run(["/usr/bin/openssl", *args], cwd=tmp, check=True, capture_output=True)
            Path(tmp, "ca.ext").write_text("basicConstraints=critical,CA:TRUE\n")
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "dep.key", "-out", "deployment-anchor.pem", "-days", "2", "-subj", "/CN=deployment root")
            ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "insp.key", "-out", "insp.csr", "-subj", "/CN=shared inspection CA")
            ssl("x509", "-req", "-in", "insp.csr", "-CA", "deployment-anchor.pem", "-CAkey", "dep.key", "-CAcreateserial", "-out", "interception-root.pem", "-days", "2", "-extfile", "ca.ext")
            script = ("set -eu\nCONFIG_DIR='%s'\nDSSE_INTERCEPTION_ROOT_TRUSTED=%d\n" % (tmp, 1 if trusted else 0)
                      + fn + "install_the_trust_every_tool_actually_reads\n")
            done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            bundle = Path(tmp, "trusted_ca_bundle.pem").read_text()
            body = lambda name: "".join(Path(tmp, name).read_text().split("-----")[2].split())
            flat = "".join(bundle.split())
            return body("interception-root.pem") in flat, body("deployment-anchor.pem") in flat, bundle.count("BEGIN CERTIFICATE")

    def test_a_root_the_keychain_took_goes_in_with_the_anchor_that_signed_it(self):
        root, parent, count = self.run_install(trusted=True)
        self.assertTrue(root and parent)
        self.assertGreater(count, 50)

    def test_a_root_the_keychain_did_not_take_stays_out_and_so_does_its_parent(self):
        root, parent, count = self.run_install(trusted=False)
        self.assertFalse(root, "tools would accept sites under a CA this Mac's own trust did not take")
        self.assertFalse(parent)
        self.assertGreater(count, 50, "the file must still exist, with the system's anchors, for the extension to keep")

    def test_the_flag_is_set_only_where_the_trust_was_read_back(self):
        fn = self.POST[self.POST.index("trust_announced_interception_root() {"):]
        fn = fn[:fn.index("\n}\n")]
        self.assertEqual(fn.count("DSSE_INTERCEPTION_ROOT_TRUSTED=1"), 1)
        asked = fn.index('if "$APP/Contents/MacOS/__APP_EXEC__" --interception-root-trusted "$root" >/dev/null 2>&1; then')
        self.assertLess(asked, fn.index("DSSE_INTERCEPTION_ROOT_TRUSTED=1"))
        self.assertLess(fn.index("security add-trusted-cert"), asked)
        self.assertNotIn('grep -qF "$cn"', fn, "trusted by its common name: a renewed CA of the same name answers too")
        self.assertLess(self.POST.index("DSSE_INTERCEPTION_ROOT_TRUSTED=0\ntrust_announced_interception_root\n"),
                        self.POST.index("\ninstall_the_trust_every_tool_actually_reads\n"))


class NothingIsDecidedAfterTheMacIsClosed(unittest.TestCase):
    """The whole preinstall, run in a disposable folder on a Mac whose extension is running (2026-12-07, tenth
    review): an upgrade it refuses never closes the Mac, and one it lets through closes the Mac before it changes
    anything. Only what reaches outside the folder is stood in for: the guard, the verifier, launchctl, the
    keychain, the process list, and the owner `stat` reports (the configuration must be root's)."""

    def run_preinstall(self, beside=None, verifier_accepts=True, config=None, token_on_file=True, prepare=None,
                       pin_on_file=True, derived_by=None, pending_sx=0, other_extension=False, hold_fails=None,
                       record_dir=True):
        """pin_on_file: True writes the key that signed the profile, a string writes that instead.
        pending_sx: how many system extensions systemextensionsctl reports waiting to uninstall.
        other_extension: it also reports a DSSE extension active under another bundle id.
        hold_fails: what the guard says when it refuses to hold (None: it holds).
        record_dir: whether the updater's directory, where a refusal is written down, exists."""
        import base64, json, re, tempfile, textwrap
        profile = lambda tenant, rev: json.dumps({"payload_b64": base64.b64encode(
            json.dumps({"tenant_id": tenant, "revision": rev}).encode()).decode()})
        schema = re.search(r'^config_schema="([^"]*)"', SCRIPT, re.M).group(1)
        good = {"edge_url": "http://host.local:18090",
                "network_extension_transport": {"transport_tls_url": "https://e:18543"},
                "update_publisher_team_id": "M4U8GSBL6C", "update_signing_keys": ["aa" * 32],
                "network_extension_agent_policy_signing_public_key": "bb" * 32}
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp)
        cfg, side, scripts = Path(tmp, "cfg"), Path(tmp, "beside"), Path(tmp, "scripts")
        for d in (cfg, side, scripts):
            d.mkdir()
        if record_dir:
            Path(tmp, "update").mkdir(mode=0o700)
        (cfg / "install_profile.json").write_text(profile("tenant", 1))
        (cfg / "agent_config.json").write_text(json.dumps(good if config is None else config))
        if token_on_file:
            (cfg / "enrolment_token.txt").write_text("token-on-file")
        if pin_on_file:
            (cfg / "profile_signing_key.txt").write_text("pin" if pin_on_file is True else pin_on_file)
        if derived_by is not None:
            (cfg / "derived_by.txt").write_text(derived_by)
        for name, body in (beside or {}).items():
            (side / name).write_text(body if body != "PROFILE2" else profile("tenant", 2))
        (side / "agent.pkg").touch()
        if prepare:
            prepare(side)
        log = Path(tmp, "log")
        guard = scripts / "dsse-steering-guard"
        guard.write_text(textwrap.dedent("""\
            #!/bin/sh
            echo "guard $*" >> '%(log)s'
            case "$1" in
            -status) echo 'rules: not in place' ;;
            -hold-for-upgrade) echo "held with profile: $(cat '%(cfg)s/install_profile.json')" >> '%(log)s'
                %(hold)s ;;
            esac
            exit 0
            """) % {"log": log, "cfg": cfg, "hold": ":" if hold_fails is None else
                    "echo \"dsse-steering-guard: this Mac is NOT held closed for the upgrade: %s\" >&2; exit 1" % hold_fails})
        verifier = scripts / "dsse-profileverify"
        # The stand-in verifier accepts the key "pin" (the one that signed every fixture profile), and no other.
        verifier.write_text('#!/bin/sh\n[ "$(cat "$4")" = pin ] || exit 1\nexit %d\n' % (0 if verifier_accepts else 1))
        for x in (guard, verifier):
            x.chmod(0o755)
        pre = heredoc("cat > \"$scripts/preinstall\" <<'PRE'\n", "\nPRE\n")
        for a, b in (("__MIN_OS__", "11.0"), ("__BUILD__", "99999"), ("__AGENT_VERSION__", "0.5.1+99999"),
                     ("__CONFIG_SCHEMA__", schema), ("__APP_ID__", "jp.example.fixture"),
                     ("__APP_EXEC__", "FakeDsseAgentFixture"), ("/usr/bin/pgrep", "dsse_test_pgrep"),
                     ('CONFIG_DIR="/Library/Application Support/Dsse"', 'CONFIG_DIR="%s"' % cfg),
                     ('INTENT="/Library/Application Support/Dsse/rollback/rollback_intent.json"',
                      'INTENT="%s/intent.json"' % tmp),
                     ('PREFLIGHT_REFUSAL="/Library/Application Support/Dsse/update/preflight_refusal.json"',
                      'PREFLIGHT_REFUSAL="%s/update/preflight_refusal.json"' % tmp)):
            self.assertIn(a, pre)
            pre = pre.replace(a, b)
        listed = Path(tmp, "systemextensionsctl")
        listed.write_text("".join(
            ["*\t*\tTEAMID\tjp.example.retired%d.networkextension (1.0/%d)\tOld\t[terminated waiting to uninstall on reboot]\n"
             % (i, i) for i in range(pending_sx)]
            + (["*\t*\tTEAMID\tjp.example.previous.networkextension (1.0/1)\tPrevious\t[activated enabled]\n"]
               if other_extension else [])))
        stand_ins = textwrap.dedent("""\
            dsse_test_pgrep() { return 0; }
            launchctl() { echo "launchctl $*" >> '%(log)s'; }
            security() { echo "security $*" >> '%(log)s'; }
            systemextensionsctl() { cat '%(listed)s'; }
            chown() { echo "chown $*" >> '%(log)s'; }
            pkill() { echo "pkill $*" >> '%(log)s'; }
            sleep() { :; }
            stat() {
                if [ "$1" = -f ] && [ "$2" = %%u ]; then echo 0
                elif [ "$1" = -f ] && [ "$2" = %%Sp ]; then echo -rw-r--r--
                else command stat "$@"; fi
            }
            """) % {"log": log, "listed": listed}
        head, rest = pre.split("\n", 1)
        script = scripts / "preinstall"
        script.write_text(head + "\n" + stand_ins + rest + "\n")
        script.chmod(0o755)
        done = subprocess.run([str(script), str(side / "agent.pkg")], capture_output=True, text=True, timeout=60)
        said = log.read_text() if log.exists() else ""
        return done, said, cfg

    def assertRefusedUnheld(self, done, said, cfg, reason):
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(reason, done.stderr)
        self.assertNotIn("-hold-for-upgrade", said, "the Mac was closed for an upgrade that was then refused")
        self.assertNotIn("launchctl bootout", said)
        self.assertFalse(list(cfg.glob("*.replaced-*")), "files were moved for a refused upgrade")

    def test_a_profile_beside_the_package_without_its_key_is_refused_unheld(self):
        done, said, cfg = self.run_preinstall(beside={"install_profile.json": "PROFILE2"})
        self.assertRefusedUnheld(done, said, cfg, "needs its nonempty profile_signing_key.txt")

    def test_a_profile_whose_signature_does_not_verify_is_refused_unheld(self):
        done, said, cfg = self.run_preinstall(
            beside={"install_profile.json": "PROFILE2", "profile_signing_key.txt": "pin"}, verifier_accepts=False)
        self.assertRefusedUnheld(done, said, cfg, "does not verify against its supplied signing key")

    def test_a_configuration_this_build_refuses_is_refused_unheld(self):
        done, said, cfg = self.run_preinstall(config={"network_extension_transport": {}})
        self.assertRefusedUnheld(done, said, cfg, "names no edge_url")

    def test_an_upgrade_that_goes_ahead_is_held_before_anything_is_changed(self):
        import base64, json
        done, said, cfg = self.run_preinstall(beside={"install_profile.json": "PROFILE2", "profile_signing_key.txt": "pin"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        lines = said.splitlines()
        held = next(i for i, l in enumerate(lines) if l.startswith("guard -hold-for-upgrade"))
        revision = lambda text: json.loads(base64.b64decode(json.loads(text)["payload_b64"]))["revision"]
        self.assertEqual(revision(lines[held + 1].split(": ", 1)[1]), 1, "the profile was replaced before the Mac was closed")
        self.assertEqual(revision((cfg / "install_profile.json").read_text()), 2, "the profile beside it was not taken")
        self.assertTrue(list(cfg.glob("install_profile.json.replaced-*")))
        # And a plain upgrade (nothing beside the package) reaches the end, held, and stops the running app.
        done, said, cfg = self.run_preinstall()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertLess(said.index("guard -hold-for-upgrade"), said.index("pkill"))

    # What is checked is what this Mac will hold once the upgrade's changes are made, decided before any is made.
    def test_a_configuration_a_profile_beside_the_package_replaces_is_not_what_is_checked(self):
        done, said, cfg = self.run_preinstall(config={"network_extension_transport": {}},
                                              beside={"install_profile.json": "PROFILE2", "profile_signing_key.txt": "pin"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("derived from the install profile", done.stdout)
        self.assertIn("-hold-for-upgrade", said)

    def test_a_token_beside_the_package_counts_as_held_before_it_is_taken(self):
        done, said, cfg = self.run_preinstall(token_on_file=False, beside={
            "install_profile.json": "PROFILE2", "profile_signing_key.txt": "pin", "enrolment_token.txt": "fresh-token"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual((cfg / "enrolment_token.txt").read_text(), "fresh-token")
        self.assertIn("-hold-for-upgrade", said)

    # What lies beside the package is anyone's who can write to that folder, and it is read as root before anything
    # is decided (eleventh review): a link, a pipe, a device, a second name for another file or an outsized file is
    # refused at once, without waiting on it and without closing the Mac.
    def test_what_is_not_a_plain_file_beside_the_package_is_refused_at_once(self):
        import os
        def link(side):
            os.symlink("/etc/hosts", side / "enrolment_token.txt")
        def pipe(side):
            os.mkfifo(side / "enrolment_token.txt")
        def device(side):
            os.symlink("/dev/zero", side / "install_profile.json")
        def second_name(side):
            (side / "elsewhere").write_text("fresh-token")
            os.link(side / "elsewhere", side / "enrolment_token.txt")
        def outsized(side):
            with open(side / "install_profile.json", "wb") as f:
                f.truncate(1024 * 1024 + 1)
        for name, prepare in {"a link": link, "a pipe": pipe, "a device": device, "a second name": second_name,
                              "an outsized file": outsized}.items():
            done, said, cfg = self.run_preinstall(prepare=prepare)
            self.assertNotEqual(done.returncode, 0, name)
            self.assertIn("is not a plain file this installer reads", done.stderr, name)
            self.assertNotIn("-hold-for-upgrade", said, name)

    # An upgrade that keeps the profile on this Mac derives the configuration from it again (the build changed), and
    # postinstall verifies it first: the same question and the same verification are asked before the Mac is
    # closed (eleventh review).
    def test_the_profile_on_this_mac_is_verified_before_the_mac_is_closed_when_it_will_be_derived_from(self):
        done, said, cfg = self.run_preinstall(pin_on_file=False)
        self.assertRefusedUnheld(done, said, cfg, "the key that verifies it")
        done, said, cfg = self.run_preinstall(verifier_accepts=False)
        self.assertRefusedUnheld(done, said, cfg, "does not verify against")
        # The same profile placed beside the package again is the same question.
        import base64, json
        same = json.dumps({"payload_b64": base64.b64encode(json.dumps({"tenant_id": "tenant", "revision": 1}).encode()).decode()})
        done, said, cfg = self.run_preinstall(verifier_accepts=False, beside={"install_profile.json": same})
        self.assertRefusedUnheld(done, said, cfg, "does not verify against")

    def test_a_configuration_postinstall_leaves_alone_is_not_verified_again(self):
        # Derived from this profile, by this build, with this token: postinstall leaves it alone, so the preinstall
        # does not refuse it on what postinstall will not ask.
        import hashlib
        marker = "|99999|" + hashlib.sha256(b"token-on-file").hexdigest()[:16] + "\n"
        done, said, cfg = self.run_preinstall(verifier_accepts=False, derived_by=marker)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("-hold-for-upgrade", said)

    def test_the_question_is_postinstalls_word_for_word(self):
        post = heredoc("cat > \"$scripts/postinstall\" <<'POST'\n", "\nPOST\n")
        pre = heredoc("cat > \"$scripts/preinstall\" <<'PRE'\n", "\nPRE\n")
        for fn in ("dsse_profile_issued_at() {", "dsse_derivation_inputs() {"):
            body = lambda text: text[text.index(fn):text.index("\n}\n", text.index(fn))]
            self.assertEqual(body(pre), body(post), fn + " differs between preinstall and postinstall")
        self.assertIn("\tdsse_derivation_inputs\n", post[post.index("derive_config_from_profile() {"):])

    # The refusal for a lost key says to put the key beside the installer: that has to work (twelfth review). A key
    # beside the package is taken only by a Mac that holds none, and only if it verifies the profile the Mac keeps;
    # a key the Mac holds is never replaced from beside the package.
    def test_a_lost_key_placed_beside_the_package_is_taken_when_it_verifies_the_kept_profile(self):
        done, said, cfg = self.run_preinstall(pin_on_file=False, beside={"profile_signing_key.txt": "pin"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual((cfg / "profile_signing_key.txt").read_text(), "pin")
        self.assertIn("-hold-for-upgrade", said)

    def test_a_key_beside_the_package_that_does_not_verify_the_kept_profile_is_refused_unheld(self):
        done, said, cfg = self.run_preinstall(pin_on_file=False, beside={"profile_signing_key.txt": "another"})
        self.assertRefusedUnheld(done, said, cfg, "does not verify the install profile on this Mac")
        self.assertFalse((cfg / "profile_signing_key.txt").exists())

    def test_a_key_this_mac_keeps_is_not_replaced_from_beside_the_package(self):
        done, said, cfg = self.run_preinstall(pin_on_file="another", beside={"profile_signing_key.txt": "pin"})
        self.assertRefusedUnheld(done, said, cfg, "does not replace one this Mac keeps")
        self.assertEqual((cfg / "profile_signing_key.txt").read_text(), "another")


# The guard's own words for the one refusal to hold that is a condition of this Mac, as the guard says them.
MAIN_RULESET_REFUSAL = ("the packet filter's main ruleset is not one the guard can vouch for (<nil>): its first rule "
                        "must be anchor com.apple/* all, as in the /etc/pf.conf macOS ships")
GUARD_SOURCE = Path(__file__).resolve().parents[2] / "macos" / "steeringguard" / "dsse-steering-guard" / "main_darwin.go"


class ARefusalThatIsAConditionOfThisMacIsWrittenDownForTheUpdater(unittest.TestCase):
    """2026-12-10: the updater counted every installer that did not land against the release, so a Mac that only
    needed a restart, or its pf.conf put back, poisoned a healthy release in three passes. At exactly two refusals
    the preinstall now writes down the version it installs, the condition and the time, where the updater reads
    it; at every other refusal it writes nothing, and the attempt is counted as before."""

    run_preinstall = NothingIsDecidedAfterTheMacIsClosed.run_preinstall

    def record(self, cfg):
        return cfg.parent / "update" / "preflight_refusal.json"

    def assertWrittenDown(self, done, said, cfg, code):
        import datetime, json, os, stat
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        path = self.record(cfg)
        self.assertTrue(path.exists(), "the refusal was not written down: " + done.stderr)
        got = json.loads(path.read_text())
        self.assertEqual(set(got), {"schema", "agent_version", "code", "at"})
        self.assertEqual(got["schema"], "dsse_preflight_refusal.v1")
        self.assertEqual(got["agent_version"], "0.5.1+99999", "not the version this package installs")
        self.assertEqual(got["code"], code)
        at = datetime.datetime.strptime(got["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertLess(abs((now - at).total_seconds()), 120, "the time is not now, in UTC")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertIn("chown root:wheel ", said)
        # Atomic: nothing but the record is left in the updater's directory.
        self.assertEqual([p.name for p in path.parent.iterdir()], [path.name])

    def assertNotWrittenDown(self, done, cfg, why):
        self.assertNotEqual(done.returncode, 0, why + ": " + done.stdout + done.stderr)
        self.assertEqual(list(self.record(cfg).parent.iterdir()), [], why + " was written down for the updater")

    def test_too_many_extensions_waiting_for_a_restart_is_written_down(self):
        done, said, cfg = self.run_preinstall(pending_sx=3)
        self.assertIn("REFUSING TO INSTALL: 3 system extensions on this Mac are waiting to uninstall on reboot.",
                      done.stderr)
        self.assertNotIn("-hold-for-upgrade", said)
        self.assertWrittenDown(done, said, cfg, "pending_system_extensions")

    def test_a_main_ruleset_the_guard_cannot_vouch_for_is_written_down(self):
        done, said, cfg = self.run_preinstall(hold_fails=MAIN_RULESET_REFUSAL)
        self.assertIn("REFUSING TO UPGRADE: this Mac fails closed", done.stderr)
        # What the guard said is still passed on, where it was always read.
        self.assertIn("this Mac is NOT held closed for the upgrade: " + MAIN_RULESET_REFUSAL, done.stderr)
        self.assertWrittenDown(done, said, cfg, "pf_main_ruleset")

    def test_no_other_refusal_is_written_down(self):
        for why, kwargs in {
            "a configuration this build refuses": dict(config={"network_extension_transport": {}}),
            "a previous generation's extension still active": dict(other_extension=True),
            "a hold that could not be written": dict(hold_fails="the hold could not be written: read-only file system"),
            "rules that would not load": dict(hold_fails="the rules could not be loaded: pfctl: exit status 1"),
            "interfaces the packet filter skips": dict(hold_fails="the packet filter is set to skip en0 (set skip on, in /etc/pf.conf)"),
        }.items():
            done, _, cfg = self.run_preinstall(**kwargs)
            self.assertNotWrittenDown(done, cfg, why)
        # And an install that goes ahead with fewer than three waiting writes nothing.
        done, _, cfg = self.run_preinstall(pending_sx=2)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(list(self.record(cfg).parent.iterdir()), [])

    def test_a_record_that_cannot_be_written_does_not_change_the_refusal(self):
        import os
        written, _, _ = self.run_preinstall(pending_sx=3)
        for why, kwargs, prepare in (
            ("no updater directory", dict(record_dir=False), None),
            ("an updater directory this script cannot write", {}, lambda cfg: os.chmod(cfg.parent / "update", 0o500)),
        ):
            if prepare is None:
                done, _, cfg = self.run_preinstall(pending_sx=3, **kwargs)
            else:
                def readonly(side):
                    prepare(side.parent / "cfg")
                done, _, cfg = self.run_preinstall(pending_sx=3, prepare=readonly, **kwargs)
                os.chmod(cfg.parent / "update", 0o700)
            self.assertEqual(done.returncode, written.returncode, why)
            self.assertEqual(done.stderr, written.stderr, why)
            self.assertFalse(self.record(cfg).exists(), why)
        done, _, cfg = self.run_preinstall(hold_fails=MAIN_RULESET_REFUSAL, record_dir=False)
        self.assertEqual(done.returncode, 1)
        self.assertIn("REFUSING TO UPGRADE", done.stderr)

    def test_the_words_looked_for_are_the_guards_own(self):
        import re
        pre = heredoc("cat > \"$scripts/preinstall\" <<'PRE'\n", "\nPRE\n")
        looked_for = re.findall(r'\*"([^"]+)"\*\) dsse_record_preflight_refusal pf_main_ruleset', pre)
        self.assertEqual(len(looked_for), 1, "the preinstall no longer looks for the main ruleset's refusal")
        self.assertIn(looked_for[0], MAIN_RULESET_REFUSAL)
        self.assertIn(looked_for[0], GUARD_SOURCE.read_text(),
                      "the guard no longer says this, so a main ruleset it refuses would be counted against the release")
        # Each code is recorded once, at its refusal and nowhere else.
        self.assertEqual(re.findall(r"dsse_record_preflight_refusal (\w+)", pre),
                         ["pending_system_extensions", "pf_main_ruleset"])
