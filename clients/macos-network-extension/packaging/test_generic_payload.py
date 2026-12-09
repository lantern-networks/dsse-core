import re
import tempfile
import unittest
from pathlib import Path
from verify_generic_payload import unexpected_files

BUILD_SCRIPT = (Path(__file__).resolve().parent / "build_macos_ne_pkg.sh").read_text()


class GenericPayloadTests(unittest.TestCase):
    def test_product_signature_profiles_allowed_but_tenant_material_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / "Applications/LanternDsseAgent.app/Contents"
            app.mkdir(parents=True)
            (app / "embedded.provisionprofile").write_bytes(b"Apple product signing profile")
            args = (root, "jp.co.lantern-networks.dsse.agent", "LanternDsseAgent", "DsseAppProxyProvider")
            self.assertEqual(unexpected_files(*args), [])
            for path in ("Library/Application Support/Dsse/install_profile.json",
                         "Library/Application Support/Dsse/agent_config.json",
                         "Library/Application Support/Dsse/deployment-anchor.pem",
                         "Library/Application Support/Dsse/profile_signing_key.txt",
                         "Library/Application Support/Dsse/update_signing_key.txt",
                         "Library/Application Support/Dsse/region_endpoints.json",
                         "Library/Application Support/Dsse/enrolment_token.txt",
                         "Applications/LanternDsseAgent.app/Contents/Resources/transport_ca.pem"):
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"tenant fixture")
                self.assertEqual(unexpected_files(*args), [path])
                file.unlink()
            (app / "embedded.provisionprofile").unlink()
            (app / "embedded.provisionprofile").symlink_to("/tmp/runtime-profile")
            self.assertEqual(unexpected_files(*args), [str((app / "embedded.provisionprofile").relative_to(root))])

    def test_every_file_the_package_build_puts_in_the_payload_is_allowed(self):
        # The build script copies and writes files under "$root/Library/..."; each must pass the check the same
        # script runs at its end, or the package build is refused only when a candidate is made.
        written = sorted(set(re.findall(r'(?:cp [^\n]*|cat > )"\$root/(Library/[^"]+)"', BUILD_SCRIPT)))
        self.assertIn("Library/Application Support/Dsse/bin/dsse-steering-guard", written)
        self.assertIn("Library/LaunchDaemons/${app_id}.steering-guard.plist", written)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for path in written:
                file = root / path.replace("${app_id}", "jp.co.lantern-networks.dsse.agent")
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"x")
            args = (root, "jp.co.lantern-networks.dsse.agent", "LanternDsseAgent", "DsseAppProxyProvider")
            self.assertEqual(unexpected_files(*args), [])


if __name__ == "__main__":
    unittest.main()
