"""Non-virtualized tests of host boundaries. No guests are modified."""
import fcntl
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from vm import host


class VMDriver(unittest.TestCase):
    def test_scoped_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(host, "STATE", Path(tmp)):
            root = Path(tmp)
            target = root / ("guest-" + "1"*32)
            target.mkdir()
            file = target / "owner"
            file.write_text("unrelated")
            link = root / ("guest-" + "2"*32)
            link.symlink_to(target)
            host.remove(target)
            self.assertTrue(target.exists())
            file.write_text("pqc-vm-1:" + target.name)
            host.remove(link)
            self.assertTrue(target.exists())
            with file.open() as fd:
                fcntl.flock(fd, fcntl.LOCK_EX)
                host.remove(target)
                self.assertTrue(target.exists())
            host.remove(target)
            self.assertFalse(target.exists())
            self.assertTrue(link.is_symlink())

    def test_no_guest_without_digest(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(host, "run") as run:
            (Path(tmp)/"SHA512SUMS").write_text("bad\n")
            with self.assertRaises(ValueError):
                host.image("debian13", Path(tmp), {})
            run.assert_called_once()

    def test_no_kvm(self):
        with patch("builtins.open", side_effect=PermissionError):
            self.assertEqual(host.backend(), "tcg")

    def test_fixture_complete(self):
        records = json.loads((Path(host.__file__).parent/"bookworm-lab.json").read_text())
        import jsonschema
        jsonschema.validate(records, json.loads((host.ROOT/"linux/evidence.schema.json").read_text()))
        self.assertEqual({r["package"] for r in records}, {"openssh-client:amd64", "openssh-server:amd64"})
        for r in records:
            self.assertEqual(r["scope"], "ssh_only")
            self.assertEqual(r["transaction"], records[0]["transaction"])
            self.assertEqual(r["transaction"][r["package"]]["sha256"], r["sha256"])

    def test_missing_jsonschema(self):
        with patch("sys.argv", ["host.py", "--check-host"]), patch.object(host.os, "umask"), \
             patch.object(host.shutil, "which", return_value="/bin/tool"), \
             patch.object(host.os, "getuid", return_value=1000), \
             patch.object(host.sp, "run") as probe, patch("builtins.print") as output:
            probe.return_value.returncode = 1
            with self.assertRaises(SystemExit):
                host.main()
            self.assertIn("python-jsonschema", output.call_args.args[-1])
