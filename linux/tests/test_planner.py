"""Offline tests. The embedded code never imports or commits through real APT."""
import contextlib
import hashlib
import io
import time
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "pqc-check.sh"
SOURCE = SCRIPT.read_text().split("<<'PYAPT'\n")[1].split("\nPYAPT")[0]


def package(name="openssl", old="1", new="2"):
    index = NS(filename="deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages", component="main")
    candidate = NS(architecture="amd64", source_name="openssh" if name.startswith("openssh") else "openssl",
                   _cand=NS(file_list=[(index, 0)]), version=new, downloadable=True, record={"SHA256": "a" * 64},
                   origins=[NS(trusted=True, archive="stable", site="deb.debian.org", component="main")])
    pkg = NS(name=name, fullname=name + ":amd64", installed=NS(version=old) if old else None,
             is_installed=bool(old), candidate=candidate, versions=[candidate],
             _pkg=NS(selected_state=1), marked_delete=False, marked_upgrade=False)
    pkg.mark_upgrade = lambda: setattr(pkg, "marked_upgrade", True)
    return pkg


class Cache(dict):
    broken_count = 0

    def __init__(self, *packages):
        super().__init__((p.name, p) for p in packages)
        self.commit = Mock(return_value=True)

    def __iter__(self):
        return iter(self.values())

    def get_changes(self):
        return [p for p in self if p.marked_upgrade or p.marked_delete]

    def __contains__(self, name):
        return super().__contains__(name.split(":")[0])

    def __getitem__(self, name):
        return super().__getitem__(name.split(":")[0])


class Planner(unittest.TestCase):
    def setUp(self):
        self.g = g = {"__name__": "test"}
        with patch.object(sys, "argv", ["-", str(SCRIPT), "apply", "hybrid", "", "0", "0", "test"]):
            exec(compile(SOURCE, str(SCRIPT), "exec"), g)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.one = Cache(package())
        self.two = Cache(package())
        self.final = Cache(package(old="2"))
        # Synthetic supported transaction tests must not expire with the policy.
        self.real_maintenance = g["maintenance"]
        g["maintenance"] = lambda pkg: [{"eligible": True}]
        self.read_lab = g["lab_results"]
        records = [dict(distro="debian", codename="trixie", package=name + ":amd64",
                        version="2", sha256="a" * 64, supported=True,
                        algorithm=g["TLS"] if name == "openssl" else g["SSH"])
                   for name in g["BASE"]]
        g["lab_results"] = Mock(return_value=records)
        self.real_configure = g["configure"]
        self.probe = g["capabilities"]
        self.real_validate = g["validate"]
        g.update(detect_backend=lambda: ("apt", None), apt=NS(Cache=Mock(side_effect=[self.one, self.two, self.final])),
                 apt_pkg=NS(SELSTATE_HOLD=2, version_compare=lambda a, b: int(a)-int(b),
                            SystemLock=contextlib.nullcontext, FileLock=contextlib.nullcontext),
                 os=NS(geteuid=lambda: 0, environ={}), confirm=Mock(return_value=True),
                 release=lambda: ("debian", "trixie"), validate=Mock(),
                 runtime=Mock(return_value=[]), capabilities=Mock(return_value={"openssl": False}),
                 run=Mock(return_value=""), configure=Mock(return_value=0))

    def test_reviewed_bookworm_bundle(self):
        g = self.g
        g["maintenance"] = self.real_maintenance
        self.assertEqual(json.loads(g["BUNDLED_JSON"]), [])
        records = json.loads((SCRIPT.parents[1]/"compatibility/history/bookworm.json").read_text())
        g["BUNDLED_JSON"] = json.dumps(records)
        self.assertEqual({r["package"] for r in records}, {"openssh-client:amd64", "openssh-server:amd64"})
        self.assertEqual(hashlib.sha256(json.dumps(records, indent=2).encode()).hexdigest(),
                         "44578ec465bfa01005220c35a249b95dce8e0f44e99334546355a38e0ca76947")
        observation = records[0]["observation"]
        g["lab_results"].return_value = []
        g["release"] = lambda: ("debian", "bookworm")
        g["linked_library"] = lambda: "libssl3:amd64"
        g["capabilities"].return_value = dict.fromkeys(g["BASE"], False)
        g["apt_pkg"].version_compare = lambda a, b: int(a != b)

        def simulate(change=None):
            packages = []
            for name, identity in records[0]["transaction"].items():
                pkg = package(name.split(":")[0], observation["before"][name], identity["version"])
                pkg.candidate.record["SHA256"] = identity["sha256"]
                pkg.candidate._cand.file_list[0][0].filename = "deb.debian.org_debian_dists_bookworm-backports_main_binary-amd64_Packages"
                packages.append(pkg)
            packages.extend(package(n.split(":")[0], v, v) for n, v in records[0]["runtime"].items())
            client, server, sftp, lib, _ = packages
            client.mark_upgrade = lambda: (setattr(client, "marked_upgrade", True), sftp.mark_upgrade())
            if change == "runtime":
                lib.installed.version = lib.candidate.version = "other"
            if change == "before":
                server.installed.version = "other"
            if change == "hash":
                sftp.candidate.record["SHA256"] = "0"*64
            if change == "candidate":
                server.candidate.version = "other"
            return g["plan"](Cache(*packages))

        with patch.object(time, "time", return_value=observation["tested"] + 1):
            plan = simulate()
            self.assertIn("end_of_life", str(plan["blocked"]))
            self.assertEqual(plan["scope"], "ssh_only")
            self.assertTrue(all(c["authenticated"] and not c["maintenance"][0]["eligible"]
                                for c in plan["transaction"]))
            self.assertEqual(plan["packages"]["openssh-client"]["candidate_capability"], "confirmed")
            g["BUNDLED_JSON"] = "[]"
            g["lab_results"].return_value = records
            self.assertIn("security maintenance", str(simulate()["blocked"]))
            g["lab_results"].return_value = []
            g["BUNDLED_JSON"] = json.dumps(records)
            # Separately exercise evidence matching with maintenance simulated.
            g["maintenance"] = lambda pkg: [{"eligible": True}]
            self.assertFalse(simulate()["blocked"])
            self.assertEqual(len(plan["transaction"]), 3)
            for mismatch in ("hash", "before", "candidate", "runtime"):
                self.assertTrue(simulate(mismatch)["blocked"], mismatch)
            g["BUNDLED_JSON"] = "[]"
            self.assertTrue(simulate()["blocked"])
            g["BUNDLED_JSON"] = json.dumps([dict(r, scope="system") for r in records])
            self.assertTrue(simulate()["blocked"])
        g["BUNDLED_JSON"] = json.dumps(records)
        with patch.object(time, "time", return_value=records[0]["expires"]):
            self.assertTrue(simulate()["blocked"])

    def test_negotiated_families(self):
        for algorithm, family in [(None, "unknown"), ("other", "unknown"),
                                  ("curve25519-sha256", "classical_only"),
                                  ("sntrup761x25519-sha512@openssh.com", "hybrid_sntrup"),
                                  ("X25519MLKEM768", "hybrid_mlkem"), (self.g["SSH"], "hybrid_mlkem")]:
            self.assertEqual(self.g["family"](algorithm), family)

    def test_offered_is_not_negotiated(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)/"audit.json"
            stub = Path(directory)/"ssh"
            stub.write_text("#!/bin/sh\necho 'debug2: peer server KEXINIT proposal'\n"
                            "echo 'debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256'\n"
                            "echo 'debug1: kex: algorithm: curve25519-sha256'\n"
                            "echo 'debug1: SSH2_MSG_NEWKEYS received'\n")
            stub.chmod(0o755)
            import os
            r = subprocess.run([SCRIPT, "--no-local", "--probe-ssh", "localhost", "--json", output],
                               env=dict(os.environ, PATH=directory+":"+os.environ["PATH"]), capture_output=True)
            self.assertEqual(r.returncode, 1)
            result = json.loads(output.read_text())["negotiations"][0]
            self.assertEqual(result["family"], "classical_only")
            self.assertEqual(result["enforcement"], "unknown")
            stub.write_text(stub.read_text().split("echo 'debug1: SSH2_MSG_NEWKEYS")[0]
                            .replace("algorithm: curve25519-sha256", "algorithm: mlkem768x25519-sha256"))
            r = subprocess.run([SCRIPT, "--no-local", "--probe-ssh", "localhost", "--json", output],
                               env=dict(os.environ, PATH=directory+":"+os.environ["PATH"]), capture_output=True)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(json.loads(output.read_text())["negotiations"][0]["family"], "unknown")

            stub.write_text("#!/bin/sh\nprintf '%s\\r\\n' 'debug2: peer server KEXINIT proposal' "
                            "'debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256' "
                            "'debug1: kex: algorithm: mlkem768x25519-sha256' "
                            "'debug1: SSH2_MSG_NEWKEYS received'\n")
            r = subprocess.run([SCRIPT, "--no-local", "--probe-ssh", "localhost", "--json", output],
                               env=dict(os.environ, PATH=directory+":"+os.environ["PATH"]), capture_output=True)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(json.loads(output.read_text())["negotiations"][0]["family"], "hybrid_mlkem")

    def test_sshd_banner_does_not_establish_capability(self):
        self.g["run"].side_effect = [self.g["SSH"], self.g["TLS"],
                                     "banner /" + self.g["SSH"] + "\nkexalgorithms curve25519-sha256",
                                     "kexalgorithms curve25519-sha256"]
        with patch.object(Path, "exists", return_value=True):
            self.assertFalse(self.probe()["openssh-server"])

    def test_plan_only(self):
        self.g["action"] = "audit"
        self.assertEqual(self.g["workflow"](), 1)
        self.one.commit.assert_not_called()
        self.g["confirm"].assert_not_called()
        self.assertEqual(self.g["report"]["plan"]["transaction"][0]["after"], "2")

    def test_success_and_repeat(self):
        self.g["capabilities"].side_effect = [{"openssl": False}] * 2 + [{"openssl": True}] * 4
        self.assertEqual(self.g["workflow"](), 0)
        self.two.commit.assert_called_once_with(allow_unauthenticated=False)
        self.g["configure"].assert_called_once()
        self.assertEqual(self.g["report"]["after"], {"openssl:amd64": "2"})
        self.g["apt"].Cache = Mock(return_value=self.final)
        self.assertEqual(self.g["workflow"](), 0)
        self.final.commit.assert_not_called()

    def test_inventory(self):
        result = self.g["plan"](Cache(package(old="2"), package("openssh-client", old=None),
                                      package("libssl3t64")))
        self.assertEqual(result["packages"]["openssl"]["reason"], "current")
        self.assertEqual(result["packages"]["openssh-client"]["reason"], "not installed")
        self.assertIn("libssl3t64", result["packages"])
        self.assertEqual(result["transaction"], [])

    def test_resolver_companion(self):
        openssl, lib = package(), package("libssl3t64")
        mark = openssl.mark_upgrade

        def resolve():
            mark()
            lib.mark_upgrade()

        openssl.mark_upgrade = resolve
        evidence = self.g["lab_results"].return_value[-1]
        evidence["companions"] = {lib.fullname: lib.candidate.record["SHA256"]}
        plan = self.g["plan"](Cache(openssl, lib))
        self.assertFalse(plan["blocked"])
        self.assertEqual(plan["transaction"][0]["purpose"], "pqc_companion")
        self.assertEqual(plan["transaction"][0]["package"], "libssl3t64:amd64")

    def test_blockers(self):
        for case in ("held", "older", "unavailable", "pinned", "broken", "incomplete",
                     "removal", "extra", "no_download", "unmanaged"):
            with self.subTest(case=case):
                p = package()
                cache = Cache(p)
                if case == "held":
                    p._pkg.selected_state = 2
                elif case == "older":
                    p.candidate.version = "0"
                elif case == "unavailable":
                    p.candidate = None
                elif case == "pinned":
                    p.versions.append(package(new="3").candidate)
                elif case == "broken":
                    cache.broken_count = 1
                elif case == "incomplete":
                    p.mark_upgrade = lambda: None
                elif case == "removal":
                    p.mark_upgrade = lambda: setattr(p, "marked_delete", True)
                elif case == "extra":
                    cache["other"] = package("other")
                    cache["other"].marked_upgrade = True
                elif case == "no_download":
                    p.candidate.downloadable = False
                else:
                    self.g["runtime"].return_value = [("nginx", "/local/libssl.so")]
                self.assertTrue(self.g["plan"](cache)["blocked"])
                cache.commit.assert_not_called()

    def test_stale_and_origin(self):
        f = NS(filename="/tmp/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.lz4",
               site="example.org", component="main", origin="Debian")
        auth = self.g["authenticate"]
        with self.assertRaisesRegex(ValueError, "origin"):
            auth(f, "debian", "trixie")
        f.site = "deb.debian.org"
        with patch.object(Path, "read_text", return_value="Origin: Debian\nCodename: trixie\n"), \
             patch.object(Path, "stat", return_value=NS(st_ctime=1)):
            with self.assertRaisesRegex(ValueError, "stale"):
                auth(f, "debian", "trixie")

    def test_signed_index(self):
        f = NS(filename="/tmp/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.lz4",
               site="deb.debian.org", component="main", origin="Debian")
        digest = hashlib.sha256(b"abc").hexdigest()
        signed = f"Origin: Debian\nCodename: trixie\nSHA256:\n {digest} 3 main/binary-amd64/Packages\n"
        with patch.object(Path, "read_text", return_value=signed), \
             patch.object(Path, "stat", return_value=NS(st_ctime=time.time())), \
             patch.object(subprocess, "Popen") as popen:
            proc = popen.return_value.__enter__.return_value
            proc.returncode = 0
            proc.stdout = io.BytesIO(b"abc")
            self.g["authenticate"](f, "debian", "trixie")
            proc.stdout = io.BytesIO(b"bad")
            with self.assertRaisesRegex(ValueError, "checksum"):
                self.g["authenticate"](f, "debian", "trixie")
            self.g["run"].return_value = None
            with self.assertRaisesRegex(ValueError, "unverified"):
                self.g["authenticate"](f, "debian", "trixie")

    def test_dry_run_json(self):
        self.g["action"] = "audit"
        self.g["apt_pkg"].config = Mock()
        with tempfile.TemporaryDirectory() as directory, patch.dict(sys.modules, {
                "apt": self.g["apt"], "apt_pkg": self.g["apt_pkg"]}):
            self.g["os"] = __import__("os")
            path = Path(directory) / "plan.json"
            self.g["output"] = str(path)
            self.assertEqual(self.g["main"](), 1)
            doc = json.loads(path.read_text())
            self.assertEqual(doc["plan"]["transaction"][0]["before"], "1")
            self.assertEqual(doc["exit_code"], 1)
            self.one.commit.assert_not_called()
            self.g["configure"].assert_not_called()

    def test_untrusted(self):
        self.g["validate"] = self.real_validate
        self.one["openssl"].candidate.origins[0].trusted = False
        self.assertEqual(self.g["workflow"](), 2)
        self.one.commit.assert_not_called()

    def rejected(self, message):
        with self.assertRaisesRegex(RuntimeError, message):
            self.g["workflow"]()
        self.g["configure"].assert_not_called()
        self.two.commit.assert_not_called()

    def test_lock(self):
        self.g["apt_pkg"].SystemLock = Mock(side_effect=RuntimeError("locked"))
        self.rejected("locked")

    def test_declined(self):
        self.g["confirm"].return_value = False
        self.rejected("not confirmed")

    def test_not_root(self):
        self.g["os"].geteuid = lambda: 1000
        self.rejected("root")

    def test_drift(self):
        self.two["openssl"].candidate.version = "3"
        self.rejected("plan changed")

    def test_failed_install(self):
        self.two.commit.return_value = False
        with self.assertRaisesRegex(RuntimeError, "install failed"):
            self.g["workflow"]()
        self.g["configure"].assert_not_called()

    def test_failed_probe(self):
        self.g["capabilities"].return_value = {"openssl": False}
        with self.assertRaisesRegex(RuntimeError, "capability"):
            self.g["workflow"]()
        self.g["configure"].assert_not_called()

    def test_failed_version(self):
        self.final["openssl"].installed.version = "1"
        with self.assertRaisesRegex(RuntimeError, "versions"):
            self.g["workflow"]()
        self.g["configure"].assert_not_called()

    def test_service_stopped(self):
        self.g["runtime"].side_effect = [[("nginx", "running")]] * 2 + [[]]
        with self.assertRaisesRegex(RuntimeError, "stopped"):
            self.g["workflow"]()
        self.g["configure"].assert_not_called()

    def test_changed_hash(self):
        self.two["openssl"].candidate.record["SHA256"] = "changed"
        self.rejected("plan changed")

    def test_deleted_library(self):
        self.g["runtime"].side_effect = [[], [], [("nginx", "/lib/libssl.so.3 (deleted)")]]
        with self.assertRaisesRegex(RuntimeError, "restart"):
            self.g["workflow"]()
        self.g["configure"].assert_not_called()

    def test_configuration_issue(self):
        self.g["run"].side_effect = [self.g["SSH"], self.g["TLS"], "kexalgorithms "+self.g["SSH"], "kexalgorithms other"]
        with patch.object(Path, "exists", return_value=True):
            self.assertTrue(self.probe()["openssh-server"])
        self.assertIn("configuration excludes", self.g["checks"][0]["message"])

    def test_shell_dispatch(self):
        # Replace the planner interpreter and default audit functions in a
        # disposable copy. Neither path may reach real package or service tools.
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / "check.sh"
            source = SCRIPT.read_text().replace('/usr/bin/python3 -I -B -', 'printf "%s\\n"')
            marker = "# ------------------------------------------------------------------ main ---"
            stubs = """
detect_openssl() { :; }
check_platform() { echo "$ACTION"; }
check_openssl() { :; }
check_sshd() { :; }
check_ssh_client() { :; }
check_nginx() { :; }
check_other_services() { :; }
check_certs() { :; }
check_live() { :; }
check_remote() { :; }
"""
            self.assertIn(marker, source)
            copy.write_text(source.replace(marker, stubs))
            for flags in ([], ["--upgrade"], ["--upgrade", "--dry-run"]):
                lines = subprocess.check_output(["bash", copy, *flags], text=True).splitlines()
                self.assertEqual(lines[1 if flags else 0], "audit")

    def test_unknown_current(self):
        self.g["action"] = "audit"
        self.g["capabilities"].return_value = {"openssl": None}
        self.g["apt"].Cache = Mock(return_value=self.final)
        self.assertEqual(self.g["workflow"](), 2)
        self.assertTrue(self.g["report"]["plan"]["blocked"])
        self.g["action"] = "apply"
        self.assertEqual(self.g["workflow"](), 2)
        self.g["confirm"].assert_not_called()
        self.g["configure"].assert_not_called()

    def test_failed_server_probe_is_unknown(self):
        self.g["run"].side_effect = ["ssh", "groups", None, "effective"]
        with patch.object(Path, "exists", return_value=True):
            self.assertIsNone(self.probe()["openssh-server"])

    def test_current_configuration_only(self):
        self.g["capabilities"].return_value = {"openssl": True}
        self.g["apt"].Cache = Mock(return_value=self.final)
        self.assertEqual(self.g["workflow"](), 0)
        self.g["confirm"].assert_called_once_with(False)
        self.g["configure"].assert_called_once()
        self.final.commit.assert_not_called()
        self.assertEqual(self.g["report"]["package_status"], "not_needed")

    def test_current_declined(self):
        self.g["capabilities"].return_value = {"openssl": True}
        self.g["apt"].Cache = Mock(return_value=self.final)
        self.g["confirm"].return_value = False
        self.rejected("not confirmed")
        self.final.commit.assert_not_called()

    def test_ordinary_updates_excluded(self):
        self.g["capabilities"].return_value = {"openssl": True, "openssh-client": False}
        plan = self.g["plan"](Cache(package(), package("openssh-client")))
        self.assertEqual(plan["packages"]["openssl"]["upgrade_purpose"], "ordinary")
        self.assertEqual(plan["packages"]["openssh-client"]["upgrade_purpose"], "pqc_required")
        self.assertEqual([x["package"] for x in plan["transaction"]], ["openssh-client:amd64"])

    def outcome(self, expected):
        self.g["apt_pkg"].config = Mock()
        with patch.dict(sys.modules, {"apt": self.g["apt"], "apt_pkg": self.g["apt_pkg"]}):
            self.assertEqual(self.g["main"](), expected)
        doc = json.loads(json.dumps(self.g["report"]))
        self.assertEqual(doc["exit_code"], expected)
        return doc["package_status"], doc["migration_status"]

    def test_installed_but_migration_failed(self):
        self.assertEqual(self.outcome(2), ("installed", "failed"))
        self.g["configure"].assert_not_called()

    def test_install_failure_is_runtime_error(self):
        self.two.commit.return_value = False
        self.assertEqual(self.outcome(3), ("failed", "not_assessed"))

    def test_no_handshake(self):
        self.g["capabilities"].side_effect = [{"openssl": False}] * 2 + [{"openssl": True}]
        self.g["configure"] = self.real_configure

        def audit(args):
            Path(args[-1]).write_text('{"checks":[]}')
            return 0

        with patch.object(subprocess, "call", side_effect=audit):
            self.assertEqual(self.outcome(1), ("installed", "unverified"))

    def test_confirmed_migration(self):
        self.g["capabilities"].side_effect = [{"openssl": False}] * 2 + [{"openssl": True}]
        self.assertEqual(self.outcome(0), ("installed", "verified"))

    def test_ubuntu_regional_mirror(self):
        site = "us.archive.ubuntu.com"
        f = NS(filename=f"/tmp/{site}_ubuntu_dists_noble_main_binary-amd64_Packages",
               site=site, component="main", origin="Ubuntu")
        digest = hashlib.sha256(b"data").hexdigest()
        signed = f"Origin: Ubuntu\nSuite: noble\nCodename: noble\nSHA256:\n {digest} 4 main/binary-amd64/Packages\n"
        auth = self.g["authenticate"]
        with patch.object(Path, "read_text", return_value=signed) as read, \
             patch.object(Path, "stat", return_value=NS(st_ctime=time.time())), \
             patch.object(subprocess, "Popen") as popen:
            proc = popen.return_value.__enter__.return_value
            proc.returncode = 0
            proc.stdout = io.BytesIO(b"data")
            auth(f, "ubuntu", "noble")
            read.return_value = signed.replace("Ubuntu", "Other")
            with self.assertRaisesRegex(ValueError, "signed origin"):
                auth(f, "ubuntu", "noble")
            f.site = "unlisted.archive.ubuntu.com"
            f.filename = f.filename.replace(site, f.site)
            with self.assertRaisesRegex(ValueError, "unsupported"):
                auth(f, "ubuntu", "noble")

    def test_no_lab_record_no_install(self):
        self.g["lab_results"].return_value = []
        self.assertEqual(self.g["workflow"](), 2)
        plan = self.g["report"]["plan"]
        self.assertEqual(plan["packages"]["openssl"]["candidate_capability"], "unverified")
        self.assertEqual(plan["transaction"], [])
        self.g["confirm"].assert_not_called()
        self.one.commit.assert_not_called()

    def test_negative_evidence(self):
        self.g["lab_results"].return_value[-1]["supported"] = False
        plan = self.g["plan"](self.one)
        self.assertEqual(plan["packages"]["openssl"]["candidate_capability"], "unsupported")
        self.assertTrue(plan["blocked"])
        self.assertFalse(plan["transaction"])

    def test_backport_requires_matching_probe(self):
        version = "1:9.2p1-2~bpo12+1"
        pkg = package("openssh-client", new=version)
        pkg.candidate.origins[0].archive = "trixie-backports"
        record = self.g["lab_results"].return_value[0]
        assess = self.g["assess"]
        self.assertEqual(assess(pkg, [record]), "unverified")
        record["version"] = version
        self.assertEqual(assess(pkg, [record]), "confirmed")
        for key in ("distro", "codename", "package", "algorithm", "sha256", "version"):
            with self.subTest(key=key):
                self.assertEqual(assess(pkg, [{**record, key: "different"}]), "unverified")
        self.assertEqual(assess(pkg, [record, dict(record, supported=False)]), "unverified")

    def test_untrusted_lab_file(self):
        for uid, mode in [(1, 0o100644), (0, 0o100666), (0, 0o120777)]:
            with patch.object(Path, "lstat", return_value=NS(st_uid=uid, st_mode=mode)):
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    self.read_lab()

    def test_held_unrelated(self):
        held = package("openssh-client")
        held._pkg.selected_state = 2
        self.g["capabilities"].return_value = {"openssl": False, "openssh-client": True}
        plan = self.g["plan"](Cache(package(), held))
        self.assertFalse(plan["blocked"])
        self.assertEqual(plan["packages"][held.name]["reason"], "held")
        self.assertEqual([c["package"] for c in plan["transaction"]], ["openssl:amd64"])
        self.assertFalse(held.marked_upgrade)

    def test_resolver_cannot_change_hold_or_untested_sibling(self):
        for state in (1, 2):
            ssl, lib = package(), package("libssl3")
            lib._pkg.selected_state = state
            mark = ssl.mark_upgrade
            ssl.mark_upgrade = lambda: (mark(), lib.mark_upgrade())
            plan = self.g["plan"](Cache(ssl, lib))
            self.assertTrue(plan["blocked"])

    def test_library_only(self):
        lib = package("libssl3t64")
        evidence = dict(self.g["lab_results"].return_value[-1],
                        package=lib.fullname, openssl_version="2")
        self.g["lab_results"].return_value = [evidence]
        self.g["linked_library"] = Mock(return_value=lib.fullname)
        plan = self.g["plan"](Cache(package(old="2"), lib))
        self.assertFalse(plan["blocked"])
        self.assertEqual([c["package"] for c in plan["transaction"]], [lib.fullname])
        self.assertEqual(plan["packages"][lib.name]["candidate_capability"], "confirmed")
        evidence["openssl_version"] = "1"
        plan = self.g["plan"](Cache(package(old="2"), package(lib.name)))
        self.assertTrue(plan["blocked"])
        self.assertFalse(plan["transaction"])

    def test_library_ownership(self):
        self.g["run"].side_effect = [
            "libssl.so.3 => /a/libssl.so.3 (0)\nlibcrypto.so.3 => /a/libcrypto.so.3 (0)",
            "libssl3:amd64: /a/libssl.so.3", "other:amd64: /a/libcrypto.so.3"]
        self.assertIsNone(self.g["linked_library"]())

    def test_evidence_changed_after_confirmation(self):
        self.g["lab_results"].side_effect = [self.g["lab_results"].return_value, []]
        self.rejected("plan changed")

    def test_planning_matches_apply(self):
        for supported, expected in [(None, "missing"), (False, "unsupported")]:
            self.g["lab_results"].return_value = [] if supported is None else [
                dict(distro="debian", codename="trixie", package="openssl:amd64",
                     version="2", sha256="a"*64, algorithm=self.g["TLS"], supported=False)]
            for mode in ("audit", "apply"):
                self.g["action"] = mode
                plan = self.g["plan"](Cache(package()))
                self.assertIn(expected, " ".join(plan["blocked"]))
                self.assertFalse(plan["transaction"])

    def test_direct_transaction_requires_joint_evidence(self):
        self.g["capabilities"].return_value = {"openssl": False, "openssh-client": False}
        records = self.g["lab_results"].return_value
        def simulate():
            return self.g["plan"](Cache(package(), package("openssh-client")))["blocked"]
        self.assertTrue(simulate())
        tx = {r["package"]: dict(version="2", sha256="a"*64) for r in (records[0], records[-1])}
        for r in records:
            r.update(transaction=tx, runtime={"openssl:amd64": "1"}, expires=int(time.time()+3600))
        self.assertFalse(simulate())
        records[0]["runtime"] = {}
        self.assertTrue(simulate())
        records[0]["runtime"] = records[-1]["runtime"]
        records[0]["expires"] = 1
        self.assertTrue(simulate())

    def test_bundled_conflict(self):
        record = dict(self.g["lab_results"].return_value[-1], supported=False,
                      runtime={"openssl:amd64": "1"}, expires=int(time.time()+3600),
                      transaction={"openssl:amd64": dict(version="2", sha256="a"*64)})
        self.g["BUNDLED_JSON"] = json.dumps([record])
        self.assertTrue(self.g["plan"](self.one)["blocked"])
        self.g["lab_results"].return_value = []
        record["supported"] = True
        self.g["BUNDLED_JSON"] = json.dumps([record])
        self.assertFalse(self.g["plan"](self.two)["blocked"])

    def test_privilege_and_no_candidate(self):
        self.g["action"] = "audit"
        self.g["os"].geteuid = lambda: 1000
        plan = self.g["plan"](Cache(package(old="2"), package("openssh-server")))
        self.assertIn("insufficient privileges", " ".join(plan["blocked"]))
        self.assertIn("unavailable upgrade", " ".join(plan["blocked"]))

    def test_wrong_distribution(self):
        self.g["release"] = lambda: ("unsupported", "testing")
        self.assertEqual(self.outcome(3), ("not_attempted", "not_assessed"))
        self.g["apt"].Cache.assert_not_called()

    def test_partial_ssh_requires_explicit_scope(self):
        records = self.g["lab_results"].return_value[:2]
        combo = {r["package"]: {"version": "2", "sha256": "a"*64} for r in records}
        for r in records:
            r.update(transaction=combo, runtime={"openssl:amd64": "2", "libssl3:amd64": "2"},
                     expires=int(time.time())+1000)
        self.g["linked_library"] = lambda: "libssl3:amd64"
        self.g["capabilities"].return_value = dict.fromkeys(self.g["BASE"], False)

        def simulate():
            return self.g["plan"](Cache(package("openssh-client"), package("openssh-server"),
                                        package("libssl3", old="2"), package(old="2")))
        self.assertTrue(simulate()["blocked"])
        for r in records:
            r["scope"] = "ssh_only"
        result = simulate()
        self.assertFalse(result["blocked"])
        self.assertEqual(result["scope"], "ssh_only")
        self.g["capabilities"].return_value["openssl"] = None
        self.assertTrue(simulate()["blocked"])
        self.g["capabilities"].return_value["openssl"] = True
        self.assertTrue(simulate()["blocked"])

    def test_tls_rejection_not_connection_error(self):
        self.g["run"].side_effect = lambda *args: None if args[0] == "openssl" else self.g["SSH"]
        for error, expected in (("Connection refused", None),
                                ("group 'X25519MLKEM768' cannot be set", False)):
            with patch.object(Path, "exists", return_value=True), patch.object(
                    subprocess, "run", return_value=NS(returncode=1, stderr=error)):
                self.assertIs(self.probe()["openssl"], expected)

    def test_held_peer_prevents_partial_resolve(self):
        server, client = package("openssh-server"), package("openssh-client")
        client._pkg.selected_state = 2
        server.mark_upgrade = Mock(side_effect=AssertionError("resolver entered"))
        self.g["capabilities"].return_value = {"openssh-client": False, "openssh-server": False}
        result = self.g["plan"](Cache(server, client))
        self.assertIn("openssh-client: held", result["blocked"])
        server.mark_upgrade.assert_not_called()

    def test_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result"
            for flags in ("--dry-run", "--upgrade --rollback", "--upgrade --no-local",
                          "--upgrade --dry-run --apply", "--apply --rollback",
                          "--upgrade --probe localhost:443"):
                result = subprocess.run([SCRIPT, *flags.split(), "--json", path], capture_output=True)
                self.assertEqual(result.returncode, 3)
                self.assertFalse(path.exists())
            result = subprocess.run([SCRIPT, "--no-local", "--json", path], capture_output=True)
            self.assertEqual(json.loads(path.read_text())["mode"], "audit")
            self.assertEqual(result.returncode, 0)
