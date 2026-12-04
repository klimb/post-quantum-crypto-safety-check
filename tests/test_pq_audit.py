# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026, Dmitry Kalashnikov <dvk@klimb.com>

from __future__ import annotations

import argparse
import base64
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pq_audit as audit


class FakeRunner(audit.Runner):
    def __init__(self, outputs: dict[tuple[str, ...], audit.CommandResult]) -> None:
        super().__init__(1)
        self.outputs = outputs
        self.calls: list[tuple[str, ...]] = []

    def run(self, *args: str) -> audit.CommandResult:
        self.calls.append(args)
        return self.outputs.get(args, audit.CommandResult(args, error="Tool unavailable"))


def result(*args: str, stdout: str = "", stderr: str = "") -> audit.CommandResult:
    return audit.CommandResult(args, stdout, stderr)


class AlgorithmTests(unittest.TestCase):
    def test_ssh_distinguishes_pq_classical_and_unknown(self) -> None:
        cases = [
            (["mlkem768x25519-sha256"], audit.SSH_PQ_KEX, audit.Status.PQ_READY),
            (["sntrup761x25519-sha512@openssh.com"], audit.SSH_PQ_KEX, audit.Status.PQ_READY),
            (["curve25519-sha256"], audit.SSH_PQ_KEX, audit.Status.ACTION),
            (["ssh-ed25519"], audit.SSH_PQ_KEYS, audit.Status.ACTION),
            (["sk-ssh-ed25519@openssh.com"], audit.SSH_PQ_KEYS, audit.Status.ACTION),
            (["ssh-mldsa44-ed25519"], audit.SSH_PQ_KEYS, audit.Status.PQ_READY),
            (["ssh-mldsa44-ed25519@openssh.com"], audit.SSH_PQ_KEYS, audit.Status.PQ_READY),
            (["ssh-mldsa44-ed25519", "ssh-ed25519"], audit.SSH_PQ_KEYS, audit.Status.PQ_READY),
            (["ssh-mldsa44-ed25519-draft"], audit.SSH_PQ_KEYS, audit.Status.UNKNOWN),
            (["experimental-mlkem"], audit.SSH_PQ_KEX, audit.Status.UNKNOWN),
            ([], audit.SSH_PQ_KEX, audit.Status.UNKNOWN),
        ]
        for algorithms, recognized, expected in cases:
            with self.subTest(algorithms=algorithms):
                self.assertEqual(audit.ssh_algorithms_status(algorithms, recognized), expected)

    def test_openssl_requires_exact_standardized_names(self) -> None:
        text = (
            "{ 2.16.840.1.101.3.4.4.2, ML-KEM-768, MLKEM768 } @ default\n"
            "fake-ML-KEM-1024 ML-KEM-512-draft\n"
        )
        self.assertEqual(audit.pq_openssl_algorithms(text, "kem"), ["ML-KEM-768"])
        self.assertEqual(
            audit.pq_openssl_algorithms("ML-DSA-44 SLH-DSA-SHA2-128s", "signature"),
            ["ML-DSA-44", "SLH-DSA-SHA2-128s"],
        )

    def test_certificate_algorithms_do_not_confuse_pq_dsa_with_dsa(self) -> None:
        for name, expected in (
            ("ML-DSA-65", audit.Status.PQ_READY),
            ("SLH-DSA-SHAKE-256f", audit.Status.PQ_READY),
            ("rsaEncryption", audit.Status.ACTION),
            ("sha256WithRSAEncryption", audit.Status.ACTION),
            ("ecdsa-with-SHA384", audit.Status.ACTION),
            ("ED25519", audit.Status.ACTION),
            ("not-really-ML-DSA-65", audit.Status.UNKNOWN),
            ("future-dsa-scheme", audit.Status.UNKNOWN),
            ("", audit.Status.UNKNOWN),
        ):
            with self.subTest(name=name):
                self.assertEqual(audit.certificate_algorithm_status(name), expected)

    def test_ssh_policy_reports_classical_fallback(self) -> None:
        report = audit.Report("Linux", "test")
        auditor = audit.Auditor(FakeRunner({}), report)
        auditor.record_ssh_policy(
            "kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n"
            "hostkeyalgorithms ssh-ed25519\n",
            "policy",
            "Test policy",
        )
        findings = {finding.id: finding for finding in report.findings}
        self.assertEqual(findings["policy.kexalgorithms"].status, audit.Status.PQ_READY)
        self.assertEqual(findings["policy.kexalgorithms.fallback"].status, audit.Status.REVIEW)
        self.assertEqual(findings["policy.hostkeyalgorithms"].status, audit.Status.ACTION)
        self.assertEqual(findings["policy.pubkeyacceptedalgorithms"].status, audit.Status.UNKNOWN)
        self.assertIn("curve25519-sha256", findings["policy.kexalgorithms"].evidence[0])

    def test_modern_ssh_signatures_preserve_classical_fallback_warnings(self) -> None:
        report = audit.Report("Linux", "test")
        audit.Auditor(FakeRunner({}), report).record_ssh_policy(
            "kexalgorithms mlkem768x25519-sha256\n"
            "hostkeyalgorithms ssh-mldsa44-ed25519,ssh-ed25519\n"
            "pubkeyacceptedalgorithms ssh-mldsa44-ed25519,ssh-ed25519\n",
            "policy",
            "Test policy",
        )
        findings = {finding.id: finding for finding in report.observations}
        for keyword in ("hostkeyalgorithms", "pubkeyacceptedalgorithms"):
            with self.subTest(keyword=keyword):
                self.assertEqual(findings[f"policy.{keyword}"].status, audit.Status.PQ_READY)
                fallback = findings[f"policy.{keyword}.fallback"]
                self.assertEqual(fallback.status, audit.Status.REVIEW)
                self.assertIn("Classical algorithms permitted: ssh-ed25519", fallback.evidence)

    def test_tls_groups_are_not_inferred_from_cipher_suites(self) -> None:
        for text, expected in (
            ("Peer Temp Key: X25519MLKEM768, 1216 bits", audit.Status.PQ_READY),
            ("Negotiated TLS1.3 group: X25519MLKEM768", audit.Status.PQ_READY),
            ("Server Temp Key: X25519, 253 bits", audit.Status.ACTION),
            ("Server Temp Key: ECDH, prime256v1, 256 bits", audit.Status.ACTION),
            ("Peer Temp Key: pretendMLKEM768, 2048 bits", audit.Status.UNKNOWN),
            ("Ciphersuite: TLS_AES_256_GCM_SHA384", audit.Status.UNKNOWN),
        ):
            with self.subTest(text=text):
                self.assertEqual(audit.tls_group_status(audit.tls_group(text)), expected)


class InputTests(unittest.TestCase):
    def test_endpoint_validation(self) -> None:
        for value, host, port in (
            ("example.com:443", "example.com", 443),
            ("127.0.0.1:8443", "127.0.0.1", 8443),
            ("[::1]:443", "::1", 443),
        ):
            endpoint = audit.parse_endpoint(value)
            self.assertEqual((endpoint.host, endpoint.port), (host, port))
            self.assertEqual(endpoint.address, value)
        for value in (
            "-help:443",
            "https://example.com:443",
            "a:0",
            "a:65536",
            "[::::]:443",
            "a:443\nx",
            "a..b:443",
            "::1:443",
            "a;whoami:443",
        ):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                audit.parse_endpoint(value)

    def test_timeout_rejects_nonfinite_and_out_of_range(self) -> None:
        for value in ("nan", "inf", "-1", "0", "301", "oops"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                audit.positive_timeout(value)
        self.assertEqual(audit.positive_timeout("0.5"), 0.5)

    def test_public_key_checks_encoded_type_and_ignores_unicode_comment(self) -> None:
        name = b"ssh-ed25519"
        blob = len(name).to_bytes(4, "big") + name + b"\x00\x00\x00\x20" + b"x" * 32
        encoded = base64.b64encode(blob)
        self.assertEqual(
            audit.public_key_type(name + b" " + encoded + " key \N{SNOWMAN}".encode()),
            "ssh-ed25519",
        )
        for data in (b"ssh-rsa " + encoded, b"ssh-rsa !!!", b"ssh-rsa AA==", b""):
            with self.subTest(data=data), self.assertRaises(audit.InputError):
                audit.public_key_type(data)

    def test_file_reader_rejects_symlinks_special_files_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "key.pub"
            path.write_bytes(b"public")
            link = Path(temporary) / "link.pub"
            link.symlink_to(path)
            with self.assertRaises(audit.InputError):
                audit.read_public_file(link)
            fifo = Path(temporary) / "fifo.pub"
            os.mkfifo(fifo)
            with self.assertRaises(audit.InputError):
                audit.read_public_file(fifo)
            with patch.object(audit, "MAX_FILE_BYTES", 5):
                with self.assertRaises(audit.InputError):
                    audit.read_public_file(path)
            self.assertEqual(audit.read_public_file(path), b"public")

    def test_report_file_is_private_and_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            audit.write_report(path, "first")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                audit.write_report(path, "second")
            self.assertEqual(path.read_text(), "first")


class RunnerTests(unittest.TestCase):
    def test_missing_tools_are_explicit_errors(self) -> None:
        with (
            patch("pq_audit.shutil.which", return_value=None),
            patch("pq_audit.Path.is_file", return_value=False),
        ):
            outcome = audit.Runner(1).run("not-installed")
        self.assertFalse(outcome.ok)
        self.assertIn("Tool not found", outcome.error)

    @patch("pq_audit.shutil.which", return_value="/usr/bin/tool")
    def test_timeout_nonzero_and_oversize_are_errors(self, _which: object) -> None:
        runner = audit.Runner(1)
        with patch("pq_audit.subprocess.run", side_effect=subprocess.TimeoutExpired("tool", 1)):
            self.assertIn("Timed out", runner.run("tool").error)
        completed = subprocess.CompletedProcess(["tool"], 1, b"", b"permission denied")
        with patch("pq_audit.subprocess.run", return_value=completed):
            self.assertIn("permission denied", runner.run("tool").error)
        completed = subprocess.CompletedProcess(["tool"], 0, b"123456", b"")
        with (
            patch("pq_audit.subprocess.run", return_value=completed),
            patch.object(audit, "MAX_COMMAND_BYTES", 5),
        ):
            self.assertFalse(runner.run("tool").ok)

    @patch("pq_audit.shutil.which", return_value="/usr/bin/tool")
    def test_commands_use_no_shell_no_stdin_and_fixed_locale(self, _which: object) -> None:
        completed = subprocess.CompletedProcess(["tool"], 0, b"ok", b"")
        with patch("pq_audit.subprocess.run", return_value=completed) as run:
            self.assertTrue(audit.Runner(2).run("tool", "one;two").ok)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["/usr/bin/tool", "one;two"])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertFalse(kwargs.get("shell", False))
        self.assertEqual(kwargs["env"]["LC_ALL"], "C")


class AuditTests(unittest.TestCase):
    def test_cli_action_policy_and_output_errors(self) -> None:
        runner = FakeRunner({("ssh", "-Q", "kex"): result(stdout="curve25519-sha256\n")})
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            for policy, expected in (("never", 0), ("action", 1), ("unknown", 1)):
                with (
                    self.subTest(policy=policy),
                    patch("pq_audit.Runner", return_value=runner),
                    patch("pq_audit.platform.system", return_value="Linux"),
                    patch("pq_audit.shutil.which", return_value=None),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(
                        audit.main(["--key-dir", temporary, "--fail-on", policy]),
                        expected,
                    )
            path.write_text("keep")
            with (
                patch("pq_audit.Runner", return_value=runner),
                patch("pq_audit.platform.system", return_value="Linux"),
                patch("pq_audit.shutil.which", return_value=None),
                contextlib.redirect_stderr(io.StringIO()) as stderr,
            ):
                self.assertEqual(
                    audit.main(["--key-dir", temporary, "--output", str(path)]),
                    2,
                )
            self.assertIn("Cannot write report", stderr.getvalue())
            self.assertEqual(path.read_text(), "keep")

    @patch("pq_audit.shutil.which", return_value=None)
    def test_storage_platform_dispatch_and_honest_statuses(self, _which: object) -> None:
        cases = [
            ("OpenBSD", ("sysctl", "-n", "hw.disknames"), "sd0:abcdef", audit.Status.UNKNOWN),
            ("FreeBSD", ("geom", "eli", "status"), "ada0p3.eli ACTIVE", audit.Status.REVIEW),
            ("Darwin", ("fdesetup", "status"), "FileVault is On.\n", audit.Status.REVIEW),
            ("Darwin", ("fdesetup", "status"), "FileVault is Off.\n", audit.Status.ACTION),
            ("Darwin", ("fdesetup", "status"), "Encryption in progress", audit.Status.UNKNOWN),
            (
                "Linux",
                ("lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINT"),
                '{"blockdevices":[{"type":"disk","children":[{"type":"crypt"}]}]}',
                audit.Status.REVIEW,
            ),
            (
                "Linux",
                ("lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINT"),
                '{"blockdevices":null}',
                audit.Status.UNKNOWN,
            ),
        ]
        for system, command, output, expected in cases:
            with self.subTest(system=system, output=output):
                report = audit.Report(system, "test")
                runner = FakeRunner({command: result(*command, stdout=output)})
                audit.Auditor(runner, report).check_storage()
                self.assertEqual(runner.calls, [command])
                self.assertEqual(report.findings[0].status, expected)

    def test_nested_linux_devices_and_invalid_shape(self) -> None:
        self.assertEqual(
            audit.count_linux_devices(
                [
                    {
                        "type": "disk",
                        "children": [{"fstype": "crypto_LUKS", "children": [{"type": "crypt"}]}],
                    }
                ]
            ),
            (2, 3),
        )
        with self.assertRaises(ValueError):
            audit.count_linux_devices([None])

    def test_tls_requires_verification_and_never_forces_pq(self) -> None:
        endpoint = audit.Endpoint("example.com", 443)
        command = (
            "openssl",
            "s_client",
            "-connect",
            "example.com:443",
            "-brief",
            "-no_ign_eof",
            "-verify_return_error",
            "-servername",
            "example.com",
            "-verify_hostname",
            "example.com",
        )
        for verified, expected in (
            (True, audit.Status.PQ_READY),
            (False, audit.Status.UNKNOWN),
        ):
            with self.subTest(verified=verified):
                text = "Peer Temp Key: X25519MLKEM768, 1216 bits\n"
                if verified:
                    text += "Verification: OK\n"
                runner = FakeRunner({command: result(*command, stderr=text)})
                report = audit.Report("Linux", "test")
                audit.Auditor(runner, report).check_tls(endpoint, 0)
                self.assertEqual(runner.calls, [command])
                self.assertEqual(report.findings[0].status, expected)
                self.assertEqual(report.findings[1].status, audit.Status.UNKNOWN)

    def test_tls_errors_never_become_success_from_partial_output(self) -> None:
        report = audit.Report("Linux", "test")
        runner = FakeRunner({})
        audit.Auditor(runner, report).check_tls(audit.Endpoint("::1", 443), 0)
        self.assertEqual(report.findings[0].status, audit.Status.UNKNOWN)
        self.assertIn("-verify_ip", runner.calls[0])
        self.assertNotIn("-servername", runner.calls[0])

    def test_default_ssh_never_evaluates_user_configuration(self) -> None:
        runner = FakeRunner({})
        audit.Auditor(runner, audit.Report("Linux", "test")).check_ssh()
        config_call = next(call for call in runner.calls if call[:2] == ("ssh", "-G"))
        self.assertEqual(config_call[config_call.index("-F") + 1], os.devnull)
        self.assertIn(("sshd", "-G"), runner.calls)
        self.assertNotIn(("sshd", "-T"), runner.calls)

    def test_ssh_log_records_each_exchange_not_just_the_best(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ssh.log"
            path.write_text(
                "debug1: kex: algorithm: mlkem768x25519-sha256\n"
                "debug1: kex: host key algorithm: ssh-ed25519\n"
                "debug1: kex: algorithm: curve25519-sha256\n"
                "debug1: kex: host key algorithm: ssh-mldsa44-ed25519\n"
                "debug1: irrelevant secret-comment\n"
            )
            report = audit.Report("Linux", "test")
            audit.Auditor(FakeRunner({}), report).check_ssh_log(path, 0)
            self.assertEqual(
                [finding.status for finding in report.findings],
                [
                    audit.Status.PQ_READY,
                    audit.Status.ACTION,
                    audit.Status.ACTION,
                    audit.Status.PQ_READY,
                ],
            )
            payload = report.to_dict()
            self.assertEqual(len(payload["findings"]), 4)
            self.assertEqual(payload["findings"][-1]["status"], "pq_ready")
            self.assertIn("ssh-mldsa44-ed25519", report.to_text())
            self.assertNotIn("secret-comment", report.to_text())

    def test_certificate_rejects_private_material_without_running_openssl(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bundle.pem"
            path.write_text("-----BEGIN PRIVATE KEY-----\nsecret\n")
            runner = FakeRunner({})
            report = audit.Report("Linux", "test")
            audit.Auditor(runner, report).check_certificate(path, 0)
            self.assertFalse(runner.calls)
            self.assertEqual(report.findings[0].status, audit.Status.UNKNOWN)
            self.assertNotIn("secret", report.to_text())

    def test_empty_and_failed_openssl_queries_are_not_pq_ready(self) -> None:
        runner = FakeRunner(
            {
                ("openssl", "list", "-kem-algorithms"): result(stdout="RSA @ default"),
            }
        )
        report = audit.Report("Linux", "test")
        audit.Auditor(runner, report).check_openssl()
        findings = {finding.id: finding for finding in report.findings}
        self.assertEqual(findings["openssl.kem"].status, audit.Status.REVIEW)
        self.assertEqual(findings["openssl.tls"].status, audit.Status.UNKNOWN)
        self.assertEqual(findings["python.ssl"].status, audit.Status.INFO)
        self.assertFalse(any(f.status == audit.Status.PQ_READY for f in report.findings))

    def test_public_key_limit_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "one.pub").write_text("invalid")
            (directory / "two.pub").write_text("invalid")
            report = audit.Report("Linux", "test")
            with patch.object(audit, "MAX_PUBLIC_KEYS", 1):
                audit.Auditor(FakeRunner({}), report).check_public_keys([directory])
            self.assertEqual(report.findings[-1].id, "keys.limit")
            self.assertEqual(report.findings[-1].status, audit.Status.UNKNOWN)

    def test_reports_contain_observations_without_certification_boilerplate(self) -> None:
        report = audit.Report("Linux", "test")
        report.findings.append(
            audit.Finding("test", "Test", audit.Status.PQ_READY, "PQ capability", ("observed",))
        )
        payload = json.loads(json.dumps(report.to_dict()))
        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(payload["summary"]["verdict"], "no_issues_identified")
        self.assertEqual(payload["summary"]["counts"]["pq_ready"], 1)
        self.assertEqual(payload["findings"][0]["status"], "pq_ready")
        self.assertNotIn("limitations", payload)
        self.assertNotIn("NOT CERTIFIED", report.to_text())
        self.assertIn("OBSERVED CAPABILITIES AND SETTINGS", report.to_text())

    def test_report_groups_confirmed_problems_with_text_solutions(self) -> None:
        report = audit.Report("Darwin", "test")
        report.findings = [
            audit.Finding(
                "key.example",
                "Public keys",
                audit.Status.ACTION,
                "Classical stored key",
                ("ssh-ed25519",),
            ),
            audit.Finding(
                "ssh.defaults.kexalgorithms.fallback",
                "SSH",
                audit.Status.REVIEW,
                "Classical fallback permitted",
                ("curve25519-sha256",),
            ),
            audit.Finding(
                "ssh.effective",
                "SSH",
                audit.Status.UNKNOWN,
                "Connections not verified",
                ("Not inspected",),
            ),
            audit.Finding(
                "coverage.tls",
                "Coverage",
                audit.Status.UNKNOWN,
                "TLS not examined",
                ("No endpoints supplied",),
            ),
            audit.Finding(
                "storage.inventory",
                "Storage",
                audit.Status.REVIEW,
                "Storage coverage",
                ("FileVault reports ON for the startup volume.",),
            ),
        ]
        payload = report.to_dict()
        self.assertEqual(report.summary["verdict"], "issues_found")
        self.assertTrue(report.summary["follow_up_required"])
        self.assertEqual(
            [step.priority for step in report.next_steps],
            ["NOW", "PLAN MIGRATION"],
        )
        self.assertEqual(
            {id for step in report.next_steps for id in step.finding_ids},
            {"ssh.defaults.kexalgorithms.fallback", "key.example"},
        )
        self.assertEqual(payload["next_steps"], [audit.asdict(s) for s in report.next_steps])
        text = report.to_text()
        self.assertLess(
            text.index("PROBLEMS AND SOLUTIONS"),
            text.index("OBSERVED CAPABILITIES AND SETTINGS"),
        )
        self.assertIn("--ssh-log FILE", text)
        self.assertNotIn("--tls HOST:PORT", text)
        self.assertIn("alongside existing keys", text)
        self.assertIn("FileVault reports ON", text)
        self.assertNotIn("encryption is disabled", text)
        for excluded in (
            "UNKNOWN",
            "Not inspected",
            "No endpoints supplied",
            "DISCLAIMER",
            "SCOPE AND LIMITATIONS",
            "NOT CERTIFIED",
        ):
            self.assertNotIn(excluded, text)
        self.assertTrue(all(f["status"] != "unknown" for f in payload["findings"]))
        self.assertNotIn("unknown", payload["summary"]["counts"])

    def test_missing_evidence_is_omitted_without_inventing_findings(self) -> None:
        for status in (audit.Status.UNKNOWN, audit.Status.PQ_READY):
            with self.subTest(status=status):
                report = audit.Report("Linux", "test")
                report.findings = [
                    audit.Finding(
                        "openssl.tls",
                        "Crypto libraries",
                        status,
                        "TLS capability",
                        ("Scoped evidence",),
                    ),
                ]
                self.assertFalse(report.summary["action_required"])
                self.assertFalse(report.summary["follow_up_required"])
                if status == audit.Status.PQ_READY:
                    self.assertEqual(report.summary["verdict"], "no_issues_identified")
                    self.assertIn("TLS capability", report.to_text())
                else:
                    self.assertEqual(report.summary["verdict"], "no_observations")
                    self.assertEqual(report.to_dict()["findings"], [])
                    self.assertNotIn("TLS capability", report.to_text())
                self.assertNotIn("safe", report.to_text().lower())

    def test_disabled_storage_has_direct_encryption_guidance(self) -> None:
        report = audit.Report("Darwin", "test")
        report.findings = [
            audit.Finding(
                "storage.inventory",
                "Storage",
                audit.Status.ACTION,
                "Storage",
                ("FileVault reports OFF",),
            ),
        ]
        self.assertEqual(report.next_steps[0].priority, "NOW")
        self.assertEqual(report.next_steps[0].title, "Startup-volume encryption is disabled")
        self.assertIn("Enable FileVault", report.next_steps[0].action)
        self.assertNotIn("quantum attack", report.next_steps[0].action)

    def test_failed_checks_go_to_stderr_not_the_report(self) -> None:
        report = audit.Report("Linux", "test")
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            audit.Auditor(FakeRunner({}), report).probe(
                "openssl.version", "Crypto libraries", "Version", "openssl", "version"
            )
        self.assertIn("Check incomplete [openssl.version]", stderr.getvalue())
        self.assertIn("Tool unavailable", stderr.getvalue())
        self.assertNotIn("Tool unavailable", report.to_text())
        self.assertEqual(report.to_dict()["findings"], [])
        self.assertEqual(report.summary["verdict"], "no_observations")

    @patch("pq_audit.Runner", return_value=FakeRunner({}))
    def test_cli_json_for_each_platform_and_failure_policy(self, _runner: object) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            for system in ("OpenBSD", "FreeBSD", "Darwin", "Linux"):
                with (
                    self.subTest(system=system),
                    patch("pq_audit.platform.system", return_value=system),
                    patch("pq_audit.shutil.which", return_value=None),
                    contextlib.redirect_stdout(io.StringIO()) as stdout,
                    contextlib.redirect_stderr(io.StringIO()) as stderr,
                ):
                    code = audit.main(
                        [
                            "--format",
                            "json",
                            "--key-dir",
                            temporary,
                            "--fail-on",
                            "unknown",
                        ]
                    )
                    payload = json.loads(stdout.getvalue())
                    self.assertEqual(code, 1)
                    self.assertEqual(payload["platform"]["system"], system)
                    self.assertNotIn("unknown", payload["summary"]["counts"])
                    self.assertTrue(
                        all(finding["status"] != "unknown" for finding in payload["findings"])
                    )
                    self.assertIn("Tool unavailable", stderr.getvalue())
                    ids = [finding["id"] for finding in payload["findings"]]
                    self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
