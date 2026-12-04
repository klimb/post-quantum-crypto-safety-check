#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026, Dmitry Kalashnikov <dvk@klimb.com>
"""Evidence-based, read-only post-quantum readiness audit for Unix systems."""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

VERSION = "1.0.0"
SUPPORTED_SYSTEMS = {"OpenBSD", "FreeBSD", "Darwin", "Linux"}
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_COMMAND_BYTES = 2 * 1024 * 1024
MAX_PUBLIC_KEYS = 100

SSH_PQ_KEX = {
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
SSH_PQ_KEYS = {"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com"}
TLS_PQ_GROUPS = {
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
}
SOURCES = {
    "OpenSSH post-quantum guidance": "https://www.openssh.org/pq.html",
    "OpenSSH key types": "https://man.openbsd.org/ssh-keygen",
    "OpenSSL algorithm inventory": "https://docs.openssl.org/3.5/man1/openssl-list/",
    "OpenSSL TLS probes": "https://docs.openssl.org/3.5/man1/openssl-s_client/",
    "NIST standards": "https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved",
}


class Status(str, Enum):
    PQ_READY = "pq_ready"
    ACTION = "action"
    REVIEW = "review"
    UNKNOWN = "unknown"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    status: Status
    title: str
    evidence: tuple[str, ...]
    recommendation: str = ""


@dataclass(frozen=True)
class NextStep:
    priority: str
    title: str
    action: str
    finding_ids: tuple[str, ...]


@dataclass
class Report:
    system: str
    release: str
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    findings: list[Finding] = field(default_factory=list)

    @property
    def observations(self) -> list[Finding]:
        return [f for f in self.findings if f.status != Status.UNKNOWN]

    @property
    def problems(self) -> list[Finding]:
        return [
            f
            for f in self.observations
            if f.status == Status.ACTION or (f.status == Status.REVIEW and f.category != "Storage")
        ]

    @property
    def next_steps(self) -> list[NextStep]:
        groups: dict[str, list[Finding]] = {}
        for finding in self.problems:
            id = finding.id
            if finding.category == "Storage":
                group = "storage"
            elif (
                finding.category in {"Certificates", "Public keys"}
                or id in {"ssh.capability.key", "openssl.signature"}
                or any(
                    part in id
                    for part in (
                        "hostkeyalgorithms",
                        "pubkeyacceptedalgorithms",
                        "host key algorithm",
                        ".authentication",
                    )
                )
            ):
                group = "signatures"
            elif finding.category in {"SSH", "SSH observations"}:
                group = "ssh"
            elif finding.category in {"Crypto libraries", "TLS observations"}:
                group = "tls"
            else:
                group = "other"
            groups.setdefault(group, []).append(finding)

        guidance = {
            "ssh": (
                "NOW",
                "Classical SSH key exchange",
                "Prefer mlkem768x25519-sha256 or a supported sntrup hybrid in the SSH "
                "client's KexAlgorithms and enable it on the server. Upgrade peers that "
                "lack hybrid KEX support. After testing peer compatibility and recovery "
                "access, restrict KexAlgorithms to supported PQ hybrids to prevent classical "
                "fallback. Check a successful connection's debug log with --ssh-log FILE.",
            ),
            "tls": (
                "NOW",
                "PQ key-exchange support or negotiation needs attention",
                "Upgrade the affected client/server crypto stack to a vendor-supported "
                "release with standardized PQ groups. Enable a compatible hybrid group "
                "such as X25519MLKEM768 on both peers. Retest the affected service with "
                "--tls HOST:PORT and confirm the negotiated group.",
            ),
            "signatures": (
                "PLAN MIGRATION",
                "Authentication and signature migration",
                "Inventory where RSA/ECDSA/Ed25519 keys and certificates are trusted. "
                "Adopt vendor-supported PQ signatures when all required peers, CAs, and "
                "clients support them. For SSH, use a supported hybrid signature key "
                "such as ML-DSA/Ed25519 when available on both peers. Deploy new trust "
                "entries alongside existing keys, test authentication and recovery access, "
                "then retire the classical keys. Coordinate certificate replacements with "
                "your CA and clients.",
            ),
            "storage": (
                "NOW",
                "Startup-volume encryption is disabled",
                "Enable FileVault through the supported macOS workflow, store the recovery "
                "key securely, and confirm encryption completes.",
            ),
            "other": (
                "REVIEW",
                "Additional observed problems",
                " ".join(
                    dict.fromkeys(
                        f.recommendation for f in groups.get("other", []) if f.recommendation
                    )
                ),
            ),
        }
        steps = [
            NextStep(*guidance[group], tuple(f.id for f in groups[group]))
            for group in guidance
            if group in groups
        ]
        order = {"NOW": 0, "PLAN MIGRATION": 1, "REVIEW": 2}
        return sorted(steps, key=lambda step: order[step.priority])

    @property
    def summary(self) -> dict[str, object]:
        counts = Counter(f.status.value for f in self.observations)
        verdict = (
            "issues_found"
            if self.problems
            else "no_issues_identified"
            if self.observations
            else "no_observations"
        )
        return {
            "verdict": verdict,
            "action_required": bool(counts[Status.ACTION.value]),
            "follow_up_required": bool(self.next_steps),
            "counts": {
                status.value: counts[status.value] for status in Status if status != Status.UNKNOWN
            },
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 2,
            "tool_version": VERSION,
            "generated_at": self.generated_at,
            "platform": {"system": self.system, "release": self.release},
            "summary": self.summary,
            "next_steps": [asdict(step) for step in self.next_steps],
            "findings": [asdict(finding) for finding in self.observations],
            "sources": SOURCES,
        }

    def to_text(self) -> str:
        lines = [
            "POST-QUANTUM CRYPTOGRAPHY READINESS REPORT",
            "=" * 56,
            f"Platform: {self.system} {self.release}",
            f"Generated: {self.generated_at}",
            f"Result: {str(self.summary['verdict']).replace('_', ' ').upper()}",
        ]
        observations = {f.id: f for f in self.observations}
        if self.next_steps:
            lines.extend(["", "PROBLEMS AND SOLUTIONS"])
        for index, step in enumerate(self.next_steps, 1):
            lines.append(f"{index}. [{step.priority}] {step.title}")
            for id in step.finding_ids:
                finding = observations[id]
                lines.append(f"   - {finding.title}: {'; '.join(finding.evidence)}")
            lines.extend([f"   Solution: {step.action}", ""])
        problem_ids = {f.id for f in self.problems}
        other = [f for f in self.observations if f.id not in problem_ids]
        if other:
            lines.extend(["", "OBSERVED CAPABILITIES AND SETTINGS"])
            lines.extend(f"- {f.title}: {'; '.join(f.evidence)}" for f in other)
        return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    stdout: str = ""
    stderr: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error


def printable(text: str, limit: int = 600) -> str:
    """Keep command diagnostics single-line and free of terminal control codes."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:limit]


class Runner:
    def __init__(self, timeout: float) -> None:
        self.timeout = timeout

    def run(self, *args: str) -> CommandResult:
        executable = shutil.which(args[0])
        if executable is None:
            for directory in ("/usr/sbin", "/sbin", "/usr/local/sbin"):
                candidate = Path(directory) / args[0]
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    executable = str(candidate)
                    break
        if executable is None:
            return CommandResult(args, error=f"Tool not found: {args[0]}")
        env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
        try:
            completed = subprocess.run(
                [executable, *args[1:]],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self.timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(args, error=f"Timed out after {self.timeout:g}s")
        except OSError as exc:
            return CommandResult(args, error=f"Cannot execute: {printable(str(exc))}")
        if len(completed.stdout) + len(completed.stderr) > MAX_COMMAND_BYTES:
            return CommandResult(args, error="Command output exceeds the 2 MiB limit")
        stdout = completed.stdout.decode("utf-8", errors="replace")
        stderr = completed.stderr.decode("utf-8", errors="replace")
        error = ""
        if completed.returncode:
            error = f"Exit {completed.returncode}: {printable(stderr or stdout)}"
        return CommandResult(args, stdout, stderr, error)


class InputError(ValueError):
    """An input cannot be safely read or interpreted."""


def read_public_file(path: Path) -> bytes:
    """Read only bounded regular files, without following a final symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise InputError("Not a regular file")
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise InputError(printable(str(exc))) from exc
    if len(data) > MAX_FILE_BYTES:
        raise InputError("Input exceeds the 8 MiB limit")
    return data


def algorithm_tokens(text: str) -> set[str]:
    return set(re.findall(r"[A-Za-z0-9][A-Za-z0-9_.@/-]*", text))


def pq_openssl_algorithms(text: str, kind: str) -> list[str]:
    pattern = (
        r"ML-KEM-(?:512|768|1024)"
        if kind == "kem"
        else r"(?:ML-DSA-(?:44|65|87)|SLH-DSA-(?:SHA2|SHAKE)-(?:128|192|256)[sf])"
    )
    return sorted(token for token in algorithm_tokens(text) if re.fullmatch(pattern, token))


def is_classical_ssh(name: str) -> bool:
    return name.startswith(
        (
            "diffie-hellman-",
            "ecdh-sha2-",
            "curve25519-",
            "ssh-rsa",
            "rsa-sha2-",
            "ssh-dss",
            "ssh-ed25519",
            "ecdsa-sha2-",
            "sk-ssh-ed25519",
            "sk-ecdsa-sha2-",
            "webauthn-sk-ecdsa-sha2-",
        )
    )


def ssh_algorithms_status(algorithms: Sequence[str], pq_names: set[str]) -> Status:
    if not algorithms:
        return Status.UNKNOWN
    if any(name in pq_names for name in algorithms):
        return Status.PQ_READY
    if all(is_classical_ssh(name) for name in algorithms):
        return Status.ACTION
    return Status.UNKNOWN


def parse_ssh_config(text: str, keyword: str) -> list[str]:
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == keyword:
            return [item for item in parts[1].split(",") if item]
    return []


def public_key_type(data: bytes) -> str:
    try:
        fields = data.split(None, 2)
        if len(fields) < 2:
            raise InputError("Expected an OpenSSH public key")
        blob = base64.b64decode(fields[1], validate=True)
        size = int.from_bytes(blob[:4], "big")
        if len(blob) < 4 or not 0 < size < len(blob) - 4:
            raise InputError("Malformed SSH key blob")
        embedded_type = blob[4 : 4 + size].decode("ascii")
        if embedded_type != fields[0].decode("ascii"):
            raise InputError("SSH key label and encoded type disagree")
    except (UnicodeError, binascii.Error) as exc:
        raise InputError("Invalid OpenSSH public key encoding") from exc
    return embedded_type


def certificate_algorithm_status(algorithm: str) -> Status:
    if re.fullmatch(
        r"(?:ML-DSA-(?:44|65|87)|SLH-DSA-(?:SHA2|SHAKE)-(?:128|192|256)[sf])",
        algorithm,
        re.IGNORECASE,
    ):
        return Status.PQ_READY
    if re.fullmatch(
        r"(?:rsaEncryption|rsassaPss|(?:md[245]|sha[\d/-]+)WithRSAEncryption|"
        r"RSA-SHA[\d/-]+|id-ecPublicKey|ecdsa-with-SHA\d+|ED25519|ED448|"
        r"id-dsa|dsaEncryption|dsa[-_]with[-_]SHA\d+|dsaWithSHA\d+|DSA-SHA\d+)",
        algorithm,
        re.IGNORECASE,
    ):
        return Status.ACTION
    return Status.UNKNOWN


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int

    @property
    def address(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True


def parse_endpoint(value: str) -> Endpoint:
    match = re.fullmatch(r"(?:\[([0-9A-Fa-f:.]+)\]|([^:\s/]+)):(\d+)", value)
    if not match:
        raise argparse.ArgumentTypeError("Use HOST:PORT or [IPv6]:PORT, without a URL")
    host = match[1] or match[2]
    port = int(match[3])
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("Port must be between 1 and 65535")
    if match[1]:
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("Invalid IPv6 address") from exc
    elif len(host) > 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in host.rstrip(".").split(".")
    ):
        raise argparse.ArgumentTypeError("Invalid hostname; use ASCII/IDNA form")
    return Endpoint(host, port)


def tls_group(text: str) -> str | None:
    match = re.search(
        r"^\s*(?:(?:Server|Peer) Temp Key|Negotiated TLS1[._]3 group):\s*([^,\s]+)",
        text,
        re.MULTILINE | re.IGNORECASE,
    )
    return match[1] if match else None


def tls_group_status(group: str | None) -> Status:
    if group is None:
        return Status.UNKNOWN
    if group.lower() in {name.lower() for name in TLS_PQ_GROUPS}:
        return Status.PQ_READY
    if re.fullmatch(
        r"(?:X25519|X448|ECDH|DH|secp\d+r1|prime256v1|P-(?:256|384|521)|"
        r"ffdhe\d+|brainpoolP\d+r1(?:tls13)?)",
        group,
        re.IGNORECASE,
    ):
        return Status.ACTION
    return Status.UNKNOWN


class Auditor:
    def __init__(self, runner: Runner, report: Report, openssl: str = "openssl") -> None:
        self.runner = runner
        self.report = report
        self.openssl = openssl

    def add(
        self,
        id: str,
        category: str,
        status: Status,
        title: str,
        *evidence: str,
        recommendation: str = "",
        diagnostic: bool = True,
    ) -> None:
        if status == Status.UNKNOWN and diagnostic:
            print(
                f"Check incomplete [{printable(id)}]: "
                + "; ".join(printable(item) for item in evidence),
                file=sys.stderr,
            )
        self.report.findings.append(
            Finding(
                id,
                category,
                status,
                title,
                tuple(printable(item, 2000) for item in evidence),
                recommendation,
            )
        )

    def probe(self, id: str, category: str, title: str, *args: str) -> CommandResult:
        result = self.runner.run(*args)
        if not result.ok:
            self.add(
                id,
                category,
                Status.UNKNOWN,
                title,
                f"Command: {' '.join(args)}",
                result.error,
                recommendation="Resolve the reported tool/permission error and rerun "
                "the check; an unavailable check is not evidence of protection.",
            )
        return result

    def check_openssl(self) -> None:
        version = self.probe(
            "openssl.version",
            "Crypto libraries",
            "OpenSSL CLI inventory",
            self.openssl,
            "version",
        )
        if version.ok:
            self.add(
                "openssl.version",
                "Crypto libraries",
                Status.INFO,
                "Selected OpenSSL implementation",
                version.stdout.strip(),
                f"Executable: {shutil.which(self.openssl) or self.openssl}",
            )
        for kind, option, title in (
            ("kem", "-kem-algorithms", "Standardized PQ key encapsulation"),
            ("signature", "-signature-algorithms", "Standardized PQ signatures"),
            ("tls", "-tls-groups", "PQ TLS group capability"),
        ):
            id = f"openssl.{kind}"
            result = self.probe(id, "Crypto libraries", title, self.openssl, "list", option)
            if not result.ok:
                continue
            names = (
                sorted(algorithm_tokens(result.stdout) & TLS_PQ_GROUPS)
                if kind == "tls"
                else pq_openssl_algorithms(result.stdout, kind)
            )
            self.add(
                id,
                "Crypto libraries",
                Status.PQ_READY if names else Status.REVIEW,
                title,
                ", ".join(names) or "No recognized PQ algorithm was listed.",
                recommendation=""
                if names
                else "Use a vendor-supported crypto library "
                "with standardized PQ algorithms, then verify application integration.",
            )
        providers = self.probe(
            "openssl.providers",
            "Crypto libraries",
            "OpenSSL provider inventory",
            self.openssl,
            "list",
            "-providers",
        )
        if providers.ok:
            names = re.findall(r"^\s+name:\s*(.+)$", providers.stdout, re.MULTILINE)
            self.add(
                "openssl.providers",
                "Crypto libraries",
                Status.INFO if names else Status.UNKNOWN,
                "Loaded OpenSSL providers",
                ", ".join(names) or "Provider names could not be parsed.",
            )
        self.add(
            "python.ssl",
            "Crypto libraries",
            Status.INFO,
            "Python TLS runtime",
            f"Python {platform.python_version()}; {ssl.OPENSSL_VERSION}",
        )

    def check_ssh(self) -> None:
        for query, pq_names, title in (
            ("kex", SSH_PQ_KEX, "SSH client key-exchange capability"),
            ("key", SSH_PQ_KEYS, "SSH client public-key capability"),
        ):
            id = f"ssh.capability.{query}"
            result = self.probe(id, "SSH", title, "ssh", "-Q", query)
            if result.ok:
                names = result.stdout.split()
                status = ssh_algorithms_status(names, pq_names)
                self.add(
                    id,
                    "SSH",
                    status,
                    title,
                    "Recognized PQ algorithms: "
                    + (", ".join(n for n in names if n in pq_names) or "none"),
                    recommendation=""
                    if status == Status.PQ_READY
                    else "Plan a vendor-supported SSH upgrade for PQ key exchange/signatures; "
                    "confirm peer support before changing authentication keys.",
                )
        defaults = self.probe(
            "ssh.defaults",
            "SSH",
            "SSH compiled client defaults",
            "ssh",
            "-G",
            "-F",
            os.devnull,
            "-o",
            "CanonicalizeHostname=no",
            "-o",
            "ProxyCommand=none",
            "-o",
            "ProxyJump=none",
            "pq-audit.invalid",
        )
        if defaults.ok:
            self.record_ssh_policy(defaults.stdout, "ssh.defaults", "Client defaults")
        self.add(
            "ssh.effective",
            "SSH",
            Status.UNKNOWN,
            "Actual SSH client configuration and sessions",
            "User/system config intentionally not evaluated: Match exec can execute code.",
            recommendation="Use --ssh-log with a debug log from a representative, "
            "successful connection to inspect its negotiated KEX and host-key algorithm.",
            diagnostic=False,
        )
        server = self.probe(
            "sshd.config",
            "SSH",
            "On-disk SSH server configuration",
            "sshd",
            "-G",
        )
        if server.ok:
            self.record_ssh_policy(server.stdout, "sshd.config", "Server configuration")
            self.add(
                "sshd.runtime",
                "SSH",
                Status.UNKNOWN,
                "Running SSH server remains unverified",
                "sshd -G does not start a listener or load private host keys. "
                "It reflects the default config path, without per-connection Match "
                "context, alternate service arguments, or runtime state.",
                recommendation="Verify the running service's configuration path and "
                "representative client negotiations before deploying SSH changes.",
                diagnostic=False,
            )

    def record_ssh_policy(self, text: str, prefix: str, label: str) -> None:
        for keyword, pq_names in (
            ("kexalgorithms", SSH_PQ_KEX),
            ("hostkeyalgorithms", SSH_PQ_KEYS),
            ("pubkeyacceptedalgorithms", SSH_PQ_KEYS),
        ):
            algorithms = parse_ssh_config(text, keyword)
            status = ssh_algorithms_status(algorithms, pq_names)
            has_fallback = any(is_classical_ssh(a) for a in algorithms)
            self.add(
                f"{prefix}.{keyword}",
                "SSH",
                status,
                f"{label}: {keyword}",
                f"First preference: {algorithms[0] if algorithms else 'unavailable'}",
                "Recognized PQ: " + (", ".join(a for a in algorithms if a in pq_names) or "none"),
                f"Classical algorithms also permitted: {'yes' if has_fallback else 'no'}",
                recommendation="Configure supported PQ algorithms and verify peer negotiation.",
            )
            if (
                algorithms
                and status == Status.PQ_READY
                and (algorithms[0] not in pq_names or has_fallback)
            ):
                self.add(
                    f"{prefix}.{keyword}.fallback",
                    "SSH",
                    Status.REVIEW if has_fallback else Status.UNKNOWN,
                    f"{label}: fallback/preference needs review ({keyword})",
                    f"First listed algorithm: {algorithms[0]}",
                    "Classical algorithms permitted: "
                    + (", ".join(a for a in algorithms if is_classical_ssh(a)) or "none"),
                    recommendation="Verify negotiated algorithms with each peer; "
                    "restrict fallback only after testing compatibility and recovery access.",
                )

    def check_public_keys(self, directories: Sequence[Path]) -> None:
        count = 0
        for directory in directories:
            try:
                paths = sorted(path for path in directory.iterdir() if path.suffix == ".pub")
            except FileNotFoundError:
                self.add(
                    f"keys.directory.{directory}",
                    "Public keys",
                    Status.INFO,
                    "Public-key directory absent",
                    str(directory),
                )
                continue
            except OSError as exc:
                self.add(
                    f"keys.directory.{directory}",
                    "Public keys",
                    Status.UNKNOWN,
                    "Cannot enumerate public keys",
                    str(directory),
                    str(exc),
                )
                continue
            for path in paths:
                if count >= MAX_PUBLIC_KEYS:
                    self.add(
                        "keys.limit",
                        "Public keys",
                        Status.UNKNOWN,
                        "Public-key inventory truncated",
                        f"Limit: {MAX_PUBLIC_KEYS} files; additional keys not examined.",
                    )
                    return
                count += 1
                try:
                    name = public_key_type(read_public_file(path))
                except InputError as exc:
                    self.add(
                        f"key.{path}",
                        "Public keys",
                        Status.UNKNOWN,
                        "Public key could not be inspected",
                        str(path),
                        str(exc),
                    )
                    continue
                self.add(
                    f"key.{path}",
                    "Public keys",
                    ssh_algorithms_status([name], SSH_PQ_KEYS),
                    "Stored SSH public-key algorithm",
                    f"{path}: {name}",
                    recommendation="Inventory where this key is trusted and plan "
                    "signature migration separately from session key exchange.",
                )
        if count == 0:
            self.add(
                "keys.empty",
                "Public keys",
                Status.UNKNOWN,
                "No public-key files examined",
                "Only *.pub files in the selected directories are considered; "
                "agents, hardware tokens, authorized_keys, and private keys are excluded.",
                diagnostic=False,
            )

    def check_ssh_log(self, path: Path, index: int) -> None:
        try:
            text = read_public_file(path).decode("utf-8", errors="replace")
        except InputError as exc:
            self.add(
                f"ssh.log.{index}",
                "SSH observations",
                Status.UNKNOWN,
                "Cannot read SSH debug log",
                str(path),
                str(exc),
            )
            return
        for label, pq_names in (
            ("algorithm", SSH_PQ_KEX),
            ("host key algorithm", SSH_PQ_KEYS),
        ):
            names = list(
                dict.fromkeys(
                    re.findall(rf"^debug[123]: kex: {label}: ([^\s]+)\s*$", text, re.MULTILINE)
                )
            )
            if not names:
                self.add(
                    f"ssh.log.{index}.{label}",
                    "SSH observations",
                    Status.UNKNOWN,
                    f"SSH log: {label}",
                    str(path),
                    "No negotiated algorithm line found.",
                )
            for number, name in enumerate(names):
                self.add(
                    f"ssh.log.{index}.{label}.{number}",
                    "SSH observations",
                    ssh_algorithms_status([name], pq_names),
                    f"SSH log: selected {label}",
                    str(path),
                    name,
                    recommendation=""
                    if name in pq_names
                    else "Update/configure both SSH peers for PQ algorithms and verify "
                    "a successful connection, keeping key exchange and signatures separate.",
                )

    def check_certificate(self, path: Path, index: int) -> None:
        id = f"certificate.{index}"
        try:
            data = read_public_file(path)
            if b"PRIVATE KEY" in data:
                raise InputError("Refusing a file containing private-key material")
            if data.count(b"-----BEGIN CERTIFICATE-----") != 1:
                raise InputError("Supply exactly one PEM certificate, not a chain or DER")
        except InputError as exc:
            self.add(
                id,
                "Certificates",
                Status.UNKNOWN,
                "Certificate could not be inspected",
                str(path),
                str(exc),
            )
            return
        # Inspect the validated snapshot, not a potentially replaced input path.
        with tempfile.TemporaryDirectory(prefix="pq-audit-cert-") as temporary:
            public_path = Path(temporary) / "certificate.pem"
            public_path.write_bytes(data)
            result = self.probe(
                id,
                "Certificates",
                "Certificate algorithm inspection",
                self.openssl,
                "x509",
                "-in",
                str(public_path),
                "-noout",
                "-text",
            )
        if not result.ok:
            return
        for label in ("Public Key Algorithm", "Signature Algorithm"):
            match = re.search(rf"^\s*{label}:\s*(.+)$", result.stdout, re.MULTILINE)
            algorithm = match[1].strip() if match else ""
            self.add(
                f"{id}.{label}",
                "Certificates",
                certificate_algorithm_status(algorithm),
                f"Certificate: {label.lower()}",
                str(path),
                algorithm or "Algorithm could not be parsed.",
                recommendation="Coordinate certificate and trust-chain migration with "
                "your CA and clients; PQ TLS key exchange does not replace PQ signatures.",
            )

    def check_tls(self, endpoint: Endpoint, index: int) -> None:
        args = [
            self.openssl,
            "s_client",
            "-connect",
            endpoint.address,
            "-brief",
            "-no_ign_eof",
            "-verify_return_error",
        ]
        if endpoint.is_ip:
            args.extend(["-verify_ip", endpoint.host])
        else:
            args.extend(["-servername", endpoint.host, "-verify_hostname", endpoint.host])
        result = self.probe(
            f"tls.{index}",
            "TLS observations",
            f"TLS handshake: {endpoint.address}",
            *args,
        )
        if not result.ok:
            return
        text = result.stdout + "\n" + result.stderr
        group = tls_group(text)
        verified = bool(re.search(r"^\s*Verification:\s*OK\s*$", text, re.MULTILINE))
        status = tls_group_status(group) if verified else Status.UNKNOWN
        self.add(
            f"tls.{index}",
            "TLS observations",
            status,
            f"TLS negotiated key exchange: {endpoint.address}",
            f"Group: {group or 'not exposed by this OpenSSL output'}",
            f"Certificate verification reported OK: {'yes' if verified else 'no'}",
            recommendation=""
            if status == Status.PQ_READY
            else "Enable supported PQ TLS groups on client and server, then verify "
            "a trusted handshake.",
        )
        self.add(
            f"tls.{index}.authentication",
            "TLS observations",
            Status.UNKNOWN,
            f"TLS PQ authentication: {endpoint.address}",
            "Normal certificate verification is not proof of PQ signatures "
            "throughout the chain or the TLS CertificateVerify message.",
            recommendation="Review server certificate, issuer chain, and handshake "
            "signature algorithms separately from the negotiated key exchange.",
            diagnostic=False,
        )

    def check_storage(self) -> None:
        system = self.report.system
        command = {
            "OpenBSD": ("sysctl", "-n", "hw.disknames"),
            "FreeBSD": ("geom", "eli", "status"),
            "Darwin": ("fdesetup", "status"),
            "Linux": ("lsblk", "--json", "--output", "NAME,TYPE,FSTYPE,MOUNTPOINT"),
        }[system]
        result = self.probe("storage.inventory", "Storage", "Disk-encryption inventory", *command)
        if result.ok:
            status = Status.REVIEW
            evidence = ""
            if system == "OpenBSD":
                status = Status.UNKNOWN
                evidence = (
                    "Disk inventory is available, but hw.disknames does not identify "
                    "softraid CRYPTO volumes or their algorithms. No safety inference made."
                )
            elif system == "FreeBSD":
                evidence = "GELI status: " + (result.stdout.strip() or "no providers reported")
            elif system == "Darwin":
                if "FileVault is On." in result.stdout:
                    evidence = "FileVault reports ON for the startup volume."
                elif "FileVault is Off." in result.stdout:
                    status = Status.ACTION
                    evidence = "FileVault reports OFF for the startup volume."
                else:
                    status = Status.UNKNOWN
                    evidence = "FileVault status is transitional or unrecognized: " + result.stdout
            else:
                try:
                    devices = json.loads(result.stdout)["blockdevices"]
                    encrypted, total = count_linux_devices(devices)
                    evidence = (
                        f"Listed block-device nodes: {total}; crypt/LUKS indicators: {encrypted}."
                    )
                except (ValueError, KeyError, TypeError) as exc:
                    status = Status.UNKNOWN
                    evidence = f"Cannot interpret lsblk JSON: {exc}"
            self.add(
                "storage.inventory",
                "Storage",
                status,
                "At-rest encryption assessment",
                evidence,
                recommendation="Review encryption for all data/swap/backup volumes, "
                "key strength, recovery keys, and any RSA/ECC-based key wrapping. "
                "Use bioctl/disklabel (OpenBSD), geli/zfs (FreeBSD), diskutil (macOS), "
                "or cryptsetup (Linux) with an administrator.",
                diagnostic=system != "OpenBSD",
            )
        if system in {"FreeBSD", "Linux"} and shutil.which("zfs"):
            zfs = self.probe(
                "storage.zfs",
                "Storage",
                "ZFS encryption inventory",
                "zfs",
                "get",
                "-H",
                "-o",
                "value",
                "-r",
                "encryption",
            )
            if zfs.ok:
                counts = Counter(zfs.stdout.split())
                self.add(
                    "storage.zfs",
                    "Storage",
                    Status.REVIEW,
                    "ZFS encryption properties",
                    ", ".join(f"{name}: {count}" for name, count in sorted(counts.items()))
                    or "No dataset encryption properties reported.",
                )

    def check_coverage(self, tls_requested: bool, cert_requested: bool) -> None:
        tools = [
            name
            for name in ("wg", "openvpn", "ipsec", "iked", "tailscale", "gpg")
            if shutil.which(name)
        ]
        self.add(
            "applications.inventory",
            "Coverage",
            Status.INFO,
            "VPN and message-encryption tool inventory",
            "Tools on PATH: " + (", ".join(tools) or "none of the selected tools"),
        )
        for id, requested, title, advice in (
            (
                "coverage.tls",
                tls_requested,
                "TLS endpoints",
                "Use --tls HOST:PORT for each authorized representative TLS service.",
            ),
            (
                "coverage.certificates",
                cert_requested,
                "X.509 certificates",
                "Use --certificate FILE for each relevant single PEM certificate.",
            ),
        ):
            if not requested:
                self.add(
                    id,
                    "Coverage",
                    Status.UNKNOWN,
                    f"{title} not examined",
                    "Opt-in input was not supplied.",
                    recommendation=advice,
                    diagnostic=False,
                )
        self.add(
            "coverage.external",
            "Coverage",
            Status.UNKNOWN,
            "Trust infrastructure and hidden dependencies",
            "Secure boot, firmware, package/code signing, DNSSEC, Kerberos, "
            "cloud KMS, hardware tokens, backups, embedded libraries, "
            "and other users' workloads are outside this local scan.",
            recommendation="Build a cryptographic inventory with data-retention lifetimes "
            "and owners. Prioritize long-lived confidential traffic against harvest-now, "
            "decrypt-later risk; plan signature migration before quantum attacks are practical.",
            diagnostic=False,
        )


def count_linux_devices(devices: object) -> tuple[int, int]:
    if not isinstance(devices, list):
        raise ValueError("blockdevices/children must be arrays")
    encrypted = total = 0
    for device in devices:
        if not isinstance(device, dict):
            raise ValueError("block-device entries must be objects")
        total += 1
        if device.get("type") == "crypt" or device.get("fstype") == "crypto_LUKS":
            encrypted += 1
        children = device.get("children", [])
        child_encrypted, child_total = count_linux_devices(children)
        encrypted += child_encrypted
        total += child_total
    return encrypted, total


def positive_timeout(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Timeout must be a number") from exc
    if not math.isfinite(number) or not 0 < number <= 300:
        raise argparse.ArgumentTypeError("Timeout must be finite and in (0, 300] seconds")
    return number


def argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="No network connections unless --tls is supplied. No sudo, private-key "
        "inspection, configuration changes, or automatic remediation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", type=Path, help="Create a new report file (never overwrite)")
    parser.add_argument(
        "--timeout",
        type=positive_timeout,
        default=10.0,
        help="Per-command timeout in seconds (default: 10; maximum: 300)",
    )
    parser.add_argument("--openssl", default="openssl", help="OpenSSL executable name or path")
    parser.add_argument(
        "--tls",
        type=parse_endpoint,
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="Opt-in TLS handshake; repeatable",
    )
    parser.add_argument(
        "--certificate",
        type=Path,
        action="append",
        default=[],
        metavar="PEM",
        help="Inspect one public PEM certificate; repeatable",
    )
    parser.add_argument(
        "--ssh-log",
        type=Path,
        action="append",
        default=[],
        help="Inspect negotiated algorithms in an SSH debug log; repeatable",
    )
    parser.add_argument(
        "--key-dir",
        type=Path,
        action="append",
        help="Public *.pub directory; repeatable; replaces defaults "
        "(~/.ssh, /etc/ssh, /usr/local/etc/ssh)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("never", "action", "unknown"),
        default="never",
        help="Exit 1 for action findings, or action/unknown findings; "
        "default exits 0 when a report is produced, NOT when safe",
    )
    return parser


def write_report(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argument_parser()
    args = parser.parse_args(argv)
    system = platform.system()
    if system not in SUPPORTED_SYSTEMS:
        parser.error(f"Unsupported platform: {system}; use OpenBSD, FreeBSD, macOS, or Linux")
    report = Report(system, platform.release())
    auditor = Auditor(Runner(args.timeout), report, args.openssl)
    auditor.check_openssl()
    auditor.check_ssh()
    auditor.check_public_keys(
        args.key_dir
        if args.key_dir is not None
        else [
            Path.home() / ".ssh",
            Path("/etc/ssh"),
            Path("/usr/local/etc/ssh"),
        ]
    )
    auditor.check_storage()
    for index, path in enumerate(args.ssh_log):
        auditor.check_ssh_log(path, index)
    for index, path in enumerate(args.certificate):
        auditor.check_certificate(path, index)
    for index, endpoint in enumerate(args.tls):
        auditor.check_tls(endpoint, index)
    auditor.check_coverage(bool(args.tls), bool(args.certificate))
    output = (
        json.dumps(report.to_dict(), indent=2, ensure_ascii=True) + "\n"
        if args.format == "json"
        else report.to_text()
    )
    if args.output:
        try:
            write_report(args.output, output)
        except OSError as exc:
            print(f"Cannot write report: {printable(str(exc))}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)
    statuses = {finding.status for finding in report.findings}
    failed = (args.fail_on != "never" and Status.ACTION in statuses) or (
        args.fail_on == "unknown" and Status.UNKNOWN in statuses
    )
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Audit interrupted; no complete report produced.", file=sys.stderr)
        raise SystemExit(130) from None
