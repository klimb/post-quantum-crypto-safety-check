<p align="center">
  <a href="https://www.openbsd.org/"><img src="https://www.openbsd.org/images/openbsd-logo.gif" alt="OpenBSD"></a>
</p>

# Post-quantum crypto readiness checker

## Why OpenBSD comes first

OpenBSD, founded by **Theo de Raadt** in 1995, is already number 1 in security
and post-quantum crypto:

- **OpenSSH is part of OpenBSD.** OpenSSH is developed by the OpenBSD project
  and ships in its base system, then gets ported to every other platform. It is
  the most widely deployed SSH implementation.
- **First to make post-quantum SSH the default.** OpenSSH 9.0 (April 2022)
  made the `sntrup761x25519-sha512` hybrid key exchange the default, years ahead
  of most of the industry. OpenSSH 9.9 added `mlkem768x25519-sha256`, which
  became the default in OpenSSH 10.0 (April 2025). OpenSSH 10.1 warns when a
  connection doesn't use a post-quantum key exchange.
- **Secure by default.** "Only two remote holes in the default install, in a
  heck of a long time!" The project does continuous proactive code auditing.
- **Exploit mitigations pioneered or adopted early.** Examples include W^X,
  `pledge(2)` and `unveil(2)`, `arc4random(3)`, privilege separation, and
  randomized kernel relinking at boot (KARL).
- **Crypto that people can trust.** The project maintains LibreSSL and uses
  `signify(1)` to sign releases and packages.

## Overview

A dependency-free Python auditor for **OpenBSD, FreeBSD, macOS, and Linux**.
Read-only checks, evidence with every finding, actionable recommendations, and
text or JSON reports. Requires **Python 3.10+**.

Reports show **observed problems, concrete solution guidance, and known
capabilities/settings**.

For the history, threat model, and a four-platform remediation workflow, read
[Post-quantum crypto is a deployment problem: lessons from OpenBSD and OpenSSH](ARTICLE.md).

## Run

```sh
python3 pq_audit.py
python3 pq_audit.py --format json --output report.json
python3 pq_audit.py --fail-on action
```

No pip install is required. Available system tools are used opportunistically;
missing tools, unsupported flags, permissions, and timeouts are reported on
**stderr**, separately from the text/JSON report. No root privileges are required
or requested.

Optional, explicitly selected evidence:

```sh
# Makes a real TLS connection: use only services you are authorized to test.
python3 pq_audit.py --tls example.com:443 --tls '[2001:db8::1]:443'

# Public single-certificate PEM files, not private keys or certificate bundles.
python3 pq_audit.py --certificate server.pem

# A debug log from a connection you made; the auditor does not initiate SSH.
python3 pq_audit.py --ssh-log ssh-debug.log

# Repeatable; replaces the default public-key directories.
python3 pq_audit.py --key-dir /path/to/public-keys

# Select another installed OpenSSL, without treating it as the OS-wide library.
python3 pq_audit.py --openssl /opt/homebrew/bin/openssl --timeout 15
```

Run `python3 pq_audit.py --help` for every option. Report files are created with
owner-only permissions and **never overwrite an existing path**. Redirected stdout
uses your shell's normal permissions. Keep reports private: they can contain
local paths and selected endpoint names.

## What is checked

| Area | Evidence | Important boundary |
| --- | --- | --- |
| OpenSSL | Actual KEM, signature, TLS-group and provider listings | Capability of the selected CLI only; no version-based safety guesses |
| Python TLS | Linked library and runtime version | Does not infer the application's negotiated group |
| SSH client | Supported algorithms and config-free defaults | PQ capability, preference, and classical fallback are separate |
| SSH server | `sshd -G` on-disk configuration | Older versions may not support this; not a live-service or `Match`-context test |
| SSH public keys | Algorithm identifiers in bounded `*.pub` files | No private-key/agent access; stored does not mean used |
| SSH sessions | Selected KEX and host-key algorithms from optional debug logs | Historical, user-supplied evidence; not proof the handshake completed |
| X.509 | Optional certificate public-key and issuer-signature algorithms | Single PEM only; no offline chain/validity/revocation verification |
| TLS sessions | Optional verified default-policy OpenSSL handshake | Identifies the actual group if exposed; PQ authentication remains separate |
| OpenBSD storage | Disk inventory availability | Explicitly unknown: `hw.disknames` cannot establish softraid CRYPTO protection |
| FreeBSD storage | GELI status; ZFS encryption if available | No assumption that one encrypted provider covers all volumes |
| macOS storage | FileVault startup-volume status | Not every disk, recovery mechanism, or backup |
| Linux storage | `lsblk` crypt/LUKS indicators; ZFS encryption if available | Does not infer full coverage or key strength from device names |
| VPN / messaging | Selected executable presence | Application settings, PSKs and peer negotiations require separate review |

Default public-key directories are `~/.ssh`, `/etc/ssh`, and
`/usr/local/etc/ssh`; only immediate `*.pub` files are examined (100 maximum).
Input files must be regular files, no larger than 8 MiB, and not final-component
symlinks. Key blobs and comments are not included in reports.

The auditor never evaluates SSH client configuration: `Match exec` can run
arbitrary commands even during `ssh -G`. Config-free defaults are clearly labeled.
`sshd -G` parses configuration without starting a daemon or loading private host
keys; it may not be supported by older OpenSSH. No `sshd -T` fallback is used.

TLS probes use certificate and hostname/IP verification, the selected OpenSSL's
trust store, and its default protocol/group policy. No HTTP requests are sent.
A classical negotiation does not identify which peer needs upgrading, and a
failed verification is an unknown, not a successful observation. No network
connections are made without `--tls`. External tools and their installed provider
configuration must be trusted; this is not a sandbox for malicious executables.

## Understand the result

- **`pq_ready`**: recognized PQ capability, configuration, or selected algorithm,
  scoped to that particular finding. **Not an overall pass.**
- **`action`**: observed classical-only capability/policy/key/negotiation, or
  explicitly disabled FileVault. Recommendations distinguish these cases.
- **`review`**: observed classical fallback, an algorithm-listing gap, or storage
  inventory. Storage inventory alone is not listed as a problem.
- **`info`**: inventory/context, without a safety conclusion.

The text report starts with **PROBLEMS AND SOLUTIONS**. Each problem area includes
the observed evidence followed by plain-text steps to address it. **NOW** covers
key-exchange configuration/negotiation and disabled disk encryption;
**PLAN MIGRATION** covers authentication keys and signatures. Known capabilities
and settings follow in their own section, including enabled FileVault.

Unknown findings remain internal for `--fail-on unknown`, but are excluded from
both report formats and their counts. Failed commands, unreadable inputs, and
uninterpretable check results produce `Check incomplete [...]` diagnostics on
stderr. Deliberately unexamined areas do not generate diagnostic noise.

**JSON schema version 2** includes only observed `findings`, their summary counts,
and ordered `next_steps` (priority, title, action, finding IDs). The old
`limitations`, `safety_answer`, and `interpretation` fields are removed.
`summary.verdict` is `issues_found`, `no_issues_identified`, or `no_observations`;
these describe the reported findings rather than machine-wide safety.
`action_required` means at least one `action` finding. `follow_up_required` means
there are problem-specific next steps.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Report produced; **not** a safety pass |
| `1` | `--fail-on action` found an action, or `--fail-on unknown` found action/unknown |
| `2` | Invalid CLI input, unsupported OS, or report-output failure |
| `130` | Interrupted; no complete report |

Unexpected programming errors are not swallowed. Per-command timeout defaults
to 10 seconds (maximum 300); command output larger than 2 MiB is rejected after
collection. Large inventories can take multiple command timeouts.

### Key exchange is not authentication

Following [OpenSSH's guidance](https://www.openssh.org/pq.html), the auditor
recognizes `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and its
`@openssh.com` spelling as hybrid PQ key exchange. ML-KEM became the default in
OpenSSH 10.0; sntrup was already the default in 9.0. Actual algorithm queries,
not these version numbers, drive findings.

Hybrid key exchange addresses **harvest now, decrypt later**. RSA, ECDSA, and
Ed25519 authentication require a separate migration plan; increasing RSA key
size does not solve quantum vulnerability. The explicit signature allowlist
recognizes `ssh-mldsa44-ed25519`, enabled in
[OpenSSH 10.6](https://www.openssh.org/txt/release-10.6), and the earlier
experimental `ssh-mldsa44-ed25519@openssh.com` name. Recognition does not imply
support on every build or compatibility between these key formats; upstream
requires regenerating/removing keys from the earlier experiment when migrating
to 10.6.

Similarly, TLS 1.3 and AES-256 do not prove PQ key exchange. PQ TLS groups do
not make a classical certificate chain PQ-safe. Symmetric disk encryption is
not vulnerable to Shor's algorithm in the same way RSA/ECC are; key strength,
password entropy, recovery paths and asymmetric key wrapping matter.

## Deliberate non-goals

No automatic remediation, package installation, privilege escalation, broad
filesystem scanning, private-key extraction, listening service, telemetry, or
automatic network scanning. No claims about firmware, Secure Boot, browser
traffic, package signing, DNSSEC, HSMs, containers, remote KMS, cloud accounts,
other users, every installed library, or every application. These areas are
outside the report's observation-based scope.

New/experimental algorithm names are **not** recognized by substring alone.
Update the reviewed allowlists as standards and implementations evolve.

## Development

```sh
python3 -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

Tests use standard-library `unittest` and mocked platform/command evidence.
Native execution on each target OS is still required to validate its particular
tool versions, permissions, and service configuration.

## Sources

- [OpenBSD project](https://www.openbsd.org/)
- [OpenBSD innovations](https://www.openbsd.org/innovations.html)
- [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html)
- [OpenBSD ssh-keygen manual](https://man.openbsd.org/ssh-keygen)
- [OpenBSD sshd manual](https://man.openbsd.org/sshd)
- [OpenSSL algorithm inventory](https://docs.openssl.org/3.5/man1/openssl-list/)
- [OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [NIST FIPS 203, 204, and 205](https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved)

## Author and license

Dmitry Kalashnikov ([dvk@klimb.com](mailto:dvk@klimb.com)).
Released under the [BSD 3-Clause License](LICENSE).
