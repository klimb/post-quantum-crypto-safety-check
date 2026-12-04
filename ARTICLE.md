# Post-quantum crypto is a deployment problem: lessons from OpenBSD and OpenSSH

The useful question is not whether an operating system is "quantum-safe."
It is which cryptographic operation protects which asset, against which
adversary, for how long. A machine can negotiate a post-quantum SSH session,
authenticate it with an Ed25519 host key, terminate classical TLS in a
container, and store the result on an AES-encrypted disk. Those are four
different security claims.

OpenBSD and OpenSSH provide an unusually instructive history of moving
cryptography from research into deployed defaults. The practical lesson is
not to collect algorithm names: upgrade the implementation, remove stale
policy, observe real negotiations, and migrate trust separately.

## 1. What changes under a quantum adversary?

Shor's algorithm threatens RSA, finite-field Diffie-Hellman, and elliptic-curve
cryptography, including X25519 and Ed25519. Classical forward secrecy does
not prevent a future quantum adversary from recovering an ephemeral DH
secret from a recorded handshake. Consequently, **harvest-now, decrypt-later
exposure is already a data-retention problem**, not merely a future incident.

Prioritize channels whose confidentiality lifetime plus migration time could
exceed the time remaining before a cryptographically relevant quantum
computer. This is a planning model, not a prediction of that machine's date.

[NIST's August 2024 standards][nist] separate key establishment, ML-KEM
(FIPS 203), from signatures, ML-DSA and SLH-DSA (FIPS 204/205). A KEM is not
a signature scheme or bulk-data cipher. Standardization also does not imply
that a particular library build or protocol deployment is FIPS-validated.

Hybrid exchanges combine a PQ component with a classical component through
a protocol-defined construction. Their intended protection survives failure
of one component, subject to the construction's assumptions and correct
implementation; concatenating arbitrary secrets is not a migration strategy.
AES is not broken by Shor. Grover's idealized search speedup is a different
threat model, not justification for treating AES-256 disks like RSA-wrapped
data keys.

## 2. Why OpenBSD's history matters

Theo de Raadt founded OpenBSD in 1995, branching from NetBSD. Its lasting
contribution is a development discipline: audit code, simplify interfaces,
reduce privilege, and ship defenses enabled rather than merely available.

[OpenSSH's own history][history] traces its ancestry to Tatu Ylonen's freely
reusable SSH 1.2.12, via Bjorn Gronvall's OSSH. OpenBSD imported the code on
September 26, 1999; OpenSSH 1.2.2 shipped with OpenBSD 2.6 on December 1.
Theo de Raadt, Niels Provos, Markus Friedl, Bob Beck, Aaron Campbell, and
Dug Song contributed to that initial effort. Markus Friedl subsequently
implemented SSH 2 support, shipped with OpenBSD 2.7 in June 2000.

Damien Miller, Philip Hands, and others developed the portable branch.
Separating OpenBSD-native development from portability work let the core
remain tractable while delivering the same protocol implementation to
other Unix systems. OpenSSH is not an unrelated package that OpenBSD happens
to bundle; it is an OpenBSD project whose portable implementation underpins
SSH on FreeBSD, macOS, and Linux.

The surrounding security work matters too. [OpenBSD's record][innovations]
includes OpenSSH privilege separation in 2002, W^X in OpenBSD 3.3,
system-wide PIE defaults in 5.3, and later `pledge`, `unveil`, and kernel
relinking. LibreSSL extended the code-simplification effort to the TLS
library. These controls address exploitation and containment, not quantum
cryptanalysis. They complement sound cryptography; they do not replace it.

The PQ progression shows the same distinction between availability and
deployment:

| Release | Change |
| --- | --- |
| [OpenSSH 8.0, April 2019][ssh80] | Experimental Streamlined NTRU Prime/X25519 hybrid KEX. |
| [8.5, March 2021][ssh85] | Replaced the earlier experiment with `sntrup761x25519-sha512@openssh.com`, still disabled by default. |
| [9.0, April 2022][ssh90] | Made that hybrid the default, addressing recorded-traffic exposure before NIST finalized ML-KEM. |
| [9.9, September 2024; 10.0, April 2025][pq] | Added `mlkem768x25519-sha256`, then made it the preferred default. |
| [10.1, October 2025][pq] | Added client warnings for non-PQ key exchange. |
| [10.6, October 2026][ssh106] | Enabled hybrid `ssh-mldsa44-ed25519` signatures and added server-side weak-crypto warnings. |

The 10.6 signature name drops the earlier experimental `@openssh.com`
suffix; upstream requires regenerating/removing those experimental keys.
The release notes supersede older text on the PQ overview page that still
describes signatures as future work. Historical milestones are not minimum
patch recommendations: deploy a currently maintained, security-patched build.

## 3. Fix SSH policy, then prove what happened

Start with the actual executable, not the OS marketing version:

```sh
command -v ssh
ssh -V
ssh -Q kex
ssh -Q key
```

Upgrade both endpoints where necessary. Audit old `KexAlgorithms` overrides:
a once-careful classical-only hardening list can suppress today's safer
defaults. For peers confirmed to support both listed algorithms, a scoped
client policy can require hybrid KEX:

```sshconfig
Host pq-bastion.example.net
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

This replaces the list and rejects classical-only peers. A `^` prefix would
prefer these algorithms while retaining fallback; `+` appends rather than
prioritizes them. Use only names the installed implementation supports.
Put specific client stanzas before broad defaults and inspect effective
policy: OpenSSH generally uses the first obtained value.

For a controlled server fleet, the same `KexAlgorithms` directive belongs
in the global server configuration, after interoperability testing. Keep
an authenticated session and console recovery available; validate the
actual daemon/configuration before reloading. Test a fresh connection
before closing the recovery session.

Capture a real connection to an authorized host whose host key is already
verified. Disable connection sharing so an old transport is not reused:

```sh
umask 077
ssh -vv -E ssh-debug.log \
  -o ControlMaster=no -o ControlPath=none \
  -o StrictHostKeyChecking=yes user@pq-bastion.example.net true
python3 pq_audit.py --ssh-log ssh-debug.log
```

Check the SSH exit status, successful authentication, and selected KEX in
the log. An offered algorithm is not a selected algorithm; a selected KEX
line alone does not prove the session completed. Exercise bastions,
automation, and each relevant peer class, not just a convenient localhost.
Do not disable host-key checking to make migration tests pass.

Authentication is a second rollout. With supported OpenSSH 10.6-or-newer
builds on both ends, test a **new**, passphrase-protected user identity:

```sh
ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519_pilot
```

Choose an unused filename. Provision its public key through the existing
trusted channel; explicitly select the identity during testing. Host keys,
user keys, SSH certificate CAs, agents, and hardware tokens need separate
compatibility checks. Keep recovery access while migrating trust. RSA-4096,
RSA/SHA-2, and ordinary Ed25519 do not become PQ signatures.

## 4. Four operating systems, four deployment boundaries

The following are administrator-run remediation examples, not actions
performed by the auditor. Updates and service reloads require a maintenance
plan; none of these commands alone certifies a machine.

### OpenBSD: update the integrated base system

On a supported release/architecture with binary patches:

```sh
doas syspatch
doas pkg_add -u
```

`syspatch` maintains the base system; package updates do not upgrade base
OpenSSH. For a newer feature set, follow the release-specific
[upgrade guide][openbsd-upgrade] and `sysupgrade` procedure, including its
reboot and configuration-merge steps. After editing the base daemon's
`/etc/ssh/sshd_config`, validate and reload:

```sh
doas /usr/sbin/sshd -t && doas rcctl reload sshd
```

OpenSSH's PQ capability does not establish PQ support in every LibreSSL
consumer. Inventory the TLS implementation each service actually uses.
For storage, inspect softraid CRYPTO configuration with the relevant
`bioctl`/`disklabel` information and verify volume coverage; `hw.disknames`
is only an inventory. Provision encryption through the documented install
or migration procedure, with tested backups, not an improvised disk command.

### FreeBSD: distinguish base from ports

Update base through the mechanism appropriate to the installation:
`freebsd-update` on systems managed by it, or the documented pkgbase
workflow where applicable. `pkg upgrade` alone does not update a traditional
base installation.

If a newer portable OpenSSH is needed, `pkg install openssh-portable`
provides an alternative. Its usual paths are `/usr/local/bin/ssh`,
`/usr/local/sbin/sshd`, and `/usr/local/etc/ssh/sshd_config`.
The [ports service][freebsd-service] is `openssh`, distinct from base `sshd`.
Stage it on a separate port with explicit configuration and PID-file
separation before changing service ownership; installation is not cutover.

For the **base** daemon, run as root after configuration changes:

```sh
/usr/sbin/sshd -t && service sshd reload
```

Inspect storage with `geom eli status` and, where ZFS is present,
`zfs get -r encryption,keyformat,keylocation pool`. Audit unencrypted
datasets, swap, backups, and recovery material separately. A single GELI
provider or encrypted dataset does not establish complete coverage.

### macOS: a Homebrew binary is not a system replacement

Keep macOS updated for Apple's SSH and platform security fixes. Where
Homebrew is approved, install an independent current client/TLS CLI:

```sh
brew install openssh openssl@3
"$(brew --prefix openssh)/bin/ssh" -Q kex
python3 pq_audit.py --openssl "$(brew --prefix openssl@3)/bin/openssl"
```

Use `brew upgrade` for already-installed formulae. Explicit paths avoid
confusing Apple and Homebrew executables. The auditor resolves `ssh` and
`sshd` through `PATH`; selecting `--openssl` changes neither of them.
Likewise, installing a client does not replace the daemon behind macOS
Remote Login. Manage that service through the OS, and verify its actual
negotiations from another machine.

Check `fdesetup status`. If FileVault is disabled, enable it in System
Settings after arranging recovery-key custody. Hardware-backed storage
encryption and FileVault's credential protection are distinct properties.
Review external disks and backups independently.

### Linux: update the service and its real runtime

For Debian/Ubuntu, run as root:

```sh
apt update
apt install --only-upgrade openssh-client openssh-server openssl
/usr/sbin/sshd -t && systemctl reload ssh
```

On Fedora/RHEL-family systems, use the distribution's `dnf` workflow for
OpenSSH/OpenSSL packages and the `sshd` service name. A supported older
distribution may need a release upgrade or vendor-supported alternative
for newer algorithms; version strings alone miss backports.

Check distribution crypto policies, included SSH snippets, and service
arguments before overriding configuration. A host upgrade does not update
a statically linked application or container image: rebuild/redeploy those
consumers too.

Use `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT` and `cryptsetup status` for active
mappings; inspect LUKS headers on the correctly identified backing devices.
Audit cipher/key sizes, keyslots, KDF parameters, recovery keys, and coverage.
AES-XTS has two component keys, so a reported aggregate key length is not
directly a single AES key's security strength.

## 5. TLS needs its own negotiation evidence

[OpenSSL 3.5][openssl-groups] introduced hybrid TLS groups including
`X25519MLKEM768`. A capable CLI does not upgrade a browser, Python's linked
TLS library, a reverse proxy, or an application's custom group policy.
Upgrade/configure the actual TLS terminator and clients, then test their
normal negotiation. Larger key shares also merit middlebox and latency tests.

For an authorized endpoint, this deliberately restricted test checks
interoperability with one hybrid group, using an appropriate trust store:

```sh
openssl s_client -connect service.example.net:443 \
  -servername service.example.net -verify_hostname service.example.net \
  -verify_return_error -tls1_3 -groups X25519MLKEM768 </dev/null
```

Confirm verification and the selected group. A successful forced test proves
support, not the production default. Compare it with the auditor's
default-policy `--tls` probe. Never bypass certificate verification to get
a positive result. TLS 1.3, an AES-256 cipher suite, and a classical
certificate chain can coexist with either classical or hybrid KEX;
certificate/CA migration remains separate.

## 6. Use this tool as an evidence collector

Clone [the repository][repo], enter it, and use Python 3.10 or newer.
There are no pip dependencies:

```sh
python3 pq_audit.py
python3 pq_audit.py --format json --output baseline.json
python3 pq_audit.py --ssh-log ssh-debug.log \
  --certificate server.pem --tls service.example.net:443
python3 pq_audit.py --fail-on action
```

The text report leads with **PROBLEMS AND SOLUTIONS**: immediate
key-exchange/storage issues, authentication migration work, then observed
capabilities. JSON schema version 2 supplies findings, counts, and ordered
`next_steps`. Retain before/after reports and evidence for representative
connections.

`pq_ready` applies to one finding, never the machine. `--fail-on action`
exits 1 for action findings, but not every review item. Unknown findings
are omitted from reports; incomplete checks emit stderr diagnostics.
`--fail-on unknown` additionally fails on internal unknowns, including
deliberately unexamined areas. Default exit 0 means report generation,
not a security pass.

Two boundaries matter operationally. The auditor checks config-free SSH
client defaults, deliberately avoiding `Match exec`; it does not evaluate
your effective client configuration. Its `sshd -G` probe examines on-disk
configuration, not the live service or every `Match` context.

The signature allowlist recognizes OpenSSH 10.6's `ssh-mldsa44-ed25519`
and the earlier experimental `ssh-mldsa44-ed25519@openssh.com`. Recognition
does not make those key formats interchangeable or remove the experimental
key migration requirement. Unrecognized names remain unknown, not proof of
classical cryptography; verify them against upstream and the actual build.

Only `--tls` initiates network connections. Certificates must be individual
public PEM files; `--key-dir` replaces default public-key directories.
The tool does not inspect private keys or apply fixes. `--output` creates
owner-only files and refuses existing paths; protect debug logs and stderr
captures too. See the [README](README.md) for complete CLI semantics.

The finish line is evidence: deployed hybrid exchanges on sensitive paths,
a tested authentication migration, mapped storage/key-management exposure,
and repeatable verification. OpenBSD's strongest lesson is that a security
feature becomes useful when it survives integration and reaches the default
path users actually take.

[nist]: https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved
[history]: https://www.openssh.org/history.html
[innovations]: https://www.openbsd.org/innovations.html
[ssh80]: https://www.openssh.org/txt/release-8.0
[ssh85]: https://www.openssh.org/txt/release-8.5
[ssh90]: https://www.openssh.org/txt/release-9.0
[pq]: https://www.openssh.org/pq.html
[ssh106]: https://www.openssh.org/txt/release-10.6
[openbsd-upgrade]: https://www.openbsd.org/faq/upgrade.html
[freebsd-service]: https://github.com/freebsd/freebsd-ports/blob/main/security/openssh-portable/files/openssh.in
[openssl-groups]: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
[repo]: https://github.com/klimb/post-quantum-crypto-safety-check
