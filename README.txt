drkms: DataReel key server, version 2026.112 alpha 3 (phase 1, milestone 3)

drkms is a self-hosted key server for DataReel's Encrypted Password
Database (EPDB) and fcrypt. A server keeps a small wrapped blob instead
of a password or key file; the drkms-get helper asks a drkms node to
unwrap it and pipes the secret into the existing -fd options. The full
design is docs/protocol.md (the accepted phase 1 spec).

Administrators start with docs/admin_guide.md (install, setup, daily
work, troubleshooting) and docs/examples.md (worked examples, including
a full two-node test cluster).

License: GNU GPL v3 or later (LICENSE). The bundled DataReel 7.5.2
library in 3plibs/datareel keeps its own license (3plibs/datareel/LICENSE,
3plibs/datareel/BUNDLED.txt).

STATUS

Milestone 1 is the core library, libdrkmscore.a:

  drkms_crypto  Wrap/Unwrap (KBKDF-HMAC-SHA256 then AES-256 key wrap with
                padding, RFC 5649), HMAC-SHA256, SHA-256, PBKDF2, random
                bytes, the context encodings, a locked and wiped buffer for
                key material, optional FIPS mode (OpenSSL FIPS provider only)
  drkms_shamir  k-of-n splitting of the 32-byte master key over GF(2^8)
  drkms_blob    the DRKW wrapped secret blob and its armor, the DRKS
                operator share file
  drkms_msg     the DRKQ/DRKR message body codec and its parsing rules

Milestone 2 adds the key server:

  drkms_store   the key store on DataReel's gxObjRepl (meta, kek, client,
                policy, operator, peer, nodecfg, pending), fixed record
                layouts, a MAC on every record, the init helper
  drkms_unseal  the unseal channel (ephemeral ECDH P-384, HKDF-SHA384)
  drkms_audit   the hash- and HMAC-chained JSON audit log and its verifier
  drkms_conf    the drkms.conf parser (an unknown key refuses start)
  drkms_client  a mutual TLS 1.3 client for the tests and the tools
  drkms         the server (src/drkms_server.cpp): roles by certificate
                fingerprint, policies, approvals, share and peer unseal,
                replication to a copy node

The record layouts, the unseal transcript, the policy format, the audit
line format and every choice made while building are in docs/protocol.md,
"Milestone 2 additions".

Milestone 3 adds the tools:

  drkmsctl      the admin tool: init (store, MK, share files), unseal,
                seal, status, KEKs, clients, policies, operators, peers,
                reshare, unseal mode, pending and approve, wrap, audit
  drkms-get     the helper servers use to unwrap a blob: client.conf with
                nodes in failover order and optional certificate pins;
                writes the secret to stdout (never a terminal), an fd or a
                new mode 600 file; fcrypt-style exit codes
  etc/drkms_server.service   the systemd unit (the RPM installs it)
  packaging/    the RPM spec, the binaries package installer and README,
                the shipped drkms.conf (ports 52073 and 52074)
  tests/interop643           a client on DataReel 6.4.3 that unwraps from
                a 7.5.2 node (built outside the repo by build643.sh)

Their syntax and choices are in docs/protocol.md, "Milestone 3 additions".
2026.112 alpha 1 (12/28/2026) was the first public release, for testing;
2026.112 alpha 2 (12/28/2026) adds docs/admin_guide.md and
docs/examples.md to the packages, with no change to the programs;
2026.112 alpha 3 adds timed enrollments (client add --for), kek enable,
policy show, what each pending change does, and lets a revoked
certificate be enrolled again.
It is an alpha: do not use it with real secrets. The threat-model review
is in docs/protocol.md; known limits: a reshare does not change the
master key (old shares still rebuild it offline) and there is no master
key rotation yet.

AI-ASSISTED WORK

AGENTS.md is the guide for AI agents that assist administrators and
developers with drkms (GEMINI.md and CLAUDE.md import it): human in the
loop, never autonomous, and the agent never sees a share, passphrase,
private key or secret.

BUILD AND TEST (Linux, RHEL 9 or 10)

Needs g++ with C++17, make and openssl-devel 3.5 or later (the build
stops with an error for an older OpenSSL). Build in a copy of the
source, not in the clone you commit from.

  make            libdrkmscore.a, drkms, drkms-testhooks and the test
                  programs, in build/
  make test       build and run the unit tests, the node tests (two local
                  nodes over real mutual TLS 1.3) and the drkmsctl and
                  drkms-get tests (default provider, then again in FIPS
                  mode)
  make interop643 DATAREEL_GIT=~/git/datareel
                  build the DataReel 6.4.3 interop client from the clone's
                  6.4.3 tag (git archive, read only) under
                  ~/tmp/drkms-tests/dr643, then run the tool tests with it
  make asan       AddressSanitizer and UndefinedBehaviorSanitizer build;
                  runs the tests and a 100000-input decoder fuzz loop
                  (needs the libasan and libubsan packages)
  make memcheck   the unit tests and fuzz loop with UndefinedBehavior-
                  Sanitizer in trap mode under valgrind, for systems
                  without the sanitizer runtime, then the node and tool
                  tests with both nodes under valgrind
  make clean

The tests make their own throwaway keys, certificates and stores, in
memory and under ~/tmp/drkms-tests. They never read a real key, password
or share file. The tests use ports 47310 to 48300 on 127.0.0.1.
