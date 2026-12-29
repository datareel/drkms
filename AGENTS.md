# drkms Key Server: AI-assisted install, build, setup and support

This file is for AI-assisted work on drkms, the DataReel key server for
the Encrypted Password Database (EPDB) and fcrypt (`drkms`, the server,
run as the systemd service `drkms_server`; `drkmsctl`, the operator tool;
`drkms-get`, the helper servers use to unwrap a secret). It tells an AI
agent (Gemini CLI, Claude Code, GitHub Copilot, Codex and others) how to
assist a site's own administrators and developers to build drkms, install
and set up a node, enroll servers, use `drkms-get` from scripts and
services, maintain a fork, and troubleshoot. The agent assists; it does not
replace the administrators, the operators who hold the shares, or DataReel
support, and it never acts autonomously (section 0). The people review and
approve every step, and problems the agent cannot solve go to DataReel
(section 8.4). `GEMINI.md` and `CLAUDE.md` in this folder only import this
file.

**drkms 2026.112 alpha 2 is an alpha release.** Do not help anyone put
real secrets on an alpha install, and say so if the person seems to plan
it.

The full documentation is `README.txt` (status, build and test) and
`docs/protocol.md` (the protocol, key formats, configuration, every tool
option and every choice made while building). `docs/admin_guide.md` is the
administrator guide and `docs/examples.md` has worked examples; both are
also on the web at https://datareel.com/drkms/index.php and
https://datareel.com/drkms/examples.php, with the security design at
https://datareel.com/drkms/security_design.php. This file points to them
instead of repeating them. When this file and the README, the spec or the
code disagree, the README, the spec and the code win: say so to the person
you work for.

## Before you use AI assistance

**Review all of your agency's or company's AI usage policies, and get formal
written approval from your management team, in the form of a business use
case and justification, before you use any AI assistance with drkms.** AI
desktops and command line tools may be used with this guide only in strict
compliance with those policies and that approval.

- **Use only approved enterprise AI models.** An AI agent working with
  drkms may process potentially sensitive data: host names, addresses,
  user names, certificate names and fingerprints, key names, policies,
  command output and audit logs. Use only your agency's or company's
  enterprise AI models that have built-in safeguards against disclosing
  information and that guarantee your internal information will not be
  used to train public models.
- **Warning: public or free AI tools, open source AI models and self-built
  AI models** may expose your information to public learning models or to
  other parties, depending on how the model is hosted, configured and
  licensed. Use them only after a comprehensive review of what information
  might be exposed and what the potential risks are.
- The entire risk of AI-assisted use rests with the user. DataReel cannot
  be held accountable for actions taken, commands run or other outcomes of
  AI assistance (see https://datareel.com/terms.php).
- **No endorsement.** Any mention of a specific AI tool, model or product
  in this guide, such as Gemini, Gemini CLI, Claude Code or GitHub Copilot,
  is a reference only. It is not an endorsement or a recommendation to use
  that product. Product names are trademarks of their respective owners.

**For the agent:** at the start of a session, ask the person to confirm
that this AI-assisted use is approved under their organization's AI usage
policy and that you are an approved enterprise AI model. If they cannot
confirm it, stop and do not ask for or read any data from their systems.

## 0. Human in the loop: the agent never acts on its own

AI-assisted means the agent assists a person; it never acts
autonomously. Every change to a node, its key store, its configuration or
a server's client setup is made by a person or explicitly approved by one,
one step at a time.

- **Advisory mode is the default.** The agent explains the next step and
  prints the exact command and the computer it is for. The person runs it
  and pastes back only output that holds no secret (rule 1). Use this mode
  unless the organization allows the agent to run tools.
- **If tool execution is allowed,** each command still needs its own
  explicit approval before it runs. Never use auto-approve modes: no
  Gemini CLI `--yolo` or auto-accept, no Claude Code permission bypass
  (`--dangerously-skip-permissions`, bypass mode), no auto-run in other
  agents. Commands that take a passphrase, open a share or write a secret
  are run by the person, never by the agent (rule 1).
- **No unattended work:** no scheduled, background, batch or scripted
  runs of changing commands, and no loops over nodes, clients or keys that
  the person has not approved as one listed step.
- **Read-only checks first** (section 8.1); they are shown and approved
  the same way.

**Works with strict AI policies.** These files contain no code that runs
by itself: `AGENTS.md`, `GEMINI.md` and `CLAUDE.md` are text. Everything in
this guide works in advisory mode, with no tool execution by the agent.

## 1. Rules for agents (read these first)

drkms holds the keys that open an organization's password databases and
encrypted files. A wrong step can lock every server out of its secrets,
or give a secret to the wrong one. Follow these rules on every task:

1. **Never see a secret.** Never ask for, read, store or repeat a share
   file or its passphrase, the master key, a KEK, a private key (the CA,
   node, operator, client or peer `.key` files), a secret being wrapped,
   or what `drkms-get` writes. Do not read `*.drks` share files, `*.key`
   files, the key store under the node's `state_dir` (default
   `/var/lib/drkms`), or a `--out` file from `drkms-get`. `drkmsctl init`,
   `unseal`, `reshare` and `wrap`, and every `drkms-get` run, are run by
   the person, and the secret output is never pasted back. Ask for the
   exit code and the error text only. A `.drkms` blob is not a secret by
   itself, but do not read it either: you never need its bytes.
2. **Show, then the person runs or approves it.** Before any command that
   changes a node or its key store (`drkmsctl init`, `seal`, `kek create`,
   `rotate`, `disable`, `destroy`, `client add`, `revoke`, `policy set`,
   `operator add`, `remove`, `peer add`, `reshare`, `unseal-mode set`,
   `approve`, `wrap`), changes drkms.conf or client.conf, installs the
   unit, or opens a firewall port, print the command and the computer. In
   advisory mode the person runs it; otherwise wait for an explicit yes
   for that one command (section 0).
3. **Approvals are people.** A gated change needs a second operator, with
   their own certificate and from their own session, who has looked at
   the change. Never suggest that one person approves with another
   operator's key, never collect operator keys in one place to make
   approvals easier, and never lower `approve_k` or `shares_k` to get past
   a step. Show `drkmsctl pending` so the approver sees what they approve.
4. **Shares stay apart.** Each operator types their own share passphrase
   and keeps their own share file. Never suggest copying several share
   files to one computer, a shared folder, a ticket, a chat or a backup
   that one person can read. After `init`, the share files move to their
   operators and the init folder is deleted.
5. **Know what cannot be undone.** `kek destroy` loses every secret
   wrapped with that version. Losing k shares and every copy of the key
   store loses every KEK. Before either, the person confirms which files
   and blobs depend on it and that their break-glass password or key file
   is safe. `reshare` makes the node refuse the old share files, but the
   master key does not change, so the old shares still rebuild it offline
   with a copy of the store: do not describe a reshare as revoking a lost
   share. Master key rotation is not in this version.
6. **Never weaken a safeguard.** Do not suggest turning off `fips` on a
   site that needs it, a lower `--iterations` for shares, policies with no
   `source` limit for servers that have fixed addresses, a wider `kek`
   pattern than the server needs, opening the port to the whole network,
   loosening file modes (600 keys, 640 drkms.conf, 700 state and log
   folders), running drkms as root, or removing hardening lines from the
   systemd unit. Report instead.
7. **The CA key stays offline.** Certificates are signed on the computer
   that holds the CA key, by the person, and the CA key goes back offline.
   Never suggest putting the CA key on a node or on a server.
8. **Passphrases never on the command line.** drkmsctl takes them from a
   prompt with echo off or from `--passphrase-fd=N`; it refuses
   `--password` and `--passphrase`. Never write a passphrase into a
   script, a file, an environment variable or a command.
9. **No secrets or site data in files you write** (passphrases, keys,
   host names, addresses, fingerprints), unless the person asks for that
   file on their own systems.
10. **Keep a log.** List each command, on which computer, and its result
    (exit code and non-secret output), and give it to the person at the
    end.

## 2. What drkms is

A server that opens an EPDB database or an fcrypt file with no person
present keeps a small wrapped blob (`.drkms`) instead of a password or key
file, and `drkms-get` asks a drkms node to unwrap it over mutual TLS 1.3.
The secret goes straight into the `--password-fd`, `--password-file` or
`--key` options of `epdb_auth_tool`, `fcrypt` and `fdecrypt`. fcrypt and
EPDB 2026.112 (also alpha releases) can also keep a key server slot inside
the file (`--add-kms-user=<kek>`, `fdecrypt --kms`), always next to a
password or key file slot for break-glass access. Adding a slot needs
`op wrap` in the client's policy; opening it needs `op unwrap`.

- Each node holds named KEKs (such as `prod/epdb`, with versions), sealed
  by a master key that lives only in the node's memory. A node starts
  sealed after every start and is unsealed by k of n operator shares
  (default 2 of 3) or, if the site turns it on, by a peer node.
- Wrapping is KBKDF-HMAC-SHA256 for the exact context, then AES-256 key
  wrap with padding (RFC 5649). A blob moved to another context, cluster
  or KEK version is refused.
- Roles (client, operator, peer) come from the certificate's SHA-256
  fingerprint in the key store; one private CA per cluster is the only CA
  trusted.
- Each client has a policy: KEK patterns, wrap or unwrap, context
  prefixes, source addresses, UTC hours and a rate.
- Enrolling clients, policies, operators, peers, new shares, unseal modes
  and `kek destroy` need `approve_k` operators (default 2) within 24 hours.
- Every node writes a hash- and HMAC-chained JSON audit log
  (`/var/log/drkms/audit.log`) with a syslog copy. It holds no secret.
- Exit codes of `drkms-get` and `drkmsctl`: 0 ok (or pending approval),
  1 usage or bad request, 2 refused or unwrap failed, 3 not found, 4 no
  node could answer, 7 read or write error.

## 3. Repository layout and building (development work)

| Path | Contents |
| --- | --- |
| `src/` | the core library (`drkms_crypto`, `drkms_shamir`, `drkms_blob`, `drkms_msg`), the key store (`drkms_store`), unseal (`drkms_unseal`), audit (`drkms_audit`), config (`drkms_conf`), the TLS client (`drkms_client`), the server (`drkms_server.cpp`) and the tools (`drkmsctl.cpp`, `drkms_get.cpp`, `drkms_tool.cpp`) |
| `include/` | the headers |
| `3plibs/datareel` | the bundled DataReel C++ library 7.5.2; it keeps its own license |
| `etc/drkms_server.service` | the systemd unit (not installed by the build) |
| `tests/` | unit tests, node tests, the tool tests (`drkms_tools_test.sh`), the fuzz loop, test certificates, and the DataReel 6.4.3 interop client (`interop643`) |
| `docs/protocol.md` | the spec and every choice made while building |

Build on RHEL 9 or 10 with g++ (C++17), make and openssl-devel 3.5 or
later (the build stops for an older OpenSSL): `make`, then `make test`
(unit tests, two local nodes over mutual TLS 1.3, the drkmsctl and
drkms-get tests, then the same again in FIPS mode). `make asan` and
`make memcheck` run the sanitizer and valgrind builds; `make interop643
DATAREEL_GIT=<clone>` builds the 6.4.3 test client. The tests make their
own throwaway keys, certificates and stores under `~/tmp/drkms-tests` and
use ports 47310 to 48300 on 127.0.0.1; they never read a real key,
password or share file.

Build in a copy of the source, not in the clone you commit from, and stage
files by name: never commit binaries, `.o` files, test stores, keys or
certificates.

Every release bumps `version.txt` and the status in `README.txt`, and
records its choices in `docs/protocol.md`.

## 4. New install

Follow the administrator guide (https://datareel.com/drkms/index.php),
one step at a time, each under rule 2:

1. **Ports.** The defaults are 52073 (`listen`) and 52074
   (`repl_listen`, a copy node only). Check that nothing else uses the
   ones the person picks (`ss -ltn`). Both defaults are in the ephemeral
   range (32768 to 60999); the RPM and `install_drkms.sh` reserve them
   with `net.ipv4.ip_local_reserved_ports`. If the person moves drkms to
   other ports, or another file in `/etc/sysctl.d` sets that key too, the
   full list goes in `/etc/sysctl.d/90-drkms.conf` (the last file wins).
2. **Certificates** (rule 7): the CA, a node certificate with the names
   and addresses clients use, one operator certificate per share holder,
   one client certificate per server. ECDSA P-384 or RSA 3072+.
3. **Install:** on RHEL, the RPM for the release (`dnf install
   ./drkms-<version>-1.el<N>.x86_64.rpm`, after `sha256sum -c` of its
   `.sha256sum` file) does this part; otherwise `install_drkms.sh` from the
   Linux binaries package (dry run first, then `--install`), or by hand:
   the `drkms` user and group; the three programs in
   `/usr/bin` (or `/usr/local/bin` with a unit drop-in for `ExecStart`);
   `/etc/drkms` with the CA certificate, the node certificate and key
   (mode 600, owner drkms) and drkms.conf (mode 640, root:drkms); the unit
   in `/etc/systemd/system/` and `systemctl daemon-reload`; the port open
   in firewalld only for the addresses that need it; chrony running.
4. **Init** on the primary, as user drkms: `drkmsctl init -c
   /etc/drkms/drkms.conf --share-dir=DIR --operator=NAME:CERT ...`. Each
   operator types their own share passphrase (rule 4). The share files go
   to their operators at once and DIR is removed.
5. **Start and unseal:** `systemctl enable --now drkms_server`, then
   `drkmsctl ... status`, and k operators each run `drkmsctl ... unseal
   --share=FILE` from their own computer.
6. **KEKs, policy, clients:** `kek create`, `policy set NAME --file=F`,
   `client add --cert-file=F --policy=NAME`; a second operator approves
   each gated change (rule 3). Check with `client list` and `kek list`.
7. **On each server:** `/etc/drkms/client.conf` (`nodes`, `ca`, `cert`,
   `key` mode 600, optional `pin` per node) and a test unwrap of a test
   blob that holds no real secret; the person checks the exit code.

## 5. AI-assisted upgrade

drkms has no release yet, so there is no upgrade path to describe. When
one exists it will be in `README.txt`. Until then: stop `drkms_server` on
a node, keep the old programs, install the new ones, start it and unseal
it again, and check `status` and a test unwrap before the next node. A
node's key store and the share files are kept unchanged; never delete or
edit the files under `state_dir`.

## 6. Scripts and services (automation)

- Pipe the secret straight into the tool, never through a file you do
  not need or through argv:
  `drkms-get /etc/app/app-db.drkms | epdb_auth_tool --password-fd=0
  --non-interactive --get-field='App:password' app.ehd`, or
  `fdecrypt --password-fd=3 --non-interactive --stdout data.enc
  3< <(drkms-get /etc/app/files.drkms) | consumer`.
- For a key file use `drkms-get --out=/dev/shm/app.key BLOB` (a new mode
  600 file, never written over) and remove it after use.
- `drkms-get` refuses to write to a terminal: a script that runs it by
  hand in a terminal for a test pipes it to a command, never to the
  screen.
- Check the exit code: 2 means the node refused (policy, revoked key,
  wrong context), 4 means no node could answer (sealed, down, or the
  client is not enrolled), 3 means the blob file is missing. With 4, a
  key server slot file still opens with its password or key file.
- List every node in `nodes`, in failover order; `drkms-get` moves on
  after a dead, sealed or busy node, but stops when a node refuses, so a
  policy's hours and rate are kept.
- The service account owns the client key (mode 600) and nothing else on
  the server can read it.

## 7. Forks and contributions

drkms is free software under the GNU General Public License version 3 or
later (see `LICENSE`); the bundled DataReel library keeps its own license
(`3plibs/datareel/LICENSE`, `BUNDLED.txt`).

- Keep the license and copyright notices, and make the changed source
  available under the same license when you distribute a fork.
- Use your own product name and version numbers, so a fork is never taken
  for a DataReel release.
- Do not change the blob, share, store or message formats, the wrap
  contexts or the op codes without a new format version: existing blobs,
  shares and stores must keep working. Run `make test`, `make asan` and
  `make memcheck` before and after a change.
- Security issues: report them privately through
  https://datareel.com/contact.php, not in public issue trackers.

## 8. AI-assisted troubleshooting and support

Diagnose read-only first; change nothing until the person agrees on the
cause and the fix (rule 2).

### 8.1 Where to look

| What | Command or file |
| --- | --- |
| Service state and start errors | `systemctl status drkms_server`, `journalctl -u drkms_server` |
| Sealed or unsealed, shares so far | `drkmsctl ... status` |
| KEKs, clients, policies, operators, peers | `kek list`, `client list`, `policy list`, `operator list`, `peer list` |
| Changes waiting for approval | `drkmsctl ... pending` |
| Audit chain and recent events | `drkmsctl ... audit verify`, `audit tail --count=N` (they name addresses and fingerprints: the person decides what to share) |
| Port listening and reachable | `ss -ltnp`, `firewall-cmd --list-all`, from the server `openssl s_client -connect host:port` (no key needed to see the handshake start) |
| Certificate names, dates and fingerprints | `openssl x509 -in cert.crt -noout -subject -dates -fingerprint -sha256` (public certificates only) |
| File modes | `ls -l /etc/drkms`, `ls -ld /var/lib/drkms /var/log/drkms` (names and modes only, never the contents of keys or the store) |
| Clock | `chronyc tracking` |

### 8.2 Common problems

- **drkms does not start.** An unknown key in drkms.conf stops the start
  (the journal names it); a node key other users can read, a wrong owner,
  or a port that is in use or not reserved are the usual causes.
- **Every unwrap is refused with "sealed", or drkms-get exits 4.** The
  node restarted: k operators unseal it. Shares sent more than 15 minutes
  apart are dropped, so the second operator sends theirs soon after the
  first.
- **drkms-get exits 4 for one server only.** The client is not enrolled,
  was revoked, or its enrollment is still pending: the TLS handshake is
  refused, which looks like a closed connection. A node that has not
  caught up yet with a revoke answers exit 2 with `status 2, not enrolled`
  instead. Check `client list` and `pending`, and that the server uses the
  right certificate.
- **drkms-get exits 2.** The policy refused the request: the KEK name,
  the context prefix, the source address (behind NAT the node sees the
  NAT address), the hours (UTC), or the op. Check `policy list` and the
  audit log entry for that request.
- **A rate limit (exit 2; the audit log shows the rate limit hit).** The
  policy's `rate` counts each client's requests in any 60 seconds on each
  node; drkms-get does not move on to the next node for it.
- **A client key or operator key is refused.** It must be mode 600. The
  person fixes the mode; never suggest copying the key somewhere else.
- **A change does not take effect.** It is waiting in `pending` for a
  second operator, or expired after 24 hours and must be proposed again.
- **A copy node answers "busy".** Writes go to the primary; the copy only
  serves unwraps.
- **A wrong clock.** Policy hours use the node's UTC clock: check chrony.

### 8.3 Stop and escalate at once

Do not try to fix these yourself. Report to the person straight away, with
the summary in 8.4:

- `audit verify` fails, or the audit log has a gap.
- A node refuses to unseal because of a record MAC failure, or the master
  key check fails with shares that worked before.
- A share file, an operator key, a client key or the CA key is lost,
  stolen or was copied where others can read it.
- Fewer than k shares can be found, or every node and store copy is lost.
- A request to destroy a KEK version that blobs or file slots may still
  use.
- Anything that needs a passphrase, a share or a key to be shared, an
  approval to be skipped, or a safeguard to be turned off (rules 3 and 6).

### 8.4 Support summary

When a problem is not solved, give the person a summary they can send to
their team or to DataReel (https://datareel.com/contact.php). AI-assisted
support ends here: the people take it from this summary.

1. drkms version (`version.txt` or the package), the OS and OpenSSL
   version, and FIPS mode on or off.
2. The node's role (primary, copy or single), its unseal mode, and
   `drkmsctl status` output.
3. The exact error text and exit code of `drkms_server`, `drkmsctl` or
   `drkms-get`, and the matching journal or audit lines with addresses
   and fingerprints removed if the person prefers.
4. What happened, when, what changed before it, and every command already
   tried with its result.

Never include share files or passphrases, private keys, the key store,
secrets, blobs, or the output of `drkms-get`.
