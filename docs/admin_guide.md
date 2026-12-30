# drkms administrator guide

drkms 2026.112 alpha 3, the DataReel key server for the Encrypted Password
Database (EPDB) and fcrypt. **This is an alpha release: do not use it with
real secrets.** Worked examples with real command output are in
`examples.md`; the protocol, the key formats and every design choice are in
`protocol.md`; AI-assisted work is covered by `AGENTS.md`. On a system with
the RPM these files are in `/usr/share/doc/drkms`. The same guide is on the
web at https://datareel.com/drkms/index.php.

Contents

1. What drkms does
2. Requirements
3. Install
4. Certificates
5. drkms.conf
6. Initialize the cluster
7. Start, unseal, seal and status
8. KEKs
9. Policies
10. Clients
11. Approvals
12. Wrapping secrets and drkms-get
13. Key server slots in fcrypt and EPDB files
14. Operators and new shares
15. Peers and unseal modes
16. Replication: a primary and a copy node
17. Audit log
18. Backup and recovery
19. FIPS mode
20. Upgrades
21. Troubleshooting
22. Command reference
23. Known limits of this release

## 1. What drkms does

A server that opens an EPDB database or an fcrypt file with no person
present usually keeps the password or key file on its own disk, so a copy
of that disk gives the secret away. With drkms the server keeps a small
wrapped blob, or the file itself keeps a key server slot, and a drkms node
unwraps it on request after checking who is asking, from where, for which
key and how often.

| Program | Runs on | What it is |
| --- | --- | --- |
| `drkms` | each key server node | the server, run by systemd as `drkms_server.service` under the user `drkms` |
| `drkmsctl` | an operator's computer or the node | the operator tool: init, unseal, keys, policies, clients, approvals, wrap, audit |
| `drkms-get` | each server that needs a secret | unwraps a `.drkms` blob and writes the secret to a pipe, a file descriptor or a new mode 600 file |
| `fcrypt`, `fdecrypt`, `epdb_auth_tool` 2026.112 (alpha) | servers and workstations | open a file or database through its key server slot (`--kms`) |

How the keys fit together:

- Each node holds named **KEKs** (key encryption keys) such as `prod/epdb`,
  each with versions. A KEK never leaves the node.
- Every KEK is sealed by the **master key**, which exists only in the
  node's memory. A node starts **sealed** after every start and reboot.
- **Operators** unseal a node with k of n **share files** (2 of 3 by
  default), each protected by its own passphrase. With k shares the node
  rebuilds the master key and is **unsealed**.
- **Clients** (servers) are enrolled by their certificate. Each has a
  **policy**: which KEKs, which operations, which contexts, from which
  addresses, at which hours and how often.
- Changes such as enrolling a client need a **second operator's
  approval**.
- Every node writes a chained **audit log** of every request.

Roles come from the SHA-256 fingerprint of the caller's certificate in the
key store, never from its name. One private CA per cluster signs every
certificate and is the only CA trusted.

Ports (set in drkms.conf):

| Port | Key | Used for |
| --- | --- | --- |
| 52073 | `listen` | unlocks, administration and peer unseal (every node) |
| 52074 | `repl_listen` | replication into a copy node (copy nodes only) |

Both are in the Linux ephemeral port range (32768 to 60999). The RPM and
`install_drkms.sh` reserve them with `net.ipv4.ip_local_reserved_ports` so
an outgoing connection cannot take them before drkms starts.

## 2. Requirements

- **Server:** Linux x86_64. RHEL 10; RHEL 9.7 or later (OpenSSL 3.5); RHEL 8
  (the `rhel8_openssl35` build has OpenSSL 3.5.9 built in and no FIPS
  provider). The RHEL 8 build also runs on other distributions with glibc
  2.28 or later.
- **Clients:** `drkms-get` on Linux; fcrypt and EPDB 2026.112 (alpha releases) on
  Linux and Windows for key server slots.
- **Time:** chrony or another NTP client on every node. Policy hours use
  UTC from the node's clock.
- **Firewall:** the `listen` port open only to enrolled servers, operators
  and peer nodes; on a copy node, the `repl_listen` port open only to its
  primary.
- **People:** at least `shares_n` operators (3 by default), each with their
  own computer, certificate and share file.

## 3. Install

Check every download first: `sha256sum -c FILE.sha256sum`.

### From the RPM (RHEL 8, 9 and 10)

    sudo dnf install ./drkms-2026.112-3.el10.x86_64.rpm     # or .el9, .el8

The RPM makes the `drkms` user and group and installs:

| Path | What |
| --- | --- |
| `/usr/bin/drkms`, `drkmsctl`, `drkms-get` | the programs |
| `/usr/lib/systemd/system/drkms_server.service` | the unit (not enabled or started) |
| `/etc/drkms/drkms.conf` | a commented config, mode 640 root:drkms, kept on upgrade |
| `/etc/drkms/operators/` | for the operators' certificates |
| `/var/lib/drkms`, `/var/log/drkms` | key store and audit log, mode 700 drkms |
| `/usr/lib/sysctl.d/90-drkms.conf` | reserves ports 52073-52074 |
| `/usr/share/doc/drkms` | this guide, the examples, the spec, `client.conf.example` |

It does not open a firewall port or run `drkmsctl init`, and it does not
restart the node on an upgrade, because a restarted node starts sealed.

On a server that only needs `drkms-get`, the same RPM works: leave the
service disabled.

### From the Linux binaries package

    tar xzf drkms_2026_112_alpha3_rhel_8_9_10_binaries.tar.gz
    cd drkms_2026_112_alpha3_rhel_8_9_10_binaries
    ./install_drkms.sh              # dry run: shows the build it picks, checks its sha256 files
    sudo ./install_drkms.sh --install

It installs the programs in `/usr/local/bin`, the unit in
`/etc/systemd/system` with a drop-in for `/usr/local/bin`, the `drkms`
user, `/etc/drkms`, `/var/lib/drkms`, `/var/log/drkms` and
`/etc/sysctl.d/90-drkms.conf`. Set `DRKMS_BUILD=rhel10`, `rhel9` or
`rhel8_openssl35` to choose the build yourself. If the RPM is installed it
stops: upgrade with the RPM.

### From source

    tar xzf drkms-2026.112-alpha3.tar.gz && cd drkms-2026.112-alpha3
    make            # needs g++ (C++17), make and openssl-devel 3.5 or later
    make test       # unit, node and tool tests, then again in FIPS mode

The programs are in `build/`. `etc/drkms_server.service` and the files in
`packaging/` are what the packages install.

### Ports and firewall

    sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=10.0.20.0/24 port port=52073 protocol=tcp accept'
    sudo firewall-cmd --reload

Open the port only to the networks that need it. If another file in
`/etc/sysctl.d` also sets `net.ipv4.ip_local_reserved_ports`, the last file
wins: put the full list of reserved ports in `/etc/sysctl.d/90-drkms.conf`
and run `sudo sysctl --system`.

## 4. Certificates

drkms needs one private CA per cluster. Make it on a computer that is not a
node, keep its key offline, and use it only to sign drkms certificates.
Keys are ECDSA P-384 (shown here) or RSA 3072 bits or more.

    umask 077; mkdir -p ~/drkms-ca && cd ~/drkms-ca
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ca.key
    openssl req -x509 -new -key ca.key -subj "/CN=Example drkms CA" -days 3650 -out ca.crt \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

A shell function for the other certificates (node, operators, clients and
peers all use the same profile):

    cert() {  # name [subjectAltName]
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key"
      openssl req -new -key "$1.key" -subj "/CN=$1" -out "$1.csr"
      printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' > "$1.ext"
      [ -n "$2" ] && printf 'subjectAltName=%s\n' "$2" >> "$1.ext"
      openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 \
        -extfile "$1.ext" -out "$1.crt"
      rm -f "$1.csr" "$1.ext"; chmod 600 "$1.key"
    }
    cert kms1 "DNS:kms1.example.com,IP:10.0.10.11"   # a node: every name and address clients use
    cert kms2 "DNS:kms2.example.com,IP:10.0.10.12"
    cert op1; cert op2; cert op3                     # one per operator
    cert app1                                        # one per client server

On RHEL 8, make the CA with these `-addext` options and no config file
that adds `basicConstraints` again: the system OpenSSL 1.1.1 `v3_ca`
section adds a second one, and drkms (OpenSSL 3.5) then refuses the CA.

A certificate's fingerprint, which drkms uses as its identity:

    openssl x509 -in app1.crt -noout -fingerprint -sha256

Who holds what:

| File | Goes to | Mode |
| --- | --- | --- |
| `ca.crt` | every node, operator and client | 644 |
| `ca.key` | offline, never on a node | 600 |
| `kmsN.crt`, `kmsN.key` | that node, `/etc/drkms/node.crt` and `node.key` (owner drkms) | 644, 600 |
| `opN.crt`, `opN.key` | that operator only; `opN.crt` also to the node for init | 644, 600 |
| `appN.crt`, `appN.key` | that server; `appN.crt` to the operator who enrolls it | 644, 600 |

Renewing: sign a new certificate, enroll the new one (`client add`,
`operator add`) and revoke or remove the old one. The identity is the
fingerprint, so a renewed certificate is a new identity.

## 5. drkms.conf

`/etc/drkms/drkms.conf`, mode 640, root:drkms. One `key value` per line,
`#` comments. An unknown key stops the start.

| Key | Default | Meaning |
| --- | --- | --- |
| `node_name` | host name | this node's name in the cluster |
| `listen` | `:52073` | address and port for unlocks, admin and peer unseal |
| `cert`, `key` | `/etc/drkms/node.crt`, `/etc/drkms/node.key` | node certificate and key (key mode 600, owner drkms) |
| `ca` | `/etc/drkms/ca.crt` | the cluster CA, the only CA trusted |
| `state_dir` | `/var/lib/drkms` | key store and status files |
| `audit_log` | `/var/log/drkms/audit.log` | the audit log |
| `audit_syslog` | `on` | a copy of each audit line to syslog (authpriv) |
| `unseal` | `shares` | `shares`, `peer` or `peer,shares`; read only by `drkmsctl init` |
| `shares_k`, `shares_n` | 2, 3 | shares needed to unseal, shares made; read only by init |
| `approve_k` | 2 | operators needed for a gated change; read only by init |
| `peer` | none | peer nodes to ask for peer unseal, `host:port`, comma separated |
| `peer_unseal_wait` | 120 | seconds to wait for a peer before waiting for operators |
| `repl_role` | `none` | `primary`, `copy` or `none` |
| `repl_copy` | none | on a primary: the copy's `repl_listen` address |
| `repl_listen` | `127.0.0.1:52074` | on a copy: where replication arrives |
| `repl_peer_cn` | none | on a copy (required): the primary's certificate CN |
| `max_clients`, `max_handshakes` | 32, 16 | open sessions and handshakes in progress |
| `rate_default` | 60 | requests per client in any 60 seconds when its policy sets none |
| `fips` | `off` | `on`: the OpenSSL FIPS provider only (section 19) |

A single node:

    node_name kms1
    listen    10.0.10.11:52073

The other keys keep their defaults. Section 16 shows a primary and a copy.

## 6. Initialize the cluster

Once, on the first (primary) node, with no key store yet, as the user
drkms. Copy the operators' certificates to `/etc/drkms/operators/` first.

    sudo -u drkms drkmsctl init -c /etc/drkms/drkms.conf \
      --share-dir=/var/lib/drkms/init-shares \
      --operator=op1:/etc/drkms/operators/op1.crt \
      --operator=op2:/etc/drkms/operators/op2.crt \
      --operator=op3:/etc/drkms/operators/op3.crt

init makes the cluster ID and the master key, splits it into `shares_n`
shares and writes `share-1.drks` to `share-N.drks` (mode 600, in a mode 700
folder). Each share asks for its own new passphrase, twice, of at least 8
characters: let each operator type their own. Then:

    sudo sh -c 'ls -l /var/lib/drkms/init-shares'
    # give share-1.drks to op1, share-2.drks to op2, share-3.drks to op3,
    # each over a channel only they can read, then:
    sudo rm -rf /var/lib/drkms/init-shares

Never keep k shares together, in a backup or anywhere else. Other init
options: `--peer=NAME:CERT:ADDR[,ADDR]` (peer nodes, section 15),
`--node-mode=NAME:MODE` (another node's unseal mode) and
`--iterations=N` (PBKDF2 iterations for the share files, default 600000).
init refuses a store that already exists. A copy node is never
initialized: it gets the store by replication.

## 7. Start, unseal, seal and status

    sudo systemctl enable --now drkms_server

Every `drkmsctl` command but init takes the connection options:

    --node=HOST:PORT     default 127.0.0.1:52073
    --cert=FILE --key=FILE   the operator's own certificate and key (key mode 600)
    --ca=FILE            default /etc/drkms/ca.crt
    --timeout=SEC        default 15
    --passphrase-fd=N    passphrases from fd N, one per line, instead of the prompt
    --fips

A shell function saves typing (examples below use it):

    o() { echo "--node=kms1.example.com:52073 --cert=$HOME/drkms/$1.crt --key=$HOME/drkms/$1.key --ca=$HOME/drkms/ca.crt"; }

Status, then k operators unseal, each from their own computer:

    $ drkmsctl $(o op1) status
    node kms1: sealed, 2 more shares needed
    version drkms 2026.112
    repl primary, store primary, fips off, audit seq 1

    $ drkmsctl $(o op1) unseal --share=share-1.drks
    Passphrase for share file share-1.drks:
    share accepted: 1 more needed

    $ drkmsctl $(o op2) unseal --share=share-2.drks
    Passphrase for share file share-2.drks:
    unsealed

Shares sent more than 15 minutes apart are dropped. `drkmsctl seal`, a
stop, a restart and SIGTERM wipe every key from memory; the node is then
sealed until k operators unseal it again. drkmsctl refuses `--password`
and `--passphrase` options: a passphrase never goes on a command line.

## 8. KEKs

    drkmsctl $(o op1) kek create prod/epdb
    drkmsctl $(o op1) kek list
    {"name":"prod/epdb","version":1,"state":"active","created":1798482083}

| Command | Effect | Approval |
| --- | --- | --- |
| `kek create NAME` | a new KEK, version 1, active | no |
| `kek rotate NAME` | a new active version; the old one becomes decrypt-only | no |
| `kek disable NAME [--version=V]` | a version (or all) stops unwrapping | no |
| `kek enable NAME [--version=V]` | undoes a disable: the newest version is active again, an older one unwraps only | yes |
| `kek destroy NAME --version=V` | the version is gone for good | yes |
| `kek list` | every name, version and state (JSON lines) | no |

After a rotation, blobs and slots wrapped with the old version still open
(decrypt-only); new wraps use the new version. To move a blob to the new
version, wrap the secret again (section 12). To move a key server slot,
rekey the file with fcrypt or EPDB (`kms:<kek>=yes`). Destroy a version
only after nothing uses it: every blob and slot wrapped with it is lost.

Name KEKs by environment and purpose, for example `prod/epdb`,
`prod/fcrypt`, `test/epdb`, and give each client only the names it needs.

## 9. Policies

A policy is a text file; blank lines and `#` comments are skipped, any
other line is an error.

| Line | Meaning | Repeats |
| --- | --- | --- |
| `kek PATTERN` | KEK names the client may use, `fnmatch` patterns such as `prod/*` | up to 8 |
| `op unwrap` | the client may unwrap (drkms-get, `--kms`) | |
| `op wrap` | the client may wrap (needed to add a key server slot with `--add-kms-user`) | |
| `context PREFIX` | the request's context must start with one of these; none means any | up to 8 |
| `source ADDR[/BITS]` | IPv4 or IPv6 address or network the client must connect from; none means any | up to 8 |
| `hours S-E` | UTC hours allowed, S included, E not (0-23, 1-24); none means all day | last one counts |
| `rate N` | requests per client in any 60 seconds (1 to 1000000); none means `rate_default` | last one counts |

A server that only reads secrets:

    # app-servers: unwrap the prod EPDB keys, from the app network only
    kek prod/epdb
    op unwrap
    context app
    source 10.0.20.0/24
    rate 120

A computer an administrator uses to add key server slots to files (it
needs `op wrap`):

    # slot-admin: add and open slots for the prod keys, from one address
    kek prod/*
    op wrap
    op unwrap
    source 10.0.30.5
    hours 13-22
    rate 30

Set and list (setting a policy needs approval):

    drkmsctl $(o op1) policy set app-servers --file=app-servers.policy
    pending approval: change 37dbc0b614cce79cbcf4a891dcbc784f (more operators run: drkmsctl approve 37dbc0b614cce79cbcf4a891dcbc784f)
    drkmsctl $(o op2) approve 37dbc0b614cce79cbcf4a891dcbc784f
    ok
    drkmsctl $(o op1) policy list
    {"name":"app-servers","ops":3,"hours":"0-24","rate":120}
    drkmsctl $(o op1) policy show app-servers
    {"name":"app-servers","keks":["prod/epdb"],"ops":"unwrap","contexts":["app"],"sources":["10.0.20.0/24"],"hours":"0-24","rate":120}

`ops` is 1 for unwrap, 2 for wrap, 3 for both. A client's requests are
checked on every request, in this order: the operation, the KEK pattern,
the context prefix, the source address, the hour (each refusal is status
3, "refused by policy"), then the rate (status 7). Operators are not bound
by policies. Behind NAT the node sees the NAT address: write that in
`source`.

## 10. Clients

    drkmsctl $(o op1) client add --cert-file=app1.crt --policy=app-servers
    pending approval: change 19d017a6ecc8d7c02254eaadf3c3e12a (more operators run: drkmsctl approve 19d017a6ecc8d7c02254eaadf3c3e12a)
    drkmsctl $(o op2) approve 19d017a6ecc8d7c02254eaadf3c3e12a
    ok
    drkmsctl $(o op1) client list
    {"fp":"3ec28bf7e4d1ca72dd0b62d4cc5824cd5f9f30ba9df56806b78b0c70ac2cda47","cn":"app1","state":"active","policy":"app-servers"}

Revoke at once, with no approval, by certificate or fingerprint:

    drkmsctl $(o op1) client revoke --cert-file=app1.crt
    drkmsctl $(o op1) client revoke --fingerprint=3ec28bf7e4d1ca72...

A revoked client is refused on its next request on every node. A copy node
picks up the change within about 2 seconds.

For access that is needed only for a while, give the enrollment a time
(`30m`, `8h`, `2d`; at most 366 days). It runs from the last approval, by
each node's own clock, and then every node refuses the client as if it
were revoked; `client list` shows `expires` (Unix seconds) and the state
`expired`:

    drkmsctl $(o op1) client add --cert-file=app1.crt --policy=app-servers --for=8h

A secret the client already has stays with it: the time limits new
requests, not what a program keeps in memory.

A revoked or expired certificate can be enrolled again with `client add`.
To move a client to another policy or give it a new time, revoke it and
add it again, or set a new version of its policy. (In 2026.112 alpha 1 and
alpha 2 a revoked certificate could not be added again.)

## 11. Approvals

| Change | Approval needed |
| --- | --- |
| `client add`, `policy set` | yes |
| `operator add`, `operator remove`, `peer add`, `reshare` | yes |
| `unseal-mode set`, `kek destroy`, `kek enable` | yes |
| `client revoke`, `kek create`, `kek rotate`, `kek disable` | no, at once |

A gated command prints `pending approval: change ID` and exits 0. It is
applied when `approve_k` operators (the proposer counts as one) have
approved it, each from their own session, within 24 hours.

    drkmsctl $(o op1) pending
    {"change":"37dbc0b614cce79cbcf4a891dcbc784f","op":"PolicySet","approvals":1,"expires":1798568483,"policy":"app-servers","set":{"name":"app-servers","keks":["prod/epdb"],"ops":"unwrap","contexts":["app"],"sources":["10.0.20.0/24"],"hours":"0-24","rate":120}}
    drkmsctl $(o op2) approve 37dbc0b614cce79cbcf4a891dcbc784f

`pending` shows what the change does: the certificate's name and
fingerprint, the policy (in full for `policy set`), the KEK, the address
or the time. Read it before you approve.

The same operator cannot approve twice, the proposer included. An expired
change must be proposed again. An operator cannot be removed if fewer than
`approve_k` would be left.

## 12. Wrapping secrets and drkms-get

An operator wraps the secret once. The context names what the secret is
for; it is bound into the blob, and policies can restrict it by prefix.

    drkmsctl $(o op1) wrap --kek=prod/epdb --context=app1/app-db --out=app-db.drkms
    Secret to wrap (not shown):
    wrote app-db.drkms

The secret (1 byte to 16 KiB) comes from stdin, from `--in-fd=N`, or from a
prompt with echo off. The blob is a new mode 600 file:

    -----BEGIN DRKMS WRAPPED SECRET-----
    RFJLVwABAACJPMPw8jPayC+GZv8LMC+pWTpO44uXmcXCWQUilt68YwAJcHJvZC9l
    ...
    -----END DRKMS WRAPPED SECRET-----

Copy the blob to the server. It is useless without the key server, but
keep it readable only by the service account.

On the server, `/etc/drkms/client.conf` (an unknown or repeated key is an
error):

    nodes   kms1.example.com:52073,kms2.example.com:52073
    ca      /etc/drkms/ca.crt
    cert    /etc/drkms/app1.crt
    key     /etc/drkms/app1.key
    timeout 10
    # pin   kms1.example.com:52073 <SHA-256 of kms1's certificate>
    # fips  off

| Key | Default | Meaning |
| --- | --- | --- |
| `nodes` | none (required) | `host:port`, comma separated, in failover order |
| `ca` | `/etc/drkms/ca.crt` | the cluster CA |
| `cert`, `key` | none (required) | this server's client certificate and key (key mode 600) |
| `timeout` | 10 | seconds per node |
| `pin` | none | `host:port FINGERPRINT`, repeatable: that node must present exactly this certificate |
| `fips` | `off` | `on`: the OpenSSL FIPS provider only |

Use:

    drkms-get [-c /etc/drkms/client.conf] [--fd=N | --out=FILE] BLOB.drkms

    # into EPDB, through a pipe:
    drkms-get /etc/app/app-db.drkms | epdb_auth_tool --password-fd=0 --non-interactive --get-field='App:password' app.ehd
    # into fdecrypt on fd 3:
    fdecrypt --password-fd=3 --non-interactive --stdout data.enc 3< <(drkms-get /etc/app/files.drkms) | consumer
    # a key file for --key=, removed after use:
    drkms-get --out=/dev/shm/app.key /etc/app/keyfile.drkms

drkms-get writes the secret only to stdout (refused when stdout is a
terminal), to `--fd=N`, or to a new mode 600 file with `--out` (never
written over), and wipes it from memory after the write.

**Failover.** drkms-get tries the nodes in order. It moves on after a
refused or timed-out connection, a pin mismatch, or a node that is sealed,
busy or has an internal error, and says so on stderr:

    drkms-get: kms1.example.com:52073: cannot connect to kms1.example.com:52073: ...; trying the next node

It stops at a refusal (bad request, not enrolled, refused by policy, not
found, unwrap failed, rate limited), so a policy is not sidestepped by
asking the next node.

| Exit | Meaning |
| --- | --- |
| 0 | ok |
| 1 | usage, a bad config or a bad request |
| 2 | refused or unwrap failed (policy, revoked, not enrolled, wrong context, changed blob, rate limit) |
| 3 | the blob file was not found |
| 4 | no node could answer (all down, sealed or busy, or the handshake was refused) |
| 7 | read or write error |

## 13. Key server slots in fcrypt and EPDB files

fcrypt and EPDB 2026.112, also alpha releases, can keep a key server
slot (`kms:<kek>`) in the file itself, next to its password or key file slot, which stays the
break-glass way in. They read the same client.conf (`--kms-config=FILE`,
default `/etc/drkms/client.conf`; `%ProgramData%\drkms\client.conf` on
Windows). Adding a slot asks the node to wrap, so the computer that adds
it needs a policy with `op wrap`; the servers that only open the file need
`op unwrap`.

fcrypt:

    fcrypt --password-file=pw.txt --non-interactive --add-kms-user=prod/fcrypt data.enc
    KMS slot kms:prod/fcrypt added to data.enc

    fdecrypt --list-users data.enc
    Username: kms:prod/fcrypt Access: KMS (KEK prod/fcrypt version 1, cluster 4534afef417b985f503e75d6d47df068)

    fdecrypt --kms --non-interactive --stdout data.enc | consumer

EPDB:

    epdb_auth_tool --password-file=pw.txt --non-interactive --add-kms-user=prod/epdb app.ehd
    Added the KMS block kms:prod/epdb to app.ehd: the database also opens with --kms, the password or key file still opens it

    epdb_auth_tool --kms --non-interactive --get-field=App:password app.ehd

`--kms=<kek>` uses only that slot. `--remove-user=kms:<kek>` removes a
slot. A rekey keeps a slot with `kms:<kek>=yes` (wrapped again by the
key server, with the KEK's current version) or drops it with
`drop-kms:<kek>=yes`. Exit code 8 means no key server node could answer:
open the file with its password or key file. A refused request leaves the
file unchanged:

    ERROR: data.enc: KMS node kms1.example.com:52073: status 3, refused by policy, the file was not changed

The fcrypt README ("KMS KEY SLOTS") and the EPDB online help have the full
details.

## 14. Operators and new shares

    drkmsctl $(o op1) operator add --name=op4 --cert-file=op4.crt     # gated
    drkmsctl $(o op1) operator remove --cert-file=op3.crt             # gated
    drkmsctl $(o op1) operator list

New shares, for example after an operator leaves or to change k or n:

    drkmsctl $(o op1) reshare --share=share-1.drks --share=share-2.drks \
      --k=2 --n=3 --share-dir=new-shares                              # gated

drkmsctl opens k current shares (each asks for its passphrase), rebuilds
the master key in its own memory, makes new shares of the same master key
and proposes the change. It writes the new share files only after the node
accepts the proposal; each new share asks for a new passphrase. Once the
change is approved, the node refuses the old share files.

**The master key does not change.** Old shares still rebuild it offline
together with a copy of the key store. A reshare is not a way to revoke a
lost or stolen share; master key rotation is not in this release (section
23).

## 15. Peers and unseal modes

With peer unseal, a restarted node can get the master key from an unsealed
peer instead of waiting for operators. The shipped default is shares only.

    drkmsctl $(o op1) peer add --name=kms2 --cert-file=kms2-peer.crt --address=10.0.10.12   # gated
    drkmsctl $(o op1) unseal-mode set peer,shares --node-name=kms2                          # gated
    drkmsctl $(o op1) peer list

and on kms2, `peer kms1.example.com:52073` in drkms.conf. The unsealed
node sends the master key only to a peer whose certificate is in its peer
table, that connects from one of its listed addresses, whose mode allows
it, and that has not asked in the last 60 seconds; both nodes audit it.
With `peer,shares`, the node waits `peer_unseal_wait` seconds for a peer,
then for operators. Read the security design first: a full copy of a peer
node's disk can ask from that node's address until the peer is removed.

## 16. Replication: a primary and a copy node

The primary replicates its key store to a copy node. Clients list both
nodes; the copy serves unwraps, and every change goes to the primary (the
copy answers changes with status 11, busy).

Primary (`kms1`):

    node_name kms1
    listen    10.0.10.11:52073
    repl_role primary
    repl_copy 10.0.10.12:52074

Copy (`kms2`):

    node_name    kms2
    listen       10.0.10.12:52073
    repl_role    copy
    repl_listen  10.0.10.12:52074
    repl_peer_cn kms1

Open 52074/tcp on kms2 only to kms1. Initialize only the primary. Start the
copy, then the primary. The copy starts sealed, waits for the store to
arrive, and is unsealed by operators (or a peer) like any node:

    $ drkmsctl $(o op1 kms2) status
    node kms2: sealed, 2 more shares needed
    version drkms 2026.112
    repl copy, store copy, fips off, audit seq 1

A client enrolled on the primary can use the copy a few seconds after the
change is applied. Each node keeps its own audit log; logs are not
replicated.

## 17. Audit log

`/var/log/drkms/audit.log` (mode 600), one JSON object per line, with a
copy to syslog (authpriv) unless `audit_syslog off`. It never holds a
secret, a share, a wrapped secret or a key.

    $ drkmsctl $(o op1) audit verify
    audit chain ok: 32 lines

    $ drkmsctl $(o op1) audit tail --count=1
    {"seq":32,"ts":"2026-12-28T18:21:38.122Z","node":"kms1","event":"op","role":"client","fp":"3ec28bf7...","cn":"app1","src":"10.0.20.21:58750","op":"Unwrap","req":"3428133692fa04a3","kek":"prod/epdb","ver":1,"ctx":"app1/app-db","ctx_sha256":"a5d38e6c...","status":0,"prev":"f5fd1b9f...","mac":"db7f2977..."}

Each line carries the MAC of the line before. While the node is unsealed
the MAC is HMAC-SHA256 with a key derived from the master key; while it is
sealed it is a plain SHA-256, covered by an anchor line after the next
unseal. `audit verify` reports the first line that does not check. Treat a
gap or a failed check as a security incident. Ship the syslog copy to your
log server.

## 18. Backup and recovery

There is no key export: KEKs and the master key never leave a node. A
backup is:

- a copy of `/var/lib/drkms` from the primary, taken while drkms is
  stopped or from the copy node's store;
- the share files, each kept by its own operator (never k together);
- the CA key, offline;
- every file's break-glass password or key file, kept where your site
  keeps such secrets.

To rebuild a node: install drkms, put back the config, certificates and
`/var/lib/drkms`, start it, and have k operators unseal it. Losing k
shares and every copy of the store loses every KEK: blobs can no longer be
unwrapped, and files open only with their password or key file slot.

## 19. FIPS mode

`fips on` in drkms.conf (and `--fips` for drkmsctl, `fips on` in
client.conf) loads only the OpenSSL 3.5 FIPS provider, for drkms's own
cryptography and for TLS. Every primitive drkms uses is in the FIPS
provider except Shamir secret sharing, which has no FIPS claim. The RHEL 8
`rhel8_openssl35` build has no FIPS provider: `fips on` does not work with
it.

## 20. Upgrades

One node at a time:

1. Install the new RPM (`sudo dnf upgrade ./drkms-<version>-1.el<N>.x86_64.rpm`)
   or run the new `install_drkms.sh --install`. The RPM does not restart
   the node.
2. When k operators are ready: `sudo systemctl restart drkms_server`, then
   unseal it.
3. Check `drkmsctl status` (the version line) and a test unwrap before the
   next node.

The key store, drkms.conf and the share files are kept. Never edit the
files under `/var/lib/drkms`.

## 21. Troubleshooting

| Symptom | Likely cause and what to check |
| --- | --- |
| drkms does not start | `journalctl -u drkms_server`: an unknown key in drkms.conf, a node key other users can read, a wrong owner, or the port in use |
| every request says sealed; drkms-get exits 4 | the node restarted: k operators unseal it |
| `share accepted: 1 more needed` never reaches unsealed | the shares were more than 15 minutes apart, or a share is from an old set (reshare) |
| drkms-get exits 4 for one server only | the client is not enrolled, its enrollment is still pending, its time ended, or it was revoked: the handshake is refused. `client list`, `pending` |
| drkms-get exits 2, `status 2, not enrolled` | the client was revoked or is not enrolled (seen on a node that has not refused the handshake yet) |
| exit 2, `status 3, refused by policy` | KEK name, operation (`op wrap` for `--add-kms-user`), context prefix, source address (NAT), hours (UTC). The audit log names the request |
| exit 2, rate limited | the policy's `rate`; drkms-get does not move on to the next node for it |
| exit 2, unwrap failed | the blob was changed, or it is for another cluster, KEK or context |
| a change does not take effect | it is still in `pending`, or it expired after 24 hours |
| a copy node answers busy | changes go to the primary |
| a key file is refused | it must be mode 600 and owned by the user that runs the tool |
| fcrypt or EPDB exits 8 | no key server node answered: open the file with its password or key file |

## 22. Command reference

drkmsctl (connection options in section 7):

| Command | Syntax |
| --- | --- |
| init | `init -c drkms.conf --operator=NAME:CERT ... --share-dir=DIR [--peer=NAME:CERT:ADDR[,ADDR]] ... [--node-mode=NAME:MODE] ... [--iterations=N]` |
| status, seal, unseal | `status`, `seal`, `unseal --share=FILE` |
| kek | `kek create NAME`, `kek rotate NAME`, `kek disable NAME [--version=V]`, `kek enable NAME [--version=V]`, `kek destroy NAME --version=V`, `kek list` |
| client | `client add --cert-file=FILE --policy=NAME [--for=TIME]`, `client revoke (--cert-file=FILE \| --fingerprint=HEX)`, `client list` |
| policy | `policy set NAME --file=FILE`, `policy list`, `policy show NAME` |
| operator | `operator add --name=NAME --cert-file=FILE`, `operator remove (--cert-file=FILE \| --fingerprint=HEX)`, `operator list` |
| peer | `peer add --name=NODE --cert-file=FILE --address=ADDR[,ADDR]`, `peer list` |
| reshare | `reshare --share=FILE ... --k=K --n=N --share-dir=DIR [--iterations=N]` |
| unseal-mode | `unseal-mode set MODE --node-name=NAME` (MODE: `shares`, `peer` or `peer,shares`) |
| pending, approve | `pending`, `approve CHANGE_ID` |
| wrap | `wrap --kek=NAME --context=TEXT [--in-fd=N] --out=FILE` |
| audit | `audit verify`, `audit tail [--count=N]` |

drkmsctl exit codes: 0 ok (or pending approval), 1 usage, bad request or
internal error, 2 refused, 3 not found, 4 no node could answer, 7 read or
write error.

drkms-get: `drkms-get [-c FILE] [--fd=N | --out=FILE] BLOB.drkms` (section
12).

drkms: `drkms -c /etc/drkms/drkms.conf`, normally run by systemd. SIGTERM
and SIGINT seal and stop.

## 23. Known limits of this release

- **Alpha.** Do not use it with real secrets. Formats and commands may
  change before a final release.
- **Old shares still rebuild the master key offline.** A reshare makes the
  node refuse old share files, but the master key does not change, and
  there is no master key rotation yet.
- **No HSM or TPM.** Keys are protected by locked memory, the hardened
  systemd unit and file modes. Root on an unsealed node can read its KEKs.
- **No key export,** by design.
- **The server runs on Linux only;** Windows can be a client through fcrypt
  and EPDB.
- `policy list` shows a policy's operations, hours and rate, not its KEK
  patterns, contexts or sources: keep your policy files.

Report a suspected security issue privately through
https://datareel.com/contact.php.
