# drkms protocol and key-format spec (phase 1)

Version 1, 12/27/2026

Version 1, accepted at the threat-model review on 12/27/2026. It turns the settled KMS plan into the bytes on the wire and on disk. Items marked **Review** were decided by the project owner at the gate; everything else follows the plan.

## Scope of phase 1

Phase 1 ships a drkms node that can unwrap secrets for servers, with no change to EPDB or fcrypt files. A server stores a small wrapped blob instead of a password or key file, and `drkms-get` turns the blob back into the secret and pipes it into today's `-fd` options.

| In phase 1 | Later |
| --- | --- |
| drkms server (registered service name drkms\_server), DataReel 7.5.2 | KMS slot inside `.ehd` and `.enc` files (phase 2) |
| Mutual TLS 1.3, fingerprint-checked clients, operators and peer | A primary and a copy node at two sites, client failover drills (phase 3) |
| Key store with KEKs sealed by the master key, crash-safe | DRLB mux |
| Hash-chained, MAC-protected audit log per node, syslog copy | On-premises HSM node, TPM driver (phase 4) |
| `drkmsctl`: init, operators, clients, policies, KEKs, approvals, audit | GUI, help pages, RPMs (phase 4) |
| Unseal by k-of-n operator shares and by peer node | KEK export (not offered at all in phase 1) |
| `drkms-get` helper: unwrap to stdout, an fd or a mode 600 file | Windows client (phase 2) |
| Two-node test pair on one host (primary and copy) |  |

**Settled decisions this spec builds on:** drkms on DataReel 7.5.2 and clients on 6.4.3; GPL v3; repo drkms, service drkms\_server, config drkms.conf, admin tool drkmsctl; one primary node first, a primary and a copy at two sites later; first deployment `unseal=peer,shares`, shipped default `shares`; operator shares k-of-n in drkms.conf, default 2 of 3; a break-glass slot is always required; all ports configurable, unlock default 52073; server Linux only.

## Keys and algorithms

Every key wrap in drkms is one construction: a fresh key derived for the exact context, then AES-256 key wrap with padding. It needs no nonce, every primitive is in the OpenSSL 3.5 FIPS provider, and a wrapped value moved to another context fails its integrity check.

| Key | Size | Where it lives | Protected by |
| --- | --- | --- | --- |
| Master key (MK) | 256-bit | process memory only (mlock, no core dumps) | k-of-n operator shares, or peer unseal |
| KEK, one per name and version (for example `prod/billing` v3) | 256-bit | key store, sealed | `Wrap(MK, "drkms kek", name, version)` |
| Record MAC key | 256-bit | derived at unseal, memory only | KBKDF(MK, "drkms record mac") |
| Audit MAC key | 256-bit | derived at unseal, memory only | KBKDF(MK, "drkms audit", node name) |
| Secret (phase 1: a password or key file; phase 2: the DK) | 1 byte to 16 KiB | the client's blob file | `Wrap(KEK v, "drkms secret", blob header)` |
| Node, client, operator and peer TLS keys | ECDSA P-384 or RSA 3072+ | each party's own mode 600 file | file mode; PKCS#11 later |
| drkms CA key | ECDSA P-384 | offline, with the CA owner | never on a node |

**The construction.** `Wrap(K, label, context, secret)`:

1. `K' = KBKDF-HMAC-SHA256(K, label, context)`, SP 800-108 counter mode, 256-bit output.
2. `out = AES-256-KWP(K', secret)`, SP 800-38F (RFC 5649).

Unwrap derives the same `K'` and fails when the KWP integrity check fails. Each blob header carries a 16-byte random salt inside its context, so two blobs of the same secret differ.

**Other algorithms:** TLS 1.3 only, with `TLS_AES_256_GCM_SHA384` and `TLS_AES_128_GCM_SHA256`; ECDH P-384 with HKDF-SHA384 (SP 800-56C) for the unseal channel; PBKDF2-HMAC-SHA256 with 600000 iterations for share files; HMAC-SHA256 for record and audit MACs; SHA-256 for fingerprints and hash chains. Shamir secret sharing over GF(2^8) splits the MK; it is a splitting scheme, not a FIPS algorithm.

**Review 1 (accepted 12/27/2026):** the plan named plain KW/KWP with the database ID as associated data. KWP has no associated data, so this spec binds the context through the derived key instead.

## Transport and identities

Every connection is mutual TLS 1.3 on one listener, and the caller's role comes from its certificate fingerprint in the key store, never from its CN. drkms builds on `gxStreamServer` (client certificates required, `gxSSL_TLSv1_3`), with `Listener().Accept()` in the accept loop and `Handshake()` in a worker thread, as `gxDatabaseServer` does.

- **One private CA per cluster**, the drkms CA, signs node, client, operator and peer certificates. Its key stays offline. It is the only CA in `SetClientCAFile()`; the system store is never trusted.
- **Roles by fingerprint.** A SHA-256 fingerprint appears in exactly one store table: `client`, `operator` or `peer`. A certificate from the CA that is in no table is closed after the handshake and audited.
- **Allow list.** The TLS allow list holds every enrolled fingerprint, rebuilt from the store at start and after each enrollment. drkms also checks the fingerprint against the store on every request, so a revoke takes effect on the next request without a restart.
- **Clients pin the server** by the drkms CA and, optionally, by each node's certificate fingerprint in client.conf.
- **No 0-RTT and no session resumption**, so a recorded request cannot be replayed.
- **Limits:** `max_clients` 32 sessions, `max_handshakes` 16, 10-second handshake timeout, 30-second request timeout, 64 KiB largest block (`SetMaxBlockSize`).

| Port | Default | Set by | Notes |
| --- | --- | --- | --- |
| Unlock, admin and peer unseal | 52073 | `listen` in drkms.conf | outside the common service ports (2073 is DataReel's gxs-data-port); inside the Linux ephemeral range, so the packages reserve it |
| Replication (copy listens) | 52074 | `repl_listen` in drkms.conf | gxObjRepl's own listener |

**Review 2 (accepted 12/27/2026):** in 7.5.2, `gxObjRepl::Serve()` opens its own listener and cannot take connections handed over from another server, so unlocks (52073) and replication (52074) use separate ports on the copy.

## Wire protocol

Each request and each reply is one gxStream block: the canonical 32-byte `gxBlockHeader`, then a drkms message body of at most 64 KiB. A 6.4.3 client and a 7.5.2 server exchange the same header form on 64-bit Linux; proving that is the first phase 1 test.

**Message body** (all integers big-endian):

| Bytes | Request | Reply |
| --- | --- | --- |
| 4 | magic `DRKQ` | magic `DRKR` |
| 2 | protocol version, 1 | protocol version, 1 |
| 2 | op code | op code, echoed |
| 8 | request id, random from the client | request id, echoed |
| 2 | (none) | status code |
| 2 | field count | field count |
| rest | fields: tag (2), length (4), value | fields, same form |

**Parsing rules:** every length is checked against the bytes left before it is read; a duplicate tag, a field count that does not match, or trailing bytes is status 1. Tags 0x8000 and up are critical: an unknown critical tag is status 1, an unknown other tag is skipped. Text fields are UTF-8 with no NUL; a context is at most 512 bytes, a KEK name at most 128 bytes of `a-z 0-9 / _ . -`, and a secret at most 16 KiB.

**Op codes**

| Op | Name | Who | Needs unsealed | Approval |
| --- | --- | --- | --- | --- |
| 0x0001 | Health | any enrolled | no | none |
| 0x0010 | Unwrap | client (policy `unwrap`), operator | yes | none |
| 0x0011 | Wrap | client (policy `wrap`), operator | yes | none |
| 0x0012 | Rewrap (to the current KEK version, no plaintext out) | client (policy `unwrap`), operator | yes | none |
| 0x0020 | UnsealBegin: get the node's ephemeral unseal key | operator, peer | no | none |
| 0x0021 | UnsealShare | operator | no | none |
| 0x0022 | PeerUnseal: ask an unsealed node for the MK | peer | yes (on the answering node) | none |
| 0x0030 | KekCreate, KekRotate, KekDisable | operator | yes | none |
| 0x0031 | KekDestroy | operator | yes | k-of-n |
| 0x0040 | ClientAdd, PolicySet | operator | yes | k-of-n |
| 0x0041 | ClientRevoke | operator | yes | none (takes effect at once) |
| 0x0050 | OperatorAdd, OperatorRemove, PeerAdd, Reshare | operator | yes | k-of-n |
| 0x0051 | UnsealModeSet | operator | yes | k-of-n |
| 0x0060 | Propose, Approve, ListPending | operator | yes | n/a |
| 0x0070 | AuditVerify, AuditTail | operator | yes | none |

A change that needs approval returns status 9 with a change id. It is applied when `approve_k` distinct operators (default 2) have sent Approve for it from their own authenticated sessions, within 24 hours. The proposer counts as one approval.

**Status codes**

| Code | Meaning |
| --- | --- |
| 0 | OK |
| 1 | Bad request (malformed, too long, unknown op) |
| 2 | Not enrolled, revoked, or wrong role for this op |
| 3 | Refused by policy (KEK, context, address, hours) |
| 4 | Node is sealed |
| 5 | KEK or version not found |
| 6 | Unwrap failed (wrong context, changed blob, wrong cluster) |
| 7 | Rate limited |
| 8 | KEK or client disabled |
| 9 | Pending approval (change id in the reply) |
| 10 | Internal error |
| 11 | Busy, try another node |

Unwrap gives the same status 6 whether the blob was changed, moved to another context or made by another cluster, so the reply tells an attacker nothing more.

## Key formats

### Wrapped secret blob (client side)

A server keeps its wrapped secret in a text file, by convention `name.drkms`, mode 600. The file is the blob in base64 between `-----BEGIN DRKMS WRAPPED SECRET-----` and `-----END DRKMS WRAPPED SECRET-----`. The blob holds no secret in the clear and is useless without a drkms node of the same cluster.

| Bytes | Field |
| --- | --- |
| 4 | magic `DRKW` |
| 2 | format version, 1 |
| 2 | flags, 0 |
| 16 | cluster id |
| 16 | random salt |
| 2 + n | KEK name |
| 4 | KEK version |
| 2 + n | context, set at wrap time (for example `host=web1;use=epdb:/srv/app/app.ehd`) |
| 4 + n | wrapped secret: `Wrap(KEK v, "drkms secret", every byte above)` |

Because every header byte is the derivation context, changing the cluster, the KEK name or version, the salt or the context makes the unwrap fail.

### Key store (server side)

The store is a gxObjRepl node in `state_dir` (default `/var/lib/drkms/store`, mode 700, owned by the drkms user). Its commits are journaled and durable, and phase 3 replicates it unchanged. Every record ends with a 32-byte HMAC over the database name, the object id and the record bytes, keyed with the record MAC key. drkms checks every MAC at unseal and refuses to unseal if one fails.

| Database | One record per | Fields | Secret? |
| --- | --- | --- | --- |
| `meta` | cluster | cluster id, store format version, shares k and n, `approve_k`, MK check value, share check values, created time | no |
| `kek` | KEK name and version | name, version, state (active, decrypt-only, disabled, destroyed), created time and operator, sealed KEK | sealed by the MK |
| `client` | enrolled server | fingerprint, CN, enrolled time and operators, state, policy name | no |
| `policy` | policy | KEK name patterns, allowed ops, context prefixes, source addresses, hours (UTC), requests per minute | no |
| `operator` | operator | fingerprint, name, state | no |
| `peer` | peer node | fingerprint, node name, source addresses | no |
| `nodecfg` | node | node name, unseal mode | no |
| `pending` | change waiting for approval | change id, op and body, proposer, approvals, expiry | no |

B-tree indexes: `kek` by name and version, `client`, `operator` and `peer` by fingerprint, `pending` by change id.

**MK check values** let a node prove a rebuilt MK is right without storing it: `HMAC-SHA256(MK, "drkms mk check" || cluster id)`, and for each share x, `SHA-256("drkms share" || cluster id || x || share)`.

### Share file (operator side)

`drkmsctl init` writes one file per operator, `cluster-name.share-x.dks`, which the operator moves off the node at once. The share is wrapped with a key from the operator's own passphrase, typed at init, never on the command line.

| Bytes | Field |
| --- | --- |
| 4 | magic `DRKS` |
| 2 | format version, 1 |
| 16 | cluster id |
| 1 | share index x (1 to n) |
| 1 | threshold k |
| 1 | share count n |
| 16 | PBKDF2 salt |
| 4 | PBKDF2 iterations, 600000 or more |
| 4 + n | wrapped share: `Wrap(PBKDF2(passphrase), "drkms share file", every byte above)` |

## Unseal

A node starts sealed: it serves Health and the unseal ops only, and answers every Unwrap with status 4. The node's mode comes from its `nodecfg` record (`shares`, `peer` or `peer,shares`), which only an approved UnsealModeSet changes; `unseal` in drkms.conf is read once, by `drkmsctl init`. Operators can always unseal with shares.

At start the sealed node makes an ephemeral ECDH P-384 key pair, the **unseal key**, kept in memory until it is unsealed or restarted. Anything sent to it is encrypted as `Wrap(HKDF-SHA384(ECDH secret, transcript), "drkms unseal", ...)`, where the transcript holds both public keys, the cluster id and the node name. This keeps a share or the MK protected even if TLS is later ended early by a mux.

**By operator shares**

1. The operator runs `drkmsctl unseal --node=host:port --share=file.dks` with their operator certificate, from their own computer or on the node.
2. drkmsctl asks for the share passphrase, unwraps the share in memory, and sends UnsealBegin to get the node's unseal key.
3. drkmsctl sends UnsealShare: its own ephemeral public key and the share encrypted to the node.
4. The node checks the share against its share check value, keeps it in locked memory, and reports k minus the shares so far. Shares older than 15 minutes are dropped.
5. With k good shares, the node rebuilds the MK, checks the MK check value, checks every record MAC, wipes the shares and is unsealed.

**By peer** (mode `peer` or `peer,shares`)

1. The sealed node B connects to each address in its `peer` list with its peer certificate and sends PeerUnseal with its unseal public key.
2. The unsealed node A checks that B's fingerprint is in its `peer` table, that B's source address is one listed for it, that B's `nodecfg` mode allows peer unseal, and that B has not asked in the last 60 seconds.
3. A sends the MK encrypted to B's unseal key. Both nodes write an audit entry.
4. B checks the MK check value and the record MACs, then is unsealed. If no peer answers within `peer_unseal_wait` (default 120 seconds) and the mode is `peer,shares`, B waits for operators.

A sealed node never sends anything secret, so a fake peer or a fake MK gains nothing: a wrong MK fails the check value and is dropped.

**Review 3 (accepted 12/27/2026):** peer unseal means a copy of node B's disk (its peer key and store) plus a connection from B's address can get the MK from node A. The source address check is the only extra barrier on VMs without a TPM. Accepted for the first deployment, with the shipped default `shares`.

## Audit log

Each node writes its own audit log, `/var/log/drkms/audit.log` (mode 600, folder 700), one JSON object per line, and a copy of each line to syslog (facility `authpriv`). The log is not replicated. It never holds a secret, a share, a wrapped secret or a TLS key.

**Fields:** `seq` (from 1, never reused), `ts` (UTC, milliseconds), `node`, `event`, `role`, `fp` (caller's fingerprint), `cn` (control characters escaped), `src` (address and port), `op`, `req` (request id), `kek` and `ver`, `ctx` (context, escaped, cut at 128 bytes) and `ctx_sha256`, `status`, `change` (change id), `prev`, `mac`.

**Chain:** `prev` is the `mac` of the line before. While unsealed, `mac = HMAC-SHA256(audit MAC key, prev || the line without mac)`. While sealed there is no key, so `mac = SHA-256(prev || line)` and the line has `"sealed":true`. The first line after unseal is an `anchor` event whose HMAC covers the sealed lines since the last keyed one. Someone with the disk but not the MK cannot rewrite keyed lines so that they verify.

**Events:** start, stop, seal, unseal (with method), share accepted or refused, peer unseal asked and answered, every op in the op table with its status, handshake refused (with the reason), rate limit hit, approval proposed, approved, applied or expired, and record MAC failure.

`drkmsctl audit verify --node=host:port` checks the chain on the node and reports the first bad `seq`. A gap or a failure is a stop-and-escalate event.

## Configuration and tools

### drkms.conf

`/etc/drkms/drkms.conf`, mode 640, root and group drkms. One `key value` per line, `#` comments, the same style as gxObjRepl config files. An unknown key stops the start.

| Key | Default | Meaning |
| --- | --- | --- |
| `node_name` | host name | this node's name in the cluster |
| `listen` | `:52073` | address and port for unlocks, admin and peer unseal |
| `cert`, `key` | `/etc/drkms/node.crt`, `node.key` | node certificate and key (key mode 600, owned by drkms) |
| `ca` | `/etc/drkms/ca.crt` | the drkms CA |
| `state_dir` | `/var/lib/drkms` | key store and status files |
| `audit_log` | `/var/log/drkms/audit.log` | audit log; `audit_syslog` on or off (default on) |
| `unseal` | `shares` | read only by `drkmsctl init` |
| `shares_k`, `shares_n` | 2, 3 | read only by `drkmsctl init` |
| `approve_k` | 2 | approvals for gated changes |
| `peer` | none | peer nodes, `host:port`, comma separated |
| `peer_unseal_wait` | 120 | seconds to wait for a peer before falling back to shares |
| `repl_role`, `repl_copy`, `repl_listen` | none, none, `127.0.0.1:52074` | gxObjRepl role, the copy's address, the copy's listener |
| `max_clients`, `max_handshakes` | 32, 16 | session and handshake limits |
| `rate_default` | 60 | requests in any 60 seconds per client when its policy sets none |
| `fips` | off | on: OpenSSL FIPS provider only, like `FCRYPT_FIPS=1` |

### drkms\_server

The `drkms` binary runs as the unprivileged user drkms under the systemd unit `drkms_server.service`, with `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute` and `LimitCORE=0`. It calls `prctl(PR_SET_DUMPABLE, 0)`, locks key memory with `mlock` and `MADV_DONTDUMP`, and wipes keys on stop and seal. SIGTERM seals and stops.

### drkmsctl

Every command except `init` talks to a node over mutual TLS with the operator's own certificate (`--cert`, `--key`, `--node=host:port`). Passphrases come from a prompt or an `-fd` option, never from the command line.

| Command | What it does |
| --- | --- |
| `init` | on a new node, with the store absent: make the cluster id and MK, split it k-of-n, write the share files (each operator types their own passphrase), register the first operators by certificate file |
| `unseal`, `seal`, `status` | unseal with a share, seal now, show state and pending shares |
| `kek create`, `rotate`, `disable`, `destroy`, `list` | KEK lifecycle; `destroy` needs approval |
| `client add --cert=x.crt --policy=p`, `revoke`, `list` | enroll (approval) and revoke (at once) a server |
| `policy set`, `list` | per-client policy (approval) |
| `operator add`, `remove`; `peer add`; `reshare` | operator and peer changes, new shares (approval) |
| `unseal-mode set peer,shares --node=name` | approval |
| `pending`, `approve <change id>` | list and approve gated changes |
| `wrap --kek=name --context=text` | wrap a secret read from stdin or `--in-fd`, write a `.drkms` file |
| `audit verify`, `audit tail` | check the chain, show recent entries |

### drkms-get

The helper servers use to unwrap. It reads `/etc/drkms/client.conf` (nodes as `host:port` in failover order, `ca`, optional `pin` fingerprints per node, `cert`, `key`, `timeout`). The client key must be mode 600 or it refuses, as fcrypt does.

```
drkms-get /etc/app/app-db.drkms | epdb_auth_tool --password-fd=0 --non-interactive --get-field='App:password' app.ehd
fdecrypt --password-fd=3 --non-interactive --stdout data.enc 3< <(drkms-get /etc/app/files.drkms) | consumer
drkms-get --out=/dev/shm/app.key /etc/app/keyfile.drkms   # mode 600 file, for --key=
```

It writes the secret only to stdout, a given fd or a new mode 600 file; it refuses to write to a terminal. It tries each node in order and moves on after status 4 or 11, a timeout or a refused connection, but stops at status 2, 3, 6 or 8. Exit codes follow fcrypt: 0 ok, 1 usage, 2 refused or unwrap failed, 3 blob file not found, 4 no node could answer, 7 read or write error.

In phase 1 `drkms-get` is built in the drkms repo on DataReel 7.5.2. A test client built on 6.4.3 must unwrap against a 7.5.2 node before phase 2 starts.

## Threat-model review (the gate)

The project owner passed this gate on 12/27/2026, accepting all three Review items as written.

| # | Threat or choice | This spec's answer | What remains |
| --- | --- | --- | --- |
| 1 | Context binding without associated data in KWP | KBKDF per context, then KWP; random salt per blob | none known |
| 2 | One listener for unlocks and replication | unlocks 52073, replication 52074, both configurable | two firewall rules on the copy |
| 3 | Copied disk of a peer node asks for the MK | peer table, source address check, 60-second rate limit, audit on both nodes | works from the node's own address until the peer is removed |
| 4 | The primary node holds the MK and the whole store | runs as user drkms, hardened unit, no core dumps, mlock | a root compromise of the primary node exposes every KEK |
| 5 | Client key file copied from a cloud server | revoke at once by fingerprint; policy pins source address and context prefix | a copied key works from the same address until revoked (no TPM on these VMs) |
| 6 | Operator key on a laptop | operator certs from the drkms CA; gated changes need 2 operators | one stolen operator key can revoke clients and rotate KEKs, not enroll or destroy |
| 7 | Disk attacker edits client, policy or peer records | HMAC on every record, checked at unseal; unseal refused on a bad MAC | while sealed, records are not yet checked; a sealed node sends nothing secret |
| 8 | Disk attacker rewrites the audit log | HMAC chain keyed from the MK, anchor after each unseal, syslog copy | sealed-time lines have only a plain hash until the anchor |
| 9 | Backup of the key store and shares | no KEK export in phase 1; backup = store copy + seal values + k shares held apart | losing k shares and both nodes loses the KEKs; break-glass slots still open every file |
| 10 | Denial of service on the open port | handshake and session limits, per-client rate limit, firewall admits only enrolled addresses | a flood from an allowed address can slow unlocks; clients fail over |
| 11 | Wrong time on a node | hours in policies use UTC from the node clock; chrony required | a skewed clock can refuse or allow an unwrap at the edges of a window |
| 12 | FIPS | every primitive is in the OpenSSL 3.5 FIPS provider except Shamir splitting; `fips on` like fcrypt | Shamir has no FIPS claim |

**Tests that close the gate before phase 2:** KWP vectors from RFC 5649 and KBKDF vectors from NIST CAVP; a blob moved to another context, cluster or KEK version refused; malformed and oversize bodies refused (fuzzing with `DATAREEL_FUZZING`); kill -9 during KEK rotation and enrollment; unseal with k shares, k minus 1, a wrong share and a stale share; peer unseal from the right and a wrong address; a 6.4.3 client unwrapping from a 7.5.2 node.

## Context encodings (added in milestone 1)

Every integer is big-endian. A text field inside a context is `u16 length || bytes` with no terminator. Labels are the ASCII bytes shown, with no length prefix: KBKDF takes the label as `OSSL_KDF_PARAM_SALT` and the context as `OSSL_KDF_PARAM_INFO`, so each block's input is `u32 counter || label || 0x00 || context || u32 L` (SP 800-108 counter mode with HMAC-SHA256, L = 256).

| Key or value | Label | Context |
| --- | --- | --- |
| Sealed KEK | `drkms kek` | `u16 len(name) \|\| name \|\| u32 version`; for example `prod/billing` v3 is `000c 70726f642f62696c6c696e67 00000003` |
| Wrapped secret in a blob | `drkms secret` | every blob byte before the wrapped secret's `u32` length: `"DRKW" \|\| u16 1 \|\| u16 flags \|\| cluster id (16) \|\| salt (16) \|\| u16 len(KEK name) \|\| KEK name \|\| u32 KEK version \|\| u16 len(context) \|\| context` |
| Wrapped share in a share file | `drkms share file` | every share file byte before the wrapped share's `u32` length: `"DRKS" \|\| u16 1 \|\| cluster id (16) \|\| x \|\| k \|\| n \|\| salt (16) \|\| u32 iterations`; the key K is PBKDF2-HMAC-SHA256(passphrase, salt, iterations), 32 bytes |
| Record MAC key | `drkms record mac` | empty |
| Audit MAC key | `drkms audit` | `u16 len(node name) \|\| node name` |
| Unseal channel | `drkms unseal` | the unseal transcript T below (milestone 2) |
| MK check value | (HMAC, not KBKDF) | `HMAC-SHA256(MK, "drkms mk check" \|\| cluster id)`, plain concatenation |
| Share check value | (SHA-256) | `SHA-256("drkms share" \|\| cluster id \|\| x (1 byte) \|\| share (32))`, plain concatenation |

**KBKDF known answers.** The tests check the 16 NIST CAVP SP 800-108 counter mode vectors with PRF HMAC-SHA256 (counter before the fixed data, counter of 8, 16, 24 and 32 bits, L of 128, 160, 256 and 320 bits; 4 of them L = 256), as shipped in OpenSSL 3.5.9's `test/recipes/30-test_evp_data/evpkdf_kbkdf_counter.txt` (taken there from NIST's CounterMode.zip). Those vectors give the fixed input data as one value with no separator and no L field; drkms's layout is the same computation with a 32-bit counter and fixed data `label || 0x00 || context || [L]32`, which the tests also check, and an independent HMAC loop reproduces all 16.

Notes from the milestone 1 code:

- The wrapped secret's length field is `u32` and must equal the bytes left; KWP output is a multiple of 8 and 16 to 16392 bytes (a 1-byte to 16 KiB secret). The wrapped share is always 40 bytes.
- In FIPS mode the OpenSSL FIPS provider refuses PBKDF2 with a salt under 16 bytes or a password under 8 bytes. drkms share files use a 16-byte salt; drkmsctl init should ask for passphrases of at least 8 bytes so that share files open in FIPS mode too.
- Share file iterations are 600000 to 100000000; a decoder refuses anything outside that range.
- The armored blob is base64 in lines of 64 characters between the BEGIN and END lines. A reader accepts LF or CRLF and blank lines before BEGIN and after END, and refuses anything else around the armor, a blank line inside it, non-canonical base64 and text over 64 KiB.

## Codes and field tags (added in milestone 1)

These are the values in `include/drkms_proto.h`.

**Op codes**, one per operation inside each spec row's range:

| Op | Name | Op | Name |
| --- | --- | --- | --- |
| 0x0001 | Health | 0x0040 | ClientAdd |
| 0x0002 | Status | 0x0041 | ClientRevoke |
| 0x0010 | Unwrap | 0x0042 | ClientList |
| 0x0011 | Wrap | 0x0043 | PolicyList |
| 0x0012 | Rewrap | 0x0044 | PolicySet |
| 0x0020 | UnsealBegin | 0x0050 | OperatorAdd |
| 0x0021 | UnsealShare | 0x0051 | UnsealModeSet |
| 0x0022 | PeerUnseal | 0x0052 | OperatorRemove |
| 0x0023 | Seal | 0x0053 | OperatorList |
| 0x0030 | KekCreate | 0x0054 | PeerList |
| 0x0031 | KekDestroy | 0x0055 | PeerAdd |
| 0x0032 | KekRotate | 0x0056 | Reshare |
| 0x0033 | KekDisable | 0x0060 | Propose |
| 0x0034 | KekList | 0x0061 | Approve |
| 0x0035 | KekEnable | 0x0062 | ListPending |
|  |  | 0x0070 | AuditVerify |
|  |  | 0x0071 | AuditTail |

Any other op is status 1, in a request or a reply. A reply status above 11 is refused.

**Ops added to the spec (12/27/2026)** for `drkmsctl status`, `seal` and the `list` commands:

| Op | Name | Who | Needs unsealed | Approval |
| --- | --- | --- | --- | --- |
| 0x0002 | Status | operator | no | none |
| 0x0023 | Seal | operator (any one) | no | none |
| 0x0034 | KekList | operator | yes | none |
| 0x0042 | ClientList | operator | yes | none |
| 0x0043 | PolicyList | operator | yes | none |
| 0x0053 | OperatorList | operator | yes | none |
| 0x0054 | PeerList | operator | yes | none |

List replies carry names, versions, fingerprints and states, never key material. The spec named 0x0042 and 0x0053 for the lists, so milestone 1 codes there moved before any release: PolicySet is now 0x0044, PeerAdd 0x0055 and Reshare 0x0056, with PeerList at 0x0054 next to OperatorList.

**Message header sizes:** a request header is 18 bytes, a reply header 20 bytes.

**Field tags.** Tags 0x8000 and up are critical.

| Tag | Name | Value |
| --- | --- | --- |
| 0x0001 | MESSAGE | text, at most 1024 bytes |
| 0x0002 | NODE\_NAME | name (1 to 128 of `a-z 0-9 / _ . -`) |
| 0x0003 | NODE\_STATE | u8: 0 sealed, 1 unsealed |
| 0x0004 | SHARES\_LEFT | u8 |
| 0x0005 | AUDIT\_SEQ | u64 |
| 0x0006 | AUDIT\_LINE | text, 1 to 8192 bytes |
| 0x0007 | COUNT | u32 |
| 0x0008 | SERVER\_VERSION | text, 1 to 64 bytes |
| 0x8001 | KEK\_NAME | name |
| 0x8002 | KEK\_VERSION | u32 |
| 0x8003 | CONTEXT | text, at most 512 bytes |
| 0x8004 | SECRET | bytes, 1 to 16384 |
| 0x8005 | BLOB | a DRKW blob in binary, which must decode |
| 0x8006 | CHANGE\_ID | 16 bytes |
| 0x8007 | FINGERPRINT | 32 bytes (SHA-256) |
| 0x8008 | CERT | bytes, 1 to 16384 |
| 0x8009 | POLICY\_NAME | name |
| 0x800A | POLICY\_BODY | bytes, 1 to 8192 |
| 0x800B | UNSEAL\_PUBKEY | bytes, 1 to 256 |
| 0x800C | UNSEAL\_PAYLOAD | bytes, 1 to 1024 |
| 0x800D | UNSEAL\_MODE | `shares`, `peer` or `peer,shares` |
| 0x800E | OP\_BODY | bytes, 1 to 61440 (a proposed request body) |
| 0x800F | KEK\_STATE | u8: 0 active, 1 decrypt-only, 2 disabled, 3 destroyed |
| 0x8010 | CLUSTER\_ID | 16 bytes |
| 0x8011 | OPERATOR\_NAME | name |
| 0x8012 | ADDRESS | text, 1 to 255 bytes |
| 0x8013 | OP | u16, a known op code (the op a Propose is for) |

Text is UTF-8 with no NUL (no overlong forms, no surrogates, nothing above U+10FFFF). A known tag whose value breaks its rule is status 1. Unknown non-critical tags are skipped, but still count toward the field count and the duplicate check.

## Milestone 2 additions (12/27/2026)

Everything in this section was settled while building milestone 2 (the key store, the `drkms` server, unseal, the audit log and the node tests). Where it differs from the text above, the reason is given.

### Unseal channel (transcript encoding)

The node makes one ephemeral ECDH P-384 key when it starts and a new one each time it seals. UnsealBegin returns its public point (uncompressed, 97 bytes, `0x04 || X || Y`) in UNSEAL\_PUBKEY. A sender (drkmsctl for a share, the answering peer for the MK) makes its own ephemeral P-384 key for each message.

```
T = u16 len(node pub)   || node pub        (97 bytes)
 || u16 len(sender pub) || sender pub      (97 bytes)
 || cluster id                              (16 bytes)
 || u16 len(node name)  || node name
 || u8 purpose                              (1 = share, 2 = MK)
Z = ECDH(sender private, node pub)         (48 bytes; the node computes it with its own private key)
K = HKDF-SHA384(salt = "drkms unseal v1", IKM = Z, info = T), 32 bytes
C = Wrap(K, "drkms unseal", T, payload)    (KBKDF + AES-256-KWP, as for every other wrap)
```

The share payload is `x (1 byte) || share (32 bytes)`, the MK payload is the 32-byte MK. UnsealShare and the PeerUnseal reply carry the sender's public point in UNSEAL\_PUBKEY and C in UNSEAL\_PAYLOAD. A point that fails `EVP_PKEY_public_check` (not on the curve) is refused. Because T holds both public keys, the cluster id, the node name and the purpose, C cannot be replayed to another node, cluster, unseal key or purpose; the tests check each of these.

### Key store records

Each database holds fixed-size records (so a record's size says nothing about its contents). All integers are big-endian. A text slot is `u16 length || bytes || zero padding` to its capacity, and a decoder refuses non-zero padding, a length over the capacity and text that is not UTF-8. A list is `u8 count` and then every slot, used or not; unused slots must be empty. Every record ends with its 32-byte MAC:

```
mac = HMAC-SHA256(record MAC key, u16 len(database name) || database name || u64 object id || record bytes before the mac)
```

| Database | Layout (before the MAC) | Index key |
| --- | --- | --- |
| `meta` | u16 store format (1), cluster id (16), u8 k, u8 n, u8 approve\_k, u8 0, u64 created, MK check value (32), 255 share check values (32 each, share x at slot x-1, unused zero) | none |
| `kek` | index key (32), name (text 128), u32 version, u8 state, 3 zero bytes, u64 created, creator fingerprint (32), u16 sealed length (40, or 0 once destroyed), sealed KEK (40, zeroed once destroyed) | bytes 0-31: the first 28 bytes of SHA-256(name) then u32 version |
| `client` | fingerprint (32), CN (text 256), u64 enrolled, u8 state, approvers (list of 16 fingerprints), policy name (text 128) | bytes 0-31 |
| `policy` | name (text 128), KEK patterns (list of 8 texts of 128), u8 ops (1 unwrap, 2 wrap), context prefixes (list of 8 texts of 512), sources (list of 8 texts of 64), u8 hour start, u8 hour end, u32 rate | none (8 policies at most expected; found by scan) |
| `operator` | fingerprint (32), name (text 128), u8 state | bytes 0-31 |
| `peer` | fingerprint (32), node name (text 128), addresses (list of 4 texts of 64) | bytes 0-31 |
| `nodecfg` | node name (text 128), u8 mode (1 shares, 2 peer, 3 peer,shares) | none |
| `pending` | change id (16), u16 op, u8 state (0 open, 1 applied, 2 expired), u64 created, u64 expires, proposer (32), approvals (list of 16 fingerprints, the proposer first), u32 body length, body (61440 bytes, zero padded) | bytes 0-15 |

The gxObjRepl index specification is `kek_ix:kek:B:0:32,client_fp:client:B:0:32,operator_fp:operator:B:0:32,peer_fp:peer:B:0:32,pending_id:pending:B:0:16` and the schema name is `drkms-store-1`. Records written while sealed are impossible: writes need the record MAC key, which exists only while unsealed. At unseal the node reads every record of every database and refuses to unseal (the MK is wiped, audit event `record_mac_failure`) if one MAC fails. The store folder is made mode 700, or tightened to 700 if it is wider.

A KEK rotation is one commit: the new version (active) and the old version (decrypt-only) are written and committed together, so a kill -9 before the commit leaves the store as it was. The node tests kill a node during a rotation, restart it, unseal and find the old version still active and no partial version.

### Policies

PolicySet carries POLICY\_NAME and a POLICY\_BODY of text lines; blank lines and lines starting with `#` are skipped and any other line is an error (status 1):

| Line | Meaning | Repeats |
| --- | --- | --- |
| `kek PATTERN` | KEK names the client may use, `fnmatch` patterns such as `prod/*` | up to 8 |
| `op unwrap` or `op wrap` | allowed ops; Rewrap needs `unwrap` | yes |
| `context PREFIX` | the request's context must start with one of these; none means any | up to 8 |
| `source ADDR[/BITS]` | IPv4 or IPv6 address or network the client must connect from; none means any | up to 8 |
| `hours S-E` | UTC hours allowed, S included, E not (S 0-23, E 1-24; none means all day) | the last one counts |
| `rate N` | requests in any 60 seconds for each client on this policy, 1 to 1000000; none means `rate_default` | the last one counts |

Operators are not bound by policies (the op table lets them Wrap, Unwrap and Rewrap). A client's requests are checked against its own policy on every request, in this order: the op, the KEK pattern, the context prefix, the source address, the hour (each refusal is status 3), then the rate (status 7). The rate counter is per client fingerprint, in memory on each node, over a sliding 60-second window (a monotonic clock, `include/drkms_rate.h`): a request is refused when the client already had N accepted requests in the 60 seconds before it. The 2026.1 test builds counted per clock minute, so a burst across a minute boundary could get up to 2N; fixed 12/28/2026.

### Server behaviour

- **Listener.** `gxStreamServer` with `gxSSL_TLSv1_3` only, the drkms CA as the only client CA, and the enrolled fingerprints of every `client`, `operator` and `peer` record as the allow list. After `Listen()` the node turns off session tickets and the session cache, sets early data to 0 and sets the TLS 1.3 suites to `TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256`. The allow list is rebuilt after each committed change (enrol, revoke, PeerAdd, OperatorAdd or Remove) under a writer lock; handshakes take it as readers.
- **Unenrolled certificates.** A certificate from the CA that is in no table is refused during the TLS handshake by the allow list, so it never gets a status 2 reply (the spec says "closed after the handshake"). With TLS 1.3 the client sees this as a closed connection on its first request. The refusal is audited as `handshake_refused`. Status 2 is still sent to an enrolled caller that asks for an op its role may not use, and to a client revoked while its session is open (the role is checked again on every request).
- **Limits.** The 30-second request timeout is a socket timeout, so a session that sends no request for 30 seconds is closed. `max_clients` counts open sessions and `max_handshakes` handshakes in progress; a connection over either limit is closed at once and audited.
- **Statuses chosen.** A wrong share, or one whose C does not open, is status 6 (unwrap failed). A stale share (older than 15 minutes) is dropped without a status: SHARES\_LEFT shows it. A copy node (repl\_role copy) answers every write op with status 11 (busy): writes go to the primary. A Propose or Approve on an expired change is status 3; a second approval by the same operator, the proposer's included, is status 3; approving a change that is already applied is status 1. AuditVerify of a bad chain is status 10 (internal) with AUDIT\_SEQ (the first bad line) and MESSAGE (why); AuditVerify while sealed is status 4.
- **Approvals.** The number of approvals needed is `approve_k` from the `meta` record (drkms.conf's `approve_k` is read only by init). A change with `approve_k` of 1 is applied when proposed. OperatorRemove is refused (status 3) unless more than `approve_k` operators are active, so at least `approve_k` remain and changes can still be approved.
- **PeerAdd** of a node name that already has a record replaces its addresses (this is how an address is corrected, as the node tests do).
- **PeerUnseal limit.** Every PeerUnseal from a peer counts toward the 60-second limit, refused ones included, so a copied disk cannot probe addresses quickly.
- **Reshare** (0x0056) answered status 1 in milestone 2; milestone 3 implements it (see below).
- **Hardening at start:** `prctl(PR_SET_DUMPABLE, 0)`, `RLIMIT_CORE` 0, umask 077, the MK, record and audit keys and KEK plaintexts in mlocked memory that is wiped when freed. SIGTERM and SIGINT seal (wipe the keys, audit `seal` with reason `stop`) and stop; the exit code is then 0.
- **FIPS mode** (`fips on`): the FIPS provider is loaded into drkms's own library context and also, with the base provider, into OpenSSL's default context with `fips=yes`, so DataReel's TLS (which uses the default context) runs on the FIPS provider too. The FIPS provider's EC keys give no `OSSL_PKEY_PARAM_PUB_KEY` octet string, so drkms reads public points with `EVP_PKEY_get1_encoded_public_key`.

### Replication between nodes

A node with `repl_role primary` opens the store as a gxObjRepl PRIMARY and pumps commits to `repl_copy`; a node with `repl_role copy` opens it as a COPY, serves replication on `repl_listen` and takes writes only from a primary whose certificate CN is `repl_peer_cn`. `repl_peer_cn` is a drkms.conf key added in milestone 2 (gxObjRepl's COPY needs the primary's CN); it is required with `repl_role copy`. A node with `repl_role none` opens its store as a PRIMARY with no copy. The replication link uses the node's own certificate and the drkms CA. A copy node starts sealed, waits for the `meta` record to arrive, and is unsealed by a peer or by shares like any node.

### Audit line format

Each line is one JSON object, written with one `write()` and `fdatasync()`:

```
BODY = {"seq":N,"ts":"YYYY-MM-DDTHH:MM:SS.mmmZ","node":"...","event":"..."
        [,"method"][,"role"][,"fp"][,"cn"][,"src"][,"op"][,"req"][,"kek"][,"ver"]
        [,"ctx"][,"ctx_sha256"][,"status"][,"change"][,"reason"][,"covers"]
        [,"sealed":true],"prev":"<64 hex>"
LINE = BODY + ",\"mac\":\"<64 hex>\"}"
mac  = HMAC-SHA256(audit MAC key, prev (32 raw bytes) || BODY + "}")   while unsealed
mac  = SHA-256(prev (32 raw bytes) || BODY + "}")                      while sealed
```

Fields appear only when they have a value, always in this order. The first line's `prev` is 32 zero bytes. Reopening a log continues its chain from the last line. The anchor line (`"event":"anchor"`) is the first line after an unseal, with `"covers":"A-B"` naming the sealed lines it vouches for. The verifier (`AuditVerify`, and `audit_verify()` for offline checks with the audit MAC key) reports the first bad `seq`; keyed lines fail without the key. The syslog copy goes to `LOG_AUTHPRIV` with the ident `drkms`; `audit_syslog off` turns it off (the node tests do, so test lines never reach the system log).

### TAG\_LIST

| Tag | Name | Value |
| --- | --- | --- |
| 0x0009 | LIST | text (JSON), at most 61440 bytes |

The list ops, ListPending and AuditTail answer with one LIST field holding a JSON array of objects. These hold names, versions, states, fingerprints (hex) and times, never a key, a share, a sealed KEK or a policy's body beyond its fields.

### Test hooks

The test build `drkms-testhooks` (compiled with `-DDRKMS_TEST_HOOKS`; the release `drkms` binary has none of this code) reads these to make the node tests run in seconds:

| Variable | Replaces |
| --- | --- |
| `DRKMS_TEST_SHARE_TTL` | the 15-minute share expiry (seconds) |
| `DRKMS_TEST_PEER_LIMIT` | the 60-second PeerUnseal limit (seconds) |
| `DRKMS_TEST_PEER_RETRY` | the time between a sealed node's PeerUnseal tries (seconds) |
| `DRKMS_TEST_ROTATE_PAUSE` | a pause before a KEK rotation commits (seconds), so the test can kill the node |

### Tests

`make test` runs `drkms_test` (unit tests: KWP, KBKDF and its CAVP vectors, Shamir, the blob, share file and message codecs, the unseal channel, the store records, the audit chain and drkms.conf) and `drkms_node_test`, which makes a throwaway CA and certificates under `~/tmp/drkms-tests` (`tests/make_test_certs.sh`), creates a store with the init helper, starts node-a (primary) and node-b (copy) on 127.0.0.1 and checks the server over real mutual TLS 1.3. Both programs run everything twice, with the default provider and in FIPS mode. `make memcheck` runs the unit tests and 100000 fuzz inputs under valgrind with UBSan, and the node tests with both nodes under valgrind.

## Milestone 3 additions (12/27/2026)

Milestone 3 adds `drkmsctl`, `drkms-get`, the systemd unit file and the DataReel 6.4.3 interop test. Choices made while building them follow.

### drkmsctl

Connection options for every command but `init`: `--node=host:port` (default `127.0.0.1:52073`), `--cert` and `--key` (the operator's own certificate and key; the key must be mode 600), `--ca` (default `/etc/drkms/ca.crt`), `--timeout` (seconds, default 15), `--fips`. Passphrases come from a prompt on `/dev/tty` with echo off, or one per line from `--passphrase-fd=N`; `--password` and `--passphrase` options are refused. Unknown options are refused.

| Command | Syntax |
| --- | --- |
| init | `init -c drkms.conf --operator=NAME:CERT ... --share-dir=DIR [--peer=NAME:CERT:ADDR[,ADDR]] ... [--node-mode=NAME:MODE] ... [--iterations=N]` |
| status, seal | `status`, `seal` |
| unseal | `unseal --share=FILE` |
| kek | `kek create NAME`, `kek rotate NAME`, `kek disable NAME [--version=V]`, `kek destroy NAME --version=V`, `kek list` |
| client | `client add --cert-file=FILE --policy=NAME`, `client revoke (--cert-file=FILE \| --fingerprint=HEX)`, `client list` |
| policy | `policy set NAME --file=FILE` (the text format above), `policy list` |
| operator | `operator add --name=NAME --cert-file=FILE`, `operator remove (--cert-file=FILE \| --fingerprint=HEX)`, `operator list` |
| peer | `peer add --name=NODE --cert-file=FILE --address=ADDR[,ADDR]`, `peer list` |
| reshare | `reshare --share=FILE ... --k=K --n=N --share-dir=DIR [--iterations=N]` |
| unseal-mode | `unseal-mode set MODE --node-name=NAME` |
| pending, approve | `pending`, `approve CHANGE_ID` (32 hex) |
| wrap | `wrap --kek=NAME --context=TEXT [--in-fd=N] --out=FILE` |
| audit | `audit verify`, `audit tail [--count=N]` |

Differences from the spec's table, and why:

- The certificate being enrolled is `--cert-file`, because `--cert` is already the operator's own certificate for the connection.
- `unseal-mode set` names the node with `--node-name`, because `--node` is already the node to connect to.
- `init` takes the operators (`--operator=NAME:CERT`), the peers (`--peer=NAME:CERT:ADDRESSES`) and the unseal mode of the other nodes (`--node-mode=NAME:MODE`) on its command line; this node's own mode, k, n and `approve_k` come from drkms.conf as the spec says. `init` runs on the primary (a copy gets the store by replication) and refuses a store that exists.
- Share files are `DIR/share-X.drks`, mode 600, in a folder made mode 700; nothing is written over. Each share asks for its own new passphrase (twice at a prompt; at least 8 bytes, so share files open in FIPS mode too).
- `wrap` reads the secret from `--in-fd` (default stdin; a prompt with echo off if stdin is a terminal) and writes the armored blob to a new mode 600 file.
- A gated command prints `pending approval: change ID` and exits 0.
- Exit codes follow drkms-get: 0 ok (or pending), 1 usage, bad request or internal error (status 1 or 10), 2 refused (status 2, 3, 6, 7, 8), 3 not found (status 5), 4 no node could answer (status 4 or 11, or no connection; a refused certificate shows as a closed connection), 7 read or write error.

**Reshare** (0x0056, gated). drkmsctl opens k share files (each with its passphrase), rebuilds the MK in its own locked memory, makes new k-of-n shares of the same MK and proposes Reshare with the new field TAG\_RESHARE:

| Tag | Name | Value |
| --- | --- | --- |
| 0x8014 | RESHARE | `u8 k \|\| u8 n \|\| MK check value (32) \|\| n share check values (32 each)`; 2 <= k <= n |

The node compares the MK check value with its `meta` record when the change is proposed and again when it is applied (status 6 if it differs), so no share files are written for a wrong MK: drkmsctl writes the new share files only after the proposal is accepted (status 9 or 0). When the change is applied, `meta` gets the new k, n and share check values and the old share files are refused. The MK itself does not change, so the old shares still combine to it offline: retiring a lost share for good needs an MK rotation, which is not in phase 1. The MK never travels to the node.

### drkms-get

`drkms-get [-c /etc/drkms/client.conf] [--fd=N | --out=FILE] BLOB.drkms`. client.conf is `key value` lines with `#` comments; an unknown or repeated key is an error:

| Key | Default | Meaning |
| --- | --- | --- |
| `nodes` | none (required) | `host:port`, comma separated, in failover order |
| `ca` | `/etc/drkms/ca.crt` | the drkms CA |
| `cert`, `key` | none (required) | this server's client certificate and key (key mode 600 or drkms-get refuses) |
| `timeout` | 10 | seconds per node |
| `pin` | none | `host:port FINGERPRINT`, repeatable: that node must present exactly this certificate (SHA-256, hex with or without colons) |
| `fips` | off | on: the OpenSSL FIPS provider only |

The blob file may be armored or binary. The secret goes to stdout (refused if stdout is a terminal), to `--fd=N`, or to a new mode 600 file with `--out` (never written over); it is wiped from memory after the write.

Failover: drkms-get moves on after a refused or timed-out connection, a pin mismatch, or status 4, 10 or 11, and stops at status 1, 2, 3, 5, 6, 7 or 8. Status 7 (rate limited) stops rather than moves on, so a policy's rate is not sidestepped by asking the next node, and 10 (internal) moves on because another node may be healthy; the spec did not list either. A revoked or unenrolled client is refused during the TLS handshake on every node, so it exits 4 (no node could answer) rather than 2.

A copy node rebuilds its allow list from the replicated store every 2 seconds, so a client enrolled on the primary can use the copy a few seconds after the change is applied.

### drkms\_server.service

`etc/drkms_server.service` is the unit file (not installed by the build). Beyond the spec's `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute` and `LimitCORE=0`, it sets `User=drkms`, `UMask=0077`, `StateDirectory` and `LogsDirectory` (mode 700), `LimitMEMLOCK=64M` (for the locked key memory), an empty capability set, `ProtectHome`, `PrivateDevices`, the kernel and cgroup protections, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service` without `@privileged @resources`, and `ReadWritePaths=/var/lib/drkms /var/log/drkms`. SIGTERM seals and stops.

### DataReel 6.4.3 interop

`tests/interop643/drkms_get643.cpp` is a minimal unwrap client on DataReel 6.4.3's `gxStream` (`SetClientCert`, `SetServerCAFile`, `SetServerName`, `StreamClient`, `RequestBlock`) and drkms's message and blob codec, which use no DataReel code. `tests/interop643/build643.sh DATAREEL_GIT DEST` takes the 6.4.3 tag's `include` and `src` folders by `git archive` from a DataReel clone (read only) into DEST, outside the repo, and builds the client from six 6.4.3 sources (`gxstream`, `gxsocket`, `gxssl`, `ustring`, `membuf`, `strutil`) with the 6.4.3 `env/linux.env` defines. `make interop643 DATAREEL_GIT=path` builds it and runs the tool tests with it: the 6.4.3 client unwraps from a 7.5.2 node over mutual TLS 1.3 and gets status 6 for a changed blob, in both rounds. The tests ran against the 6.4.3 tag at commit 040a46038a1699be9f97f9f9b4b2594ee08ebb93. 7.5.2 and 6.4.3 send the same gxStream block header, so no change was needed on either side.

### Tests

`make test` now also runs `tests/drkms_tools_test.sh`, which makes a cluster with `drkmsctl init`, starts node-a (primary) and node-b (copy) and drives every drkmsctl command and drkms-get over real mutual TLS: init, unseal (a wrong passphrase, 1 then 2 shares), gated changes with `pending` and `approve`, operator add and remove, the lists, wrap, drkms-get to a pipe, `--out` and `--fd`, failover past a dead port and a sealed node, the terminal refusal, exit codes 1 to 4 and 7, pins, a client key other users can read, an unknown client.conf key, peer add and unseal-mode set, peer unseal of node-b, client revoke, KEK rotate, disable and destroy, reshare (the old shares refused, the new ones unseal, a reshare from mismatched shares refused before any file is written), audit verify and tail, and that no secret or passphrase reaches a log. `make memcheck` runs it with both nodes under valgrind.

## Additions after 2026.112 alpha 2

Made 12/29/2026, in 2026.112 alpha 3.

- **Enrolling again.** ClientAdd of a certificate that was revoked, or whose timed enrollment ended, writes its `client` record again (same object id) with the new policy, approvers and time. Alpha 1 and alpha 2 refused it ("the certificate is enrolled already"), so a revoked certificate could never be used again although the guide said to revoke and add. An active client is still refused: revoke it first. A removed operator's certificate cannot become a client.
- **Timed enrollment.** ClientAdd may carry the new critical field 0x8015 LIFETIME (u32 seconds, 1 to 31622400, 366 days). The end is the time of the last approval plus LIFETIME. From then on the node treats the client as revoked: the role check of every request refuses it, and the allow list, which each node rebuilds every 2 seconds, drops it, also on a copy node that cannot reach the primary. A node of an earlier version refuses the request (unknown critical tag, status 1) instead of enrolling the client without an end.
- **Store.** A `client` record of a timed enrollment has a u64 expiry (UTC seconds, never 0) after the policy name. Records without one are byte for byte as before, so existing stores need no change and the store format stays 1. An alpha 1 or alpha 2 node cannot decode a timed record and refuses that client: upgrade the copy node before the first timed enrollment.
- **KekEnable** (0x0035, gated): KEK\_NAME and an optional KEK\_VERSION. Each disabled version named becomes active if it is the newest version of the KEK, else decrypt-only. Status 5 if none was disabled. KekDisable stays immediate and needs one operator.
- **PolicyList with POLICY\_NAME** gives that policy in full (KEK patterns, ops as text, contexts, sources, hours, rate), or status 5. `drkmsctl policy show NAME` uses it.
- **ListPending** also gives what the change does: `cn` and `fp` of the certificate, `kek`, `version`, `policy`, `operator`, `node`, `address`, `mode`, `for_seconds`, and `set` (the policy in full) for PolicySet.
