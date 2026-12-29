# drkms examples

Worked examples for drkms 2026.112 alpha 2, with the output the programs
print. **This is an alpha release: do not use it with real secrets.** The
administrator guide (`admin_guide.md`) explains every command and option.

Example 1 was run on one test computer, as an ordinary user, with
throwaway keys, passphrases and secrets, two nodes on 127.0.0.1 and the
2026.112 alpha builds of drkms, fcrypt and the Encrypted Password Database
(EPDB). Paths are shortened to `$T`; fingerprints, IDs and times will be
different on your computer. The other examples use the host names of a
real install (`kms1.example.com`, `kms2.example.com`, `app1.example.com`).

Contents

1. A two-node test cluster from start to finish
2. A systemd service that reads its database password from drkms
3. A nightly job that decrypts a file with fdecrypt --kms
4. A key file for --key=
5. Adding a key server slot to many files
6. Moving to a new KEK version
7. A server is retired or its key is lost
8. A node restarts
9. Checking the audit log every day

## 1. A two-node test cluster from start to finish

Never use this setup for real secrets: it keeps the CA key, every share
and every passphrase on one computer, which is exactly what a real install
must not do.

### 1.1 Certificates

    T=~/tmp/drkms-example; mkdir -p $T/certs; chmod 700 $T; cd $T/certs; umask 077
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ca.key
    openssl req -x509 -new -key ca.key -subj "/CN=Example drkms CA" -days 365 -out ca.crt \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
    cert() {
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key"
      openssl req -new -key "$1.key" -subj "/CN=$1" -out "$1.csr"
      printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' > "$1.ext"
      [ -n "$2" ] && printf 'subjectAltName=%s\n' "$2" >> "$1.ext"
      openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile "$1.ext" -out "$1.crt"
      rm -f "$1.csr" "$1.ext"
    }
    cert kms1 "DNS:localhost,IP:127.0.0.1"; cert kms2 "DNS:localhost,IP:127.0.0.1"
    for n in op1 op2 op3 app1; do cert $n; done

### 1.2 Two nodes: a primary and a copy

Test ports 49820 (kms1), 49821 (kms2) and 49822 (replication into kms2).
`$T/kms1/drkms.conf`:

    node_name kms1
    listen 127.0.0.1:49820
    cert $T/certs/kms1.crt
    key $T/certs/kms1.key
    ca $T/certs/ca.crt
    state_dir $T/kms1
    audit_log $T/kms1/audit.log
    audit_syslog off
    repl_role primary
    repl_copy 127.0.0.1:49822

`$T/kms2/drkms.conf`:

    node_name kms2
    listen 127.0.0.1:49821
    cert $T/certs/kms2.crt
    key $T/certs/kms2.key
    ca $T/certs/ca.crt
    state_dir $T/kms2
    audit_log $T/kms2/audit.log
    audit_syslog off
    repl_role copy
    repl_listen 127.0.0.1:49822
    repl_peer_cn kms1

(Write the real paths in place of `$T`: drkms.conf does not expand
variables.)

### 1.3 Initialize, start, unseal

    $ drkmsctl init -c $T/kms1/drkms.conf --share-dir=$T/shares \
        --operator=op1:$T/certs/op1.crt --operator=op2:$T/certs/op2.crt --operator=op3:$T/certs/op3.crt
    New passphrase for share 1 of 3 (its operator types it): ...
    New passphrase for share 1 of 3 (its operator types it) (again): ...
    (the same two prompts for shares 2 and 3)
    cluster 893cc3f0f233dac82f8666ff0b302fa9: store $T/kms1/store, 2 of 3 shares, approve_k 2
    share file $T/shares/share-1.drks
    share file $T/shares/share-2.drks
    share file $T/shares/share-3.drks
    Give each share file to its operator; keep no copy of more than 1 shares together.

    $ drkms -c $T/kms2/drkms.conf &
    $ drkms -c $T/kms1/drkms.conf &

    $ o() { echo "--node=127.0.0.1:${2:-49820} --cert=$T/certs/$1.crt --key=$T/certs/$1.key --ca=$T/certs/ca.crt"; }
    $ drkmsctl $(o op1) status
    node kms1: sealed, 2 more shares needed
    version drkms 2026.112
    repl primary, store primary, fips off, audit seq 1

    $ drkmsctl $(o op1) unseal --share=$T/shares/share-1.drks
    share accepted: 1 more needed
    $ drkmsctl $(o op2) unseal --share=$T/shares/share-2.drks
    unsealed

    $ drkmsctl $(o op1) status
    node kms1: unsealed
    version drkms 2026.112
    repl primary, store primary, fips off, audit seq 8

### 1.4 KEKs, a policy and a client

    $ drkmsctl $(o op1) kek create prod/epdb
    ok
    $ drkmsctl $(o op1) kek create prod/fcrypt
    ok
    $ drkmsctl $(o op1) kek list
    {"name":"prod/epdb","version":1,"state":"active","created":1798482083}
    {"name":"prod/fcrypt","version":1,"state":"active","created":1798482083}

`$T/app-servers.policy` (this client also adds key server slots, so it
needs `op wrap`):

    # app servers: the prod keys, from loopback only
    kek prod/*
    op unwrap
    op wrap
    source 127.0.0.1
    rate 120

    $ drkmsctl $(o op1) policy set app-servers --file=$T/app-servers.policy
    pending approval: change 37dbc0b614cce79cbcf4a891dcbc784f (more operators run: drkmsctl approve 37dbc0b614cce79cbcf4a891dcbc784f)
    $ drkmsctl $(o op1) pending
    {"change":"37dbc0b614cce79cbcf4a891dcbc784f","op":"PolicySet","approvals":1,"expires":1798568483}
    $ drkmsctl $(o op2) approve 37dbc0b614cce79cbcf4a891dcbc784f
    ok
    $ drkmsctl $(o op1) policy list
    {"name":"app-servers","ops":3,"hours":"0-24","rate":120}

    $ drkmsctl $(o op1) client add --cert-file=$T/certs/app1.crt --policy=app-servers
    pending approval: change 19d017a6ecc8d7c02254eaadf3c3e12a (more operators run: drkmsctl approve 19d017a6ecc8d7c02254eaadf3c3e12a)
    $ drkmsctl $(o op2) approve 19d017a6ecc8d7c02254eaadf3c3e12a
    ok
    $ drkmsctl $(o op1) client list
    {"fp":"3ec28bf7e4d1ca72dd0b62d4cc5824cd5f9f30ba9df56806b78b0c70ac2cda47","cn":"app1","state":"active","policy":"app-servers"}

### 1.5 Wrap a secret, unwrap it with drkms-get

    $ drkmsctl $(o op1) wrap --kek=prod/epdb --context=app1/app-db --out=$T/app-db.drkms
    Secret to wrap (not shown): ...
    wrote $T/app-db.drkms
    $ ls -l $T/app-db.drkms
    -rw-------. 1 user user 215 Dec 28 13:21 app-db.drkms

`$T/client.conf`:

    nodes   127.0.0.1:49820,127.0.0.1:49821
    ca      $T/certs/ca.crt
    cert    $T/certs/app1.crt
    key     $T/certs/app1.key
    timeout 10

    $ drkms-get -c $T/client.conf $T/app-db.drkms | wc -c
    20
    $ drkms-get -c $T/client.conf --out=$T/out.key $T/app-db.drkms
    $ ls -l $T/out.key
    -rw-------. 1 user user 20 Dec 28 13:21 out.key

### 1.6 A key server slot in an fcrypt file

    $ fcrypt --password-file=$T/pw.txt --non-interactive $T/data.txt
    Using password for symmetric file encryption
    Encrypting: $T/data.txt
    File encrypt successful
    Wrote 16,744 bytes to $T/data.enc

    $ fcrypt --password-file=$T/pw.txt --non-interactive --kms-config=$T/client.conf --add-kms-user=prod/fcrypt $T/data.enc
    KMS slot kms:prod/fcrypt added to $T/data.enc

    $ fdecrypt --list-users $T/data.enc
    Listing usernames with RSA key access to encrypted file $T/data.enc
    Encrypted file username inventory
    Username: kms:prod/fcrypt Access: KMS (KEK prod/fcrypt version 1, cluster 4534afef417b985f503e75d6d47df068)

    $ fdecrypt --kms --kms-config=$T/client.conf --non-interactive --stdout $T/data.enc
    hello

With a policy that has only `op unwrap`, adding the slot is refused and
the file is left as it was:

    $ fcrypt --password-file=$T/pw.txt --non-interactive --kms-config=$T/client.conf --add-kms-user=prod/fcrypt $T/data.enc
    ERROR: $T/data.enc: KMS node 127.0.0.1:49820: status 3, refused by policy, the file was not changed
    [exit 2]

### 1.7 A key server block in an EPDB database

    $ epdb_auth_tool --password-file=$T/pw.txt --non-interactive --create-db $T/app.ehd
    Created the database $T/app.ehd (pp), unlocked with the password
    $ printf 'username=app\npassword=example-app-secret\n' | \
        epdb_auth_tool --password-file=$T/pw.txt --non-interactive --add-record=App $T/app.ehd
    Added record App to $T/app.ehd

    $ epdb_auth_tool --password-file=$T/pw.txt --non-interactive --kms-config=$T/client.conf --add-kms-user=prod/epdb $T/app.ehd
    Adding the KMS block kms:prod/epdb to $T/app.ehd
    Added the KMS block kms:prod/epdb to $T/app.ehd: the database also opens with --kms, the password or key file still opens it

    $ epdb_auth_tool --list-users $T/app.ehd
    ...
    Username: kms:prod/epdb Access: KMS (KEK prod/epdb version 1, cluster 4534afef417b985f503e75d6d47df068)

    $ epdb_auth_tool --kms --kms-config=$T/client.conf --non-interactive --get-field=App:password $T/app.ehd
    example-app-secret

### 1.8 The copy node and failover

The copy has the store by replication but starts sealed; operators unseal
it with any 2 of the 3 shares:

    $ drkmsctl $(o op1 49821) status
    node kms2: sealed, 2 more shares needed
    version drkms 2026.112
    repl copy, store copy, fips off, audit seq 1
    $ drkmsctl $(o op1 49821) unseal --share=$T/shares/share-3.drks
    share accepted: 1 more needed
    $ drkmsctl $(o op2 49821) unseal --share=$T/shares/share-1.drks
    unsealed

With kms1 not answering, drkms-get moves on to kms2:

    $ drkms-get -c $T/client.conf $T/app-db.drkms | cmp - $T/secret.txt && echo same
    drkms-get: 127.0.0.1:49820: cannot connect to 127.0.0.1:49820: SSL exception: Read operation did not complete; trying the next node
    same

### 1.9 Rotate, audit, revoke, seal

    $ drkmsctl $(o op1) kek rotate prod/epdb
    ok
    $ drkmsctl $(o op1) kek list
    {"name":"prod/epdb","version":1,"state":"decrypt-only","created":1798482083}
    {"name":"prod/fcrypt","version":1,"state":"active","created":1798482083}
    {"name":"prod/epdb","version":2,"state":"active","created":1798482097}
    $ drkms-get -c $T/client.conf $T/app-db.drkms | cmp - $T/secret.txt && echo old blob still opens
    old blob still opens

    $ drkmsctl $(o op1) audit verify
    audit chain ok: 32 lines
    $ drkmsctl $(o op1) audit tail --count=1
    {"seq":32,"ts":"2026-12-28T18:21:38.122Z","node":"kms1","event":"op","role":"client","fp":"3ec28bf7...","cn":"app1","src":"127.0.0.1:58750","op":"Unwrap","req":"3428133692fa04a3","kek":"prod/epdb","ver":1,"ctx":"app1/app-db","ctx_sha256":"a5d38e6c...","status":0,"prev":"f5fd1b9f...","mac":"db7f2977..."}

    $ drkmsctl $(o op1) client revoke --cert-file=$T/certs/app1.crt
    ok
    $ drkms-get -c $T/client.conf $T/app-db.drkms
    drkms-get: 127.0.0.1:49820: request failed: Socket exception: Bad database block header; trying the next node
    drkms-get: 127.0.0.1:49821: status 2, not enrolled
    [exit 2]

kms1 refused the handshake at once; kms2 refused the request (status 2)
before its allow list caught up a moment later. Either way the revoked
client gets nothing.

    $ drkmsctl $(o op1) seal
    ok
    $ drkmsctl $(o op1) status
    node kms1: sealed, 2 more shares needed
    version drkms 2026.112
    repl primary, store primary, fips off, audit seq 38

Clean up: stop both nodes and `rm -rf $T`.

## 2. A systemd service that reads its database password from drkms

The server `app1.example.com` runs a service as the user `app` that needs
the password of `/srv/app/app.ehd`.

On an operator's computer (the policy `app-servers` from the admin guide,
`op unwrap` only):

    drkmsctl $(o op1) client add --cert-file=app1.crt --policy=app-servers
    drkmsctl $(o op2) approve <change id>
    drkmsctl $(o op1) wrap --kek=prod/epdb --context=app1/app-db --out=app-db.drkms

On app1:

    sudo install -d -m 755 /etc/drkms
    sudo install -m 644 ca.crt app1.crt /etc/drkms/
    sudo install -m 600 -o app -g app app1.key /etc/drkms/app1.key
    sudo install -m 600 -o app -g app app-db.drkms /etc/app/app-db.drkms
    sudo tee /etc/drkms/client.conf >/dev/null <<'EOF'
    nodes   kms1.example.com:52073,kms2.example.com:52073
    ca      /etc/drkms/ca.crt
    cert    /etc/drkms/app1.crt
    key     /etc/drkms/app1.key
    timeout 10
    EOF

`/usr/local/bin/app-start` (the password never touches the disk, argv or
a shell variable; it goes from `drkms-get` through `epdb_auth_tool`
straight to the application's file descriptor 3):

    #!/bin/bash
    # A failed drkms-get or epdb_auth_tool leaves fd 3 empty: the
    # application must treat an empty password as an error and exit.
    exec /usr/local/bin/app --db-password-fd=3 \
      3< <(drkms-get /etc/app/app-db.drkms |
           epdb_auth_tool --password-fd=0 --non-interactive \
             --get-field='App:password' /srv/app/app.ehd)

The unit waits for the network and retries, because the key server may be
sealed after a restart:

    [Unit]
    Description=Example app
    After=network-online.target
    Wants=network-online.target

    [Service]
    User=app
    ExecStart=/usr/local/bin/app-start
    Restart=on-failure
    RestartSec=30

## 3. A nightly job that decrypts a file with fdecrypt --kms

The file has a key server slot (`kms:prod/fcrypt`), added once from an
administrator's computer whose policy has `op wrap`:

    fcrypt --password-file=pw.txt --non-interactive --add-kms-user=prod/fcrypt /srv/reports/input.enc

The job on the server, whose policy has `op unwrap` and `kek prod/fcrypt`:

    #!/bin/bash
    set -o pipefail
    fdecrypt --kms=prod/fcrypt --non-interactive --stdout /srv/reports/input.enc | /usr/local/bin/load-report
    rc=$?
    case $rc in
      0) ;;
      8) echo "no key server answered; the file still opens with its password" >&2 ;;
      *) echo "fdecrypt failed with exit $rc" >&2 ;;
    esac
    exit $rc

## 4. A key file for --key=

Some tools take a key file rather than a password. Wrap the key file once:

    drkmsctl $(o op1) wrap --kek=prod/fcrypt --context=app1/files-key --in-fd=3 --out=files-key.drkms 3<files.key

On the server, write it to memory-backed storage for the run and remove
it afterwards:

    K=/dev/shm/files-key.$$
    drkms-get --out=$K /etc/app/files-key.drkms || exit 1
    trap 'rm -f "$K"' EXIT
    fdecrypt --key=$K --non-interactive --stdout /srv/data/archive.enc | consumer

`--out` makes a new mode 600 file and never writes over one, so a stale
file from a crashed run makes drkms-get refuse: remove it first.

## 5. Adding a key server slot to many files

Each file is a separate change: back up, add, check, one at a time.

    for f in /srv/archive/*.enc; do
      cp -p "$f" "/srv/backup/$(basename "$f").$(date +%Y%m%d)" || break
      fcrypt --password-file=pw.txt --non-interactive --add-kms-user=prod/fcrypt "$f" || break
      fdecrypt --list-users "$f" | grep -q 'kms:prod/fcrypt' || { echo "check failed: $f"; break; }
    done

Keep the password file (the break-glass slot) where your site keeps such
secrets; every file still opens with it.

## 6. Moving to a new KEK version

    drkmsctl $(o op1) kek rotate prod/epdb

Old blobs and slots still open (the old version is decrypt-only). To move
them to the new version:

- a blob: wrap the secret again with `drkmsctl wrap` and replace the
  `.drkms` file on the server;
- an fcrypt or EPDB slot: rekey the file and keep the slot with the rekey
  line `kms:prod/epdb=yes` (see the fcrypt README and the EPDB help).

When nothing uses version 1 any more:

    drkmsctl $(o op1) kek disable prod/epdb --version=1
    # later, and only if you are sure:
    drkmsctl $(o op1) kek destroy prod/epdb --version=1     # needs approval, cannot be undone

## 7. A server is retired or its key is lost

    drkmsctl $(o op1) client revoke --cert-file=app1.crt
    # or, without the certificate:
    drkmsctl $(o op1) client list
    drkmsctl $(o op1) client revoke --fingerprint=3ec28bf7e4d1ca72dd0b62d4cc5824cd5f9f30ba9df56806b78b0c70ac2cda47

The revoke takes effect at once and needs no approval. Then check the
audit log for that fingerprint to see what it asked for before the revoke:

    drkmsctl $(o op1) audit tail --count=500 | grep 3ec28bf7e4d1ca72

If the server's secrets may have been read, change them: a new database
or file password, wrapped again for the new server.

## 8. A node restarts

After a reboot, an upgrade or a crash, a node is sealed:

    $ drkmsctl $(o op1) status
    node kms1: sealed, 2 more shares needed

Servers that list another unsealed node keep working (drkms-get moves on).
Two operators unseal it from their own computers:

    drkmsctl $(o op1) unseal --share=share-1.drks
    drkmsctl $(o op2) unseal --share=share-2.drks

Send the second share within 15 minutes of the first.

## 9. Checking the audit log every day

On an operator's computer, a daily check that mails a failure:

    #!/bin/bash
    for n in kms1.example.com kms2.example.com; do
      out=$(drkmsctl --node=$n:52073 --cert=$HOME/drkms/op1.crt --key=$HOME/drkms/op1.key \
              --ca=$HOME/drkms/ca.crt audit verify 2>&1) || \
        printf '%s\n' "$out" | mail -s "drkms audit check failed on $n" security@example.com
    done

A sealed node cannot verify its chain (exit 4): unseal it, then check
again.
