#!/bin/bash
# drkms milestone 3 tests: drkmsctl and drkms-get end to end against two
# local nodes (node-a primary, node-b copy), and the DataReel 6.4.3
# interop client when DRKMS_643 names its binary. Runs once with the
# default provider and once in FIPS mode.
#
#   tests/drkms_tools_test.sh BUILD_DIR [fips-only|default-only]
#
# Everything is made under ~/tmp/drkms-tests/tools-*: a throwaway CA and
# certificates, throwaway passphrases and secrets. Nothing outside is read.
# Prints PASS/FAIL lines and "N passed, M failed"; exit 0 when all pass.
set -u
BUILD=$(cd "$1" && pwd)
ONLY=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
CTL=$BUILD/drkmsctl
GET=$BUILD/drkms-get
NODE=$BUILD/drkms-testhooks
# DRKMS_NODE_WRAP=valgrind (make memcheck): both nodes run under valgrind;
# an error makes a node exit 99, which the SIGTERM check catches
WRAP=()
TIMEOUT=15
RETRY=2
SLOW=1
if [ -n "${DRKMS_NODE_WRAP:-}" ]; then
  WRAP=("$DRKMS_NODE_WRAP" --error-exitcode=99 --leak-check=no --quiet)
  TIMEOUT=120   # handshakes are slow under valgrind
  RETRY=10
  SLOW=4
fi
PASS=0
FAIL=0
check() { # description, then the test command's status in $?
  if [ "$1" = 0 ]; then echo "PASS $TAG$2"; PASS=$((PASS+1)); else echo "FAIL $TAG$2"; FAIL=$((FAIL+1)); fi
}
expect() { # wanted-exit description command...
  local want=$1 what=$2; shift 2
  "$@" >"$T/out.txt" 2>"$T/err.txt"
  local got=$?
  if [ "$got" = "$want" ]; then check 0 "$what"; else check 1 "$what (exit $got, wanted $want: $(head -c 300 "$T/err.txt"))"; fi
}
wait_state() { # port state seconds
  local i
  for i in $(seq 1 $(( $3 * 5 * SLOW ))); do
    if "$CTL" $(opt op1 "$1") status 2>/dev/null | grep -q "^node .*: $2"; then return 0; fi
    sleep 0.2
  done
  return 1
}
opt() { # who port: connection options for drkmsctl
  echo "--node=127.0.0.1:$2 --cert=$C/$1.crt --key=$C/$1.key --ca=$C/ca.crt --timeout=$TIMEOUT $FIPSOPT"
}
change_id() { sed -n 's/^pending approval: change \([0-9a-f]\{32\}\).*/\1/p' "$T/out.txt"; }
gated() { # proposer approver port args...: propose, then approve; 0 when applied
  local who=$1 by=$2 port=$3; shift 3
  "$CTL" $(opt "$who" "$port") "$@" >"$T/out.txt" 2>"$T/err.txt" || return 1
  local id
  id=$(change_id)
  [ -n "$id" ] || return 2
  "$CTL" $(opt "$by" "$port") approve "$id" >"$T/out2.txt" 2>"$T/err2.txt"
}

one_round() { # fips(0|1) base_port
  local fips=$1 base=$2
  if [ "$fips" = 1 ]; then TAG="[fips] "; FIPSOPT="--fips"; T=$HOME/tmp/drkms-tests/tools-fips
  else TAG="[default] "; FIPSOPT=""; T=$HOME/tmp/drkms-tests/tools-default; fi
  rm -rf "$T"; mkdir -p "$T"; chmod 700 "$T"
  C=$T/certs
  sh "$HERE/make_test_certs.sh" "$C" >/dev/null 2>&1; check $? "throwaway CA and certificates"
  PA=$base; PB=$((base+1)); RB=$((base+2)); DEAD=$((base+3))
  local fon=off; [ "$fips" = 1 ] && fon=on
  for n in a b; do mkdir -p "$T/node-$n"; chmod 700 "$T/node-$n"; done
  cat > "$T/node-a/drkms.conf" <<EOT
node_name node-a
listen 127.0.0.1:$PA
cert $C/node-a.crt
key $C/node-a.key
ca $C/ca.crt
state_dir $T/node-a
audit_log $T/node-a/audit.log
audit_syslog off
unseal shares
shares_k 2
shares_n 3
approve_k 2
repl_role primary
repl_copy 127.0.0.1:$RB
fips $fon
EOT
  cat > "$T/node-b/drkms.conf" <<EOT
node_name node-b
listen 127.0.0.1:$PB
cert $C/node-b.crt
key $C/node-b.key
ca $C/ca.crt
state_dir $T/node-b
audit_log $T/node-b/audit.log
audit_syslog off
repl_role copy
repl_listen 127.0.0.1:$RB
repl_peer_cn node-a
peer 127.0.0.1:$PA
peer_unseal_wait 600
fips $fon
EOT
  # Throwaway passphrases for this run, one per line
  printf 'tools-test-share-one\ntools-test-share-two\ntools-test-share-three\n' > "$T/init.pass"
  chmod 600 "$T/init.pass"

  # init
  expect 1 "drkmsctl refuses a passphrase on the command line" "$CTL" --passphrase=x status
  expect 1 "drkmsctl init without operators refused" "$CTL" init -c "$T/node-a/drkms.conf" --share-dir="$T/shares"
  "$CTL" init -c "$T/node-a/drkms.conf" --share-dir="$T/shares" --passphrase-fd=3 \
    --operator=op1:$C/op1.crt --operator=op2:$C/op2.crt --operator=op3:$C/op3.crt \
    --peer=node-a:$C/node-a.crt:127.0.0.1 --peer=node-b:$C/node-b.crt:127.0.0.2 \
    --node-mode=node-b:peer,shares 3<"$T/init.pass" >"$T/init.txt" 2>&1
  check $? "drkmsctl init (2 of 3 shares, 3 operators, 2 peers)"
  [ "$(stat -c %a "$T/shares/share-1.drks")" = 600 ] && [ "$(stat -c %a "$T/shares")" = 700 ] && [ -f "$T/shares/share-3.drks" ]
  check $? "share files are mode 600 in a mode 700 folder"
  ! grep -qi "tools-test-share" "$T/init.txt"; check $? "init prints no passphrase"
  expect 1 "drkmsctl init refuses an existing store" "$CTL" init -c "$T/node-a/drkms.conf" --share-dir="$T/shares2" \
    --operator=op1:$C/op1.crt --passphrase-fd=3 3<"$T/init.pass"

  expect 4 "drkmsctl status with no node answering exits 4" "$CTL" $(opt op1 $DEAD) status
  [ ! -s "$T/out.txt" ]; check $? "and prints no state"
  "$CTL" $(opt op1 $DEAD) reshare --share="$T/shares/share-1.drks" --share="$T/shares/share-2.drks" --k=2 --n=3 \
    --share-dir="$T/noshares" --passphrase-fd=3 3<"$T/init.pass" >/dev/null 2>&1
  [ $? = 4 ] && [ ! -e "$T/noshares/share-1.drks" ]; check $? "reshare with no node answering writes no share file"
  DRKMS_TEST_PEER_RETRY=$RETRY DRKMS_TEST_PEER_LIMIT=2 "${WRAP[@]}" "$NODE" -c "$T/node-b/drkms.conf" >"$T/node-b/node.log" 2>&1 &
  PIDB=$!
  DRKMS_TEST_PEER_RETRY=$RETRY DRKMS_TEST_PEER_LIMIT=2 "${WRAP[@]}" "$NODE" -c "$T/node-a/drkms.conf" >"$T/node-a/node.log" 2>&1 &
  PIDA=$!
  wait_state $PA sealed 30; check $? "node-a up, drkmsctl status says sealed"
  wait_state $PB sealed 60; check $? "node-b (copy) up and sealed"

  # unseal
  expect 2 "unseal with a wrong passphrase refused" "$CTL" $(opt op1 $PA) unseal --share="$T/shares/share-1.drks" --passphrase-fd=3 3< <(echo wrong-passphrase)
  expect 0 "unseal share 1" "$CTL" $(opt op1 $PA) unseal --share="$T/shares/share-1.drks" --passphrase-fd=3 3< <(sed -n 1p "$T/init.pass")
  grep -q "1 more needed" "$T/out.txt"; check $? "one more share needed"
  expect 0 "unseal share 3" "$CTL" $(opt op2 $PA) unseal --share="$T/shares/share-3.drks" --passphrase-fd=3 3< <(sed -n 3p "$T/init.pass")
  grep -q "^unsealed" "$T/out.txt"; check $? "node-a unsealed with 2 of 3 shares"

  # KEKs, policies, clients
  expect 0 "kek create prod/app" "$CTL" $(opt op1 $PA) kek create prod/app
  expect 0 "kek create prod/old" "$CTL" $(opt op1 $PA) kek create prod/old
  printf 'kek prod/*\nop unwrap\nop wrap\ncontext app=web;\nsource 127.0.0.1\nrate 1000\n' > "$T/web.policy"
  "$CTL" $(opt op1 $PA) policy set web --file="$T/web.policy" >"$T/out.txt" 2>&1
  grep -q "^pending approval" "$T/out.txt"; check $? "policy set is pending (gated)"
  ID=$(change_id)
  expect 0 "pending lists the change" "$CTL" $(opt op3 $PA) pending
  grep -q "$ID" "$T/out.txt"; check $? "pending shows the change id"
  expect 0 "approve by a second operator" "$CTL" $(opt op2 $PA) approve "$ID"
  gated op1 op2 $PA client add --cert-file=$C/client1.crt --policy=web; check $? "client add client1 (gated, approved)"
  gated op1 op3 $PA client add --cert-file=$C/client2.crt --policy=web; check $? "client add client2 (gated, approved)"
  gated op2 op3 $PA operator add --name=op4 --cert-file=$C/rogue.crt; check $? "operator add op4 (gated, approved)"
  expect 0 "operator list" "$CTL" $(opt op1 $PA) operator list
  grep -q '"name":"op4"' "$T/out.txt"; check $? "operator list shows op4"
  gated op1 rogue $PA operator remove --cert-file=$C/rogue.crt; check $? "operator remove op4 (gated; op4 itself is the second approver)"
  for l in "kek list" "client list" "policy list" "peer list"; do expect 0 "$l" "$CTL" $(opt op1 $PA) $l; done
  ! grep -qi "sealed_kek\|\"key\"" "$T/out.txt"; check $? "lists carry no key material"

  # wrap
  printf 'tools test secret %s\n' "$fips" > "$T/secret.txt"
  expect 0 "drkmsctl wrap from --in-fd" "$CTL" $(opt op1 $PA) wrap --kek=prod/app --context="app=web;db=main" --in-fd=3 --out="$T/app.drkms" 3<"$T/secret.txt"
  head -1 "$T/app.drkms" | grep -q "BEGIN"; check $? "the blob file is armored"
  expect 7 "wrap refuses to write over a file" "$CTL" $(opt op1 $PA) wrap --kek=prod/app --context="app=web;" --in-fd=3 --out="$T/app.drkms" 3<"$T/secret.txt"
  expect 0 "wrap a blob under prod/old" "$CTL" $(opt op1 $PA) wrap --kek=prod/old --context="app=web;x" --in-fd=3 --out="$T/old.drkms" 3<"$T/secret.txt"
  expect 0 "wrap a blob with a context outside client1's policy" "$CTL" $(opt op1 $PA) wrap --kek=prod/app --context="app=api;" --in-fd=3 --out="$T/api.drkms" 3<"$T/secret.txt"
  # Enrollments reach the copy by replication; its allow list follows within about 2 seconds
  sleep $((3 * SLOW))

  # drkms-get
  cat > "$T/client.conf" <<EOT
# drkms-get test client
nodes 127.0.0.1:$DEAD,127.0.0.1:$PB,127.0.0.1:$PA
ca $C/ca.crt
cert $C/client1.crt
key $C/client1.key
timeout 5
fips $fon
EOT
  "$GET" -c "$T/client.conf" "$T/app.drkms" > "$T/got.txt" 2>"$T/get.err"
  check $? "drkms-get to a pipe (fails over: dead port, then sealed node-b, then node-a)"
  cmp -s "$T/got.txt" "$T/secret.txt"; check $? "drkms-get returns the secret"
  grep -q "status 4, sealed; trying the next node" "$T/get.err" && grep -q "$DEAD" "$T/get.err"
  check $? "drkms-get moved on after a refused connection and status 4"
  "$GET" -c "$T/client.conf" --out="$T/got.key" "$T/app.drkms" 2>/dev/null
  check $? "drkms-get --out"
  [ "$(stat -c %a "$T/got.key")" = 600 ] && cmp -s "$T/got.key" "$T/secret.txt"; check $? "--out file is mode 600 with the secret"
  expect 7 "drkms-get --out refuses an existing file" "$GET" -c "$T/client.conf" --out="$T/got.key" "$T/app.drkms"
  "$GET" -c "$T/client.conf" --fd=3 "$T/app.drkms" 3>"$T/got3.txt" >/dev/null 2>&1
  check $? "drkms-get --fd=3"
  cmp -s "$T/got3.txt" "$T/secret.txt"; check $? "--fd output is the secret"
  python3 -I -c 'import os,pty,sys
pid,fd=pty.fork()
if pid==0:
    os.execv(sys.argv[1],sys.argv[1:])
out=b""
while True:
    try:
        d=os.read(fd,4096)
    except OSError:
        break
    if not d: break
    out+=d
_,st=os.waitpid(pid,0)
sys.exit(0 if os.WEXITSTATUS(st)==1 and b"tools test secret" not in out and b"terminal" in out else 1)' "$GET" -c "$T/client.conf" "$T/app.drkms"
  check $? "drkms-get refuses to write to a terminal (exit 1, nothing written)"
  expect 3 "drkms-get: a blob file that does not exist (exit 3)" "$GET" -c "$T/client.conf" "$T/nothing.drkms"
  python3 -I - "$T/app.drkms" "$T/bad.drkms" <<'PY'
import sys, base64
lines = open(sys.argv[1]).read().splitlines()
body = base64.b64decode("".join(lines[1:-1]))
body = body[:-3] + bytes([body[-3] ^ 1]) + body[-2:]
b = base64.b64encode(body).decode()
open(sys.argv[2], "w").write(lines[0] + "\n" + "\n".join(b[i:i+64] for i in range(0, len(b), 64)) + "\n" + lines[-1] + "\n")
PY
  expect 2 "drkms-get: a changed blob (status 6, exit 2, no failover)" "$GET" -c "$T/client.conf" "$T/bad.drkms"
  [ ! -s "$T/out.txt" ]; check $? "nothing written for a refused unwrap"
  sed "s/^cert .*/cert $(echo "$C/client2.crt" | sed 's/\//\\\//g')/;s/^key .*/key $(echo "$C/client2.key" | sed 's/\//\\\//g')/" "$T/client.conf" > "$T/client2.conf"
  expect 2 "drkms-get: policy refusal (context prefix, status 3, exit 2)" "$GET" -c "$T/client.conf" "$T/api.drkms"
  grep -q "status 3" "$T/err.txt"; check $? "the refusal is status 3 (no failover)"
  cp "$C/client1.key" "$T/loose.key"; chmod 644 "$T/loose.key"
  sed "s/^key .*/key $(echo "$T/loose.key" | sed 's/\//\\\//g')/" "$T/client.conf" > "$T/loose.conf"
  expect 1 "drkms-get refuses a client key other users can read" "$GET" -c "$T/loose.conf" "$T/app.drkms"
  printf 'nodes 127.0.0.1:%s\nca %s\ncert %s\nkey %s\nbogus 1\n' $PA "$C/ca.crt" "$C/client1.crt" "$C/client1.key" > "$T/unknown.conf"
  expect 1 "drkms-get: an unknown client.conf key" "$GET" -c "$T/unknown.conf" "$T/app.drkms"
  FPB=$(openssl x509 -in "$C/node-b.crt" -noout -fingerprint -sha256 | cut -d= -f2)
  FPA=$(openssl x509 -in "$C/node-a.crt" -noout -fingerprint -sha256 | cut -d= -f2)
  printf 'nodes 127.0.0.1:%s\nca %s\ncert %s\nkey %s\npin 127.0.0.1:%s %s\nfips %s\n' $PA "$C/ca.crt" "$C/client1.crt" "$C/client1.key" $PA "$FPB" $fon > "$T/pin-bad.conf"
  expect 4 "drkms-get: a node whose certificate does not match its pin is skipped (exit 4)" "$GET" -c "$T/pin-bad.conf" "$T/app.drkms"
  printf 'nodes 127.0.0.1:%s\nca %s\ncert %s\nkey %s\npin 127.0.0.1:%s %s\nfips %s\n' $PA "$C/ca.crt" "$C/client1.crt" "$C/client1.key" $PA "$FPA" $fon > "$T/pin-ok.conf"
  "$GET" -c "$T/pin-ok.conf" "$T/app.drkms" > "$T/got4.txt" 2>/dev/null && cmp -s "$T/got4.txt" "$T/secret.txt"
  check $? "drkms-get with the right pin"
  printf 'nodes 127.0.0.1:%s,127.0.0.1:%s\nca %s\ncert %s\nkey %s\ntimeout 2\nfips %s\n' $DEAD $((base+4)) "$C/ca.crt" "$C/client1.crt" "$C/client1.key" $fon > "$T/none.conf"
  expect 4 "drkms-get: no node could answer (exit 4)" "$GET" -c "$T/none.conf" "$T/app.drkms"

  # The DataReel 6.4.3 client against this 7.5.2 node
  if [ -n "${DRKMS_643:-}" ]; then
    "$DRKMS_643" 127.0.0.1 $PA localhost "$C/ca.crt" "$C/client1.crt" "$C/client1.key" "$T/app.drkms" > "$T/got643.txt" 2>"$T/err643.txt"
    check $? "DataReel 6.4.3 client unwraps from the 7.5.2 node ($(head -c 200 "$T/err643.txt"))"
    cmp -s "$T/got643.txt" "$T/secret.txt"; check $? "the 6.4.3 client got the secret"
    "$DRKMS_643" 127.0.0.1 $PA localhost "$C/ca.crt" "$C/client1.crt" "$C/client1.key" "$T/bad.drkms" > /dev/null 2>"$T/err643.txt"
    [ $? = 2 ] && grep -q "status 6" "$T/err643.txt"; check $? "the 6.4.3 client gets status 6 for a changed blob"
  else
    echo "NOTE ${TAG}DRKMS_643 not set: 6.4.3 interop check skipped"
  fi

  # Peer address fix, unseal-mode, peer unseal of node-b
  gated op1 op2 $PA peer add --name=node-b --cert-file=$C/node-b.crt --address=127.0.0.1; check $? "peer add fixes node-b's address (gated)"
  gated op1 op2 $PA unseal-mode set peer,shares --node-name=node-b; check $? "unseal-mode set (gated)"
  wait_state $PB unsealed 30; check $? "node-b unsealed by peer"
  expect 0 "status on node-b" "$CTL" $(opt op1 $PB) status
  grep -q "copy" "$T/out.txt"; check $? "status shows node-b is a copy"

  # revoke
  expect 0 "client revoke client2" "$CTL" $(opt op1 $PA) client revoke --cert-file=$C/client2.crt
  sleep $((3 * SLOW))
  expect 4 "a revoked client: every node refuses it at the handshake (exit 4)" "$GET" -c "$T/client2.conf" "$T/app.drkms"

  # enroll again after a revoke, for a limited time
  "$CTL" $(opt op1 $PA) client add --cert-file=$C/client1.crt --policy=web >"$T/out.txt" 2>&1
  [ $? = 1 ] && grep -q "revoke it first" "$T/out.txt"; check $? "client add of an active client refused"
  expect 1 "client add with a bad --for refused" "$CTL" $(opt op1 $PA) client add --cert-file=$C/client2.crt --policy=web --for=8
  expect 1 "client add with --for over 366 days refused" "$CTL" $(opt op1 $PA) client add --cert-file=$C/client2.crt --policy=web --for=367d
  LIFE=$((12 * SLOW))
  "$CTL" $(opt op1 $PA) client add --cert-file=$C/client2.crt --policy=web --for=${LIFE}s >"$T/out.txt" 2>"$T/err.txt"
  ID=$(change_id)
  "$CTL" $(opt op2 $PA) pending > "$T/pend.txt" 2>&1
  grep "$ID" "$T/pend.txt" | grep '"cn":"client2"' | grep '"policy":"web"' | grep -q "\"for_seconds\":$LIFE"
  check $? "pending names the client, its policy and the time"
  expect 0 "a revoked client enrolled again (gated)" "$CTL" $(opt op2 $PA) approve "$ID"
  T0=$(date +%s)
  sleep $((3 * SLOW))
  "$GET" -c "$T/client2.conf" "$T/app.drkms" 2>"$T/err.txt" | cmp -s - "$T/secret.txt"; check $? "it unwraps again"
  "$CTL" $(opt op1 $PB) client list > "$T/out.txt"
  grep '"cn":"client2"' "$T/out.txt" | grep '"state":"active"' | grep -q '"expires":[0-9]'; check $? "the copy node lists the end time"
  while [ $(( $(date +%s) - T0 )) -le $((LIFE + 3 * SLOW)) ]; do sleep 1; done
  expect 4 "after its time the client is refused by every node (exit 4)" "$GET" -c "$T/client2.conf" "$T/app.drkms"
  for p in $PA $PB; do
    "$CTL" $(opt op1 $p) client list > "$T/out.txt"
    grep '"cn":"client2"' "$T/out.txt" | grep -q '"state":"expired"'; check $? "client list says expired (port $p)"
  done
  gated op2 op3 $PA client add --cert-file=$C/client2.crt --policy=web; check $? "an expired client enrolled again without an end"
  sleep $((3 * SLOW))
  "$GET" -c "$T/client2.conf" "$T/app.drkms" 2>/dev/null | cmp -s - "$T/secret.txt"; check $? "and it unwraps"
  [ "$("$CTL" $(opt op1 $PA) client list | grep -o '"cn":"client2"' | wc -l)" = 1 ]; check $? "client list has one record for it"

  # policy show
  expect 0 "policy show" "$CTL" $(opt op1 $PA) policy show web
  grep -q '"keks":\["prod/\*"\],"ops":"unwrap,wrap","contexts":\["app=web;"\],"sources":\["127.0.0.1"\]' "$T/out.txt"
  check $? "policy show gives the KEKs, contexts and sources"
  expect 3 "policy show of an unknown policy (exit 3)" "$CTL" $(opt op1 $PA) policy show nothere

  # kek disable and enable
  expect 3 "kek enable with nothing disabled is not applied (approve exits 3)" bash -c "
    id=\$('$CTL' $(opt op1 $PA) kek enable prod/app | sed -n 's/^pending approval: change \([0-9a-f]*\).*/\1/p')
    '$CTL' $(opt op2 $PA) approve \$id"
  expect 0 "kek disable prod/app" "$CTL" $(opt op1 $PA) kek disable prod/app
  sleep $((3 * SLOW))
  expect 2 "a disabled KEK does not unwrap" "$GET" -c "$T/client.conf" "$T/app.drkms"
  gated op1 op2 $PA kek enable prod/app; check $? "kek enable (gated, approved)"
  sleep $((3 * SLOW))
  "$GET" -c "$T/client.conf" "$T/app.drkms" 2>/dev/null | cmp -s - "$T/secret.txt"; check $? "the blob unwraps again"

  # kek rotate, disable, destroy
  expect 0 "kek rotate prod/app" "$CTL" $(opt op1 $PA) kek rotate prod/app
  "$GET" -c "$T/client.conf" "$T/app.drkms" 2>/dev/null | cmp -s - "$T/secret.txt"; check $? "the v1 blob still unwraps after rotation"
  expect 0 "kek disable prod/old" "$CTL" $(opt op1 $PA) kek disable prod/old
  "$CTL" $(opt op1 $PA) wrap --kek=prod/old --context="app=web;" --in-fd=3 --out="$T/x.drkms" 3<"$T/secret.txt" >/dev/null 2>&1
  [ $? = 2 ]; check $? "wrap with a disabled KEK refused (status 8, exit 2)"
  expect 1 "kek destroy needs --version" "$CTL" $(opt op1 $PA) kek destroy prod/old
  gated op1 op2 $PA kek destroy prod/old --version=1; check $? "kek destroy (gated, approved)"
  expect 0 "kek list after destroy" "$CTL" $(opt op1 $PA) kek list
  grep -q '"name":"prod/old","version":1,"state":"destroyed"' "$T/out.txt"; check $? "kek list shows prod/old v1 destroyed"

  # reshare: shares 1 and 2 make new shares; the old ones stop working
  printf 'tools-test-share-one\ntools-test-share-two\nnew-share-pass-one\nnew-share-pass-two\nnew-share-pass-three\n' > "$T/reshare.pass"
  chmod 600 "$T/reshare.pass"
  "$CTL" $(opt op1 $PA) reshare --share="$T/shares/share-1.drks" --share="$T/shares/share-2.drks" --k=2 --n=3 \
    --share-dir="$T/newshares" --passphrase-fd=3 3<"$T/reshare.pass" >"$T/out.txt" 2>"$T/err.txt"
  grep -q "^pending approval" "$T/out.txt" && [ -f "$T/newshares/share-3.drks" ]; check $? "reshare proposed, new share files written"
  ID=$(change_id)
  expect 0 "reshare approved" "$CTL" $(opt op2 $PA) approve "$ID"
  expect 0 "seal node-a" "$CTL" $(opt op3 $PA) seal
  wait_state $PA sealed 5; check $? "node-a sealed"
  "$CTL" $(opt op1 $PA) unseal --share="$T/shares/share-1.drks" --passphrase-fd=3 3< <(sed -n 1p "$T/init.pass") >/dev/null 2>"$T/err.txt"
  [ $? = 2 ]; check $? "an old share is refused after reshare"
  expect 0 "unseal with new share 2" "$CTL" $(opt op1 $PA) unseal --share="$T/newshares/share-2.drks" --passphrase-fd=3 3< <(echo new-share-pass-two)
  expect 0 "unseal with new share 3" "$CTL" $(opt op2 $PA) unseal --share="$T/newshares/share-3.drks" --passphrase-fd=3 3< <(echo new-share-pass-three)
  grep -q "^unsealed" "$T/out.txt"; check $? "node-a unsealed with the new shares"
  printf 'tools-test-share-one\nnew-share-pass-two\n' > "$T/bad-reshare.pass"
  "$CTL" $(opt op1 $PA) reshare --share="$T/shares/share-1.drks" --share="$T/newshares/share-2.drks" --k=2 --n=3 \
    --share-dir="$T/badshares" --passphrase-fd=3 3<"$T/bad-reshare.pass" >/dev/null 2>&1
  [ $? = 2 ] && [ ! -e "$T/badshares/share-1.drks" ]; check $? "reshare from an old and a new share (wrong MK) refused, no share file written"

  # audit
  expect 0 "audit verify" "$CTL" $(opt op1 $PA) audit verify
  grep -q "audit chain ok" "$T/out.txt"; check $? "audit chain ok"
  expect 0 "audit tail" "$CTL" $(opt op1 $PA) audit tail --count=5
  [ "$(wc -l < "$T/out.txt")" = 5 ]; check $? "audit tail shows 5 lines"
  ! grep -q "tools test secret\|tools-test-share\|new-share-pass" "$T/node-a/audit.log" "$T/node-b/audit.log" "$T/node-a/node.log"
  check $? "no secret or passphrase in the audit logs"

  kill -TERM $PIDA $PIDB
  wait $PIDA; local ea=$?
  wait $PIDB; local eb=$?
  [ $ea = 0 ] && [ $eb = 0 ]; check $? "both nodes stop on SIGTERM"
}

BASE=$((47900 + ($$ % 40) * 10))
echo "drkms milestone 3 tool tests (ports from $BASE)"
[ "$ONLY" = fips-only ] || one_round 0 $BASE
[ "$ONLY" = default-only ] || one_round 1 $((BASE+5))
echo "$PASS passed, $FAIL failed"
[ $FAIL = 0 ]
