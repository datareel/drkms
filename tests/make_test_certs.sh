#!/bin/sh
# drkms tests: make a throwaway CA and the node, operator, client and
# rogue certificates in the folder given (under ~/tmp/drkms-tests). Every
# key here is a test key made for this run; nothing is read from outside.
# GPL v3 or later, as the rest of drkms.
set -e
d="$1"
[ -n "$d" ] || { echo "usage: make_test_certs.sh FOLDER" >&2; exit 1; }
mkdir -p "$d"
cd "$d"
umask 077
mk_ca() { # name
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" 2>/dev/null
  openssl req -x509 -new -key "$1.key" -subj "/CN=$1" -days 2 -out "$1.crt" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
mk_cert() { # ca name [san]
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$2.key" 2>/dev/null
  openssl req -new -key "$2.key" -subj "/CN=$2" -out "$2.csr" 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' > "$2.ext"
  [ -n "$3" ] && printf 'subjectAltName=%s\n' "$3" >> "$2.ext"
  openssl x509 -req -in "$2.csr" -CA "$1.crt" -CAkey "$1.key" -CAcreateserial -days 2 \
    -extfile "$2.ext" -out "$2.crt" 2>/dev/null
  rm -f "$2.csr" "$2.ext"
}
mk_ca ca
for n in node-a node-b; do mk_cert ca $n "DNS:localhost,IP:127.0.0.1"; done
for n in op1 op2 op3 client1 client2 client3 rogue; do mk_cert ca $n; done
mk_ca otherca
mk_cert otherca stranger
chmod 600 ./*.key
