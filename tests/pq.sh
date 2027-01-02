#!/bin/sh
# Run via sh tests/offline.sh --pq. Use a fresh private directory for test-only keys.
set -eu
umask 077
base=$1
root_key=$2
d=$(mktemp -d "$base/pq.XXXXXX")
cp "$base/root.pem" "$base/preflight.crl" "$d/"
set -- ML-DSA-44 ML-DSA-65 ML-DSA-87
for hash in SHA2 SHAKE; do
    for size in 128s 128f 192s 192f 256s 256f; do
        set -- "$@" "SLH-DSA-$hash-$size"
    done
done
serial=100
for name do
    serial=$((serial+1))
    openssl genpkey -algorithm "$name" -out "$d/$name.key"
    openssl req -new -key "$d/$name.key" -subj "/CN=test-$name" -out "$d/$name.csr"
    openssl x509 -req -in "$d/$name.csr" -CA "$d/root.pem" -CAkey "$root_key" -days 2 -set_serial "$serial" -extfile "$base/ca.cnf" -extensions ext -out "$d/$name.pem"
done
IUB_TEST_DIR="$d" cargo test -- --ignored --exact ca::tests::pq_issuers --nocapture
for name do
    openssl verify -CAfile "$d/root.pem" -untrusted "$d/$name.pem" "$d/$name.leaf"
    openssl crl -in "$d/$name.crl" -verify -CAfile "$d/$name.pem" -noout
    openssl x509 -in "$d/$name.leaf" -noout -text | grep -i "Signature Algorithm: $name" >/dev/null
    openssl crl -in "$d/$name.crl" -noout -text | grep -i "Signature Algorithm: $name" >/dev/null
done
