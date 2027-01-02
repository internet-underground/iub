#!/bin/sh
# Public rustls fixtures and optional temporary PQ test keys only.
set -eu
umask 077
mode=${1:-}
set -- "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rustls-0.22.4/src/testdata
test -f "$1/nistp384key.der"
k=$1
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
cargo build --example root_admin
export IUB_TEST_ADMIN="$PWD/target/debug/examples/root_admin"
export IUB_TEST_ROOT="$k/nistp256key.der"
cp examples/root-admin.cnf "$d/"
mkdir "$d/newcerts" "$d/approved"
printf '10\n' > "$d/serial"
printf '01\n' > "$d/crlnumber"
(
cd "$d"
openssl req -new -x509 -key "$k/nistp256key.der" -subj /CN=testRoot -days 2 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash -out root.pem
openssl req -new -key "$k/nistp384key.der" -subj /CN=testIssuer -out issuer.csr
cat > ca.cnf <<CONFIG
[ca]
default_ca=local
[local]
database=index
certificate=root.pem
private_key=$k/nistp256key.der
default_md=sha384
default_crl_days=1
crl_extensions=crlext
[crlext]
authorityKeyIdentifier=keyid:always
[ext]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
CONFIG
touch index
openssl x509 -req -in issuer.csr -CA root.pem -CAkey "$k/nistp256key.der" -days 2 -set_serial 2 -extfile ca.cnf -extensions ext -out issuer.pem
openssl ca -config ca.cnf -gencrl -out root.crl
cp root.crl preflight.crl
openssl ca -config ca.cnf -gencrl -crl_lastupdate 20000101000000Z -crl_nextupdate 20000102000000Z -out expired.crl
sed 's/pathlen:0/pathlen:1/' ca.cnf > bad-path.cnf
openssl x509 -req -in issuer.csr -CA root.pem -CAkey "$k/nistp256key.der" -days 2 -set_serial 3 -extfile bad-path.cnf -extensions ext -out bad-path.pem
sed 's/keyCertSign,cRLSign/keyCertSign/' ca.cnf > bad-usage.cnf
openssl x509 -req -in issuer.csr -CA root.pem -CAkey "$k/nistp256key.der" -days 2 -set_serial 4 -extfile bad-usage.cnf -extensions ext -out bad-usage.pem
openssl req -new -key "$k/nistp521key.der" -subj /CN=badKey -out other.csr
openssl x509 -req -in other.csr -CA root.pem -CAkey "$k/nistp256key.der" -days 2 -set_serial 5 -extfile ca.cnf -extensions ext -out other.pem
)
IUB_TEST_OLD_SPKI="$k/../../../rustls-webpki-0.102.8/tests/signatures/ecdsa_p384.spki.der" IUB_TEST_DIR="$d" IUB_TEST_FIXTURE_KEY="$k/nistp384key.der" cargo test -- --include-ignored --skip pq_issuers

if [ "$mode" = "--pq" ]; then
    sh tests/pq.sh "$d" "$k/nistp256key.der"
fi
