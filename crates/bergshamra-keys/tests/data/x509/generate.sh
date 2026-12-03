#!/usr/bin/env bash
# Generate public RSA-2048/SHA-256 fixtures for pinned-certificate and CRL tests.
# All private keys and the temporary CA database are discarded.
set -euo pipefail
cd "$(dirname "$0")"
fixture_dir=$PWD
fixture_tmp=$(mktemp -d)
trap 'rm -rf "$fixture_tmp"' EXIT
cd "$fixture_tmp"
cat > ca.ext <<'EXT'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EXT
cat > leaf.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
EXT
for name in root other rogue leaf rollover intermediate intermediate-leaf; do
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$name.key" 2>/dev/null
    subject="/CN=Bergshamra CRL Root"
    if [[ "$name" == other ]]; then subject="/CN=Unrelated CRL Root"; fi
    if [[ "$name" == leaf || "$name" == intermediate-leaf ]]; then subject="/CN=Pinned Signer"; fi
    if [[ "$name" == intermediate ]]; then subject="/CN=Bergshamra CRL Intermediate"; fi
    openssl req -new -key "$name.key" -subj "$subject" -out "$name.csr"
done
for name in root other rogue; do
    openssl x509 -req -sha256 -days 36500 -in "$name.csr" -signkey "$name.key" \
        -extfile ca.ext -set_serial 1 -out "$name.pem"
done
for name in leaf rollover intermediate; do
    ext=leaf.ext
    if [[ "$name" != leaf ]]; then ext=ca.ext; fi
    openssl x509 -req -sha256 -days 36500 -in "$name.csr" -CA root.pem -CAkey root.key \
        -extfile "$ext" -set_serial 42 -out "$name.pem"
done
# A second-level signer exercises authentication of an issuer from the pool.
openssl x509 -req -sha256 -days 36500 -in intermediate-leaf.csr \
    -CA intermediate.pem -CAkey intermediate.key -extfile leaf.ext \
    -set_serial 42 -out intermediate-leaf.pem
# All CRLs list serial 42, so issuer/key binding is the distinction.
# Derive revocation time from the signed certificate for clock-independent tests.
revoked_at=$(openssl x509 -in leaf.pem -noout -startdate | cut -d= -f2-)
revoked_at=$(date -u -d "$revoked_at" +%y%m%d%H%M%SZ)
printf 'R\t491231235959Z\t%s\t2A\tunknown\t/CN=Pinned Signer\n' "$revoked_at" > index.txt
mkdir newcerts
for name in root other rogue intermediate; do
    printf '01\n' > crlnumber
    cat > ca.cnf <<CONF
[ca]
default_ca=issuer
[issuer]
database=index.txt
crlnumber=crlnumber
new_certs_dir=newcerts
certificate=$name.pem
private_key=$name.key
default_md=sha256
default_crl_days=36500
policy=policy
[policy]
commonName=supplied
CONF
    openssl ca -batch -config ca.cnf -gencrl -out "$name.crl.pem"
    openssl crl -in "$name.crl.pem" -outform DER -out "$fixture_dir/$name.crl.der"
done
for name in root other rogue leaf rollover intermediate intermediate-leaf; do
    openssl x509 -in "$name.pem" -outform DER -out "$fixture_dir/$name.der"
done
