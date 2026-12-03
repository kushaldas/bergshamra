#!/usr/bin/env bash
# Public fixtures for leaf -> issuer -> parent -> root CRL path tests.
# Private keys and the temporary CA database are discarded.
set -euo pipefail
cd "$(dirname "$0")"
fixture_dir=$PWD
fixture_tmp=$(mktemp -d)
trap 'rm -rf "$fixture_tmp"' EXIT
cd "$fixture_tmp"
cat > ca.ext <<'EXT'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EXT
cat > leaf.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
EXT
for name in root parent issuer leaf; do
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$name.key" 2>/dev/null
    openssl req -new -key "$name.key" -subj "/CN=CRL Path $name" -out "$name.csr"
    ext=ca.ext
    if [[ "$name" == root ]]; then
        signer=(-signkey root.key)
    else
        signer=(-CA "$previous.pem" -CAkey "$previous.key")
    fi
    if [[ "$name" == leaf ]]; then ext=leaf.ext; fi
    openssl x509 -req -sha256 -days 36500 -in "$name.csr" "${signer[@]}" \
        -extfile "$ext" -set_serial 42 -out "$name.pem"
    openssl x509 -in "$name.pem" -outform DER -out "$fixture_dir/path-$name.der"
    previous=$name
done
revoked_at=$(openssl x509 -in leaf.pem -noout -startdate | cut -d= -f2-)
revoked_at=$(date -u -d "$revoked_at" +%y%m%d%H%M%SZ)
printf 'R\t491231235959Z\t%s\t2A\tunknown\t/CN=CRL Path leaf\n' "$revoked_at" > index.txt
printf '01\n' > crlnumber
mkdir newcerts
cat > ca.cnf <<'CONF'
[ca]
default_ca=issuer
[issuer]
database=index.txt
crlnumber=crlnumber
new_certs_dir=newcerts
certificate=issuer.pem
private_key=issuer.key
default_md=sha256
default_crl_days=36500
policy=policy
[policy]
commonName=supplied
CONF
openssl ca -batch -config ca.cnf -gencrl -out issuer.crl.pem
openssl crl -in issuer.crl.pem -outform DER -out "$fixture_dir/path-issuer.crl.der"
