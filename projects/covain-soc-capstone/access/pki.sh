#!/usr/bin/env bash
# Run outside Git on a trusted offline operator workstation, never on the student VMs.
set -euo pipefail
umask 077
domain=${1:?usage: bash pki.sh lab.example.org /absolute/private/output}
out=${2:?missing destination}
[[ "$domain" =~ ^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$ && "$out" = /* && ! -e "$out" ]] || exit 2
mkdir -m 0700 "$out"
cd "$out"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then echo 'Choose a destination outside Git'; exit 2; fi
mkdir issuer iris openvas wazuh
for ca in server roster jobs; do
    openssl req -new -x509 -nodes -newkey rsa:3072 -sha256 -days 365 \
      -subj "/CN=Covain $ca lab issuer" -addext 'basicConstraints=critical,CA:true,pathlen:0' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign' \
      -keyout "issuer/$ca.key" -out "issuer/$ca.crt"
done
issue() {
    local ca=$1 name=$2 dest=$3 purpose=$4
    shift 4
    openssl req -new -newkey rsa:3072 -nodes -subj "/CN=$name" \
      -keyout "$dest.key" -out issuer/current.csr
    {
      echo 'basicConstraints=critical,CA:false'
      echo 'keyUsage=critical,digitalSignature,keyEncipherment'
      echo "extendedKeyUsage=$purpose"
      if [[ "$purpose" == serverAuth ]]; then
        printf 'subjectAltName=DNS:%s' "$name"
        for dns in "$@"; do printf ',DNS:%s.%s' "$dns" "$domain"; done
        printf '\n'
      fi
    } > issuer/current.ext
    openssl x509 -req -in issuer/current.csr -CA "issuer/$ca.crt" -CAkey "issuer/$ca.key" \
      -CAcreateserial -days 90 -sha256 -extfile issuer/current.ext -out "$dest.crt"
    openssl verify -CAfile "issuer/$ca.crt" "$dest.crt"
}
issue server "iris.$domain" iris/server serverAuth detection automation job-g1
issue server "greenbone.$domain" openvas/server serverAuth response job-g2
issue server "identity.$domain" wazuh/server serverAuth exposure wazuh roster job-g3
for node in iris openvas wazuh; do
    cp issuer/server.crt "$node/server-ca.crt"
    cp issuer/jobs.crt "$node/jobs-ca.crt"
done
cp issuer/roster.crt wazuh/clients-ca.crt
for node in iris openvas; do
    issue roster "$node-reader" "$node/reader" clientAuth
    cp issuer/server.crt "$node/roster-ca.crt"
done
issue jobs semaphore-runner iris/runner clientAuth
printf 'Private bundles are ready. Retain issuer/ offline. Deploy only the matching node directory.\n'
