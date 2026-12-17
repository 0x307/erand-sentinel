#!/usr/bin/env bash
# Pre-release only: Cargo.toml points at neighbouring checkouts until these versions
# are on crates.io. Remove this script, and the steps that call it, after publishing.
# Private neighbours need the SIBLING_REPO_TOKEN secret (read-only contents).
set -euo pipefail
auth=$(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')
clone() {
  [ -d "../$1" ] && return 0
  git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth" \
    clone --quiet --depth 1 --branch "$2" "https://github.com/0x307/$1" "../$1"
}
clone pqc-sig main
clone pqc-kem main
clone pqc-certs main
clone witan-gossip main
clone aethel-core main
clone aethel-runtime main
clone erand-nats main
clone pqc-tls main
