#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
for f in *.sh deployment/*/*.sh; do bash -n "$f"; done
ru=$(printf '1\n\n\n192.0.2.10\n\n\n' | bash install.sh)
echo "$ru"
grep -Eq '443/tcp +any +POLARNET RU' <<< "$ru"
eu=$(printf '2\n99999\n22\n192.0.2.1\n256.0.0.1\n192.0.2.2\n22\n443\n3333\n8443\n192.0.2.3\n' | bash install.sh --dry-run 2>&1)
echo "$eu"
for expected in 'Invalid port' 'Invalid ip' 'Ports must differ' '8443/tcp +192.0.2.3' '3333/tcp +192.0.2.2'; do grep -Eq "$expected" <<< "$eu"; done
printf '0\n' | bash install.sh
if bash install.sh --invalid 2>/dev/null; then exit 1; fi
if bash install.sh </dev/null 2>/dev/null; then exit 1; fi
echo 'Menu tests passed'
