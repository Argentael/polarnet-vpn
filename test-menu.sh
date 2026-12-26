#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
for f in *.sh deployment/*/*.sh; do bash -n "$f"; done
ru=$(printf '1\n\n\n192.0.2.10\nru02.example.com.\n\n\n\n' | bash install.sh)
echo "$ru"
grep -Eq '443/tcp +any +POLARNET RU' <<< "$ru"
eu=$(printf '2\n99999\n22\n192.0.2.1\n256.0.0.1\n192.0.2.2\n22\n443\n3333\n8443\n192.0.2.3\n' | bash install.sh --dry-run 2>&1)
echo "$eu"
for expected in 'Invalid port' 'Invalid ip' 'Ports must differ' '8443/tcp +192.0.2.3' '3333/tcp +192.0.2.2'; do grep -Eq "$expected" <<< "$eu"; done
printf '0\n' | bash install.sh
if bash install.sh --invalid 2>/dev/null; then exit 1; fi
if bash install.sh </dev/null 2>/dev/null; then exit 1; fi
grep -q '80/tcp .*Caddy' <<< "$ru"
grep -q '127.0.0.1:9443' <<< "$ru"
if grep -Eq '80/tcp|127.0.0.1:9443' <<< "$eu"; then exit 1; fi
retry=$(printf '1\n\n\n192.0.2.10\nhttps://bad\nRU.example.com\n80\n443\n2222\n9443\n2222\n443\n443\n8443\n' | bash install.sh 2>&1)
grep -q 'Invalid domain' <<< "$retry"
grep -q 'ru.example.com' <<< "$retry"
[[ $(grep -c 'reserved for Caddy' <<< "$retry") == 2 ]]
grep -q '8443/tcp .*RU Local' <<< "$ru"
grep -q 'LOCAL port conflicts' <<< "$retry"
if sh install.sh > /dev/null 2>&1; then exit 1; fi
for action in --pair --attach; do
    if output=$(env -u apply bash install.sh "$action" </dev/null 2>&1); then exit 1; fi
    grep -q 'PANEL SETUP' <<< "$output"
    grep -q 'Missing address' <<< "$output"
done
if command -v script >/dev/null && [[ $(uname) == Linux ]]; then
    for option in 5 06; do
        output=$(printf '%s\ninvalid\n' "$option" | script -qec 'bash install.sh' /dev/null || :)
        grep -q 'MAIN MENU' <<< "$output"
        grep -q 'PANEL SETUP' <<< "$output"
        grep -q 'Expected https' <<< "$output"
    done
fi
help=$(bash install.sh --help </dev/null)
grep -q -- '--dry-run' <<< "$help"
POLARNET_VERSION=test
source deployment/modules/ui.sh
for entry in 1:--apply 2:--resume 3:--check 4:--register 5:--pair 6:--attach; do
    main_menu <<< "0${entry%:*}" >/dev/null
    [[ $choice == "${entry#*:}" ]]
done
main_menu <<< $'7\n6' >/dev/null 2>&1
[[ $choice == --attach ]]
echo 'Menu tests passed'
padded=$(printf '01\n\n\n192.0.2.10\nru02.example.com.\n\n\n\n' | bash install.sh)
[[ $ru == "$padded" ]]
