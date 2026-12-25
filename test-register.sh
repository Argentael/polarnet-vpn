#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
source deployment/modules/caddy.sh
source deployment/modules/panel.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
# Replace only the interactive/root precondition and installed path in this test.
source <(declare -f register_existing | sed -e '/EUID/d' -e 's|/opt/remnanode|.|g')
die(){ echo "$*" >&2; exit 1; }
hint(){ :; }
docker(){ echo true; }
ss(){ echo LISTEN; }
verify_site(){ [[ $SITE_DOMAIN == ru02.example.com ]]; }
panel_login(){ :; }
panel_call(){ printf '%s\n' "$*"; }
ufw(){
    echo 'Status: active'
    echo '2222/tcp ALLOW 192.0.2.1 # POLARNET Panel API'
    if [[ -f Caddyfile ]]; then
        echo '443/tcp ALLOW Anywhere # POLARNET RU Bridge'
        echo '443/tcp (v6) ALLOW Anywhere (v6) # POLARNET RU Bridge'
        echo '8443/tcp ALLOW Anywhere # POLARNET RU Local'
    else
        echo '443/tcp ALLOW 192.0.2.3 # POLARNET EU Exit'
    fi
}
echo NODE_PORT=2222 > .env
[[ $(register_existing) == 'register --site  --port 2222 --ports 443' ]]
echo 'https://ru02.example.com:9443 {' > Caddyfile
[[ $(register_existing) == 'register --site ru02.example.com --port 2222 --ports 443 8443' ]]
echo 'Existing RU and EU registration tests passed'
