#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
source deployment/modules/caddy.sh
source deployment/modules/remnanode.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
die(){ exit 1; }
for bad in localhost 'a..org' '-a.org' 'a-.org' 'a.org:443' '127.0.0.1' 'a.org{}'; do
    if valid_domain "$bad"; then exit 1; fi
done
getent(){ return 0; }
ss(){ if [[ $* == *":${busy:-none}" ]]; then echo LISTEN; fi; }
SITE_DOMAIN=ru.example.com VPN_PORT=443 NODE_PORT=2222
check_site
for busy in 80 9443; do
    if (check_site); then exit 1; fi
done
docker(){ echo "$*" >> calls; }
for profile in ru eu; do
    mkdir "$profile"
    (
        cd "$profile"
        if [[ $profile == eu ]]; then SITE_DOMAIN=''; fi
        node_secret=dummy
        source <(declare -f deploy_node | sed 's|/opt/remnanode|node|g')
        deploy_node
        grep -q 'up -d' calls
        if [[ $profile == ru ]]; then
            grep -q 'caddy validate' calls
            grep -q 'bind 127.0.0.1' Caddyfile
            grep -q 'ru.example.com' site/index.html
            grep -q 'caddy_data:/data' compose.yaml
        else
            [[ ! -e Caddyfile ]]
            if grep -q caddy compose.yaml calls; then exit 1; fi
        fi
    )
done
echo 'Caddy template tests passed'
