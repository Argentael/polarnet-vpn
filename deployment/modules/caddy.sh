valid_domain(){
    local label
    local -a labels
    [[ ${#1} -le 253 && $1 =~ ^[a-z0-9.-]+\.[a-z]{2,63}$ ]] || return 1
    IFS=. read -ra labels <<< "$1"
    for label in "${labels[@]}"; do
        [[ $label =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 1
    done
}
check_site(){
    local port listeners
    for port in 80 9443; do
        listeners=$(ss -H -ltn "sport = :$port")
        [[ -z $listeners ]] || die "TCP $port is already used"
    done
    local records local_ips
    records=$(getent ahostsv4 "$SITE_DOMAIN" | awk '{print $1}' | sort -u) || die 'Check DNS A record'
    local_ips=$(ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]}')
    if [[ -z $records || $records == *$'\n'* ]] || ! grep -Fxq "$records" <<< "$local_ips"; then
        die "Expected one A record matching a local global IPv4. DNS: $records. VPS: $local_ips"
    fi
}
site_preview(){
    hint "Self-steal / $SITE_DOMAIN / HTTP-01 on TCP 80"
    hint "Panel REALITY: target 127.0.0.1:9443, xver 0, serverNames [\"$SITE_DOMAIN\"]"
}
write_site(){
    valid_domain "$SITE_DOMAIN" || die 'Invalid site domain'
    mkdir site
    cat > site/index.html <<HTML
<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$SITE_DOMAIN</title>
<style>body{margin:0;display:grid;place-items:center;min-height:100vh;background:#091324;color:#e3efff;font:clamp(16px,3vw,32px) system-ui}main{text-align:center}small{color:#8fe6d3}</style>
<main><small>● Online</small><h1>$SITE_DOMAIN</h1></main></html>
HTML
    cat > Caddyfile <<CADDY
{
    admin off
    auto_https disable_redirects
    servers {
        protocols h1 h2
    }
}

http://$SITE_DOMAIN {
    redir https://$SITE_DOMAIN${VPN_PORT:+:$VPN_PORT}{uri} permanent
}

https://$SITE_DOMAIN:9443 {
    bind 127.0.0.1
    tls {
        issuer acme {
            disable_tlsalpn_challenge
        }
    }
    root * /srv
    file_server
}
CADDY
    cat >> compose.yaml <<'YAML'
  caddy:
    image: caddy:2.11.4
    restart: always
    network_mode: host
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - ./site:/srv:ro
      - caddy_data:/data
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "3"
volumes:
  caddy_data:
YAML
}
verify_site(){
    local attempt
    for attempt in {1..15}; do
        if curl --noproxy '*' -fs --max-time 2 --resolve "$SITE_DOMAIN:9443:127.0.0.1" "https://$SITE_DOMAIN:9443/" | grep -Fq "<h1>$SITE_DOMAIN</h1>"; then
            ok 'Local HTTPS verified'
            site_preview
            return
        fi
        sleep 2
    done
    alert 'Local HTTPS not verified yet. Check DNS, TCP 80 and docker compose logs caddy in /opt/remnanode.'
    site_preview
    return 1
}
