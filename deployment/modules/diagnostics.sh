diagnostics(){
    swapon --show
    sysctl net.ipv4.tcp_congestion_control
    ufw status verbose
    fail2ban-client status sshd
    docker compose -f compose.yaml ps
    for _ in {1..30}; do
        if [[ $(docker inspect -f '{{.State.Running}}' remnanode) == true && -n $(ss -H -ltn "sport = :$NODE_PORT") ]]; then
            echo 'Local API listening. Finish node creation in Panel, check Online and test VPN separately.'
            if [[ -n $SITE_DOMAIN ]]; then verify_site; fi
            return
        fi
        sleep 1
    done
    die 'Node API not listening. Check docker compose logs locally.'
}

check_existing(){
    [[ $EUID == 0 ]] || die 'Run --check as root'
    cd /opt/remnanode || die 'Node directory missing'
    docker compose -f compose.yaml config --quiet
    docker compose -f compose.yaml ps
    df -h /
    free -h
    swapon --show
    ufw status verbose
    fail2ban-client status sshd
    local api domain port result=0
    api=$(awk -F= '$1=="NODE_PORT"{print $2}' .env)
    [[ $api =~ ^[0-9]{1,5}$ ]] || die 'Missing NODE_PORT'
    if [[ $(docker inspect -f '{{.State.Running}}' remnanode) == true && -n $(ss -H -ltn "sport = :$api") ]]; then
        ok "Node container running, TCP $api listening"
    else
        alert 'Node or local API unavailable'
        result=1
    fi
    if [[ -f Caddyfile ]]; then
        domain=$(sed -n 's|^https://\([^:]*\):9443 .*|\1|p' Caddyfile)
        valid_domain "$domain" || die 'Unknown Caddyfile format'
        if curl --noproxy '*' -fsS --max-time 5 --resolve "$domain:9443:127.0.0.1" "https://$domain:9443/" -o /dev/null; then
            ok "Local HTTPS verified for $domain"
        else
            alert 'Local HTTPS failed'
            result=1
        fi
    fi
    hint 'TCP listeners (check your configured inbound ports)'
    ss -lntp
    hint 'Check Online in Panel and test traffic separately.'
    return "$result"
}
