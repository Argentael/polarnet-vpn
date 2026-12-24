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
