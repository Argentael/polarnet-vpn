panel_login(){
    command -v python3 >/dev/null || die 'Install python3 first'
    section API 'REMNAWAVE PANEL'
    hint 'Use the trusted HTTPS origin only. No cookie, tokens or access links in the URL.'
    read -rp '  Panel URL > ' panel_url || die 'Missing address'
    [[ $panel_url =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/api)?/?$ ]] || die 'Expected https://panel.example.com'
    unset panel_token
    read -rsp '  API token (hidden) > ' panel_token || die 'Missing API token'
    echo
    [[ -n $panel_token ]] || die 'Missing API token'
}
panel_call(){
    python3 -IB "$ROOT/deployment/modules/panel.py" "$1" "$panel_url" "${@:2}" 3<<<"$panel_token"
}
register_node(){
    local -a ports=("$VPN_PORT")
    if [[ -n ${LOCAL_PORT:-} ]]; then ports+=("$LOCAL_PORT"); fi
    panel_call register --site "$SITE_DOMAIN" --port "$NODE_PORT" --ports "${ports[@]}"
    unset panel_token
}
ufw_port(){
    awk -v comment="POLARNET $1" '$1 ~ /^[0-9]+\/tcp$/ && $2=="ALLOW" && $0 ~ ("# " comment "[[:space:]]*$") {split($1,a,"/");print a[1]}' | sort -u
}
register_existing(){
    [[ $EUID == 0 && -t 0 ]] || die 'Run --register as root in an interactive SSH terminal'
    cd /opt/remnanode
    local status
    status=$(ufw status)
    [[ $status == 'Status: active'* ]] || die 'UFW inactive'
    NODE_PORT=$(awk -F= '$1=="NODE_PORT"{print $2}' .env)
    [[ $NODE_PORT =~ ^[0-9]{1,5}$ && $NODE_PORT == "$(ufw_port 'Panel API' <<< "$status")" ]] || die 'Check Node API port and UFW rule'
    [[ $(docker inspect -f '{{.State.Running}}' remnanode) == true && -n $(ss -H -ltn "sport = :$NODE_PORT") ]] || die 'Node API unavailable'
    SITE_DOMAIN= LOCAL_PORT=
    if [[ -f Caddyfile ]]; then
        SITE_DOMAIN=$(sed -n 's|^https://\([^:]*\):9443 .*|\1|p' Caddyfile)
        valid_domain "$SITE_DOMAIN" || die 'Unknown Caddyfile format'
        VPN_PORT=$(ufw_port 'RU Bridge' <<< "$status")
        LOCAL_PORT=$(ufw_port 'RU Local' <<< "$status")
        [[ $LOCAL_PORT =~ ^[0-9]{1,5}$ ]] || die 'Missing or ambiguous POLARNET RU Local rule'
        verify_site
    else
        VPN_PORT=$(ufw_port 'EU Exit' <<< "$status")
    fi
    [[ $VPN_PORT =~ ^[0-9]{1,5}$ ]] || die 'Check installed profile and POLARNET UFW rules'
    hint "Use the same panel that issued this node key. API $NODE_PORT / VPN $VPN_PORT $LOCAL_PORT"
    panel_login
    register_node
}
