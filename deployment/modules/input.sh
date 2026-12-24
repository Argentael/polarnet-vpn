ipv4(){
    local n
    local -a parts
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -ra parts <<< "$1"
    for n in "${parts[@]}"; do
        [[ $n =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((10#$n <= 255)) || return 1
    done
    (( parts[0] > 0 && parts[0] < 224 && parts[0] != 127 ))
}
prompt(){
    local kind=$1 label=$2 default=${3:-}
    while :; do
        if [[ -t 0 ]]; then
        printf '  %-24s %s%-17s%s %s>%s ' "$label" "$cyan" "${default:+[$default]}" "$reset" "$purple" "$reset"
        fi
        read -r REPLY || die 'Input ended'
        REPLY=${REPLY:-$default}
        case $kind in
            ip) if ipv4 "$REPLY"; then return; fi ;;
            admin) if [[ $REPLY == any ]] || ipv4 "$REPLY"; then return; fi ;;
            port) if [[ $REPLY =~ ^[1-9][0-9]{0,4}$ ]] && ((REPLY<=65535)); then return; fi ;;
        esac
        alert "Invalid $kind. Try again."
    done
}
collect_input(){
    menu
    while :; do
        read -rp "  ${purple}>${reset} Select profile: " choice || die 'Input ended'
        case $choice in
            1) source ./deployment/profiles/ru-bridge.sh; break ;;
            2) source ./deployment/profiles/eu-exit.sh; break ;;
            0) hint 'Cancelled.'; exit 0 ;;
            *) alert 'Choose 1, 2 or 0.' ;;
        esac
    done
    section '02 / 03' "SERVER CONFIGURATION  /  $PROFILE_NAME"
    hint 'Enter accepts the value in brackets.'
    hint 'SSH source: your IPv4 or any for public access.'
    echo
    prompt port 'Current SSH port' "${CURRENT_PORT:-22}"; SSH_PORT=$REPLY
    prompt admin 'SSH source IPv4 or any' "${CURRENT_IP:-any}"; ADMIN_IP=$REPLY
    prompt ip 'Panel source IPv4'; PANEL_IP=$REPLY
    while :; do
        prompt port 'Node API port' 2222; NODE_PORT=$REPLY
        prompt port 'VPN TCP port' 443; VPN_PORT=$REPLY
        if [[ $NODE_PORT != "$SSH_PORT" && $VPN_PORT != "$SSH_PORT" && $VPN_PORT != "$NODE_PORT" ]]; then break; fi
        alert 'Ports must differ.'
    done
    if [[ $VPN_SOURCE == bridge ]]; then prompt ip 'Bridge source IPv4'; VPN_SOURCE=$REPLY; fi
}
