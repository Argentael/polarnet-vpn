check_ssh(){
    [[ $SSH_PORT == "$CURRENT_PORT" ]] || die 'SSH port differs from the active session'
    [[ $ADMIN_IP == any || $ADMIN_IP == "$CURRENT_IP" ]] || die 'SSH source differs from the active session'
    local port listeners
    for port in "$SSH_PORT" "$NODE_PORT" "$VPN_PORT" ${LOCAL_PORT:+"$LOCAL_PORT"}; do
        listeners=$(ss -H -ltn "sport = :$port")
        if [[ $port == "$SSH_PORT" ]]; then
            [[ -n $listeners ]] || die 'SSH listener missing'
        elif [[ ${1:-} != deployed && -n $listeners ]]; then die "TCP $port is already used"; fi
    done
}
