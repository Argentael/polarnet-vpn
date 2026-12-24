rules(){
    "$1" "$ADMIN_IP" "$SSH_PORT" 'POLARNET SSH'
    "$1" "$PANEL_IP" "$NODE_PORT" 'POLARNET Panel API'
    "$1" "$VPN_SOURCE" "$VPN_PORT" "POLARNET $PROFILE_NAME"
    if [[ -n ${SITE_DOMAIN:-} ]]; then "$1" any 80 'POLARNET Caddy HTTP'; fi
}
show_rule(){ printf '  %-10s %-17s %s\n' "$2/tcp" "$1" "$3"; }
preview_firewall(){
    printf '  %s%-10s %-17s %s%s\n' "$cyan" PORT SOURCE 'UFW COMMENT' "$reset"
    rules show_rule
    rule
    printf '  Incoming: %sDENY%s     Outgoing: %sALLOW%s\n' "$red" "$reset" "$green" "$reset"
    hint 'any includes IPv6.'
}
allow_rule(){ ufw allow from "$1" to any port "$2" proto tcp comment "$3"; }
check_ufw(){
    local status added
    status=$(ufw status)
    added=$(ufw show added)
    [[ $status == 'Status: inactive' ]] || die 'Existing UFW configuration, stopping'
    if grep -Eq '^ufw[[:space:]]' <<< "$added"; then die 'Existing UFW rules'; fi
    grep -qx 'IPV6=yes' /etc/default/ufw || die 'Enable UFW IPv6 support first'
}
configure_firewall(){
    apt-get install -y ufw
    check_ufw
    ufw default deny incoming
    ufw default allow outgoing
    rules allow_rule
    local timer="polarnet-rollback-$$" answer
    systemd-run --unit="$timer" --on-active=180s /usr/sbin/ufw disable
    ufw --force enable
    ufw status verbose
    echo 'Open a SECOND SSH connection now. Keep this terminal open.'
    if ! read -rt 150 -p 'After successful login type YES within 150s: ' answer || [[ $answer != YES ]]; then
        ufw disable
        systemctl stop "$timer.timer" || :
        die 'Stopped before node startup. UFW rules remain inactive.'
    fi
    systemctl is-active --quiet "$timer.timer" || die 'Rollback timer expired'
    systemctl stop "$timer.timer"
    if systemctl is-active --quiet "$timer.service"; then die 'Rollback started'; fi
    [[ $(ufw status) == 'Status: active'* ]] || die 'UFW inactive'
}
