rules(){
    "$1" "$ADMIN_IP" "$SSH_PORT" 'POLARNET SSH'
    "$1" "$PANEL_IP" "$NODE_PORT" 'POLARNET Panel API'
    "$1" "$VPN_SOURCE" "$VPN_PORT" "POLARNET $PROFILE_NAME"
    if [[ -n ${SITE_DOMAIN:-} ]]; then
        "$1" any 80 'POLARNET Caddy HTTP'
        "$1" any "$LOCAL_PORT" 'POLARNET RU Local'
    fi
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
clear_plan(){
    rm -f "$checkpoint/deploy.sha256" "$checkpoint/plan" "$checkpoint/fingerprint" "$checkpoint/confirmed"
}
fingerprint(){
    local added
    added=$(ufw show added) || return 1
    printf '%s\n' "$added" | sha256sum
}
save_plan(){
    install -d -m 700 "$checkpoint"
    clear_plan
    (
        umask 077
        printf '%s\n' "$choice" "$SSH_PORT" "$ADMIN_IP" "$PANEL_IP"
        if [[ $choice == 1 ]]; then echo "$SITE_DOMAIN"; fi
        printf '%s\n' "$NODE_PORT" "$VPN_PORT" "${LOCAL_PORT:-$VPN_SOURCE}" "$plugins"
    ) > "$checkpoint/plan"
    fingerprint > "$checkpoint/fingerprint"
    hint 'If interrupted before node creation, run bash install.sh --resume'
}
verify_plan(){
    local actual
    actual=$(fingerprint) || die 'Cannot read UFW rules'
    [[ $actual == "$(cat "$checkpoint/fingerprint")" ]] || die 'UFW rules changed since setup'
    if [[ -f $checkpoint/confirmed ]]; then
        [[ $(ufw status) == 'Status: active'* ]] || die 'UFW was disabled after confirmation'
    else
        [[ $(ufw status) == 'Status: inactive' ]] || die 'Wait for firewall rollback before resuming'
    fi
}
restore_plan(){
    [[ -s $checkpoint/plan && -s $checkpoint/fingerprint ]] || die 'No saved firewall step'
    verify_plan
    collect_input < "$checkpoint/plan"
}
confirm_login(){
    local answer deadline=$((SECONDS + 150))
    while ((SECONDS < deadline)); do
        read -rt "$((deadline - SECONDS))" -p 'After successful login type y before rollback: ' answer || return 1
        case ${answer,,} in
            y|yes) return 0 ;;
            ""|n|no) return 1 ;;
            *) echo 'Enter y or n. The rollback deadline has not changed.' ;;
        esac
    done
    return 1
}
configure_firewall(){
    if [[ $resume == yes ]]; then
        verify_plan
        if [[ -f $checkpoint/confirmed ]]; then
            ok 'Using previously confirmed SSH firewall'
            return
        fi
    else
        apt-get install -y ufw
        check_ufw
        ufw default deny incoming
        ufw default allow outgoing
        rules allow_rule
        save_plan
    fi
    local timer="polarnet-rollback-$$"
    systemd-run --unit="$timer" --on-active=180s /usr/sbin/ufw disable
    ufw --force enable
    ufw status verbose
    echo 'Open a SECOND SSH connection now. Keep this terminal open.'
    if ! confirm_login; then
        ufw disable
        systemctl stop "$timer.timer" || :
        die 'UFW disabled. Run bash install.sh --resume to retry.'
    fi
    systemctl is-active --quiet "$timer.timer" || die 'Rollback timer expired'
    systemctl stop "$timer.timer"
    if systemctl is-active --quiet "$timer.service"; then die 'Rollback started'; fi
    [[ $(ufw status) == 'Status: active'* ]] || die 'UFW inactive'
    touch "$checkpoint/confirmed"
}
