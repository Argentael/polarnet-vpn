configure_fail2ban(){
    apt-get install -y fail2ban python3-systemd
    cat > /etc/fail2ban/jail.d/99-polarnet.local <<JAIL
[sshd]
enabled = true
backend = systemd
port = $SSH_PORT
maxretry = 5
findtime = 10m
bantime = 30m
JAIL
    fail2ban-client -t
    systemctl enable fail2ban
    systemctl restart fail2ban
    for _ in {1..10}; do
        if fail2ban-client status sshd >/dev/null 2>&1; then return; fi
        sleep 1
    done
    die 'Check Fail2ban service'
}
