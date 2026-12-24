preflight(){
    [[ $EUID == 0 && -t 0 ]] || die 'Use root in an interactive SSH terminal'
    source /etc/os-release
    [[ $ID == ubuntu && $VERSION_ID == 24.04 && -d /run/systemd/system ]] || die 'Requires Ubuntu 24.04 with systemd'
    read -r CURRENT_IP _ _ CURRENT_PORT <<< "${SSH_CONNECTION:-}"
    ipv4 "$CURRENT_IP" || die 'Use an IPv4 SSH session with SSH_CONNECTION preserved'
    [[ ! -e /opt/remnanode && ! -L /opt/remnanode ]] || die '/opt/remnanode already exists'
    [[ $(df -Pk / | awk 'END{print $4}') -gt 5242880 ]] || die 'Need 5 GiB free on /'
    if command -v docker >/dev/null; then
        docker compose version
        local existing
        existing=$(docker ps -aq)
        [[ -z $existing ]] || die 'Existing containers detected'
    fi
    if command -v ufw >/dev/null; then check_ufw; fi
}
prepare_system(){
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y ca-certificates curl ufw fail2ban kmod procps iproute2
    local path=/swapfile
    if grep -q '^SwapTotal: *0 ' /proc/meminfo && [[ ! -e $path && ! -L $path ]] &&
        ! grep -Eq '^[[:space:]]*[^#[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+swap[[:space:]]' /etc/fstab &&
        [[ $(findmnt -no FSTYPE /) =~ ^(ext4|xfs)$ ]]; then
        (umask 077; dd if=/dev/zero of="$path" bs=1M count=2048 oflag=excl status=progress)
        mkswap "$path"
        swapon "$path"
        printf '\n/swapfile none swap sw 0 0\n' >> /etc/fstab
    else echo 'Keeping existing swap configuration.'; fi
}
