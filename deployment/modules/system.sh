preflight(){
    [[ $EUID == 0 && -t 0 ]] || die 'Use root in an interactive SSH terminal'
    command -v ss >/dev/null || die 'Missing ss: install iproute2 first'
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
allocate_swap(){
    # GNU dd: excl is a conversion flag. Never truncate an existing path.
    (umask 077; dd if=/dev/zero of="$1" bs=1M count="$2" conv=excl,fsync status=none)
}
prepare_system(){
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o APT::Update::Error-Mode=any update
    if [[ $upgrade == yes ]]; then
        apt-get -o Dpkg::Options::=--force-confold upgrade -y
    fi
    apt-get install -y ca-certificates curl wget nano jq gnupg unzip zip htop sudo \
        lsb-release kmod procps iproute2 util-linux
    if [[ -e /run/reboot-required ]]; then
        alert 'Reboot required. Reconnect and run --apply again before node setup.'
        exit 2
    fi
    configure_swap
}
configure_swap(){
    local path=/swapfile
    if grep -q '^SwapTotal: *0 ' /proc/meminfo && [[ ! -e $path && ! -L $path ]] &&
        ! grep -Eq '^[[:space:]]*[^#[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+swap[[:space:]]' /etc/fstab &&
        [[ $(findmnt -no FSTYPE /) =~ ^(ext4|xfs)$ ]]; then
        allocate_swap "$path" 2048
        mkswap "$path"
        swapon "$path"
        printf '\n/swapfile none swap sw 0 0\n' >> /etc/fstab
    else echo 'Keeping existing swap configuration.'; fi
}
