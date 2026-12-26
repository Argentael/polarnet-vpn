check_space(){
    local minimum=2 free
    if ! swapon --noheadings --show=NAME | grep -q .; then minimum=$((minimum+2)); fi
    if ! docker image inspect remnawave/node:latest caddy:2.11.4 >/dev/null 2>&1; then
        minimum=$((minimum+1))
    fi
    free=$(df -Pk / | awk 'END{print $4}')
    (( free >= minimum*1048576 )) || die "Need $minimum GiB free on / for remaining steps"
}
preflight(){
    [[ $EUID == 0 && -t 0 ]] || die 'Use root in an interactive SSH terminal'
    command -v ss >/dev/null || die 'Missing ss: install iproute2 first'
    source /etc/os-release
    [[ $ID == ubuntu && $VERSION_ID == 24.04 && -d /run/systemd/system ]] || die 'Requires Ubuntu 24.04 with systemd'
    read -r CURRENT_IP _ _ CURRENT_PORT <<< "${SSH_CONNECTION:-}"
    ipv4 "$CURRENT_IP" || die 'Use an IPv4 SSH session with SSH_CONNECTION preserved'
    if [[ $resume == yes && -f $checkpoint/deploy.sha256 && -f $checkpoint/confirmed && -d /opt/remnanode ]]; then
        [[ ! -e /run/reboot-required ]] || die 'Reboot first'
        check_deployment
        return
    fi
    [[ ! -e /opt/remnanode && ! -L /opt/remnanode ]] || die '/opt/remnanode already exists'
    check_space
    if command -v docker >/dev/null; then
        docker compose version
        local existing
        existing=$(docker ps -aq)
        [[ -z $existing ]] || die 'Existing containers detected'
    fi
    if [[ $resume == yes ]]; then
        docker compose version
        [[ ! -e /run/reboot-required ]] || die 'Reboot first'
    elif command -v ufw >/dev/null; then check_ufw; fi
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
    apt-get install -y python3 python3-cryptography ca-certificates curl wget nano jq gnupg unzip zip htop sudo \
        lsb-release kmod procps iproute2 util-linux
    if [[ -e /run/reboot-required ]]; then
        alert 'Reboot required. Reconnect and run --apply again before node setup.'
        exit 2
    fi
}
configure_swap(){
    check_space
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
