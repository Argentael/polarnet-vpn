install_docker(){
    if ! command -v docker >/dev/null; then
        install -d -m 0755 /etc/apt/keyrings
        curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
        chmod 644 /etc/apt/keyrings/docker.asc
        cat >/etc/apt/sources.list.d/docker.sources <<REPO
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
REPO
        apt-get -o APT::Update::Error-Mode=any update
        apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
    fi
    systemctl enable --now docker
    docker info >/dev/null
    docker compose version
    local containers
    containers=$(docker ps -aq)
    [[ -z $containers ]] || die 'Existing containers detected'
    docker pull remnawave/node:latest
    if [[ -n $SITE_DOMAIN ]]; then docker pull caddy:2.11.4; fi
}
