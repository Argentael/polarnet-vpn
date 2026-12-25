read_secret(){
    unset node_secret
    while :; do
        read -rsp 'Paste SECRET_KEY value from Panel without quotes: ' node_secret || die 'Missing secret'
        echo
        [[ $node_secret =~ ^[a-zA-Z0-9_+/=-]{32,}$ ]] && break
        alert 'Expected a Base64 secret, value only'
    done
}
deploy_node(){
    mkdir -m 700 /opt/remnanode
    cd /opt/remnanode
    (umask 077; printf 'NODE_PORT=%s\nSECRET_KEY=%s\n' "$NODE_PORT" "$node_secret" > .env)
    unset node_secret
    cat > compose.yaml <<'YAML'
services:
  remnanode:
    image: remnawave/node:latest
    container_name: remnanode
    hostname: remnanode
    restart: always
    network_mode: host
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    env_file: .env
    volumes:
      - /var/log/remnanode:/var/log/remnanode
    logging:
      driver: local
      options:
        max-size: "10m"
        max-file: "3"
YAML
    if [[ ${plugins:-no} == yes ]]; then
        echo '    cap_add: [NET_ADMIN]' >> compose.yaml
    fi
    if [[ -n $SITE_DOMAIN ]]; then
        write_site
        docker compose -f compose.yaml run --rm --no-deps caddy caddy validate --config /etc/caddy/Caddyfile
    fi
    docker compose -f compose.yaml config --quiet
    docker compose -f compose.yaml up -d
}
