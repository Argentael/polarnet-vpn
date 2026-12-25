#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for mod in input ui caddy firewall system; do source "deployment/modules/$mod.sh"; done
checkpoint=$(mktemp -d)
trap 'rm -rf "$checkpoint"' EXIT
die(){ exit 1; }
ask(){ local answer; read -r answer && [[ $answer == yes ]]; }
ufw(){
    case $1 in
        show) echo "${ruleset:-test}" ;;
        status) echo "Status: $status" ;;
        --force) status=active ;;
        disable) status=inactive ;;
        *) exit 3 ;;
    esac
}
systemctl(){
    if [[ $1 == is-active && $3 == *.service ]]; then return 3; fi
    return 0
}
systemd-run(){ :; }
confirm_login <<< $'typo\ny'
for answer in y Y yes Yes YES; do confirm_login <<< "$answer"; done
if confirm_login <<< n; then exit 1; fi
for choice in 1 2; do
    status=inactive
    PROFILE_NAME='RU Bridge'; if [[ $choice == 2 ]]; then PROFILE_NAME='EU Exit'; fi
    resume=yes
    SSH_PORT=22 NODE_PORT=2222 PANEL_IP=192.0.2.1 ADMIN_IP=any VPN_PORT=443
    SITE_DOMAIN=ru02.example.com LOCAL_PORT=8443 VPN_SOURCE=any plugins=yes
    if [[ $choice == 2 ]]; then LOCAL_PORT= SITE_DOMAIN= VPN_SOURCE=192.0.2.3; fi
    save_plan
    before=$(rules show_rule)
    unset plugins LOCAL_PORT SITE_DOMAIN VPN_PORT
    restore_plan
    [[ $before == "$(rules show_rule)" && $plugins == yes ]]
    if (ruleset=changed restore_plan); then exit 1; fi
    if (configure_firewall <<< n); then exit 1; fi
    [[ ! -e $checkpoint/confirmed ]]
    restore_plan
    configure_firewall <<< y
    [[ $status == active && -f $checkpoint/confirmed ]]
    restore_plan
    configure_firewall </dev/null
    clear_plan
done
swapon(){ echo /swapfile; }
docker(){ return 0; }
df(){ echo 'device 0 0 3300000'; }
check_space
swapon(){ :; }
if (check_space); then exit 1; fi
echo 'Resume and disk tests passed'
