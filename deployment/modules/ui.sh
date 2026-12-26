#!/usr/bin/env bash
purple='' cyan='' gray='' green='' red='' reset='' bold=''
if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
    purple=$'\033[1;38;5;141m'
    cyan=$'\033[38;5;117m'
    gray=$'\033[38;5;247m'
    green=$'\033[38;5;84m'
    red=$'\033[38;5;203m'
    reset=$'\033[0m'
    bold=$'\033[1m'
fi
rule(){ printf '  %s%s%s\n' "$gray" '------------------------------------------------------' "$reset"; }
section(){ printf '\n  %s%s%s   %s%s%s\n' "$purple" "$1" "$reset" "$bold" "$2" "$reset"; rule; }
hint(){ printf '  %s%s%s\n' "$gray" "$1" "$reset"; }
alert(){ printf '  %s[!] %s%s\n' "$red" "$1" "$reset" >&2; }
ok(){ printf '  %s[+]%s %s\n' "$green" "$reset" "$1"; }
banner(){
    local mode=${1:-PREVIEW} color=$cyan
    if [[ ${apply:-no} == yes && $# == 0 ]]; then mode='LIVE INSTALL'; color=$red; fi
    printf '\n%s' "$purple"
    if (( ${COLUMNS:-80} >= 56 )); then
        cat <<'LOGO'
    ____   ___  _        _    ____  _   _ _____ _____
   |  _ \ / _ \| |      / \  |  _ \| \ | | ____|_   _|
   | |_) | | | | |     / _ \ | |_) |  \| |  _|   | |
   |  __/| |_| | |___ / ___ \|  _ <| |\  | |___  | |
   |_|    \___/|_____/_/   \_\_| \_\_| \_|_____| |_|
LOGO
    else
        printf '  P O L A R N E T\n'
    fi
    printf '%s\n  %sNODE INSTALLER%s   v%s    %s[ %s ]%s\n' "$reset" "$bold" "$reset" "$POLARNET_VERSION" "$color" "$mode" "$reset"
}
installation_plan(){
    section 'PLAN' 'INSTALLATION PLAN'
    printf '  %sBefore profile selection%s\n' "$cyan" "$reset"
    hint 'Ubuntu package index and optional system upgrade'
    hint 'Base tools: curl, wget, nano, jq, htop, sudo,'
    hint 'zip, unzip, GnuPG, certificates and system utilities'
    hint 'Stop here if Ubuntu requires a reboot.'
    printf '\n  %sAfter profile and firewall confirmation%s\n' "$cyan" "$reset"
    hint '01  Swap 2 GiB if absent on supported filesystems'
    hint '02  TCP BBR + FQ if supported'
    hint '03  Docker Engine, Compose and node image'
    hint '04  UFW rules and a second SSH login check'
    hint '05  Fail2ban for SSH'
    hint '    RU only: separate LOCAL port (8443 by default)'
    hint '06  Remnawave Node (API or manual SECRET_KEY)'
    hint '    RU only: Caddy, HTTPS and a static page'
    hint '07  Local diagnostics'
    echo
    hint 'SSH daemon and Xray routing stay unchanged.'
    if [[ $apply == yes ]]; then
        hint 'Cancelling at the profile menu keeps package changes.'
    fi
}
menu(){
    section '01 / 03' 'SELECT DEPLOYMENT PROFILE'
    printf '\n  %s[1]%s  %-14s %sPublic VPN entry%s\n' "$cyan" "$reset" 'RU Bridge' "$gray" "$reset"
    printf '  %s[2]%s  %-14s %sBridge-only entry%s\n' "$cyan" "$reset" 'EU Exit' "$gray" "$reset"
    printf '\n  %s[0]  Cancel%s\n\n' "$gray" "$reset"
}
run_step(){
    section "$1 / 07" "$2"
    "$3"
    ok "$2 complete"
}

readonly -a menu_actions=(exit --apply --resume --check --register --pair --attach)
readonly -a menu_titles=(
    'Exit'
    'Install on a fresh VPS'
    'Resume installation'
    'Run diagnostics'
    'Register with a profile configured for this node'
    'Connect RU Bridge to a new EU Exit'
    'Connect RU Bridge to an existing EU Exit'
)
show_actions(){
    local i
    for i in "${!menu_actions[@]}"; do
        case $i in
            0) continue ;;
            1) section '01' 'SERVER' ;;
            4) section '02' 'REMNAWAVE PANEL' ;;
        esac
        printf '  [%d]  %s' "$i" "${menu_titles[i]}"
        if [[ ${1:-} == help ]]; then printf '  (%s)' "${menu_actions[i]}"; fi
        printf '\n'
    done
    echo
    hint '[0]  Exit'
}
main_menu(){
    banner 'MAIN MENU'
    show_actions
    while read -rp '  Select action > ' choice; do
        if [[ ! $choice =~ ^0?[0-6]$ ]]; then
            alert 'Choose 0..6'
            continue
        fi
        choice=${menu_actions[10#$choice]}
        if [[ $choice == exit ]]; then exit 0; fi
        return 0
    done
    exit 1
}
