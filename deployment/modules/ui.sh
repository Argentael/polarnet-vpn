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
    local mode='PREVIEW' color=$cyan
    if [[ $apply == yes ]]; then mode='LIVE INSTALL'; color=$red; fi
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
