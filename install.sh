#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then
    echo 'Use bash install.sh --dry-run or bash install.sh --apply' >&2
    exit 2
fi
set +x
set -Eeuo pipefail
export LC_ALL=C
readonly POLARNET_VERSION=0.7.4
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ask(){
    local answer
    while read -rp "$1 [y/N] " answer; do
        case ${answer,,} in
            y|yes) return 0 ;;
            n|no|"") return 1 ;;
            *) alert "Enter y or n" ;;
        esac
    done
    return 1
}
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"
for module in ui caddy input system network docker ssh firewall fail2ban remnanode diagnostics panel; do
    source "./deployment/modules/$module.sh"
done
readonly checkpoint=/var/lib/polarnet-installer
resume=no
[[ $# -le 1 ]] || die 'Use --dry-run, --apply, --check, --register, --pair, --attach or --resume'
apply=no
if [[ $# == 0 && -t 0 ]]; then
    main_menu
    set -- "$choice"
fi
case ${1:---dry-run} in
    -h|--help)
        banner 'HELP'
        show_actions help
        hint 'bash install.sh --dry-run   Preview only, no system changes'
        exit 0 ;;
    --pair|--attach)
        banner 'PANEL SETUP'
        panel_login
        panel_call "${1#--}"
        unset panel_token
        exit 0 ;;
    --register) apply=yes; banner "NODE REGISTRATION"; register_existing; exit 0 ;;
    --check) check_existing; exit 0 ;;
    --resume) apply=yes; resume=yes ;;
    --apply) apply=yes ;;
    --dry-run) apply=no ;;
    *) die 'Use --dry-run, --apply, --check, --register, --pair, --attach or --resume' ;;
esac
banner
installation_plan
if [[ $apply == yes ]]; then
    if [[ $resume == yes ]]; then
        preflight
        restore_plan
    else
        preflight
        ask '  Start installation on this fresh VPS?' || exit 0
        upgrade=no
        if ask '  Upgrade Ubuntu packages first?'; then upgrade=yes; fi
        section 'PREP' 'UBUNTU PACKAGES'
        prepare_system
        ok 'Packages ready'
    fi
fi

if [[ $resume == no ]]; then collect_input; fi
section '03 / 03' "REVIEW  /  $PROFILE_NAME"
preview_firewall
hint "Node plugins (NET_ADMIN): $plugins"
if [[ -n $SITE_DOMAIN ]]; then site_preview; fi
if [[ $apply == no ]]; then
    ok 'Preview complete. No system changes made.'
    exit 0
fi
if [[ $resume == yes && -f $checkpoint/deploy.sha256 && -d /opt/remnanode ]]; then check_ssh deployed; else check_ssh; fi
ask '  Deploy this profile with the firewall rules above?' || exit 0
if [[ $resume == yes && -f $checkpoint/deploy.sha256 && -d /opt/remnanode ]]; then
    verify_plan
    check_deployment
    cd /opt/remnanode
    start_node
    diagnostics
    clear_plan
    hint 'Deployment recovered. Use menu 4, 5 or 6 for panel setup.'
    exit 0
fi
if [[ -n $SITE_DOMAIN ]]; then check_site; fi
if [[ $resume == no ]]; then
    run_step 01 'Swap configuration' configure_swap
    run_step 02 'Network tuning' configure_network
    run_step 03 'Docker Engine & Compose' install_docker
    check_ssh
fi
run_step 04 'Firewall & SSH access check' configure_firewall
run_step 05 'Fail2ban' configure_fail2ban
auto_panel=no
if ask "  Get node key via Panel API?"; then
    auto_panel=yes
    panel_login
    unset node_secret
    while ! node_secret=$(panel_call key); do
        ask "  Key request failed. Enter Panel URL and token again?" || die "Retry with --resume"
        panel_login
    done
else
    read_secret
fi
run_step 06 'Remnawave Node' deploy_node
run_step 07 'Local diagnostics' diagnostics
clear_plan
if [[ $auto_panel == yes ]]; then
    section 'PANEL' 'NEXT STEP'
    hint '[4] Register now using a profile already configured for this node'
    hint '[5] Create a new RU + EU pair (both servers must be ready)'
    if [[ -n $SITE_DOMAIN ]]; then
        hint '[6] Connect this bridge to an existing EU Exit using a template'
    fi
    hint '[0] Finish now and register later'
    while :; do
        read -rp '  Select action [0] > ' choice || choice=0
        case $choice in
            ""|0|00) hint 'Installed. Run bash install.sh later to register.'; break ;;
            4|04) register_node; break ;;
            5|05) panel_call pair; break ;;
            6|06) if [[ -n $SITE_DOMAIN ]]; then panel_call attach; break; fi ;;
        esac
        alert 'Choose one of the listed actions.'
    done
    unset panel_token
fi
