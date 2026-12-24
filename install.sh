#!/usr/bin/env bash
set +x
set -Eeuo pipefail
export LC_ALL=C
readonly POLARNET_VERSION=0.3.0
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ask(){ local answer; read -rp "$1 [y/N] " answer && [[ $answer =~ ^([Yy]|[Yy][Ee][Ss])$ ]]; }
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"
for module in ui caddy input system network docker ssh firewall fail2ban remnanode diagnostics; do
    source "./deployment/modules/$module.sh"
done
[[ $# -le 1 ]] || die 'Use --dry-run or --apply'
case ${1:---dry-run} in
    --apply) apply=yes ;;
    --dry-run) apply=no ;;
    *) die 'Use --dry-run or --apply' ;;
esac
banner
installation_plan
if [[ $apply == yes ]]; then
    preflight
    ask '  Start installation on this fresh VPS?' || exit 0
    upgrade=no
    if ask '  Upgrade Ubuntu packages first?'; then upgrade=yes; fi
    section 'PREP' 'UBUNTU PACKAGES'
    prepare_system
    ok 'Packages ready'
fi

collect_input
section '03 / 03' "REVIEW  /  $PROFILE_NAME"
preview_firewall
if [[ -n $SITE_DOMAIN ]]; then site_preview; fi
if [[ $apply == no ]]; then
    ok 'Preview complete. No system changes made.'
    exit 0
fi
check_ssh
ask '  Deploy this profile with the firewall rules above?' || exit 0
if [[ -n $SITE_DOMAIN ]]; then check_site; fi
run_step 01 'Swap configuration' configure_swap
run_step 02 'Network tuning' configure_network
run_step 03 'Docker Engine & Compose' install_docker
check_ssh
run_step 04 'Firewall & SSH access check' configure_firewall
run_step 05 'Fail2ban' configure_fail2ban
read_secret
run_step 06 'Remnawave Node' deploy_node
run_step 07 'Local diagnostics' diagnostics
