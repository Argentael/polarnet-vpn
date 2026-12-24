#!/usr/bin/env bash
set +x
set -Eeuo pipefail
export LC_ALL=C
readonly POLARNET_VERSION=0.2.2
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ask(){ local answer; read -rp "$1 [y/N] " answer && [[ $answer =~ ^([Yy]|[Yy][Ee][Ss])$ ]]; }
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"
for module in ui input system network docker ssh firewall fail2ban remnanode diagnostics; do
    source "./deployment/modules/$module.sh"
done
[[ $# -le 1 ]] || die 'Use --dry-run or --apply'
case ${1:---dry-run} in
    --apply) apply=yes ;;
    --dry-run) apply=no ;;
    *) die 'Use --dry-run or --apply' ;;
esac
banner
if [[ $apply == yes ]]; then preflight; fi
collect_input
section '03 / 03' "REVIEW  /  $PROFILE_NAME"
preview_firewall
printf '\n  %sINSTALLATION PLAN%s\n' "$bold" "$reset"
hint 'Optional Ubuntu upgrade before node setup'
hint 'Packages & dependencies  /  Swap 2 GiB if absent'
hint 'BBR + FQ if supported    /  Docker Engine + Compose'
hint 'UFW + Fail2ban           /  Remnawave Node'
echo
hint 'SSH daemon and Xray routing stay unchanged.'
if [[ $apply == no ]]; then
    ok 'Preview complete. No system changes made.'
    echo
    exit 0
fi
check_ssh
upgrade=no
if ask '  Upgrade Ubuntu packages first?'; then upgrade=yes; fi
ask '  Apply to this fresh VPS?' || exit 0
run_step 01 'System preparation' prepare_system
run_step 02 'Network tuning' configure_network
run_step 03 'Docker Engine & Compose' install_docker
check_ssh
run_step 04 'Firewall & SSH access check' configure_firewall
run_step 05 'Fail2ban' configure_fail2ban
read_secret
run_step 06 'Remnawave Node' deploy_node
run_step 07 'Local diagnostics' diagnostics
