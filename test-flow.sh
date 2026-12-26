#!/usr/bin/env bash
# Exercise the real prompts in an isolated copy with system operations stubbed.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp install.sh "$tmp/"
cp -R deployment "$tmp/"
cd "$tmp"
cat > deployment/modules/system.sh <<'MOCK'
preflight(){ :; }
prepare_system(){
    echo "PREPARED upgrade=$upgrade"
    if [[ ${REBOOT:-no} == yes ]]; then exit 2; fi
}
configure_swap(){ echo SWAP; }
MOCK
for module in docker ssh firewall network fail2ban remnanode diagnostics; do
    : > "deployment/modules/$module.sh"
done
cat > deployment/modules/diagnostics.sh <<'MOCK'
preview_firewall(){ echo REVIEW_RULES; }
check_site(){ :; }
check_ssh(){ :; }
configure_network(){ :; }
install_docker(){ :; }
clear_plan(){ :; }
configure_firewall(){ echo FIREWALL; }
configure_fail2ban(){ :; }
read_secret(){ :; }
deploy_node(){ :; }
diagnostics(){ echo DONE; }
MOCK
bash install.sh --apply <<< n > out
grep -q 'INSTALLATION PLAN' out
if grep -Eq 'PREPARED|SELECT DEPLOYMENT' out; then exit 1; fi
rc=0
REBOOT=yes bash install.sh --apply <<< $'y\ny' > out || rc=$?
[[ $rc == 2 ]]
grep -q 'PREPARED upgrade=yes' out
if grep -q 'SELECT DEPLOYMENT' out; then exit 1; fi
inputs=$'y\nn\n1\n\n\n192.0.2.10\nru.example.com\n\n\n\nn\n'
bash install.sh --apply <<< "${inputs}n" > out
grep -q REVIEW_RULES out
if grep -Eq 'SWAP|FIREWALL|DONE' out; then exit 1; fi
bash install.sh --apply <<< "${inputs}y" > out
awk '/INSTALLATION PLAN/{p=NR} /PREPARED upgrade=no/{a=NR} /SELECT DEPLOYMENT/{b=NR} /REVIEW_RULES/{c=NR} /SWAP/{d=NR} /FIREWALL/{e=NR} /DONE/{f=NR} END{exit !(p && p<a && a<b && b<c && c<d && d<e && e<f)}' out
echo 'Installer flow tests passed'
cat > deployment/modules/panel.sh <<'MOCK'
panel_login(){ echo LOGIN; }
panel_call(){ if [[ $1 == key ]]; then echo dummy; else echo "ACTION $1"; fi; }
register_node(){ [[ $node_secret == dummy ]] && echo "REGISTER $PROFILE_NAME $NODE_PORT $VPN_PORT"; }
MOCK
for plan in "$inputs" $'y\nn\n2\n\n\n192.0.2.10\n\n\n192.0.2.11\nn\n'; do
    bash install.sh --apply <<< "${plan}"$'y\ny\n4' > out
    grep -q '^LOGIN' out
    grep -Eq '^REGISTER (RU Bridge|EU Exit) 2222 443$' out
done
echo 'API flow tests passed'
for action in 0 05 6; do
    bash install.sh --apply <<< "${inputs}"$'y\ny\n'"$action" > out
    case $action in
        0) ! grep -Eq '^(REGISTER|ACTION)' out || exit 1 ;;
        05) grep -q '^ACTION pair' out ;;
        6) grep -q '^ACTION attach' out ;;
    esac
done
cat > deployment/modules/panel.sh <<'MOCK'
panel_login(){ read -r panel_token; }
panel_call(){
    [[ $panel_token == renewed ]] || return 77
    if [[ $1 == key ]]; then echo dummy; else echo "RENEWED $1"; fi
}
MOCK
bash install.sh --apply <<< "${inputs}"$'y\ny\nexpired\ny\nrenewed\n5' > out
grep -q 'RENEWED pair' out
