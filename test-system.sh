#!/usr/bin/env bash
# Run in Bash on Linux without privileges. No real APT, firewall or swap activation.
set -euo pipefail
cd "$(dirname "$0")"
source deployment/modules/system.sh
# Load the installer version alongside the OS fields just as preflight does.
(
    source <(grep "^readonly POLARNET_VERSION=" install.sh)
    source /etc/os-release
    [[ -n $POLARNET_VERSION && -n $ID ]]
)
source deployment/modules/ssh.sh
source deployment/modules/firewall.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
allocate_swap "$tmp/swap" 1
[[ $(stat -c '%s:%a' "$tmp/swap") == 1048576:600 ]]
printf sentinel > "$tmp/existing"
if allocate_swap "$tmp/existing" 1 2>/dev/null; then exit 1; fi
[[ $(cat "$tmp/existing") == sentinel ]]
die(){ exit 1; }
ss(){ if [[ $* == *:22 || $* == *":${busy:-none}" ]]; then echo LISTEN; fi; }
CURRENT_IP=192.0.2.1 ADMIN_IP=192.0.2.1 CURRENT_PORT=22 SSH_PORT=22 NODE_PORT=2222 VPN_PORT=443
check_ssh
if (ADMIN_IP=192.0.2.2 check_ssh); then exit 1; fi
if (SSH_PORT=2222 check_ssh); then exit 1; fi
if (busy=443 check_ssh); then exit 1; fi
PANEL_IP=192.0.2.10 VPN_SOURCE=192.0.2.11 PROFILE_NAME='EU Exit'
ufw(){ echo "$*"; }
actual=$(rules allow_rule)
grep -q '^allow from 192.0.2.10 to any port 2222 proto tcp comment POLARNET Panel API$' <<< "$actual"
grep -q '^allow from 192.0.2.11 to any port 443 proto tcp comment POLARNET EU Exit$' <<< "$actual"
echo 'System tests passed'
