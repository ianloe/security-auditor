#!/usr/bin/env bash
# Enforce scope with host-level firewall rules OUTSIDE PentAGI.
# A prompt instruction is not a security control.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <approved-lab-or-staging-cidr> [additional-cidrs...]"
  exit 1
fi

iptables -N PENTAGI_SCOPE 2>/dev/null || iptables -F PENTAGI_SCOPE

# Allow local Ollama only
iptables -A PENTAGI_SCOPE -d 127.0.0.1/32 -p tcp --dport 11434 -j ACCEPT

# Allow ONLY explicitly approved staging/lab CIDRs
for cidr in "$@"; do
  iptables -A PENTAGI_SCOPE -d "$cidr" -j ACCEPT
done

# Block cloud metadata, main auditor stack, and all other destinations by default
iptables -A PENTAGI_SCOPE -d 169.254.0.0/16 -j DROP
iptables -A PENTAGI_SCOPE -j DROP

# Attach to DOCKER-USER so all sandbox containers created by PentAGI obey this chain
iptables -C DOCKER-USER -j PENTAGI_SCOPE 2>/dev/null || iptables -I DOCKER-USER 1 -j PENTAGI_SCOPE
echo "[+] PentAGI external firewall scope enforced for: $*"
