#!/usr/bin/env bash
# Sends a sample Wazuh alert to the SOC-01 webhook, the same way the Wazuh integration does.
# Usage: ./send-test-alert.sh https://YOUR-N8N/webhook/wazuh-alert 'YOUR_WEBHOOK_SECRET' sample-alerts/ssh-bruteforce.json
set -euo pipefail
url=${1:?webhook URL}; secret=${2:?webhook secret}; file=${3:?alert JSON file}
# -k accepts the self-signed certificate of a lab. Remove it once you use a real certificate.
curl -sS -k -X POST "$url" -H 'Content-Type: application/json' -H "X-Webhook-Secret: $secret" --data-binary @"$file"
echo
