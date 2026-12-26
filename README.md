# SOC Lab Kit

A small home SOC: Wazuh detects, n8n enriches and triages with a local AI model, DFIR-IRIS holds the
cases, Telegram tells you, and a human approves every containment.

Companion files for the "SOC Analyst and Automation Handbook". The book explains every file; this page
is enough to install the kit.

```mermaid
flowchart LR
  A[App server, Windows endpoint] --> W[Wazuh manager]
  W -- alerts, level 7+ --> S1[SOC-01 triage]
  S1 <--> E[AbuseIPDB, VirusTotal, InternetDB]
  S1 <--> L[Ollama]
  S1 --> I[DFIR-IRIS]
  S1 --> T[Telegram]
  S1 -- containment request --> S2[SOC-02 approval]
  S2 <-- approve or reject --> T
  S2 -- active response --> W
```

## What is in the kit

| Folder | What it is | Where it goes |
|---|---|---|
| `docker/` | n8n 3 + task runners + Postgres + Ollama (`docker-compose.yml`, `.env.example`) | SOC automation VM |
| `wazuh/integrations/custom-n8n.py` | Forwards Wazuh alerts to the n8n webhook | Wazuh manager: `/var/ossec/integrations/` |
| `wazuh/rules/local_soc_rules.xml` | Custom detections: SaaS app, Sysmon, threat intel | Wazuh manager: `/var/ossec/etc/rules/` |
| `wazuh/lists/threatfox-ips` | Starter CDB list (kept fresh by SOC-05) | Wazuh manager: `/var/ossec/etc/lists/` |
| `wazuh/ossec-snippets.xml` | Blocks to paste into manager and agent `ossec.conf` | Manager and agents |
| `n8n/workflows/` | 7 workflows to import (SOC-01 ... SOC-07) | n8n: Workflows > Import from file |
| `n8n/code/` | Source of every Code node (readable copies) | Reference |
| `n8n/build_workflows.py` | Rebuilds the workflow files from `n8n/code/` | Only if you change the code files |
| `demo-app/server.js` | Tiny practice SaaS API that writes security events | App server VM (lab only) |
| `rsyslog/60-render-tls.conf` | Receives Render log streams over TLS, keeps only lines with your token | Log VPS: `/etc/rsyslog.d/` |
| `tests/` | Sample alerts, `send-test-alert.sh`, offline checks | Your laptop or the SOC VM |

## Lab addresses

The files assume this host-only network. If yours differs, search for `192.168.56.` and replace.

| Address | Machine |
|---|---|
| `192.168.56.10` | Wazuh manager, indexer and dashboard |
| `192.168.56.20` | SOC automation VM: n8n, Ollama, DFIR-IRIS |
| `192.168.56.30` | App server (Wazuh agent `app-server`) |
| `192.168.56.40` | Windows practice endpoint (Wazuh agent `win-lab`) |
| `192.168.56.50` | Attacker machine used in the sample alerts |

You need Docker with Compose on the SOC VM, a working Wazuh 4.8+ install, a DFIR-IRIS install, a Telegram
bot, and free API keys for AbuseIPDB, VirusTotal and abuse.ch.

## Setup

**1. Start n8n and the AI model** (SOC VM)

    cd docker
    cp .env.example .env                  # then edit it: replace every change-me value
    docker compose up -d
    docker compose exec ollama ollama pull qwen3:8b

Back up `N8N_ENCRYPTION_KEY`. Without it, saved credentials cannot be decrypted.

**2. Create the credentials in n8n.** Use these exact names, then select them on the nodes after import.

| Credential name | n8n type | Value |
|---|---|---|
| `SOC webhook secret` | Header Auth | `X-Webhook-Secret`: a long random string |
| `LLM API key` | Header Auth | `Authorization`: `Bearer <key>` (any text for Ollama) |
| `IRIS API key` | Header Auth | `Authorization`: `Bearer <key>` |
| `AbuseIPDB key` | Header Auth | `Key`: your key |
| `VirusTotal key` | Header Auth | `x-apikey`: your key |
| `abuse.ch Auth-Key` | Header Auth | `Auth-Key`: your key |
| `SaaS admin API token` | Header Auth | Whatever your app expects (only for `lock_user`, `revoke_sessions`) |
| `Wazuh indexer` | Basic Auth | A read-only indexer user |
| `Wazuh API (n8n user)` | Basic Auth | A Wazuh API user that can run active responses, upload lists and restart the manager |
| `Telegram SOC bot` | Telegram API | Bot token |
| `Phishing mailbox (IMAP)` | IMAP | The mailbox staff forward suspicious mail to |
| `SOC mailbox (SMTP)` | SMTP | The mailbox that replies to reporters |

**3. Import `n8n/workflows/*.json` and change these values.** Each workflow keeps its settings in its first Code node.

| Value | Where |
|---|---|
| `telegram_chat_id: 'REPLACE_ME'` | SOC-01 to SOC-05 and SOC-07 |
| Chat ID `REPLACE_ME` | SOC-06, on the Telegram node |
| `org_name` | SOC-01, SOC-04 |
| `internal_domain`, and the From address on "Reply to reporter" | SOC-03 |
| `assets`, `allowlist_cidrs` | SOC-01; keep the allowlist in SOC-02 the same |

Publish SOC-06 first and choose it as the error workflow in the settings of all the others. Publish SOC-02 before SOC-01.

**4. Connect Wazuh** (manager, from a copy of this repository)

    sudo install -o root -g wazuh -m 750 wazuh/integrations/custom-n8n.py /var/ossec/integrations/
    sudo install -o wazuh -g wazuh -m 660 wazuh/rules/local_soc_rules.xml /var/ossec/etc/rules/
    sudo install -o wazuh -g wazuh -m 660 wazuh/lists/threatfox-ips /var/ossec/etc/lists/

Paste the blocks you need from `wazuh/ossec-snippets.xml` into `ossec.conf` on the manager and the agents.
`api_key` there is the same secret as `SOC webhook secret`. Then run `sudo systemctl restart wazuh-manager`.

**5. Send a test alert** with `tests/send-test-alert.sh` (below). You should get a Telegram message and an IRIS alert.

**6. Go live only when you trust it.** Set `dry_run: false` in the Validate node of SOC-02.

## Quick checks

    node tests/check_code_nodes.js        # logic of SOC-01, SOC-02 and SOC-03, no n8n needed
    ./tests/send-test-alert.sh http://192.168.56.20:5678/webhook/wazuh-alert 'SECRET' tests/sample-alerts/ssh-bruteforce.json
    /var/ossec/bin/wazuh-logtest           # on the manager, paste a log line to test the rules
    rsyslogd -N1                           # on the log VPS, validates the rsyslog config

If nothing arrives, look at `/var/ossec/logs/integrations.log` on the manager (401 or 403: wrong secret,
404: workflow not published), then at Executions in n8n.

To change a Code node for good, edit the file in `n8n/code/`, run `python3 n8n/build_workflows.py`, and import again.

## Safety

SOC-02 starts in dry-run mode and every containment needs a human click.
Only attack systems you own. Keep this lab off the public internet.

The demo app has hardcoded passwords: it listens on 127.0.0.1 by default, keep it that way.

## Known limits

- SOC-03 opens forwarded `.eml` files and HTML attachments. It cannot open Outlook `.msg` files (it flags them for a
  human) and does not look inside zip, PDF or Office files (risky types are flagged by name only).
- SOC-03 sees the original SPF and DMARC results only when the email is forwarded as an attachment. Some mail apps
  embed the forward inline instead, and then only the reporter's own results are available.
- SOC-03 checks the first 5 links of each reported email on URLhaus (`max_urls`).
- SOC-01 and SOC-02 handle IPv4 only.
- The kit never unblocks an IP. Remove a block on the agent by hand.
- `isolate_host` is only a suggestion from the AI. No workflow carries it out.
- SOC-07 looks up EPSS for the top 40 CVEs only (KEV first, then CVSS).
- Nothing rotates `/var/log/saas/*`. Add a logrotate rule on the log VPS.

## What was tested

Workflows imported and run end to end on n8n 2.35 (Node 22) with every external API mocked;
the release files target n8n 3.x. The rsyslog receiver was validated and fed test lines over TLS
on rsyslog 8.2312 (token filter and JSON extraction). The Wazuh rules are syntax-checked only:
test each one with wazuh-logtest on your manager before you rely on it.
SOC-03 was run again on n8n 2.39 (Node 24) after it learned to handle several emails per run and `.eml` attachments:
three emails in one batch, mocked services, no real mailbox.
Not tested against the real services: the Telegram approval step (the mock run approves automatically).
Changed after that n8n run and covered by the offline checks only: the SOC-02 messages. The larger SOC-07 query
has not been run against an indexer.

## License

MIT, see [LICENSE](LICENSE).
