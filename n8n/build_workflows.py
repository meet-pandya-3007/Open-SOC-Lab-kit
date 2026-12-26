#!/usr/bin/env python3
"""Builds the importable n8n workflow files from the Code-node sources in ./code.

    python3 build_workflows.py                      # writes ./workflows/*.json (what you import)
    python3 build_workflows.py --test MOCK --out D  # test build: no credentials, APIs point at a mock server

Edit the .js files (or the CONFIG node inside n8n), not the generated JSON.
"""
import json
import pathlib
import sys
import uuid

HERE = pathlib.Path(__file__).resolve().parent
ARGS = sys.argv[1:]
MOCK = ARGS[ARGS.index('--test') + 1] if '--test' in ARGS else None
OUT = pathlib.Path(ARGS[ARGS.index('--out') + 1]) if '--out' in ARGS else HERE / 'workflows'
TEST = MOCK is not None

# Test build only: external hosts and lab addresses are rewritten to the mock server.
HOSTS = {
    'https://api.abuseipdb.com': '/abuseipdb', 'https://www.virustotal.com': '/vt',
    'https://internetdb.shodan.io': '/internetdb', 'https://urlhaus-api.abuse.ch': '/urlhaus',
    'https://threatfox-api.abuse.ch': '/threatfox', 'https://www.cisa.gov': '/cisa', 'https://api.first.org': '/first',
}
LAB = {
    "'https://192.168.56.10:9200'": "'{m}/indexer'", "'https://192.168.56.10:55000'": "'{m}/wazuh'",
    "'http://ollama:11434/api/chat'": "'{m}/ollama/api/chat'", "'https://192.168.56.20'": "'{m}/iris'",
    "'http://n8n:5678/webhook/soc-response'": "'http://127.0.0.1:5678/webhook/soc-response'",
    "app_admin_url: ''": "app_admin_url: '{m}/app'", "dry_run: true": "dry_run: false",
    "default_agent_ids: []": "default_agent_ids: ['003']", "'REPLACE_ME'": "'12345'",
}


def ext(url):
    if TEST:
        for host, path in HOSTS.items():
            url = url.replace(host, MOCK + path)
    return url


class WF:
    def __init__(self, wid, name):
        self.wid, self.name, self.nodes, self.conns = wid, name, [], {}

    def add(self, name, ntype, ver, params, pos, creds=None, **extra):
        node = {'parameters': params, 'id': str(uuid.uuid5(uuid.NAMESPACE_URL, self.name + '/' + name)),
                'name': name, 'type': ntype, 'typeVersion': ver, 'position': list(pos)}
        if creds and not TEST:
            node['credentials'] = creds
        node.update(extra)
        self.nodes.append(node)
        return name

    def link(self, a, b, out=0):
        outs = self.conns.setdefault(a, {'main': []})['main']
        while len(outs) <= out:
            outs.append([])
        outs[out].append({'node': b, 'type': 'main', 'index': 0})

    def chain(self, *names):
        for a, b in zip(names, names[1:]):
            self.link(a, b)

    def save(self):
        OUT.mkdir(parents=True, exist_ok=True)
        doc = {'id': self.wid, 'name': self.name, 'nodes': self.nodes, 'connections': self.conns,
               'settings': {'executionOrder': 'v1'}, 'pinData': {}, 'active': False, 'tags': []}
        fname = self.name.split(' ')[0] + '-' + '-'.join(self.name.split(' ')[1:]).lower() + '.json'
        (OUT / fname).write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8', newline='\n')
        return fname


def cred(kind, name):
    return {kind: {'id': None, 'name': name}}


def note(wf, text, pos, w=520, h=300):
    wf.add('Read me', 'n8n-nodes-base.stickyNote', 1, {'content': text, 'width': w, 'height': h}, pos)


def code(wf, name, file, pos, all_items=True):
    js = (HERE / 'code' / file).read_text(encoding='utf-8')
    if TEST:
        for k, v in LAB.items():
            js = js.replace(k, v.format(m=MOCK))
    params = {'jsCode': js} if all_items else {'mode': 'runOnceForEachItem', 'jsCode': js}
    return wf.add(name, 'n8n-nodes-base.code', 2, params, pos)


def http(wf, name, method, url, pos, auth=None, query=None, headers=None, json_body=None, form=None,
         raw=None, raw_type=None, timeout=15000, insecure=False):
    p = {'method': method, 'url': ext(url), 'options': {'timeout': timeout}}
    if insecure:
        p['options']['allowUnauthorizedCerts'] = True
    if auth and not TEST:
        p['authentication'] = 'genericCredentialType'
        p['genericAuthType'] = auth[0]
    if query:
        p['sendQuery'] = True
        p['queryParameters'] = {'parameters': [{'name': k, 'value': v} for k, v in query]}
    if headers:
        p['sendHeaders'] = True
        p['headerParameters'] = {'parameters': [{'name': k, 'value': v} for k, v in headers]}
    if json_body is not None:
        p.update(sendBody=True, contentType='json', specifyBody='json', jsonBody=json_body)
    if form:
        p.update(sendBody=True, contentType='form-urlencoded',
                 bodyParameters={'parameters': [{'name': k, 'value': v} for k, v in form]})
    if raw is not None:
        p.update(sendBody=True, contentType='raw', rawContentType=raw_type, body=raw)
    return wf.add(name, 'n8n-nodes-base.httpRequest', 4.2, p, pos,
                  creds=cred(*auth) if auth else None, onError='continueRegularOutput')


def if_(wf, name, expr, pos):
    cond = {'id': str(uuid.uuid5(uuid.NAMESPACE_URL, wf.name + '/if/' + name)), 'leftValue': '={{ ' + expr + ' }}',
            'rightValue': '', 'operator': {'type': 'boolean', 'operation': 'true', 'singleValue': True}}
    params = {'conditions': {'options': {'caseSensitive': True, 'leftValue': '', 'typeValidation': 'strict', 'version': 2},
                             'conditions': [cond], 'combinator': 'and'}, 'options': {}}
    return wf.add(name, 'n8n-nodes-base.if', 2.2, params, pos)


def stop(wf, name, pos):
    return wf.add(name, 'n8n-nodes-base.noOp', 1, {}, pos)


def webhook(wf, name, path, pos):
    params = {'httpMethod': 'POST', 'path': path, 'responseMode': 'onReceived', 'options': {}}
    if not TEST:
        params['authentication'] = 'headerAuth'
    return wf.add(name, 'n8n-nodes-base.webhook', 2, params, pos, creds=cred('httpHeaderAuth', 'SOC webhook secret'),
                  webhookId=str(uuid.uuid5(uuid.NAMESPACE_URL, 'hook/' + path)))


def tg(wf, name, chat_js, text_js, pos):
    """Telegram message. chat_js and text_js are JavaScript expressions."""
    if TEST:
        return http(wf, name, 'POST', MOCK + '/telegram/sendMessage', pos,
                    json_body='={{ JSON.stringify({ chat_id: ' + chat_js + ', text: ' + text_js + ' }) }}')
    return wf.add(name, 'n8n-nodes-base.telegram', 1.2, {
        'chatId': '={{ ' + chat_js + ' }}', 'text': '={{ ' + text_js + ' }}',
        'additionalFields': {'appendAttribution': False, 'disable_web_page_preview': True, 'parse_mode': 'HTML'},
    }, pos, creds=cred('telegramApi', 'Telegram SOC bot'), onError='continueRegularOutput')


def tg_approval(wf, name, chat_js, text_js, minutes_js, pos):
    if TEST:  # the test build approves automatically
        return wf.add(name, 'n8n-nodes-base.code', 2, {'jsCode': "return [{ json: { data: { approved: true } } }];"}, pos)
    return wf.add(name, 'n8n-nodes-base.telegram', 1.2, {
        'operation': 'sendAndWait', 'chatId': '={{ ' + chat_js + ' }}', 'message': '={{ ' + text_js + ' }}',
        'responseType': 'approval',
        'approvalOptions': {'values': {'approvalType': 'double', 'approveLabel': 'Approve', 'disapproveLabel': 'Reject'}},
        'options': {'appendAttribution': False, 'limitWaitTime': {'values': {
            'limitType': 'afterTimeInterval', 'resumeAmount': '={{ ' + minutes_js + ' }}', 'resumeUnit': 'minutes'}}},
    }, pos, creds=cred('telegramApi', 'Telegram SOC bot'))


def schedule(wf, name, cron, pos):
    if TEST:
        return wf.add(name, 'n8n-nodes-base.manualTrigger', 1, {}, pos)
    return wf.add(name, 'n8n-nodes-base.scheduleTrigger', 1.2,
                  {'rule': {'interval': [{'field': 'cronExpression', 'expression': cron}]}}, pos)


D = "$('Dedup').first().json"
V = "$('Validate').first().json"
# Telegram HTML mode rejects a message with a stray < or &, so escape text we do not control.
ESC = ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')"
LLM = ('httpHeaderAuth', 'LLM API key')
IRIS = ('httpHeaderAuth', 'IRIS API key')
IDX = ('httpBasicAuth', 'Wazuh indexer')
WAPI = ('httpBasicAuth', 'Wazuh API (n8n user)')
ABUSECH = ('httpHeaderAuth', 'abuse.ch Auth-Key')


def soc01():
    w = WF('SOC01AlertTriage', 'SOC-01 Alert Triage')
    note(w, '## SOC-01 Alert Triage\nWazuh sends alerts here (custom-n8n.py integration).\n\n'
            '1. Edit **CONFIG** only.\n2. Create the credentials named on each node.\n'
            '3. Publish, then send a test alert with tests/send-test-alert.sh.\n\n'
            'The AI recommends. Containment always goes to SOC-02, where a human approves it.', (-40, -40))
    webhook(w, 'Wazuh alert', 'wazuh-alert', (0, 300))
    code(w, 'CONFIG', 'triage_config.js', (220, 300))
    code(w, 'Normalize', 'triage_normalize.js', (440, 300))
    if_(w, 'Process?', '$json.should_process === true', (660, 300))
    stop(w, 'Below threshold', (880, 480))
    code(w, 'Dedup', 'triage_dedup.js', (880, 280))
    if_(w, 'Duplicate?', '$json.is_duplicate === true', (1100, 280))
    stop(w, 'Suppressed duplicate', (1320, 120))
    http(w, 'Wazuh context', 'POST', '={{ $json.cfg.indexer_url }}/wazuh-alerts-*/_search', (1320, 300), auth=IDX,
         json_body='={{ JSON.stringify($json.context_query) }}', insecure=True)
    if_(w, 'Public IP?', D + '.has_enrich_ip === true', (1540, 300))
    http(w, 'AbuseIPDB', 'GET', 'https://api.abuseipdb.com/api/v2/check', (1760, 140), auth=('httpHeaderAuth', 'AbuseIPDB key'),
         query=[('ipAddress', '={{ ' + D + '.alert.enrich_ip }}'), ('maxAgeInDays', '90')], headers=[('Accept', 'application/json')])
    http(w, 'VirusTotal IP', 'GET', '=https://www.virustotal.com/api/v3/ip_addresses/{{ ' + D + '.alert.enrich_ip }}', (1980, 140),
         auth=('httpHeaderAuth', 'VirusTotal key'))
    http(w, 'InternetDB', 'GET', '=https://internetdb.shodan.io/{{ ' + D + '.alert.enrich_ip }}', (2200, 140))
    if_(w, 'Has hash?', D + '.has_hash === true', (2420, 300))
    http(w, 'VirusTotal file', 'GET', '=https://www.virustotal.com/api/v3/files/{{ ' + D + '.alert.hashes[0] }}', (2640, 140),
         auth=('httpHeaderAuth', 'VirusTotal key'))
    code(w, 'Score & prompt', 'triage_score.js', (2860, 300))
    http(w, 'AI triage', 'POST', '={{ $json.cfg.llm_url }}', (3080, 300), auth=LLM,
         json_body='={{ JSON.stringify($json.llm_body) }}', timeout=180000)
    code(w, 'Decide', 'triage_decide.js', (3300, 300))
    http(w, 'Create IRIS alert', 'POST', '={{ $json.cfg.iris_url }}/alerts/add', (3520, 300), auth=IRIS,
         json_body='={{ JSON.stringify($json.iris_body) }}', insecure=True)
    tg(w, 'Telegram notify', "$('Decide').first().json.cfg.telegram_chat_id",
       "$('Decide').first().json.tg_text + (($json.data && $json.data.alert_id) ? '\\nIRIS alert #' + $json.data.alert_id"
       " : '\\nIRIS alert not created: check the Create IRIS alert node')", (3740, 300))
    if_(w, 'Containment?', "!!$('Decide').first().json.response", (3960, 300))
    http(w, 'Request containment', 'POST', "={{ $('Decide').first().json.cfg.response_webhook_url }}", (4180, 220),
         auth=('httpHeaderAuth', 'SOC webhook secret'), json_body="={{ JSON.stringify($('Decide').first().json.response) }}")
    w.chain('Wazuh alert', 'CONFIG', 'Normalize', 'Process?')
    w.link('Process?', 'Dedup', 0)
    w.link('Process?', 'Below threshold', 1)
    w.link('Dedup', 'Duplicate?')
    w.link('Duplicate?', 'Suppressed duplicate', 0)
    w.link('Duplicate?', 'Wazuh context', 1)
    w.link('Wazuh context', 'Public IP?')
    w.link('Public IP?', 'AbuseIPDB', 0)
    w.link('Public IP?', 'Has hash?', 1)
    w.chain('AbuseIPDB', 'VirusTotal IP', 'InternetDB', 'Has hash?')
    w.link('Has hash?', 'VirusTotal file', 0)
    w.link('Has hash?', 'Score & prompt', 1)
    w.link('VirusTotal file', 'Score & prompt')
    w.chain('Score & prompt', 'AI triage', 'Decide', 'Create IRIS alert', 'Telegram notify', 'Containment?')
    w.link('Containment?', 'Request containment', 0)
    return w.save()


def soc02():
    w = WF('SOC02Containment', 'SOC-02 Containment Approval')
    note(w, '## SOC-02 Containment Approval\nReceives containment requests (from SOC-01 or by hand),\n'
            'checks them, asks a human on Telegram, then acts.\n\n'
            '**Starts in dry_run mode** (see Validate). Nothing changes until you set dry_run to false.\n'
            'Approval links open your n8n URL, so your phone must reach n8n (for example over Tailscale).', (-40, -40))
    webhook(w, 'Containment request', 'soc-response', (0, 300))
    code(w, 'Validate', 'response_validate.js', (220, 300))
    if_(w, 'Valid?', '$json.valid === true', (440, 300))
    tg(w, 'Tell: rejected', V + '.cfg.telegram_chat_id',
       "'Containment request rejected by checks: ' + " + V + ".why.join('; ')" + ESC, (660, 500))
    tg_approval(w, 'Ask approval', V + '.cfg.telegram_chat_id', V + '.approval_text', V + '.cfg.approval_minutes', (660, 280))
    if_(w, 'Approved?', '!!($json.data && $json.data.approved === true)', (880, 280))
    tg(w, 'Tell: declined', V + '.cfg.telegram_chat_id',
       "'Not approved (rejected or timed out). No action taken on ' + " + V + ".target", (1100, 480))
    if_(w, 'Dry run?', V + '.cfg.dry_run === true', (1100, 260))
    tg(w, 'Tell: dry run', V + '.cfg.telegram_chat_id',
       "'DRY RUN: approved, would run ' + " + V + ".action + ' on ' + " + V + ".target + '. Set dry_run to false in Validate to act.'",
       (1320, 100))
    if_(w, 'Block IP?', V + ".action === 'block_ip'", (1320, 300))
    http(w, 'Wazuh API login', 'POST', '={{ ' + V + '.cfg.wazuh_api_url }}/security/user/authenticate', (1540, 220),
         auth=WAPI, insecure=True)
    http(w, 'Run active response', 'PUT', '={{ ' + V + '.cfg.wazuh_api_url }}/active-response', (1760, 220),
         query=[('agents_list', '={{ ' + V + ".agents.join(',') }}")], headers=[('Authorization', '=Bearer {{ $json.data.token }}')],
         json_body='={{ JSON.stringify({ command: ' + V + '.cfg.ar_command, alert: { data: { srcip: ' + V + '.target } } }) }}',
         insecure=True)
    http(w, 'App action', 'POST', '={{ ' + V + '.cfg.app_admin_url }}', (1540, 420), auth=('httpHeaderAuth', 'SaaS admin API token'),
         json_body='={{ JSON.stringify({ action: ' + V + '.action, user_id: ' + V + '.target, reason: ' + V + '.req.reason, alert_id: ' + V + '.req.alert_id }) }}')
    tg(w, 'Tell: result', V + '.cfg.telegram_chat_id',
       "($json.error ? 'FAILED: ' : 'Done: ') + " + V + ".action + ' ' + " + V + ".target + '\\n' + "
       # Wazuh reports a failed active response as HTTP 200 with error: 1 (a number, so no .message).
       "JSON.stringify($json.error ? ($json.error.message ?? $json) : ($json.data ?? $json)).slice(0, 500)" + ESC, (1980, 320))
    w.chain('Containment request', 'Validate', 'Valid?')
    w.link('Valid?', 'Ask approval', 0)
    w.link('Valid?', 'Tell: rejected', 1)
    w.link('Ask approval', 'Approved?')
    w.link('Approved?', 'Dry run?', 0)
    w.link('Approved?', 'Tell: declined', 1)
    w.link('Dry run?', 'Tell: dry run', 0)
    w.link('Dry run?', 'Block IP?', 1)
    w.link('Block IP?', 'Wazuh API login', 0)
    w.link('Block IP?', 'App action', 1)
    w.chain('Wazuh API login', 'Run active response', 'Tell: result')
    w.link('App action', 'Tell: result')
    return w.save()


def soc03():
    w = WF('SOC03PhishingTriage', 'SOC-03 Phishing Triage')
    note(w, '## SOC-03 Phishing Triage\nWatches the phishing@ mailbox. Staff forward suspicious mail there\n'
            '(as an attachment when possible). Reads forwarded .eml files, checks links on URLhaus, asks the AI for a verdict,\n'
            'opens an IRIS alert and replies to internal reporters.', (-40, -40))
    if TEST:
        webhook(w, 'Phishing mailbox', 'test-phish', (0, 300))
        first = 'Unwrap test email'
        w.add(first, 'n8n-nodes-base.code', 2, {'jsCode': 'return [].concat($input.first().json.body).map(b => (b.json ? b : { json: b }));'}, (110, 450))
    else:
        w.add('Phishing mailbox', 'n8n-nodes-base.emailReadImap', 2,
              {'mailbox': 'INBOX', 'postProcessAction': 'read', 'format': 'resolved', 'options': {}}, (0, 300),
              creds=cred('imap', 'Phishing mailbox (IMAP)'))
        first = None
    code(w, 'Extract indicators', 'phishing_extract.js', (220, 300))
    http(w, 'URLhaus lookup', 'POST', 'https://urlhaus-api.abuse.ch/v1/url/', (440, 300), auth=ABUSECH,
         form=[('url', '={{ $json.url }}')])
    code(w, 'Flags & prompt', 'phishing_prompt.js', (660, 300))
    http(w, 'AI verdict', 'POST', '={{ $json.cfg.llm_url }}', (880, 300), auth=LLM,
         json_body='={{ JSON.stringify($json.llm_body) }}', timeout=600000)  # a batch of emails queues at Ollama
    code(w, 'Decide', 'phishing_decide.js', (1100, 300))
    http(w, 'Create IRIS alert', 'POST', '={{ $json.cfg.iris_url }}/alerts/add', (1320, 300), auth=IRIS,
         json_body='={{ JSON.stringify($json.iris_body) }}', insecure=True)
    tg(w, 'Telegram notify', "$('Decide').item.json.cfg.telegram_chat_id", "$('Decide').item.json.tg_text", (1540, 300))
    if_(w, 'Internal reporter?', "$('Decide').item.json.reply_ok === true", (1760, 300))
    if TEST:
        http(w, 'Reply to reporter', 'POST', MOCK + '/mail/send', (1980, 220),
             json_body="={{ JSON.stringify({ to: $('Decide').item.json.mail.reporter, subject: $('Decide').item.json.reply_subject }) }}")
    else:
        w.add('Reply to reporter', 'n8n-nodes-base.emailSend', 2.1, {
            'fromEmail': 'soc@example.com', 'toEmail': "={{ $('Decide').item.json.mail.reporter }}",
            'subject': "={{ $('Decide').item.json.reply_subject }}", 'emailFormat': 'text',
            'text': "={{ $('Decide').item.json.reply_text }}", 'options': {'appendAttribution': False},
        }, (1980, 220), creds=cred('smtp', 'SOC mailbox (SMTP)'), onError='continueRegularOutput')
    if first:
        w.chain('Phishing mailbox', first, 'Extract indicators')
    else:
        w.link('Phishing mailbox', 'Extract indicators')
    w.chain('Extract indicators', 'URLhaus lookup', 'Flags & prompt', 'AI verdict', 'Decide', 'Create IRIS alert',
            'Telegram notify', 'Internal reporter?')
    w.link('Internal reporter?', 'Reply to reporter', 0)
    return w.save()


def soc04():
    w = WF('SOC04DailyReport', 'SOC-04 Daily SOC Report')
    note(w, '## SOC-04 Daily SOC Report\nEvery morning: counts from the Wazuh indexer plus a short AI-drafted note.\n'
            'Read the numbers yourself; the AI note is a draft, not a verdict.', (-40, -40), h=220)
    schedule(w, 'Every day 09:30', '30 9 * * *', (0, 300))
    code(w, 'CONFIG', 'report_config.js', (220, 300))
    http(w, 'Indexer stats', 'POST', '={{ $json.cfg.indexer_url }}/wazuh-alerts-*/_search', (440, 300), auth=IDX,
         json_body='={{ JSON.stringify($json.stats_query) }}', insecure=True, timeout=60000)
    code(w, 'Format & prompt', 'report_compose.js', (660, 300))
    http(w, 'AI summary', 'POST', '={{ $json.cfg.llm_url }}', (880, 300), auth=LLM,
         json_body='={{ JSON.stringify($json.llm_body) }}', timeout=180000)
    code(w, 'Finish report', 'report_finish.js', (1100, 300))
    tg(w, 'Send report', '$json.cfg.telegram_chat_id', '$json.tg_text', (1320, 300))
    w.chain('Every day 09:30', 'CONFIG', 'Indexer stats', 'Format & prompt', 'AI summary', 'Finish report', 'Send report')
    return w.save()


def soc05():
    w = WF('SOC05ThreatIntelSync', 'SOC-05 Threat Intel Sync')
    note(w, '## SOC-05 Threat Intel Sync\nPulls recent ThreatFox IPs and uploads them to the Wazuh CDB list\n'
            '`threatfox-ips`. Rule 100300 then alerts on traffic from those IPs.\n'
            'Needs the <list> line in ossec.conf (see wazuh/ossec-snippets.xml).', (-40, -40), h=240)
    schedule(w, 'Every day 03:30', '30 3 * * *', (0, 300))
    code(w, 'CONFIG', 'ti_config.js', (220, 300))
    http(w, 'ThreatFox IOCs', 'POST', 'https://threatfox-api.abuse.ch/api/v1/', (440, 300), auth=ABUSECH,
         json_body='={{ JSON.stringify({ query: "get_iocs", days: $json.cfg.days }) }}', timeout=60000)
    code(w, 'Build CDB list', 'ti_build_list.js', (660, 300))
    if_(w, 'Feed OK?', '$json.safe_to_upload === true', (880, 300))
    tg(w, 'Tell: feed failed', "$('CONFIG').first().json.cfg.telegram_chat_id",
       "'Threat intel sync: ThreatFox returned nothing usable (' + $json.query_status + '). List left unchanged.'", (1100, 480))
    http(w, 'Wazuh API login', 'POST', "={{ $('CONFIG').first().json.cfg.wazuh_api_url }}/security/user/authenticate",
         (1100, 280), auth=WAPI, insecure=True)
    http(w, 'Upload list', 'PUT', "={{ $('CONFIG').first().json.cfg.wazuh_api_url }}/lists/files/{{ $('CONFIG').first().json.cfg.list_name }}",
         (1320, 280), query=[('overwrite', 'true')], headers=[('Authorization', '=Bearer {{ $json.data.token }}')],
         raw="={{ $('Build CDB list').first().json.list_text }}", raw_type='application/octet-stream', insecure=True)
    if_(w, 'Restart?', "$('CONFIG').first().json.cfg.restart_manager === true", (1540, 280))
    http(w, 'Restart manager', 'PUT', "={{ $('CONFIG').first().json.cfg.wazuh_api_url }}/manager/restart", (1760, 200),
         headers=[('Authorization', "=Bearer {{ $('Wazuh API login').first().json.data.token }}")], insecure=True)
    tg(w, 'Tell: done', "$('CONFIG').first().json.cfg.telegram_chat_id",
       "'Threat intel sync: ' + $('Build CDB list').first().json.count + ' IPs in list. Upload: ' + "
       "($('Upload list').first().json.error ? 'FAILED' : 'ok') + '.'", (1980, 300))
    w.chain('Every day 03:30', 'CONFIG', 'ThreatFox IOCs', 'Build CDB list', 'Feed OK?')
    w.link('Feed OK?', 'Wazuh API login', 0)
    w.link('Feed OK?', 'Tell: feed failed', 1)
    w.chain('Wazuh API login', 'Upload list', 'Restart?')
    w.link('Restart?', 'Restart manager', 0)
    w.link('Restart?', 'Tell: done', 1)
    w.link('Restart manager', 'Tell: done')
    return w.save()


def soc06():
    w = WF('SOC06ErrorNotifier', 'SOC-06 Error Notifier')
    note(w, '## SOC-06 Error Notifier\nIn every other workflow: Settings > Error workflow > SOC-06 Error Notifier.\n'
            'Then a broken automation can never fail silently.', (-40, -40), h=200)
    w.add('On workflow error', 'n8n-nodes-base.errorTrigger', 1, {}, (0, 300))
    tg(w, 'Tell: workflow failed', "'REPLACE_ME'",
       "('n8n workflow FAILED: ' + $json.workflow.name + '\\nNode: ' + ($json.execution.lastNodeExecuted || '?') + "
       "'\\nError: ' + (($json.execution.error || {}).message || '?') + '\\n' + ($json.execution.url || ''))" + ESC,
       (220, 300))
    w.link('On workflow error', 'Tell: workflow failed')
    return w.save()


def soc07():
    w = WF('SOC07VulnDigest', 'SOC-07 Vulnerability Digest')
    note(w, '## SOC-07 Vulnerability Digest\nWeekly: Wazuh vulnerability findings, ranked by CISA KEV\n'
            '(exploited now), then EPSS (likely soon), then CVSS.', (-40, -40), h=200)
    schedule(w, 'Every Monday 10:00', '0 10 * * 1', (0, 300))
    code(w, 'CONFIG', 'vuln_config.js', (220, 300))
    http(w, 'Vulnerabilities', 'POST', '={{ $json.cfg.indexer_url }}/wazuh-states-vulnerabilities-*/_search', (440, 300),
         auth=IDX, json_body='={{ JSON.stringify($json.vuln_query) }}', insecure=True, timeout=60000)
    http(w, 'CISA KEV', 'GET', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', (660, 300),
         timeout=60000)
    code(w, 'Join with KEV', 'vuln_join.js', (880, 300))
    http(w, 'EPSS', 'GET', 'https://api.first.org/data/v1/epss', (1100, 300), query=[('cve', '={{ $json.epss_cves }}')], timeout=30000)
    code(w, 'Compose digest', 'vuln_compose.js', (1320, 300))
    tg(w, 'Send digest', '$json.cfg.telegram_chat_id', '$json.tg_text', (1540, 300))
    w.chain('Every Monday 10:00', 'CONFIG', 'Vulnerabilities', 'CISA KEV', 'Join with KEV', 'EPSS', 'Compose digest', 'Send digest')
    return w.save()


if __name__ == '__main__':
    for build in (soc01, soc02, soc03, soc04, soc05, soc06, soc07):
        print('wrote', OUT / build())
