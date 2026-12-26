#!/var/ossec/framework/python/bin/python3
"""Wazuh -> n8n forwarder.

Wazuh's integrator daemon runs this for every alert that matches the <integration> block and passes:
  1) path of a temporary JSON file holding the alert
  2) <api_key>  (used here as the shared webhook secret)
  3) <hook_url> (the n8n webhook URL)
Install: /var/ossec/integrations/custom-n8n.py, owner root:wazuh, mode 750.
"""
import json
import sys
import time
import urllib.error
import urllib.request

LOG = '/var/ossec/logs/integrations.log'


def log(msg):
    line = time.strftime('%Y/%m/%d %H:%M:%S') + ' custom-n8n: ' + msg + '\n'
    try:
        with open(LOG, 'a') as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def main(argv):
    if len(argv) < 4:
        log('missing arguments, check <api_key> and <hook_url> in ossec.conf')
        return 1
    alert_file, secret, hook_url = argv[1], argv[2], argv[3]
    with open(alert_file) as f:
        alert = json.load(f)
    req = urllib.request.Request(hook_url, data=json.dumps(alert).encode(), method='POST',
                                 headers={'Content-Type': 'application/json', 'X-Webhook-Secret': secret})
    for attempt in (1, 2):  # ponytail: 2 quick tries; Wazuh keeps the alert in alerts.json anyway
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                if 200 <= r.status < 300:
                    return 0
                log('HTTP %s from n8n (attempt %d)' % (r.status, attempt))
        except urllib.error.HTTPError as e:
            log('HTTP %s from n8n for alert %s (attempt %d)' % (e.code, alert.get('id'), attempt))
            if e.code in (401, 403, 404):
                return 1  # wrong secret, wrong URL or workflow not published: retrying will not help
        except Exception as e:  # network down, n8n restarting, TLS problem
            log('error sending alert %s (attempt %d): %s' % (alert.get('id'), attempt, e))
        time.sleep(2)
    return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
