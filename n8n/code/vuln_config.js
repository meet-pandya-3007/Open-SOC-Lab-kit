// SOC-07 / CONFIG: weekly vulnerability digest (Wazuh vulnerability detection + CISA KEV + EPSS)
// Field names below match the Wazuh 4.8+ vulnerability index. Check them once in Discover
// (index pattern wazuh-states-vulnerabilities-*) and adjust if your version differs.
const CONFIG = {
  indexer_url: 'https://192.168.56.10:9200',
  telegram_chat_id: 'REPLACE_ME',
};
const vuln_query = {
  size: 10000,  // the index maximum: a lower cap silently drops CVEs, including KEV ones
  query: { bool: { filter: [{ terms: { 'vulnerability.severity': ['Critical', 'High'] } }] } },
  _source: ['agent.name', 'package.name', 'package.version', 'vulnerability.id', 'vulnerability.severity', 'vulnerability.score.base'],
};
return [{ json: { cfg: CONFIG, vuln_query } }];
