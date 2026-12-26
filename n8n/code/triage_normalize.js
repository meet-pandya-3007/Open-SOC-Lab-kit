// SOC-01 / Normalize
// Turns a raw Wazuh alert into a small, predictable object and pulls out indicators.
const { cfg, raw } = $input.first().json;
const a = raw || {};
const rule = a.rule || {}, agent = a.agent || {}, data = a.data || {};
const ev = (data.win && data.win.eventdata) || {};

function ipToInt(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((n, x) => n * 256 + Number(x), 0);
}
function inCidr(ip, cidr) {
  const [base, bits = '32'] = String(cidr).split('/');
  const x = ipToInt(ip), y = ipToInt(base), n = Number(bits);
  if (x === null || y === null || !(n >= 0 && n <= 32)) return false;
  const size = 2 ** (32 - n);
  return Math.floor(x / size) === Math.floor(y / size);
}
// ponytail: IPv4 only. Add IPv6 parsing when your logs carry IPv6 sources.
const NON_PUBLIC = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4'];
const isPublic = ip => ipToInt(ip) !== null && !NON_PUBLIC.some(c => inCidr(ip, c));
const uniq = arr => [...new Set(arr.filter(Boolean).map(String))];

// IPs: trust structured fields first, then scan the log text.
// The look-behind skips version strings such as "Chrome/120.0.0.0" in user agents.
const fieldIps = uniq([data.srcip, data.src_ip, data.client_ip, ev.ipAddress, ev.sourceIp,
  data.dstip, data.dest_ip, ev.destinationIp]).filter(ip => ipToInt(ip) !== null);
const text = String(a.full_log || '');
const textIps = uniq(text.match(/(?<![\w./:-])(?:\d{1,3}\.){3}\d{1,3}(?![\w./-])/g) || [])
  .filter(ip => ipToInt(ip) !== null);
const ips = uniq([...fieldIps, ...textIps]).slice(0, 10);
const src_ip = fieldIps[0] || textIps[0] || '';
const enrich_ip = [src_ip, ...ips].find(isPublic) || '';

const hashes = uniq([
  ...(String(ev.hashes || '').match(/SHA256=[A-Fa-f0-9]{64}/g) || []).map(h => h.slice(7)),
  (a.syscheck || {}).sha256_after, data.sha256,
  ...(text.match(/\b[A-Fa-f0-9]{64}\b/g) || []),
].map(h => h && String(h).toLowerCase())).slice(0, 5);
const users = uniq([data.user_id, data.srcuser, data.dstuser, data.user, ev.targetUserName,
  ev.subjectUserName, ev.user].filter(u => u && !['-', 'SYSTEM', 'N/A'].includes(String(u)))).slice(0, 5);
const urls = uniq([data.url, ...(text.match(/https?:\/\/[^\s"'<>]{4,200}/g) || [])]).slice(0, 5);

const level = Number(rule.level || 0);
const rule_id = String(rule.id || '');
const alert = {
  id: String(a.id || ''),
  // Wazuh writes +0530; add the colon so every parser accepts it.
  timestamp: String(a.timestamp || new Date().toISOString()).replace(/([+-]\d{2})(\d{2})$/, '$1:$2'),
  rule_id, level,
  description: String(rule.description || 'Wazuh alert'),
  groups: rule.groups || [],
  mitre_ids: (rule.mitre || {}).id || [],
  mitre_tactics: (rule.mitre || {}).tactic || [],
  agent_id: String(agent.id || ''), agent_name: String(agent.name || ''), agent_ip: String(agent.ip || ''),
  location: String(a.location || ''), decoder: String((a.decoder || {}).name || ''),
  full_log: text.slice(0, 2000),
  src_ip, enrich_ip, ips, hashes, users, urls,
  asset: cfg.assets[agent.name] || { criticality: 'unknown', role: 'not in asset list', owner: 'unknown' },
};

// Related events in the last 24h: same source IP if we have one, otherwise same agent.
const filter = [{ range: { timestamp: { gte: 'now-24h' } } }];
if (src_ip) filter.push({ bool: { should: [{ term: { 'data.srcip': src_ip } }, { term: { 'data.src_ip': src_ip } }], minimum_should_match: 1 } });
else filter.push({ term: { 'agent.id': alert.agent_id } });
const context_query = {
  size: 12,
  sort: [{ timestamp: { order: 'desc' } }],
  _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'agent.name', 'data.srcip', 'data.src_ip'],
  query: { bool: { filter } },
};

return [{ json: {
  cfg, raw: a, alert, context_query,
  fingerprint: [rule_id, alert.agent_id, src_ip || users[0] || ''].join('|'),
  allowlisted: !!src_ip && cfg.allowlist_cidrs.some(c => inCidr(src_ip, c)),
  should_process: level >= cfg.min_level && !cfg.ignore_rule_ids.map(String).includes(rule_id),
  has_enrich_ip: !!enrich_ip,
  has_hash: hashes.length > 0,
} }];
