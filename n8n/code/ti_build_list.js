// SOC-05 / Build CDB list
// ThreatFox returns IOCs such as "198.51.100.7:443" (type ip:port). Wazuh CDB lists are "key:value" lines.
const { cfg } = $('CONFIG').first().json;
const r = $input.first().json || {};
const rows = Array.isArray(r.data) ? r.data : [];
const isIp = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(n => Number(n) <= 255);
const entries = new Map();
for (const ioc of rows) {
  if (ioc.ioc_type !== 'ip:port') continue;
  const ip = String(ioc.ioc).split(':')[0];
  if (!isIp(ip) || entries.has(ip)) continue;
  entries.set(ip, String(ioc.malware_printable || ioc.threat_type || 'threatfox').replace(/[^\w .-]/g, '').slice(0, 60));
}
// A documentation IP stays in the list so you can test the rule safely (see the book, chapter on detections).
entries.set('203.0.113.250', 'lab-test');
const list_text = [...entries].map(([ip, v]) => ip + ':' + v).join('\n') + '\n';
// Never replace a good list with an empty one when the feed call failed.
return [{ json: { cfg, count: entries.size, list_text, safe_to_upload: entries.size > 1,
  query_status: r.query_status || (r.error ? 'error' : 'unknown') } }];
