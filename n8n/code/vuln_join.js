// SOC-07 / Join with KEV
// Groups findings by CVE, marks the ones CISA lists as exploited in the wild, and prepares the EPSS lookup.
const v = $('Vulnerabilities').first().json || {};
const kev = $input.first().json || {};
const kevIds = new Set((kev.vulnerabilities || []).map(x => x.cveID));
const byCve = new Map();
for (const h of ((v.hits || {}).hits || [])) {
  const s = h._source || {}, vu = s.vulnerability || {}, id = vu.id;
  if (!id) continue;
  const row = byCve.get(id) || { cve: id, severity: vu.severity, score: (vu.score || {}).base ?? null, hosts: new Set(), packages: new Set() };
  row.hosts.add((s.agent || {}).name || '?');
  row.packages.add(((s.package || {}).name || '?') + ' ' + ((s.package || {}).version || ''));
  byCve.set(id, row);
}
const rows = [...byCve.values()].map(r => ({ ...r, hosts: [...r.hosts], packages: [...r.packages], kev: kevIds.has(r.cve) }));
rows.sort((a, b) => (b.kev - a.kev) || ((b.score || 0) - (a.score || 0)));
const top = rows.slice(0, 40);
return [{ json: { rows: top, total_cves: rows.length, kev_loaded: kevIds.size > 0,
  epss_cves: top.map(r => r.cve).filter(c => /^CVE-\d{4}-\d+$/.test(c)).join(',') } }];
