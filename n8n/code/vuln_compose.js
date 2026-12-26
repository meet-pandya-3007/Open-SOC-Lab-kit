// SOC-07 / Compose digest
// Priority: known exploited (KEV) first, then high EPSS (likely to be exploited soon), then CVSS.
const { cfg } = $('CONFIG').first().json;
const j = $('Join with KEV').first().json;
const e = $input.first().json || {};
const epss = new Map((e.data || []).map(x => [x.cve, Number(x.epss)]));
const rows = j.rows.map(r => ({ ...r, epss: epss.get(r.cve) ?? null }));
rows.sort((a, b) => (b.kev - a.kev) || ((b.epss || 0) - (a.epss || 0)) || ((b.score || 0) - (a.score || 0)));
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const line = r => (r.kev ? '[KEV] ' : '') + r.cve + ' | ' + r.severity + (r.score != null ? ' ' + r.score : '') +
  (r.epss != null ? ' | EPSS ' + (r.epss * 100).toFixed(1) + '%' : '') + ' | ' + r.hosts.slice(0, 3).join(', ') + ' | ' + r.packages[0];
const text = [
  '<b>Weekly vulnerability digest</b>',
  'High/Critical CVEs found: ' + j.total_cves + (j.kev_loaded ? '' : ' (KEV feed not loaded)'),
  'Fix in this order (KEV, then EPSS, then CVSS):', '',
  ...rows.slice(0, 15).map(r => esc(line(r))),
  '', 'Patch [KEV] items first: they are being exploited in the wild right now.',
].join('\n').slice(0, 3900);
return [{ json: { cfg, tg_text: text } }];
