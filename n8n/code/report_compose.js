// SOC-04 / Format & prompt
const { cfg } = $('CONFIG').first().json;
const r = $input.first().json || {};
const ag = r.aggregations || {};
const buckets = k => ((ag[k] || {}).buckets || []);
const total = ((r.hits || {}).total || {}).value ?? 0;
const levels = buckets('levels').map(b => b.key + ': ' + b.doc_count);
const rules = buckets('top_rules').map(b => b.doc_count + ' x ' + b.key);
const agents = buckets('top_agents').map(b => b.key + ' (' + b.doc_count + ')');
const ips = buckets('top_srcip').map(b => b.key + ' (' + b.doc_count + ')');
const high = (((ag.high_alerts || {}).latest || {}).hits || {}).hits || [];
const highLines = high.map(h => h._source || {}).map(s => (s.timestamp || '').slice(0, 16) + ' L' + (s.rule || {}).level + ' ' +
  (s.rule || {}).description + ' @' + (s.agent || {}).name + ((s.data || {}).srcip ? ' from ' + s.data.srcip : ''));
const metrics = [
  'Alerts in the last 24h: ' + total + (r.error ? ' (indexer query failed: check the Indexer stats node)' : ''),
  'By level: ' + (levels.join(' | ') || 'n/a'),
  'Top rules: ' + (rules.slice(0, 5).join('; ') || 'n/a'),
  'Busiest agents: ' + (agents.join(', ') || 'n/a'),
  'Top source IPs: ' + (ips.slice(0, 5).join(', ') || 'n/a'),
  'Latest high alerts:', ...(highLines.length ? highLines : ['none']),
].join('\n');

const messages = [
  { role: 'system', content: 'You write a short daily SOC shift report for ' + cfg.org_name + '. Use only the numbers given. ' +
    'Plain English, at most 120 words: what stood out, what looks like noise to tune, what the next shift should check first. No markdown headings.' },
  { role: 'user', content: metrics },
];
const llm_body = cfg.llm_provider === 'ollama'
  ? { model: cfg.llm_model, stream: false, options: { temperature: 0.2, num_ctx: 8192 }, messages }
  : { model: cfg.llm_model, temperature: 0.2, messages };
return [{ json: { cfg, metrics, llm_body } }];
