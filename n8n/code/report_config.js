// SOC-04 / CONFIG: daily shift report built from the Wazuh indexer
const CONFIG = {
  org_name: 'Your Company',
  indexer_url: 'https://192.168.56.10:9200',
  llm_provider: 'ollama',
  llm_url: 'http://ollama:11434/api/chat',
  llm_model: 'qwen3:8b',
  telegram_chat_id: 'REPLACE_ME',
};
const stats_query = {
  size: 0,
  query: { range: { timestamp: { gte: 'now-24h' } } },
  aggs: {
    levels: { range: { field: 'rule.level', ranges: [
      { key: 'low (0-6)', to: 7 }, { key: 'medium (7-11)', from: 7, to: 12 }, { key: 'high (12+)', from: 12 }] } },
    top_rules: { terms: { field: 'rule.description', size: 10 } },
    top_agents: { terms: { field: 'agent.name', size: 5 } },
    top_srcip: { terms: { field: 'data.srcip', size: 10 } },
    high_alerts: { filter: { range: { 'rule.level': { gte: 12 } } }, aggs: { latest: { top_hits: { size: 10,
      sort: [{ timestamp: { order: 'desc' } }], _source: ['timestamp', 'rule.description', 'rule.level', 'agent.name', 'data.srcip'] } } } },
  },
};
return [{ json: { cfg: CONFIG, stats_query } }];
