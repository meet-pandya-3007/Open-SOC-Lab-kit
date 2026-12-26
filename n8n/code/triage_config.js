// SOC-01 / CONFIG
// The only node you normally edit. Secrets (API keys, tokens) do NOT go here:
// they live in n8n Credentials. Everything below is plain settings.
const CONFIG = {
  org_name: 'Your Company',
  min_level: 7,                // ignore Wazuh alerts below this rule level
  ignore_rule_ids: [],         // noisy rule IDs you have reviewed and accept, e.g. ['5402']
  dedup_minutes: 30,           // same rule + agent + source inside this window is suppressed
  // Never suggest blocking these. Add your office/VPN public IPs and monitoring IPs.
  allowlist_cidrs: ['127.0.0.0/8', '192.168.56.1/32', '192.168.56.10/32', '192.168.56.20/32'],
  // Agent name -> business context. The AI and the score both use this.
  assets: {
    'app-server': { criticality: 'high', role: 'SaaS API host with client data', owner: 'CTO' },
    'win-lab':    { criticality: 'low',  role: 'Windows practice endpoint',      owner: 'SOC lab' },
  },
  wazuh_dashboard_url: 'https://192.168.56.10',
  indexer_url: 'https://192.168.56.10:9200',
  llm_provider: 'ollama',      // 'ollama' or 'openai' (any OpenAI-compatible API)
  llm_url: 'http://ollama:11434/api/chat',
  llm_model: 'qwen3:8b',
  iris_url: 'https://192.168.56.20',
  iris_customer_id: 1,
  telegram_chat_id: 'REPLACE_ME',
  response_webhook_url: 'http://n8n:5678/webhook/soc-response',
  block_request_min_score: 70, // ask a human to approve containment at or above this score
};

const item = $input.first().json;
return [{ json: { cfg: CONFIG, raw: item.body ?? item } }];
