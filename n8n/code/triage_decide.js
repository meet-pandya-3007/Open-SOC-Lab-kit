// SOC-01 / Decide
// Checks the AI answer, applies the policy, and prepares the IRIS alert and the Telegram message.
// Policy: the AI may RAISE priority, never lower it, except to suggest closing a confident
// false positive on a low score. Nothing is ever closed or blocked without a human.
const s = $('Score & prompt').first().json;
const r = $input.first().json || {};
const { cfg, alert } = s;

const VERDICTS = ['true_positive', 'false_positive', 'benign_positive', 'needs_investigation'];
const SEV = ['low', 'medium', 'high', 'critical'];
const CONTAIN = ['none', 'block_ip', 'lock_user', 'revoke_sessions', 'isolate_host'];
const clean = (v, n = 300) => String(v ?? '').replace(/[\u0000-\u001f]+/g, ' ').trim().slice(0, n);
const list = (v, max = 6) => (Array.isArray(v) ? v : []).slice(0, max).map(x => clean(x)).filter(Boolean);

let txt = String((r.message || {}).content ?? (((r.choices || [])[0] || {}).message || {}).content ?? '');
txt = txt.replace(/<think>[\s\S]*?<\/think>/g, '').replace(/^\s*```(?:json)?|```\s*$/g, '').trim();
let ai = null;
try { ai = JSON.parse(txt); } catch (e) { ai = null; }

const sevFromPriority = { P1: 'critical', P2: 'high', P3: 'medium', P4: 'low' };
const triage = ai && typeof ai === 'object' && VERDICTS.includes(ai.verdict) ? {
  ai_status: 'ok',
  summary: clean(ai.summary, 800),
  verdict: ai.verdict,
  confidence: Math.max(0, Math.min(100, parseInt(ai.confidence, 10) || 0)),
  severity: SEV.includes(ai.severity) ? ai.severity : sevFromPriority[s.priority],
  mitre: (Array.isArray(ai.mitre) ? ai.mitre : [])
    .filter(m => m && /^T\d{4}(\.\d{3})?$/.test(m.id)).slice(0, 5).map(m => ({ id: m.id, name: clean(m.name, 80) })),
  key_evidence: list(ai.key_evidence),
  recommended_actions: list(ai.recommended_actions),
  containment: CONTAIN.includes(ai.containment) ? ai.containment : 'none',
  questions_for_l2: list(ai.questions_for_l2, 4),
} : {
  ai_status: 'unavailable',
  summary: 'AI triage was unavailable or returned invalid output. Work from the score, the enrichment and the raw log.',
  verdict: 'needs_investigation', confidence: 0, severity: sevFromPriority[s.priority],
  mitre: [], key_evidence: [], recommended_actions: [], containment: 'none', questions_for_l2: [],
};

// ---- priority policy ----
const ORDER = ['P1', 'P2', 'P3', 'P4'];
const aiPriority = { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4' }[triage.severity];
let priority = s.priority;
if (triage.ai_status === 'ok' && ORDER.indexOf(aiPriority) < ORDER.indexOf(priority)) priority = aiPriority;
const suggest_close = triage.ai_status === 'ok' && ['false_positive', 'benign_positive'].includes(triage.verdict)
  && triage.confidence >= 85 && s.score < 50 && alert.level < 12;
if (suggest_close) priority = 'P4';

// ---- containment request (a human still has to approve it in SOC-02) ----
let response = null;
const strong = s.score >= cfg.block_request_min_score;
if (strong && alert.src_ip && !s.allowlisted &&
    (triage.containment === 'block_ip' || (triage.ai_status !== 'ok' && s.score >= 85))) {
  response = { action: 'block_ip', target: alert.src_ip, agent_id: alert.agent_id };
} else if (strong && ['lock_user', 'revoke_sessions'].includes(triage.containment) && alert.users.length) {
  response = { action: triage.containment, target: alert.users[0], agent_id: alert.agent_id };
}
if (response) Object.assign(response, {
  reason: alert.description, priority, score: s.score, summary: triage.summary,
  alert_id: alert.id, rule_id: alert.rule_id, requested_by: 'SOC-01 Alert Triage',
});

// ---- IRIS alert ----
const ab = s.enrichment.abuseipdb;
const md = [
  '**Priority:** ' + priority + ' (deterministic score ' + s.score + '/100)',
  '**AI verdict:** ' + triage.verdict + ' (' + triage.confidence + '% confidence, AI ' + triage.ai_status + ')',
  suggest_close ? '**AI suggests closing this alert. A human must confirm.**' : '',
  '', '### Summary', triage.summary,
  '', '### Why this score', ...s.reasons.map(x => '- ' + x),
  '', '### Key evidence', ...(triage.key_evidence.length ? triage.key_evidence.map(x => '- ' + x) : ['- (none from AI)']),
  '', '### Recommended next steps', ...(triage.recommended_actions.length ? triage.recommended_actions.map(x => '- ' + x) : ['- Follow the playbook for this rule']),
  '', '### Questions for L2', ...(triage.questions_for_l2.length ? triage.questions_for_l2.map(x => '- ' + x) : ['- none']),
  '', '### Indicators',
  '- Source IP: ' + (alert.src_ip || 'none') + (ab ? ' (AbuseIPDB ' + ab.score + '%, ' + ab.country + ', ' + ab.isp + ')' : ''),
  '- Users: ' + (alert.users.join(', ') || 'none'),
  '- Hashes: ' + (alert.hashes.join(', ') || 'none'),
  '- MITRE (rule): ' + (alert.mitre_ids.join(', ') || 'none') + ' | MITRE (AI): ' + (triage.mitre.map(m => m.id).join(', ') || 'none'),
  '- Related events in 24h: ' + s.enrichment.related_events_24h,
  '', '### Raw log', '```', alert.full_log.slice(0, 1500), '```',
].join('\n');

const iris_body = {
  alert_title: ('[' + priority + '] ' + alert.description).slice(0, 200),
  alert_description: md,
  alert_source: 'Wazuh',
  alert_source_ref: alert.id,
  alert_source_link: cfg.wazuh_dashboard_url,
  alert_source_content: s.raw,
  alert_severity_id: { P1: 6, P2: 5, P3: 4, P4: 3 }[priority],
  alert_status_id: 2,
  alert_source_event_time: alert.timestamp,
  alert_note: triage.summary,
  alert_tags: ['wazuh', 'n8n', triage.verdict, 'rule-' + alert.rule_id].join(','),
  alert_customer_id: cfg.iris_customer_id,
  alert_context: { score: s.score, priority, reasons: s.reasons, enrichment: s.enrichment, ai: triage },
};

// ---- Telegram message (HTML mode, so escape everything dynamic) ----
const esc = v => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const tg_text = [
  '<b>[' + priority + '] ' + esc(alert.description) + '</b>',
  'Rule ' + esc(alert.rule_id) + ' | level ' + alert.level + ' | agent ' + esc(alert.agent_name || 'n/a'),
  alert.src_ip ? 'Source: ' + esc(alert.src_ip) + (ab ? ' (AbuseIPDB ' + ab.score + '%, ' + esc(ab.country) + ')' : '') : null,
  'Score ' + s.score + '/100 | AI: ' + esc(triage.verdict) + ' (' + triage.confidence + '%)' + (s.repeat_count > 1 ? ' | repeats ' + s.repeat_count : ''),
  '',
  esc(triage.summary),
  triage.recommended_actions.length ? '\n<b>Next steps</b>\n' + triage.recommended_actions.slice(0, 3).map(x => '- ' + esc(x)).join('\n') : null,
  suggest_close ? '\nAI suggests closing as ' + esc(triage.verdict) + '. A human must confirm.' : null,
  response ? '\nContainment requested: ' + esc(response.action) + ' ' + esc(response.target) + ' (waiting for approval)' : null,
].filter(x => x !== null).join('\n').slice(0, 3800);

return [{ json: { cfg, alert, score: s.score, priority, triage, suggest_close, response, iris_body, tg_text } }];
