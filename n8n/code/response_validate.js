// SOC-02 / CONFIG + Validate
// Every containment request passes these checks BEFORE a human is even asked.
const CONFIG = {
  dry_run: true,                   // start in dry-run: nothing changes until you set this to false
  allowlist_cidrs: ['127.0.0.0/8', '192.168.56.1/32', '192.168.56.10/32', '192.168.56.20/32'],
  wazuh_api_url: 'https://192.168.56.10:55000',
  ar_command: '!firewall-drop',    // built-in Wazuh active response (iptables on Linux agents)
  default_agent_ids: [],           // agents that should block the IP if the request names none, e.g. ['003']
  app_admin_url: '',               // your SaaS internal security endpoint; '' disables lock_user/revoke_sessions
  telegram_chat_id: 'REPLACE_ME',
  approval_minutes: 30,
};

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

const req = $input.first().json.body || {};
const action = String(req.action || '');
const target = String(req.target || '').trim();
const why = [];
if (!['block_ip', 'lock_user', 'revoke_sessions'].includes(action)) why.push('unknown action "' + action + '"');
if (action === 'block_ip') {
  if (ipToInt(target) === null) why.push('target is not an IPv4 address');
  else if (CONFIG.allowlist_cidrs.some(c => inCidr(target, c))) why.push('target is on the allowlist');
} else if (action) {
  if (!CONFIG.app_admin_url) why.push('app_admin_url is not configured');
  if (!/^[\w.@-]{1,128}$/.test(target)) why.push('user id has unexpected characters');
}
// Agent 000 is the Wazuh manager itself: never firewall it from here.
const agents = (req.agent_id ? [String(req.agent_id)] : CONFIG.default_agent_ids)
  .filter(id => /^\d{3,}$/.test(id) && id !== '000');
if (action === 'block_ip' && !agents.length) why.push('no Wazuh agent to run the block on');

const approval_text = [
  'Containment request',
  'Action: ' + action + '  Target: ' + target,
  'Priority: ' + (req.priority || 'n/a') + '  Score: ' + (req.score ?? 'n/a'),
  'Reason: ' + String(req.reason || '').slice(0, 200),
  'Summary: ' + String(req.summary || '').slice(0, 600),
  'Requested by: ' + (req.requested_by || 'unknown'),
  CONFIG.dry_run ? 'Mode: DRY RUN (nothing will change)' : 'Mode: LIVE',
  'This request expires in ' + CONFIG.approval_minutes + ' minutes.',
// n8n sends approval messages as Telegram Markdown: one bare "_" (block_ip) makes Telegram reject the message.
].join('\n').replace(/[_*`[]/g, '\\$&');

return [{ json: { cfg: CONFIG, req, action, target, agents, valid: why.length === 0, why, approval_text } }];
