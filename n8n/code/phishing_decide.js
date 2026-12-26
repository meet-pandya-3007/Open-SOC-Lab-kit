// SOC-03 / Decide  (one result per reported email)
const answers = $input.all();
return $('Flags & prompt').all().map((item, k) => {
  const p = item.json;
  const r = (answers[k] || {}).json || {};
  const { cfg, mail, url_checks, flags } = p;
  const clean = (v, n = 400) => String(v ?? '').replace(/[\u0000-\u001f]+/g, ' ').trim().slice(0, n);

  let txt = String((r.message || {}).content ?? (((r.choices || [])[0] || {}).message || {}).content ?? '');
  txt = txt.replace(/<think>[\s\S]*?<\/think>/g, '').replace(/^\s*```(?:json)?|```\s*$/g, '').trim();
  let ai = null;
  try { ai = JSON.parse(txt); } catch (e) { ai = null; }
  const VERDICTS = ['phishing', 'spam', 'suspicious', 'legitimate', 'unknown'];
  const v = ai && VERDICTS.includes(ai.verdict) ? {
    ai_status: 'ok', verdict: ai.verdict,
    confidence: Math.max(0, Math.min(100, parseInt(ai.confidence, 10) || 0)),
    summary: clean(ai.summary, 800),
    indicators: (Array.isArray(ai.indicators) ? ai.indicators : []).slice(0, 8).map(x => clean(x, 200)),
    user_advice: clean(ai.user_advice, 300),
  } : {
    ai_status: 'unavailable', verdict: flags.length >= 2 ? 'suspicious' : 'unknown', confidence: 0,
    summary: 'AI was unavailable. Rule-based flags: ' + (flags.join('; ') || 'none'), indicators: flags,
    user_advice: 'Thanks for reporting. Please do not click links or open attachments in this email while we check it.',
  };
  // A URLhaus hit always wins over the AI.
  if (url_checks.some(u => u.urlhaus.listed)) v.verdict = 'phishing';

  const sev = { phishing: 5, suspicious: 4, spam: 3, unknown: 3, legitimate: 2 }[v.verdict];
  const md = [
    '**Verdict:** ' + v.verdict + ' (' + v.confidence + '% confidence, AI ' + v.ai_status + ')',
    '**Reporter:** ' + mail.reporter, '**Subject:** ' + mail.subject,
    '**Original sender:** ' + (mail.original_sender || 'unknown'),
    '', '### Summary', v.summary,
    '', '### Flags', ...(flags.length ? flags.map(x => '- ' + x) : ['- none']),
    '', '### Links', ...(url_checks.length ? url_checks.map(u => '- ' + u.url + ' : URLhaus ' + (u.urlhaus.listed ? 'LISTED ' + u.urlhaus.threat : u.urlhaus.status)) : ['- none']),
    '', '### Authentication-Results', mail.auth_results || '(not available, ask the reporter to forward as attachment)',
  ].join('\n');

  const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return { json: {
    cfg, mail, verdict: v,
    reply_ok: mail.reporter.endsWith('@' + cfg.internal_domain),
    reply_subject: 'Re: ' + mail.subject + ' [checked: ' + v.verdict + ']',
    reply_text: 'Hi,\n\nThanks for reporting this email. Our check says: ' + v.verdict.toUpperCase() + '.\n\n' + v.user_advice +
      '\n\nIf you already clicked a link or entered a password, tell the security team right away.\n\nSOC team',
    iris_body: {
      alert_title: ('[Phishing report] ' + mail.subject).slice(0, 200), alert_description: md,
      alert_source: 'Phishing mailbox', alert_source_ref: mail.message_id, alert_severity_id: sev, alert_status_id: 2,
      alert_source_event_time: new Date().toISOString(), alert_note: v.summary,
      alert_tags: 'phishing,n8n,' + v.verdict, alert_customer_id: cfg.iris_customer_id,
      alert_context: { flags, url_checks, ai: v }, alert_source_content: mail,
    },
    tg_text: ('<b>Phishing report: ' + esc(v.verdict) + '</b> (' + v.confidence + '%)\nFrom reporter ' + esc(mail.reporter) +
      '\nSubject: ' + esc(mail.subject) + '\n\n' + esc(v.summary) + (flags.length ? '\n\nFlags: ' + esc(flags.join('; ')) : '')).slice(0, 3800),
  } };
});
