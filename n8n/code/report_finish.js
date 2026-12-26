// SOC-04 / Finish report
const { cfg, metrics } = $('Format & prompt').first().json;
const r = $input.first().json || {};
let note = String((r.message || {}).content ?? (((r.choices || [])[0] || {}).message || {}).content ?? '');
note = note.replace(/<think>[\s\S]*?<\/think>/g, '').trim() || '(AI summary unavailable today)';
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const day = new Date().toISOString().slice(0, 10);
return [{ json: { cfg, tg_text: ('<b>Daily SOC report ' + day + '</b>\n\n' + esc(metrics) + '\n\n<b>Analyst note (AI draft)</b>\n' + esc(note)).slice(0, 3900) } }];
