// SOC-03 / Extract indicators
// Ask staff to forward suspicious mail AS AN ATTACHMENT when they can: it keeps the original headers.
const CONFIG = {
  internal_domain: 'example.com', // only reply to reporters from this domain
  max_urls: 5,                         // per reported email
  llm_provider: 'ollama',
  llm_url: 'http://ollama:11434/api/chat',
  llm_model: 'qwen3:8b',
  iris_url: 'https://192.168.56.20',
  iris_customer_id: 1,
  telegram_chat_id: 'REPLACE_ME',
};

// ---- small MIME reader for forwarded .eml files ----
// ponytail: UTF-8 and Latin-1 only, no Outlook .msg. Use the mailparser package if you need more
// (the task runner must then allow external modules).
const toText = (bin, charset) => Buffer.from(bin, 'latin1').toString(/^(iso-8859|windows-125|latin)/i.test(charset) ? 'latin1' : 'utf8');
const unBase64 = s => Buffer.from(s, 'base64').toString('latin1');
const unQp = s => s.replace(/=[ \t]*\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
const unWords = s => String(s || '').replace(/\?=\s+=\?/g, '?==?').replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi,
  (_, cs, enc, t) => toText(/b/i.test(enc) ? unBase64(t) : unQp(t.replace(/_/g, ' ')), cs));
// Joins split values too (filename*0=..., filename*1=...), so a long name cannot hide its extension.
const param = (value, name) => [...String(value || '').matchAll(
  new RegExp('[;\\s]' + name + '(?:\\*\\d+)?\\*?=\\s*(?:"([^"]*)"|([^\\s;]+))', 'gi'))].map(x => x[1] ?? x[2]).join('');

function readMime(raw, out = { headers: null, text: '', html: '', attachments: [] }, depth = 0) {
  if (depth > 10) return out;
  const [head] = raw.split(/\r?\n\r?\n/, 1);
  let body = raw.slice(head.length).replace(/^\r?\n\r?\n/, '');
  const h = {};
  for (const line of head.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/)) {
    const c = line.indexOf(':');
    // The first copy wins: your own mail server adds its headers above anything the sender wrote.
    if (c > 0) h[line.slice(0, c).trim().toLowerCase()] ??= line.slice(c + 1).trim();
  }
  out.headers ??= h;
  const type = (h['content-type'] || 'text/plain').split(';')[0].trim().toLowerCase();
  const boundary = param(h['content-type'], 'boundary');
  if (type.startsWith('multipart/') && boundary) {
    const line = new RegExp('(?:^|\\n)--' + boundary.replace(/[^\w]/g, '\\$&') + '(?:--)?[ \\t]*\\r?(?=\\n|$)');
    for (const part of body.split(line).slice(1)) readMime(part.replace(/^\n/, ''), out, depth + 1);
    return out;
  }
  const enc = (h['content-transfer-encoding'] || '').toLowerCase();
  if (enc === 'base64') body = unBase64(body);
  else if (enc === 'quoted-printable') body = unQp(body);
  if (type === 'message/rfc822') return readMime(body, out, depth + 1);
  const name = unWords(param(h['content-disposition'], 'filename') || param(h['content-type'], 'name'))
    .replace(/%([0-9A-F]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16)));
  if (name) out.attachments.push({ name, type, size: body.length });
  const text = toText(body, param(h['content-type'], 'charset'));
  if (type === 'text/html' || /\.html?$/i.test(name)) out.html += text + '\n';
  else if (type === 'text/plain' && !name) out.text += text + '\n';
  return out;
}

const addr = v => (v && v.value && v.value[0] && v.value[0].address) || (typeof v === 'string' ? v : (v && v.text) || '');
const strip = html => html.replace(/<[^>]+>/g, ' ');
const flat = s => s.replace(/\s+/g, ' ').trim();
const findUrls = (text, html) => [
  ...(html.match(/href\s*=\s*["']?\s*https?:\/\/[^"' >]+/gi) || []).map(h => h.replace(/^href\s*=\s*["']?\s*/i, '').replace(/&amp;/gi, '&')),
  ...(text.match(/https?:\/\/[^\s"'<>)\]]+/g) || []).map(u => u.replace(/[.,;:!?]+$/, '')),
];

const out = [];
const emails = $input.all(); // the IMAP node can deliver several emails in one run
for (let i = 0; i < emails.length; i++) {
  const m = emails[i].json;
  const text = String(m.text || m.textPlain || '');
  let html = String(m.html || m.textHtml || '');
  const attachments = [], forwarded = [];
  let unreadable = 0;
  // n8n delivers attachments as binary data, not in the JSON.
  for (const [key, b] of Object.entries(emails[i].binary || {})) {
    const name = String(b.fileName || ''), type = String(b.mimeType || '');
    attachments.push({ name, type, size: b.fileSize });
    const isEml = type === 'message/rfc822' || /\.eml$/i.test(name);
    if (/\.msg$/i.test(name)) unreadable++;
    if (!isEml && !/\.html?$/i.test(name)) continue;
    try { // one broken attachment must not stop the other emails: they are already marked as read
      const bin = Buffer.from(await this.helpers.getBinaryDataBuffer(i, key)).toString('latin1');
      if (!isEml) { html += '\n' + toText(bin, ''); continue; }
      const f = readMime(bin);
      if (f.headers.from || f.headers.subject) forwarded.push(f);
      else unreadable++;
    } catch (e) { unreadable++; }
  }
  for (const f of forwarded) attachments.push(...f.attachments);

  const first = forwarded[0] ? forwarded[0].headers : null;
  const note = flat(text || strip(html));
  const body = forwarded.length
    ? [note.slice(0, 800), ...forwarded.map(f => '[Forwarded email] From: ' + unWords(f.headers.from) + ' Subject: ' +
        unWords(f.headers.subject) + ' Body: ' + flat(f.text || strip(f.html)))].join(' ').slice(0, 4000)
    : note.slice(0, 4000);
  // Links of the forwarded email come first, so a signature in the cover note cannot use up max_urls.
  const urls = [...new Set([...forwarded.flatMap(f => findUrls(f.text, f.html)), ...findUrls(text, html)])].slice(0, CONFIG.max_urls);

  const mail = {
    reporter: String(addr(m.from)).toLowerCase(),
    subject: String(m.subject || '(no subject)').slice(0, 300),
    body,
    // The outer result only describes the reporter's own message, so prefer the forwarded one.
    auth_results: String((first || m.headers || {})['authentication-results'] || '').slice(0, 600),
    original_sender: first ? unWords(first.from).slice(0, 200)
      : (body.match(/From:\s*([^<\n]{0,80}<?[\w.+-]+@[\w.-]+>?)/i) || [])[1] || '',
    attachments: attachments.slice(0, 20),
    unreadable,
    urls,
    message_id: String(m.messageId || ''),
  };
  // One item per URL so the URLhaus node checks each link. No links: one placeholder item.
  for (const url of urls.length ? urls : ['']) out.push({ json: { cfg: CONFIG, mail_no: i, mail, url } });
}
return out;
