// SOC-01 / Dedup
// Suppresses repeats of the same rule + agent + source inside the window.
// ponytail: workflow static data (saved only in production runs, last write wins).
// Move this to Redis or Postgres if you ever run several n8n workers.
const item = $input.first().json;
const store = $getWorkflowStaticData('global');
const seen = store.seen || (store.seen = {});
const now = Date.now();
const windowMs = item.cfg.dedup_minutes * 60000;
for (const [k, v] of Object.entries(seen)) if (now - v.first > windowMs) delete seen[k];

const hit = seen[item.fingerprint];
if (hit) hit.count += 1;
else seen[item.fingerprint] = { first: now, count: 1 };

return [{ json: { ...item, is_duplicate: !!hit, repeat_count: hit ? hit.count : 1 } }];
