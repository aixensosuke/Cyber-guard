const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
const inline = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
  .map((match) => match[1])
  .filter((script) => script.includes('async function loadStats'));
assert.equal(inline.length, 1, 'expected one dashboard script with stats handling');

test('dashboard clears all stats when refresh fails and recovers on the next success', async () => {
  const ids = ['stat-incidents', 'stat-cfr', 'stat-events', 'stat-stages'];
  const nodes = new Map([...ids, 'clock', 'backend-badge', 'incident-list', 'inc-count']
    .map((id) => [id, {}]));
  const badge = nodes.get('backend-badge');
  const stats = (backend, count) => ({
    ok: true,
    json: async () => ({
      total_incidents: count,
      avg_cfr_score: 2.5,
      total_events: 12,
      mitre_stage_counts: { Demo: 1 },
      persistence_backend: backend,
    }),
  });
  let refresh = () => stats('Elasticsearch', 3);
  const sandbox = {
    document: { getElementById: (id) => nodes.get(id), querySelectorAll: () => [] },
    fetch: async (url) => {
      if (url === '/api/stats') return refresh();
      assert.equal(url, '/api/incidents');
      return { ok: true, json: async () => [] };
    },
    setInterval: () => {},
  };
  runInNewContext(inline[0], sandbox, { filename: 'dashboard/index.html' });
  const values = () => ids.map((id) => nodes.get(id).textContent);
  await sandbox.loadStats();
  assert.deepEqual(values(), [3, '2.50', '12', 1]);
  assert.equal(badge.textContent, 'Elasticsearch');
  assert.equal(badge.className, 'backend-badge es');

  let errorBodyReads = 0;
  refresh = () => ({
    ok: false,
    status: 503,
    json: async () => {
      errorBodyReads += 1;
      return {};
    },
  });
  await sandbox.loadStats();
  assert.equal(errorBodyReads, 0);
  assert.deepEqual(values(), Array(4).fill('—'));
  assert.equal(badge.textContent, 'Stats unavailable');
  assert.equal(badge.className, 'backend-badge');

  refresh = () => stats('SQLite', 0);
  await sandbox.loadStats();
  assert.deepEqual(values(), [0, '2.50', '12', 1]);
  assert.equal(badge.textContent, 'SQLite');

  refresh = () => { throw new Error('simulated network failure'); };
  await sandbox.loadStats();
  assert.deepEqual(values(), Array(4).fill('—'));
  assert.equal(badge.textContent, 'Stats unavailable');
});
