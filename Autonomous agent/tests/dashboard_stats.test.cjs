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

test('incident polling ignores earlier responses and clears the count on current failure', async () => {
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr',
    'stat-events', 'stat-stages', 'incident-list', 'inc-count'].map(id => [id, {}]));
  const pending = [];
  const sandbox = {
    document: { getElementById: id => nodes.get(id), querySelectorAll: () => [] },
    fetch: async url => {
      if (url === '/api/stats') return { ok: false };
      assert.equal(url, '/api/incidents');
      return new Promise(resolve => pending.push(resolve));
    },
    setInterval: () => {},
  };
  runInNewContext(inline[0], sandbox);
  const initial = pending.shift();
  initial({ ok: true, json: async () => [] });
  const earlier = sandbox.loadIncidents();
  const current = sandbox.loadIncidents();
  const inc = id => ({ incident_id: id, cfr_score: 1, entities: [] });
  pending[1]({ ok: true, json: async () => [inc('demo-current')] });
  await current;
  pending[0]({ ok: true, json: async () => [inc('demo-old'), inc('demo-extra')] });
  await earlier;
  assert.match(nodes.get('incident-list').innerHTML, /demo-current/);
  assert.doesNotMatch(nodes.get('incident-list').innerHTML, /demo-old/);
  assert.equal(nodes.get('inc-count').textContent, 1);

  const failed = sandbox.loadIncidents();
  pending[2]({ ok: false, status: 503, json: async () => ({ detail: 'Unavailable' }) });
  await failed;
  assert.match(nodes.get('incident-list').innerHTML, /Failed to load incidents/);
  assert.equal(nodes.get('inc-count').textContent, '—');

  const recovery = sandbox.loadIncidents();
  pending[3]({ ok: true, json: async () => [] });
  await recovery;
  assert.match(nodes.get('incident-list').innerHTML, /No incidents detected/);
  assert.equal(nodes.get('inc-count').textContent, 0);
});


function createStatsPollingHarness() {
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr',
    'stat-events', 'stat-stages', 'incident-list', 'inc-count'].map(id => [id, {}]));
  const pending = [];
  const sandbox = {
    document: { getElementById: id => nodes.get(id), querySelectorAll: () => [] },
    fetch: async url => {
      if (url === '/api/incidents') return { ok: true, json: async () => [] };
      assert.equal(url, '/api/stats');
      return new Promise((resolve, reject) => pending.push({resolve, reject}));
    },
    setInterval: () => {},
  };
  const stats = (backend, count) => ({
    ok: true,
    json: async () => ({
      total_incidents: count,
      avg_cfr_score: count / 2,
      total_events: count * 100,
      mitre_stage_counts: { Example: count },
      persistence_backend: backend,
    }),
  });
  runInNewContext(inline[0], sandbox);
  pending.shift().resolve(stats('SQLite', 0));
  return { nodes, sandbox, pending, stats };
}

test('a late stats response cannot overwrite a more recent successful refresh', async () => {
  const { nodes, sandbox, pending, stats } = createStatsPollingHarness();
  const older = sandbox.loadStats();
  const current = sandbox.loadStats();
  pending[1].resolve(stats('Elasticsearch', 8));
  await current;
  pending[0].resolve(stats('SQLite', 1));
  await older;
  assert.equal(nodes.get('stat-incidents').textContent, 8);
  assert.equal(nodes.get('stat-cfr').textContent, '4.00');
  assert.equal(nodes.get('stat-events').textContent, '800');
  assert.equal(nodes.get('stat-stages').textContent, 1);
  assert.equal(nodes.get('backend-badge').textContent, 'Elasticsearch');
  assert.equal(nodes.get('backend-badge').className, 'backend-badge es');
});

test('a late failed stats refresh cannot clear the most recent success, and a current failure stays cleared', async () => {
  const { nodes, sandbox, pending, stats } = createStatsPollingHarness();
  const older = sandbox.loadStats();
  const current = sandbox.loadStats();
  pending[1].resolve(stats('SQLite', 4));
  await current;
  pending[0].reject(new Error('Late simulated network failure'));
  await older;
  assert.equal(nodes.get('stat-incidents').textContent, 4);
  assert.equal(nodes.get('backend-badge').textContent, 'SQLite');

  const staleSuccess = sandbox.loadStats();
  const latestFailure = sandbox.loadStats();
  pending[3].resolve({ ok: false, status: 503 });
  await latestFailure;
  pending[2].resolve(stats('Elasticsearch', 9));
  await staleSuccess;
  for (const id of ['stat-incidents', 'stat-cfr', 'stat-events', 'stat-stages']) {
    assert.equal(nodes.get(id).textContent, '—');
  }
  assert.equal(nodes.get('backend-badge').textContent, 'Stats unavailable');
  assert.equal(nodes.get('backend-badge').className, 'backend-badge');
});
