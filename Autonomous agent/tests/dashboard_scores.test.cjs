const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

function dashboard(incidents, average) {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const script = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map(match => match[1]).find(part => part.includes('async function selectIncident'));
  const ids = ['clock', 'backend-badge', 'stat-incidents', 'stat-cfr', 'stat-events',
    'stat-stages', 'incident-list', 'inc-count', 'tab-cfr', 'tab-evidence', 'tab-playbook', 'radarChart'];
  const nodes = new Map(ids.map(id => [id, { getContext() { return {}; } }]));
  const charts = [];
  const sandbox = {
    document: { getElementById: id => nodes.get(id), querySelectorAll: () => [] },
    Chart: class { constructor(ctx, config) { charts.push(config); } destroy() {} },
    fetch: async url => {
      if (url === '/api/stats') return { ok: true, json: async () => ({
        total_incidents: incidents.length, avg_cfr_score: average, total_events: 1,
        mitre_stage_counts: {}, persistence_backend: 'SQLite',
      }) };
      if (url === '/api/incidents') return { ok: true, json: async () => incidents };
      return { ok: false, status: 404 };
    },
    setInterval: () => {},
  };
  runInNewContext(script, sandbox, { filename: 'dashboard/index.html' });
  return { nodes, sandbox, charts };
}

test('invalid scores do not remove valid incidents or masquerade as low severity', async () => {
  const invalid = [null, '4.2', -1, 11, true];
  const incidents = invalid.map((cfr_score, i) => ({incident_id: 'invalid-' + i, cfr_score}));
  incidents.push({incident_id: 'measured-zero', cfr_score: 0});
  const { nodes, sandbox } = dashboard(incidents, 0);
  await sandbox.loadIncidents();
  assert.equal(nodes.get('inc-count').textContent, incidents.length);
  const list = nodes.get('incident-list').innerHTML;
  assert.equal((list.match(/UNSCORED/g) || []).length, invalid.length);
  assert.equal((list.match(/>LOW</g) || []).length, 1);
  assert.match(list, /measured-zero/);
  for (let i = 0; i < invalid.length; i++) {
    await sandbox.selectIncident('invalid-' + i);
    assert.match(nodes.get('tab-cfr').innerHTML, /CFR Score unavailable/);
    assert.doesNotMatch(nodes.get('tab-cfr').innerHTML, /LOW severity/);
  }
  await sandbox.selectIncident('measured-zero');
  assert.match(nodes.get('tab-cfr').innerHTML, /0\.00/);
  assert.match(nodes.get('tab-cfr').innerHTML, /LOW severity/);
});

test('missing and malformed breakdown components remain distinct from measured zero', async () => {
  const { nodes, sandbox, charts } = dashboard([{
    incident_id: 'demo', cfr_score: 4, cfr_breakdown: {
      anomaly_score_avg: 0, ueba_deviation_max: '0.7', correlation_breadth_norm: null,
      entity_tier_weight: 1,
    },
  }], 4);
  await sandbox.loadIncidents();
  await sandbox.selectIncident('demo');
  const pane = nodes.get('tab-cfr').innerHTML;
  assert.match(pane, /0\.0000/);
  assert.match(pane, /1\.0000/);
  assert.equal((pane.match(/<div class="bd-val">—<\/div>/g) || []).length, 3);
  assert.deepEqual(Array.from(charts.at(-1).data.datasets[0].data), [0, null, null, null, 1]);
});

test('unscored average keeps valid counts visible', async () => {
  const { nodes, sandbox } = dashboard([{incident_id: 'demo'}], null);
  await sandbox.loadStats();
  assert.equal(nodes.get('stat-incidents').textContent, 1);
  assert.equal(nodes.get('stat-cfr').textContent, '—');
  assert.equal(nodes.get('stat-events').textContent, '1');
  assert.equal(nodes.get('backend-badge').textContent, 'SQLite');
});
