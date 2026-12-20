const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

test('selecting an incident shows evidence, score components and playbook with CDN libraries unavailable', async () => {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map((match) => match[1]).filter((script) => script.includes('async function selectIncident'));
  assert.equal(scripts.length, 1);
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr', 'stat-events',
    'stat-stages', 'incident-list', 'inc-count', 'tab-cfr', 'tab-evidence', 'tab-playbook']
    .map((id) => [id, { replaceChildren(child) { this.child = child; } }]));
  const incident = {
    incident_id: 'demo-offline',
    cfr_score: 4.25,
    cfr_breakdown: { anomaly_score_avg: 0.75 },
    events: [],
  };
  const playbook = '# Demo playbook\n\nReview the synthetic alert.';
  const requested = [];
  const sandbox = {
    document: {
      getElementById: (id) => nodes.get(id),
      querySelectorAll: () => [],
      createElement: (tagName) => ({ tagName }),
    },
    fetch: async (url) => {
      requested.push(url);
      if (url === '/api/stats') return { ok: false };
      if (url === '/api/incidents') return { ok: true, json: async () => [incident] };
      assert.equal(url, '/api/incidents/demo-offline/playbook');
      return { ok: true, json: async () => ({ playbook_content: playbook }) };
    },
    setInterval: () => {},
  };
  runInNewContext(scripts[0], sandbox, { filename: 'dashboard/index.html' });
  await sandbox.loadIncidents();
  await sandbox.selectIncident(incident.incident_id);

  assert.match(nodes.get('tab-cfr').innerHTML, /0\.7500/);
  assert.doesNotMatch(nodes.get('tab-cfr').innerHTML, /id="radarChart"/);
  assert.match(nodes.get('tab-evidence').innerHTML, /No events linked/);
  assert.equal(nodes.get('tab-playbook').child?.tagName, 'div');
  assert.equal(nodes.get('tab-playbook').child?.textContent, playbook);
  assert.ok(requested.includes('/api/incidents/demo-offline/playbook'));
});
