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

test('a late playbook response cannot replace a newer selection', async () => {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const script = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map((match) => match[1]).find((part) => part.includes('async function selectIncident'));
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr', 'stat-events',
    'stat-stages', 'incident-list', 'inc-count', 'tab-cfr', 'tab-evidence', 'tab-playbook']
    .map((id) => [id, {
      replaceChildren(child) { this.visible = child.textContent; },
      set innerHTML(value) { this.visible = value; },
      set textContent(value) { this.visible = value; },
    }]));
  const pending = [];
  const sandbox = {
    document: {
      getElementById: (id) => nodes.get(id),
      querySelectorAll: () => [],
      createElement: (tagName) => ({ tagName }),
    },
    fetch: async (url) => {
      if (url === '/api/stats') return { ok: false };
      if (url === '/api/incidents') {
        return { ok: true, json: async () => ['demo-a', 'demo-b'].map((incident_id) => ({ incident_id })) };
      }
      return new Promise((resolve, reject) => pending.push({ resolve, reject }));
    },
    setInterval: () => {},
  };
  runInNewContext(script, sandbox, { filename: 'dashboard/index.html' });
  await sandbox.loadIncidents();
  const earlyA = sandbox.selectIncident('demo-a');
  const olderB = sandbox.selectIncident('demo-b');
  const latestA = sandbox.selectIncident('demo-a');
  const panel = nodes.get('tab-playbook');
  const success = (text) => ({ ok: true, json: async () => ({ playbook_content: text }) });

  pending[2].resolve(success('Latest A'));
  await latestA;
  assert.equal(panel.visible, 'Latest A');
  pending[0].resolve(success('Stale A'));
  await earlyA;
  assert.equal(panel.visible, 'Latest A');
  pending[1].reject(new Error('Late failure'));
  await olderB;
  assert.equal(panel.visible, 'Latest A');

  const currentB = sandbox.selectIncident('demo-b');
  pending[3].reject(new Error('Current failure'));
  await currentB;
  assert.equal(panel.visible, 'Could not load the playbook.');
});

test('playbook panel distinguishes a missing playbook from a service failure and allows a retry', async () => {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const script = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map(match => match[1]).find(part => part.includes('async function selectIncident'));
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr', 'stat-events',
    'stat-stages', 'incident-list', 'inc-count', 'tab-cfr', 'tab-evidence', 'tab-playbook']
    .map(id => [id, {
      replaceChildren(child) { this.visible = child.textContent; },
      set innerHTML(value) { this.visible = value; },
      set textContent(value) { this.visible = value; },
    }]));
  let playbook = { ok: false, status: 404 };
  const sandbox = {
    document: {
      getElementById: id => nodes.get(id),
      querySelectorAll: () => [],
      createElement: tagName => ({ tagName }),
    },
    fetch: async url => {
      if (url === '/api/stats') return { ok: false };
      if (url === '/api/incidents') {
        return { ok: true, json: async () => [{ incident_id: 'demo-retry' }] };
      }
      assert.equal(url, '/api/incidents/demo-retry/playbook');
      return playbook;
    },
    setInterval: () => {},
  };
  runInNewContext(script, sandbox);
  await sandbox.loadIncidents();
  const panel = nodes.get('tab-playbook');

  await sandbox.selectIncident('demo-retry');
  assert.match(panel.visible, /No playbook generated/);

  for (const status of [500, 503, 403]) {
    playbook = { ok: false, status };
    await sandbox.selectIncident('demo-retry');
    assert.equal(panel.visible, 'Could not load the playbook.');
  }

  playbook = { ok: true, json: async () => ({ playbook_content: 'Recovered synthetic playbook' }) };
  await sandbox.selectIncident('demo-retry');
  assert.equal(panel.visible, 'Recovered synthetic playbook');
});
