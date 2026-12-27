const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

function createDashboard() {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const script = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map(match => match[1]).find(part => part.includes('async function selectIncident'));
  assert.ok(script);
  const ids = ['clock', 'backend-badge', 'stat-incidents', 'stat-cfr', 'stat-events',
    'stat-stages', 'incident-list', 'inc-count', 'tab-cfr', 'tab-evidence', 'tab-playbook', 'radarChart'];
  const nodes = new Map(ids.map(id => [id, {
    set innerHTML(value) { this.visible = value; },
    set textContent(value) { this.visible = value; },
    replaceChildren(child) { this.visible = child.textContent; },
    getContext() { return {}; },
  }]));
  const incident = id => ({ incident_id: id, cfr_score: 3, entities: [], events: [] });
  const pending = [];
  let refresh = { ok: true, json: async () => [incident('demo-a'), incident('demo-b')] };
  let destroyed = 0;
  const sandbox = {
    document: {
      getElementById: id => nodes.get(id),
      querySelectorAll: () => [],
      createElement: () => ({}),
    },
    Chart: class { destroy() { destroyed++; } },
    fetch: async url => {
      if (url === '/api/stats') return { ok: false };
      if (url === '/api/incidents') return refresh;
      return new Promise(resolve => pending.push({ url, resolve }));
    },
    setInterval: () => {},
  };
  runInNewContext(script, sandbox, { filename: 'dashboard/index.html' });
  return {
    sandbox, nodes, pending,
    list(ids) { refresh = { ok: true, json: async () => ids.map(incident) }; },
    setIncidents(values) { refresh = { ok: true, json: async () => values }; },
    fail() { refresh = { ok: false, status: 503 }; },
    destroyed() { return destroyed; },
    finish(index, content) {
      pending[index].resolve({ ok: true, json: async () => ({ playbook_content: content }) });
    },
  };
}

test('removing a selected incident clears all details and invalidates an outstanding playbook', async () => {
  const demo = createDashboard();
  const { sandbox, nodes } = demo;
  await sandbox.loadIncidents();
  const selection = sandbox.selectIncident('demo-a');
  assert.match(nodes.get('tab-cfr').visible, /demo-a/);
  await sandbox.loadIncidents(); // Current incident survived a normal refresh.
  assert.match(nodes.get('tab-cfr').visible, /demo-a/);
  assert.equal(demo.destroyed(), 0);

  demo.list(['demo-b']);
  await sandbox.loadIncidents();
  for (const tab of ['playbook', 'cfr', 'evidence']) {
    assert.match(nodes.get('tab-' + tab).visible, /no longer in the current list/);
  }
  assert.equal(demo.destroyed(), 1);
  assert.doesNotMatch(nodes.get('incident-list').visible, /demo-a/);

  demo.finish(0, 'Late playbook');
  await selection;
  assert.match(nodes.get('tab-playbook').visible, /no longer in the current list/);
  const next = sandbox.selectIncident('demo-b');
  demo.finish(1, 'Current playbook');
  await next;
  assert.equal(nodes.get('tab-playbook').visible, 'Current playbook');
  assert.match(nodes.get('tab-cfr').visible, /demo-b/);
});

test('failed refresh clears prior details and recovery permits a fresh selection', async () => {
  const demo = createDashboard();
  const { sandbox, nodes } = demo;
  await sandbox.loadIncidents();
  const selection = sandbox.selectIncident('demo-a');
  demo.finish(0, 'Original playbook');
  await selection;
  assert.equal(nodes.get('tab-playbook').visible, 'Original playbook');

  demo.fail();
  await sandbox.loadIncidents();
  for (const tab of ['playbook', 'cfr', 'evidence']) {
    assert.match(nodes.get('tab-' + tab).visible, /incident list is unavailable/);
  }
  assert.equal(demo.destroyed(), 1);
  assert.equal(nodes.get('inc-count').visible, '—');
  demo.list(['demo-a']);
  await sandbox.loadIncidents();
  assert.doesNotMatch(nodes.get('incident-list').visible, /incident-card active/);
  const resume = sandbox.selectIncident('demo-a');
  demo.finish(1, 'Fresh playbook');
  await resume;
  assert.equal(nodes.get('tab-playbook').visible, 'Fresh playbook');
});

test('a stale click for a missing incident does not cancel the current selection', async () => {
  const demo = createDashboard();
  const { sandbox, nodes } = demo;
  await sandbox.loadIncidents();
  const selection = sandbox.selectIncident('demo-a');
  await sandbox.selectIncident('not-in-list');
  demo.finish(0, 'Original playbook');
  await selection;
  assert.equal(nodes.get('tab-playbook').visible, 'Original playbook');
  assert.match(nodes.get('incident-list').visible, /incident-card active" data-incident-id="demo-a"/);
});

test('refresh updates the selected incident evidence and scores without cancelling its playbook', async () => {
  const demo = createDashboard();
  const { sandbox, nodes } = demo;
  await sandbox.loadIncidents();
  const selection = sandbox.selectIncident('demo-a');
  assert.match(nodes.get('tab-cfr').visible, /3\.00/);
  assert.match(nodes.get('tab-evidence').visible, /No events linked/);

  demo.setIncidents([
    { incident_id: 'demo-a', cfr_score: 5, entities: ['demo-user'],
      events: [{ event_id: 'demo-event', action_type: 'demo-observation' }] },
  ]);
  await sandbox.loadIncidents();
  assert.match(nodes.get('incident-list').visible, /5\.00/);
  assert.match(nodes.get('tab-cfr').visible, /5\.00/);
  assert.match(nodes.get('tab-evidence').visible, /demo-observation/);
  assert.equal(demo.destroyed(), 1, 'replace the chart for changed score data');

  // Repeating an unchanged snapshot must not recreate the chart or playbook.
  await sandbox.loadIncidents();
  assert.equal(demo.destroyed(), 1);
  assert.equal(demo.pending.length, 1);
  demo.finish(0, 'Current playbook');
  await selection;
  assert.equal(nodes.get('tab-playbook').visible, 'Current playbook');
});
