const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

test('incident and evidence labels display literally and selection preserves the original identifier', async () => {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const script = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map(match => match[1]).find(part => part.includes('async function selectIncident'));
  assert.ok(script);
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr',
    'stat-events', 'stat-stages', 'incident-list', 'inc-count', 'tab-cfr',
    'tab-evidence', 'tab-playbook'].map(id => [id, {}]));
  const id = `demo "quoted" <tag> & 'note'`;
  const incident = {
    incident_id: id,
    cfr_score: 3.2,
    highest_mitre_stage: '<stage>',
    entities: ['User <alias> & team'],
    events: [{ event_id: '<record>', log_source: '<source>', severity: '<label>',
      username: '<user>', source_ip: '<source-ip>', destination_ip: '<destination>',
      destination_port: '443', action_type: '<action>' }],
  };
  let onClick;
  const card = {
    dataset: { incidentId: id },
    addEventListener: (kind, listener) => { if (kind === 'click') onClick = listener; },
  };
  const requested = [];
  const sandbox = {
    document: {
      getElementById: key => nodes.get(key),
      querySelectorAll: selector => selector === '#incident-list .incident-card' ? [card] : [],
      createElement: tagName => ({ tagName }),
    },
    fetch: async url => {
      requested.push(url);
      if (url === '/api/stats') return { ok: false };
      if (url === '/api/incidents') return { ok: true, json: async () => [incident] };
      return { ok: false };
    },
    setInterval: () => {},
  };
  runInNewContext(script, sandbox);
  await sandbox.loadIncidents();
  const list = nodes.get('incident-list').innerHTML;
  assert.match(list, /demo &quot;quoted&quot; &lt;tag&gt; &amp; &#39;note&#39;/);
  assert.match(list, /&lt;stage&gt;/);
  assert.match(list, /User &lt;alias&gt; &amp; team/);
  assert.doesNotMatch(list, /onclick=/);
  assert.equal(typeof onClick, 'function');
  await onClick();
  assert.ok(requested.includes('/api/incidents/' + encodeURIComponent(id) + '/playbook'));
  assert.match(nodes.get('tab-cfr').innerHTML, /&lt;tag&gt;/);
  assert.match(nodes.get('tab-cfr').innerHTML, /&lt;stage&gt;/);
  const evidence = nodes.get('tab-evidence').innerHTML;
  for (const value of ['record', 'source', 'label', 'user', 'source-ip', 'destination', 'action']) {
    assert.ok(evidence.includes('&lt;' + value + '&gt;'), value);
  }
  assert.doesNotMatch(evidence, /sev-&lt;label/);
});
