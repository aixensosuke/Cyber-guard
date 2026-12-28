const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');

function harness() {
  const html = readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
  const script = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)]
    .map(match => match[1]).find(part => part.includes('async function selectIncident'));
  const doc = {};
  let cards = [], rendered = '', focusCount = 0;
  const body = {};
  doc.activeElement = body;
  const nodes = new Map(['clock', 'backend-badge', 'stat-incidents', 'stat-cfr', 'stat-events',
    'stat-stages', 'inc-count', 'tab-cfr', 'tab-evidence', 'tab-playbook']
    .map(id => [id, { replaceChildren() {} }]));
  const list = {
    focus() { doc.activeElement = this; focusCount++; },
    get innerHTML() { return rendered; },
    set innerHTML(value) {
      if (cards.includes(doc.activeElement)) doc.activeElement = body;
      rendered = value;
      cards = [...value.matchAll(/<(button|div)\b[^>]*class="incident-card [^"]*" data-incident-id="([^"]+)"([^>]*)>/g)]
        .map(match => ({
          dataset: { incidentId: match[2] },
          focus() { doc.activeElement = this; focusCount++; },
          addEventListener(kind, listener) { if (kind === 'click') this.click = listener; },
        }));
    },
  };
  nodes.set('incident-list', list);
  doc.getElementById = id => nodes.get(id);
  doc.querySelectorAll = selector => selector === '#incident-list .incident-card' ? cards : [];
  doc.createElement = () => ({});
  let ids = ['demo-a', 'demo-b'], failing = false;
  const sandbox = {
    document: doc,
    fetch: async url => {
      if (url === '/api/stats') return { ok: false };
      if (url === '/api/incidents') {
        if (failing) return { ok: false };
        return { ok: true, json: async () => ids.map(id => ({ incident_id: id, cfr_score: 3 })) };
      }
      return { ok: true, json: async () => ({ playbook_content: 'Synthetic observation' }) };
    },
    setInterval: () => {},
  };
  runInNewContext(script, sandbox);
  return {
    html, list, doc, body, sandbox, nodes,
    cards: () => cards,
    focusCount: () => focusCount,
    setIds: next => { ids = next; },
    fail: () => { failing = true; },
  };
}

test('incident cards are native buttons with a visible keyboard focus and truthful selection state', async () => {
  const { html, list, sandbox, cards } = harness();
  await sandbox.loadIncidents();
  assert.match(html, /\.incident-card:focus-visible/);
  assert.match(list.innerHTML, /<button type="button"[^>]*data-incident-id="demo-a" aria-pressed="false">/);
  assert.match(list.innerHTML, /<button type="button"[^>]*data-incident-id="demo-b" aria-pressed="false">/);
  await cards()[1].click();
  assert.match(list.innerHTML, /<button type="button"[^>]*data-incident-id="demo-b" aria-pressed="true">/);
  assert.match(list.innerHTML, /<button type="button"[^>]*data-incident-id="demo-a" aria-pressed="false">/);
});

test('polling and selection retain focus on the matching rebuilt card without stealing outside focus', async () => {
  const h = harness();
  await h.sandbox.loadIncidents();
  h.cards()[1].focus();
  const old = h.doc.activeElement;
  await h.sandbox.loadIncidents();
  assert.notEqual(h.doc.activeElement, old);
  assert.equal(h.doc.activeElement, h.cards()[1]);
  await h.cards()[1].click();
  assert.equal(h.doc.activeElement, h.cards()[1]);

  const elsewhere = {};
  h.doc.activeElement = elsewhere;
  const before = h.focusCount();
  await h.sandbox.loadIncidents();
  assert.equal(h.doc.activeElement, elsewhere);
  assert.equal(h.focusCount(), before);
});

test('if the focused incident disappears, focus moves to the list even on an empty or failed refresh', async () => {
  const h = harness();
  await h.sandbox.loadIncidents();
  h.cards()[1].focus();
  h.setIds(['demo-a']);
  await h.sandbox.loadIncidents();
  assert.equal(h.doc.activeElement, h.list);
  assert.match(h.html, /id="incident-list" tabindex="-1"/);

  h.cards()[0].focus();
  h.setIds([]);
  await h.sandbox.loadIncidents();
  assert.equal(h.doc.activeElement, h.list);

  h.setIds(['demo-c']);
  await h.sandbox.loadIncidents();
  h.cards()[0].focus();
  h.fail();
  await h.sandbox.loadIncidents();
  assert.equal(h.doc.activeElement, h.list);
});
