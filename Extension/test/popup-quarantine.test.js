// Unverified (quarantined) copies in the popup: marked in the search, never filled or copied; the Passyble app
// reviews them ("Review in Passyble", app.show_item), the vault in this browser in its own review view.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';

const messages = [];
let reply = () => ({ ok: true, result: null });
let instance = 0;

const HERE = [{ id: 'gh', title: 'GitHub', username: 'octo', has_totp: false, has_passkey: false }];
const COPY = { id: 'bk2', title: 'Bank (conflict)', username: 'kim', domain: 'evil.example', has_totp: false, quarantined: true };
const RESULTS = [
  { id: 'bk', title: 'Bank', username: 'kim', domain: 'bank.example', has_totp: false },
  COPY,
];

async function openPopup() {
  const html = readFileSync(new URL('../src/popup/popup.html', import.meta.url), 'utf8').replace(/<script[^>]*><\/script>/g, '');
  const dom = new JSDOM(html, { url: 'https://extension.test/', pretendToBeVisual: true });
  for (const k of ['document', 'Node', 'HTMLElement', 'Event', 'KeyboardEvent']) globalThis[k] = dom.window[k];
  globalThis.window = dom.window;
  dom.window.close = () => {};
  messages.length = 0;
  await import(`../src/popup/popup.js?instance=${++instance}`);
  await flush();
  await flush();
  const $ = (id) => dom.window.document.getElementById(id);
  return { window: dom.window, $ };
}

const flush = () => new Promise((r) => setTimeout(r, 0));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function type($, text) {
  $('search').value = text;
  $('search').dispatchEvent(new globalThis.Event('input'));
}

function state(extra = {}) {
  return { ok: true, result: { url: 'https://github.com/login', supported: true, locked: false, items: HERE, pending_otp: null,
    can_edit: true, can_icons: false, can_search: true, ...extra } };
}

function replies({ browser = false, review = {} } = {}) {
  return (msg) => {
    if (msg.type === 'popup.state') return state(browser ? { browser: true } : {});
    if (msg.type === 'popup.search') return { ok: true, result: { items: RESULTS, truncated: false } };
    if (msg.type in review) return review[msg.type](msg);
    return { ok: true, result: null };
  };
}

async function search($) {
  type($, 'bank');
  await wait(320);
  await flush();
  return $('result-list').querySelector('[data-id="bk2"]');
}

before(() => {
  globalThis.chrome = {
    runtime: {
      id: 'pass-ext',
      sendMessage: async (msg) => { messages.push(msg); return reply(msg); },
      onMessage: { addListener: () => {} },
      openOptionsPage: () => {},
    },
    tabs: { query: async () => [{ id: 1, url: 'https://github.com/login' }] },
    storage: { local: { get: async () => ({}), set: async () => {} }, sync: { get: async () => ({}), set: async () => {} } },
  };
  const realSetInterval = globalThis.setInterval;
  globalThis.setInterval = (fn, ms) => { const t = realSetInterval(fn, ms); t.unref?.(); return t; };
});

test('a quarantined result: the "Unverified copy" marker, no fill or copy, and Review in Passyble (app.show_item)', async () => {
  reply = replies({ review: { 'popup.review-item': () => ({ ok: true, result: { shown: true } }) } });
  const { $ } = await openPopup();
  const row = await search($);
  assert.ok(row, 'listed');
  assert.ok(row.classList.contains('quarantined'));
  const marker = row.querySelector('.tag-quarantine');
  assert.equal(marker.getAttribute('aria-label'), 'Unverified copy');
  assert.equal(marker.getAttribute('role'), 'img');
  const buttons = [...row.querySelectorAll('button')].map((b) => b.title);
  assert.ok(!buttons.some((b) => /Copy|Fill/.test(b)), `no fill or copy: ${buttons}`);
  const ordinary = $('result-list').querySelector('[data-id="bk"]');
  assert.equal(ordinary.querySelector('.tag-quarantine'), null);
  row.querySelector('.item-main').click();
  await flush();
  await flush();
  assert.deepEqual(messages.filter((m) => m.type === 'popup.review-item'), [{ type: 'popup.review-item', tabId: 1, id: 'bk2' }]);
  assert.equal($('snack').textContent, 'Opened in Passyble');
  assert.equal(row.querySelector('.item-main').title, 'Review in Passyble');
  assert.ok(!messages.some((m) => ['popup.fill-cross', 'popup.copy-item', 'popup.quarantine'].includes(m.type)));
});

test('the vault in this browser: Review opens the banner with the copy; Keep sends exactly the version shown', async () => {
  let version = 'v1';
  reply = replies({
    browser: true,
    review: {
      'popup.quarantine': (m) => ({ ok: true, result: { id: m.id, quarantined: true, version, kind: 'login', title: 'Bank (conflict)',
        username: 'kim', urls: ['https://bank.example', 'https://evil.example'] } }),
      'popup.quarantine-keep': (m) => ({ ok: true, result: m.version === version ? { kept: true, id: m.id, title: 'Bank' } : { kept: false, changed: true } }),
    },
  });
  const { $, window } = await openPopup();
  const row = await search($);
  assert.equal(row.querySelector('.item-main').title, 'Review');
  row.querySelector('.item-main').click();
  await flush();
  await flush();
  assert.equal($('view-review').hidden, false);
  assert.equal($('qr-title').textContent, 'Unverified copy');
  assert.match($('qr-body').textContent, /^This copy came from a device that still used your old vault key\. /);
  assert.match($('qr-body').textContent, /Keep it only if you recognise these details\.$/);
  assert.match($('qr-details').textContent, /Bank \(conflict\)/);
  assert.match($('qr-details').textContent, /evil\.example/);
  assert.equal($('qr-keep').textContent, 'Keep this copy');
  assert.ok($('qr-keep').classList.contains('primary'));
  assert.equal($('qr-delete').textContent, 'Delete');
  assert.equal(window.document.activeElement, $('qr-keep'));
  assert.equal($('qr-changed'), null);

  // Another old-key copy replaced it meanwhile: nothing is kept, it is shown again with the notice.
  version = 'v2';
  $('qr-keep').click();
  await flush();
  await flush();
  await flush();
  assert.deepEqual(messages.filter((m) => m.type === 'popup.quarantine-keep').map((m) => m.version), ['v1']);
  assert.equal($('view-review').hidden, false);
  assert.equal($('qr-changed').textContent, 'This copy changed. Check it again before keeping it.');

  messages.length = 0;
  $('qr-keep').click();
  await flush();
  await flush();
  assert.deepEqual(messages.filter((m) => m.type === 'popup.quarantine-keep').map((m) => [m.id, m.version]), [['bk2', 'v2']]);
  assert.equal($('snack').textContent, 'Copy kept');
  assert.equal($('view-list').hidden, false);
  assert.equal($('review-body').children.length, 0, 'the review is cleared');
  assert.ok(messages.some((m) => m.type === 'popup.search'), 'the results are read again');
});

test('the vault in this browser: Delete moves the copy to the trash; a copy no longer waiting says so', async () => {
  let gone = false;
  reply = replies({
    browser: true,
    review: {
      'popup.quarantine': (m) => ({ ok: true, result: gone ? { id: m.id, quarantined: false }
        : { id: m.id, quarantined: true, version: 'v1', kind: 'login', title: 'Bank (conflict)', username: 'kim', urls: [] } }),
      'popup.quarantine-delete': (m) => ({ ok: true, result: { deleted: m.id === 'bk2' } }),
    },
  });
  const { $, window } = await openPopup();
  let row = await search($);
  row.querySelector('.item-main').click();
  await flush();
  await flush();
  $('qr-delete').click();
  await flush();
  await flush();
  assert.deepEqual(messages.filter((m) => m.type === 'popup.quarantine-delete').map((m) => m.id), ['bk2']);
  assert.equal($('snack').textContent, 'Copy deleted');
  assert.equal($('view-list').hidden, false);

  gone = true;
  row = $('result-list').querySelector('[data-id="bk2"]');
  row.querySelector('.item-main').click();
  await flush();
  await flush();
  assert.equal($('snack').textContent, 'This copy is no longer waiting for review.');
  assert.equal($('view-review').hidden, true);

  // Esc goes back from the review.
  gone = false;
  row.querySelector('.item-main').click();
  await flush();
  await flush();
  assert.equal($('view-review').hidden, false);
  window.document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await flush();
  assert.equal($('view-review').hidden, true);
  assert.equal($('review-body').children.length, 0);
});
