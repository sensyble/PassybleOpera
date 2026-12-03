// Unverified copies: what a device still on the old vault key wrote (pass-core's quarantined copies). They are
// listed for review only: no fill, no copy. With the Passyble app, the app reviews them ("Review in Passyble",
// app.show_item). The vault in this browser reviews them here: the banner, Keep this copy (exactly the version
// shown) or Delete (to the trash).
import { t } from '../shared/i18n.js';
import { icon } from '../shared/svg-icon.js';
import { friendlyError } from '../shared/messages.js';

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) node.append(c instanceof Node ? c : String(c));
  return node;
}

/** Whether a search result is an unverified copy (`logins.search` marks it `quarantined: true`). */
export function isQuarantined(item) {
  return item?.quarantined === true;
}

/** The row marker: a warning icon labelled "Unverified copy". */
export function quarantineMarker() {
  const label = t('quarantineUnverified');
  return el('span', { class: 'tag danger tag-quarantine', title: label, role: 'img', 'aria-label': label },
    icon('shieldAlert', { size: 12 }));
}

/**
 * The review view. `call(type, payload)` sends to the background; `showView()` shows the view, `onClose()` goes
 * back; `onChanged()` runs after a keep or a delete so the lists are read again.
 */
export function mountQuarantineReview({ body, call, showView, onClose, onChanged, snack }) {
  let current = null; // { id, version } as shown
  let seq = 0;
  let busy = false;

  const report = (err) => { if (err?.code !== 'cancelled') snack(friendlyError(err)); };

  function clear() {
    current = null;
    busy = false;
    body.replaceChildren();
  }

  function close() {
    seq++;
    clear();
    onClose();
  }

  /** Reads the copy (and its version) and shows it. `changed`: it changed since the last look, so say so. */
  async function open(item, { changed = false } = {}) {
    const mine = ++seq;
    let res;
    try {
      res = await call('popup.quarantine', { id: item.id });
    } catch (err) {
      if (mine === seq) report(err);
      return;
    }
    if (mine !== seq) return;
    if (res?.quarantined !== true || typeof res.version !== 'string') {
      clear();
      snack(t('quarantineGone'));
      onChanged();
      onClose();
      return;
    }
    current = { id: res.id || item.id, version: res.version };
    render(res, changed);
    showView();
    body.querySelector('#qr-keep')?.focus?.();
  }

  function render(res, changed) {
    const urls = Array.isArray(res.urls) ? res.urls.filter((u) => typeof u === 'string' && u) : [];
    const detail = (label, value) => [el('dt', {}, label), el('dd', {}, value)];
    const banner = el('div', { class: 'quarantine-banner', role: 'alert', id: 'qr-banner' },
      el('span', { class: 'quarantine-icon' }, icon('shieldAlert', { size: 18 })),
      el('div', { class: 'quarantine-text' },
        el('h3', { id: 'qr-title' }, t('quarantineUnverified')),
        el('p', { id: 'qr-body' }, t('quarantineBody'))));
    const details = el('dl', { class: 'quarantine-details', id: 'qr-details' },
      detail(t('editorTitle'), res.title || t('popupUntitled')),
      res.username ? detail(t('commonUsername'), res.username) : null,
      urls.length ? detail(t('editorWebsites'), el('ul', {}, urls.map((u) => el('li', {}, u)))) : null);
    const note = changed ? el('p', { class: 'quarantine-changed', id: 'qr-changed', role: 'status' }, t('quarantineChanged')) : null;
    const del = el('button', { class: 'btn', type: 'button', id: 'qr-delete', onclick: () => remove() }, icon('trash'), t('quarantineDelete'));
    const keepBtn = el('button', { class: 'btn primary', type: 'button', id: 'qr-keep', onclick: () => keep() }, icon('check'), t('quarantineKeep'));
    body.replaceChildren(banner, note, details, el('div', { class: 'ed-actions quarantine-actions' }, del, keepBtn));
  }

  async function keep() {
    if (!current || busy) return;
    busy = true;
    const { id, version } = current;
    let res;
    try {
      res = await call('popup.quarantine-keep', { id, version });
    } catch (err) {
      busy = false;
      report(err);
      return;
    }
    busy = false;
    if (res?.kept === true) {
      clear();
      snack(t('quarantineKept'));
      onChanged();
      onClose();
      return;
    }
    // Changed since it was shown: nothing was kept; show it again as it is now.
    await open({ id }, { changed: true });
  }

  async function remove() {
    if (!current || busy) return;
    busy = true;
    try {
      await call('popup.quarantine-delete', { id: current.id });
    } catch (err) {
      busy = false;
      report(err);
      return;
    }
    clear();
    snack(t('quarantineDeleted'));
    onChanged();
    onClose();
  }

  return {
    open,
    close,
    clear,
    get isOpen() { return current !== null; },
  };
}
