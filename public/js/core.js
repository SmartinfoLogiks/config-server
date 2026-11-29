/* Shared helpers. All dynamic content is inserted as text nodes, never as HTML,
   and the CSRF token is kept only in memory. */

export const state = { user: null, csrf: null };
let rerender = () => {};
export const setRenderer = (fn) => { rerender = fn; };
export const refresh = () => rerender();
export const isSuper = () => state.user.role === 'superadmin';
export const canWrite = () => Boolean(state.user.permissions?.tenantWrite);

// ---------- DOM ----------
export function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'class') node.className = value;
    else if (name === 'value') node.value = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  // A select's value can only be applied once its options exist.
  if (tag === 'select' && attrs?.value !== undefined) node.value = attrs.value;
  return node;
}

const ICONS = {
  dashboard: 'M3 3h8v8H3zM13 3h8v5h-8zM13 12h8v9h-8zM3 15h8v6H3z',
  tenants: 'M4 21V4h10v17M14 9h6v12M2 21h20M8 8h2M8 12h2M8 16h2',
  apps: 'M12 2l9 5-9 5-9-5zM3 12l9 5 9-5M3 17l9 5 9-5',
  search: 'M11 4a7 7 0 1 1 0 14 7 7 0 0 1 0-14zM21 21l-5-5',
  token: 'M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM11 12l9-9M16 7l3 3M14 9l2 2',
  chart: 'M4 21V11M10 21V4M16 21v-7M22 21H2',
  activity: 'M2 12h4l3-8 5 16 3-8h5',
  clock: 'M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18zM12 7v5l3 3',
  shield: 'M12 2l8 3v6c0 5-3.500 9-8 11-4.500-2-8-6-8-11V5zM9 12l2 2 4-4',
  users: 'M9 4a4 4 0 1 1 0 8 4 4 0 0 1 0-8zM2 21c0-4 3-6 7-6s7 2 7 6M16 4a4 4 0 0 1 0 8M18 15c2.500.600 4 2.500 4 6',
  log: 'M6 2h9l5 5v15H6zM14 2v6h6M9 13h8M9 17h8',
  server: 'M3 4h18v7H3zM3 13h18v7H3zM7 7.500h.010M7 16.500h.010',
  book: 'M4 4h6a2 2 0 0 1 2 2v14a2 2 0 0 0-2-2H4zM20 4h-6a2 2 0 0 0-2 2v14a2 2 0 0 1 2-2h6z',
  account: 'M12 3a5 5 0 1 1 0 10 5 5 0 0 1 0-10zM4 21c0-5 4-6 8-6s8 1 8 6',
  key: 'M4 7h16M4 12h16M4 17h10',
  lock: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4',
  menu: 'M4 6h16M4 12h16M4 18h16',
  theme: 'M12 3a9 9 0 1 0 0 18zM12 3a9 9 0 0 1 0 18',
  logout: 'M10 4H4v16h6M15 8l4 4-4 4M19 12H9',
  plus: 'M12 5v14M5 12h14',
  download: 'M12 3v12M7 10l5 5 5-5M4 21h16',
  upload: 'M12 15V3M7 8l5-5 5 5M4 21h16',
  alert: 'M12 3l10 18H2zM12 10v5M12 18h.010',
  inbox: 'M3 13l3-9h12l3 9v7H3zM3 13h5l2 3h4l2-3h5',
};

export function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', ICONS[name] || ICONS.key);
  svg.append(path);
  return svg;
}

export function button(label, onclick, cls = '', iconName) {
  return h('button', { type: 'button', class: cls, onclick }, iconName ? icon(iconName) : null, label);
}
export const field = (label, control) => h('label', null, label, control);
export const checkbox = (label, attrs) => h('label', { class: 'check' }, h('input', { type: 'checkbox', ...attrs }), label);
export const badge = (text, kind = '') => h('span', { class: `badge ${kind}` }, text);
export const select = (name, options, value, extra = {}) => h('select', { name, value, ...extra },
  options.map(([v, label]) => h('option', { value: v }, label)));
export const link = (href, text) => h('a', { href }, text);

export const date = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
export const number = (n) => Number(n).toLocaleString();
export function bytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

// ---------- page building blocks ----------
export const header = (title, { crumbs, sub, actions } = {}) => h('div', { class: 'head' },
  h('div', null, crumbs ? h('div', { class: 'crumbs' }, crumbs) : null, h('h1', null, title),
    sub ? h('p', { class: 'sub' }, sub) : null),
  h('div', { class: 'actions' }, actions));

export const panel = (title, content, actions) => h('section', { class: 'panel' },
  title ? h('div', { class: 'panel-head' }, h('h2', null, title), actions ? h('div', { class: 'actions' }, actions) : null) : null,
  content);

export const trail = (...parts) => parts.filter(Boolean).flatMap((p, i) => (i ? [' / ', p] : [p]));
export const tenantsCrumb = () => (isSuper() ? link('#/tenants', 'Tenants') : null);

export const stats = (items) => h('div', { class: 'stats' }, items.map(([label, value, iconName, href]) => h(
  href ? 'a' : 'div', { class: 'stat', href }, h('div', { class: 'tile' }, icon(iconName)),
  h('div', null, h('b', null, typeof value === 'number' ? number(value) : value), h('span', null, label)))));

export const emptyState = (text) => h('p', { class: 'empty' }, icon('inbox'), text);

export const banner = (text, kind = '') => h('div', { class: `banner ${kind}` }, icon(kind === 'warn' ? 'alert' : 'lock'),
  h('div', null, text));

// ---------- tables ----------
// Spreadsheet programs execute cells that start with these characters.
const csvCell = (v) => {
  let s = v === null || v === undefined ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replaceAll('"', '""')}"`;
};

export function download(filename, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  h('a', { href: url, download: filename }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/*
 * columns: { label, value(row) used for sorting, filtering and CSV,
 *            cell(row) optional custom content, num, wide }
 * actions(row): buttons shown at the end of each row.
 */
export function dataTable({ columns, rows, empty = 'Nothing here yet.', actions, csv }) {
  if (!rows.length) return emptyState(empty);
  const items = rows.map((row) => ({
    values: columns.map((c) => c.value(row)),
    node: h('tr', null,
      columns.map((c) => h('td', { class: [c.num && 'num', c.wide && 'wide'].filter(Boolean).join(' ') },
        c.cell ? c.cell(row) : String(c.value(row) ?? '—'))),
      actions ? h('td', null, h('div', { class: 'actions row-actions' }, actions(row))) : null),
  }));
  const body = h('tbody', null, items.map((i) => i.node));
  const none = h('p', { class: 'empty', hidden: true }, 'No rows match the filter.');
  let term = '';
  let sort = null;
  const apply = () => {
    const ordered = [...items];
    if (sort) {
      ordered.sort((a, b) => {
        const [x, y] = [a.values[sort.index] ?? '', b.values[sort.index] ?? ''];
        const result = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y));
        return result * sort.direction;
      });
    }
    const visible = ordered.filter((i) => !term || i.values.some((v) => String(v ?? '').toLowerCase().includes(term)));
    body.replaceChildren(...visible.map((i) => i.node));
    none.hidden = visible.length > 0;
  };
  const heads = columns.map((c, index) => h('th', { class: c.num ? 'num' : '' }, h('button', {
    type: 'button',
    onclick: () => {
      sort = { index, direction: sort?.index === index ? -sort.direction : 1 };
      heads.forEach((th, i) => (i === index
        ? th.setAttribute('aria-sort', sort.direction > 0 ? 'ascending' : 'descending')
        : th.removeAttribute('aria-sort')));
      apply();
    },
  }, c.label)));
  const tools = h('div', { class: 'table-tools' },
    h('input', {
      type: 'search', placeholder: 'Filter…', 'aria-label': 'Filter rows',
      oninput: (e) => { term = e.target.value.trim().toLowerCase(); apply(); },
    }),
    csv ? button('CSV', () => download(`${csv}.csv`,
      [columns.map((c) => c.label), ...items.map((i) => i.values)].map((r) => r.map(csvCell).join(',')).join('\r\n'),
      'text/csv'), 'small', 'download') : null);
  return h('div', null, rows.length > 5 || csv ? tools : null,
    h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, heads, actions ? h('th', null, '') : null)), body)), none);
}

// ---------- feedback ----------
export function toast(message, bad = false) {
  const node = h('div', { class: `toast${bad ? ' bad' : ''}` }, message);
  const stack = document.getElementById('toasts');
  stack.append(node);
  while (stack.children.length > 3) stack.firstElementChild.remove();
  setTimeout(() => node.remove(), bad ? 7000 : 3500);
}

// Runs a user action and reports failures.
export const run = (fn) => async (...args) => {
  try {
    await fn(...args);
  } catch (err) {
    toast(err.message, true);
  }
};

// ---------- API ----------
export function signedOut() {
  state.user = null;
  state.csrf = null;
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  refresh();
}

export async function call(method, url, body) {
  const res = await fetch(`/api/admin${url}`, {
    method,
    credentials: 'same-origin',
    headers: {
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...(state.csrf ? { 'X-CSRF-Token': state.csrf } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = Object.assign(new Error(data.error || `Request failed (${res.status})`), data, { status: res.status });
    if (res.status === 401 && state.user && !url.startsWith('/auth/login')) signedOut();
    throw err;
  }
  if (data.csrfToken) state.csrf = data.csrfToken;
  if (data.user) state.user = data.user;
  return data;
}

export const query = (params) => {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
  return q ? `?${q}` : '';
};

// ---------- dialogs ----------
export function dialog({ title, body = [], submit = 'Save', danger = false, onSubmit }) {
  const error = h('p', { class: 'error', role: 'alert' });
  const ok = h('button', { type: 'submit', class: danger ? 'danger' : 'primary' }, submit);
  const node = h('dialog');
  const form = h('form', {
    onsubmit: async (event) => {
      event.preventDefault();
      error.textContent = '';
      ok.disabled = true;
      try {
        if (onSubmit) await onSubmit(new FormData(form), form);
        node.close();
      } catch (err) {
        error.textContent = err.message;
      } finally {
        ok.disabled = false;
      }
    },
  }, h('h2', null, title), body, error,
  h('div', { class: 'actions' }, onSubmit ? button('Cancel', () => node.close()) : null, ok));
  node.append(form);
  node.addEventListener('close', () => node.remove());
  document.body.append(node);
  node.showModal();
  return node;
}

export const copyButton = (text) => button('Copy', run(async () => {
  await navigator.clipboard.writeText(text);
  toast('Copied');
}), 'small');

export const showOnce = (title, note, text) => dialog({
  title,
  submit: 'Done',
  body: [h('p', null, note), h('pre', { class: 'secret' }, text), h('p', null, copyButton(text))],
});

export const confirmAction = (title, message, submit, action) => dialog({
  title, submit, danger: true, body: [h('p', null, message)], onSubmit: action,
});

// Destructive deletes require typing the name.
export const confirmDelete = (kind, slug, url) => dialog({
  title: `Delete ${kind} “${slug}”`,
  submit: 'Delete permanently',
  danger: true,
  body: [
    h('p', null, `This removes the ${kind} and everything inside it. It cannot be undone.`),
    field(`Type ${slug} to confirm`, h('input', { name: 'confirm', autocomplete: 'off', required: true })),
  ],
  onSubmit: async (data) => {
    await call('DELETE', url, { confirm: data.get('confirm') });
    toast(`Deleted ${slug}`);
    refresh();
  },
});
