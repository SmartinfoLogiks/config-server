/* Tenants, applications, modules, keys and API tokens. */
import {
  h, state, call, query, refresh, isSuper, canWrite, button, field, checkbox, badge, select, link, date, bytes,
  header, panel, trail, tenantsCrumb, banner, dataTable, dialog, showOnce, confirmAction, confirmDelete, toast, run,
  download, icon, emptyState, copyButton,
} from './core.js';

const SLUG_PATTERN = '[a-z0-9][a-z0-9_\\-]{0,62}';

// Explains what a superadmin may do with a tenant's data.
export function writeNotice(tenant) {
  if (!isSuper()) return null;
  return canWrite()
    ? banner(`You are working on behalf of tenant${tenant ? ` “${tenant}”` : 's'}. Changes are recorded in the audit log as such.`, 'warn')
    : banner('View only: superadmin changes to tenant data are turned off. To allow them, set SUPERADMIN_TENANT_WRITE=true in .env and restart the server.');
}

// Superadmins can narrow cross-tenant pages to one tenant.
export async function tenantFilter(params, path) {
  if (!isSuper()) return null;
  const { tenants } = await call('GET', '/tenants');
  return select('tenant', [['', 'All tenants'], ...tenants.map((t) => [t.slug, t.slug])], params.get('tenant') || '', {
    'aria-label': 'Tenant',
    onchange: (e) => {
      const next = new URLSearchParams(params);
      if (e.target.value) next.set('tenant', e.target.value); else next.delete('tenant');
      const q = next.toString();
      location.hash = q ? `${path}?${q}` : path;
    },
  });
}

const slugInput = () => h('input', {
  name: 'slug', required: true, pattern: SLUG_PATTERN, title: 'a-z, 0-9, - and _', autocomplete: 'off',
});

function createNamed(title, url, { before = [], after = [], settings, done } = {}) {
  dialog({
    title,
    submit: 'Create',
    body: [
      before,
      field('Identifier (used in URLs and by applications)', slugInput()),
      field('Display name (optional)', h('input', { name: 'name', maxlength: 128 })),
      after,
    ],
    onSubmit: async (data) => {
      const target = typeof url === 'function' ? url(data) : url;
      const result = await call('POST', target, {
        slug: data.get('slug'), name: data.get('name') || undefined, ...settings?.(data),
      });
      toast('Created');
      done?.(result);
      refresh();
    },
  });
}

const SETTINGS = {
  encryptResponses: ['Encrypt responses',
    'Config values are returned encrypted with this application’s response key, over HTTPS and HTTP alike. Over HTTP the application can then only read.'],
  allowHttp: ['Allow plain HTTP',
    'For test environments. Off means HTTPS only. It also needs ALLOW_HTTP=true on the server.'],
};

const settingFields = (values = {}, disabled = false) => Object.entries(SETTINGS).map(([name, [label, help]]) => h(
  'div', { class: 'setting' }, checkbox(label, { name, checked: values[name], disabled }), h('p', { class: 'muted' }, help)));

const readSettings = (data) => Object.fromEntries(Object.keys(SETTINGS).map((name) => [name, data.has(name)]));

const showResponseKey = (key) => showOnce('Response key',
  'Give this to the application as CONFIG_RESPONSE_KEY. Keep it secret: it decrypts this application’s responses.', key);

const createApp = (url, before = []) => createNamed('New app', url, {
  before,
  after: settingFields(),
  settings: readSettings,
  done: (app) => app.responseKey && showResponseKey(app.responseKey),
});

export async function tenantsPage() {
  const { tenants } = await call('GET', '/reports/usage');
  const toggle = (t) => {
    const suspending = t.status === 'active';
    confirmAction(`${suspending ? 'Suspend' : 'Activate'} ${t.tenant}`,
      suspending ? 'Its admins are signed out and its API tokens stop working until it is reactivated.'
        : 'Its admins and API tokens will work again.',
      'Confirm', async () => {
        await call('PATCH', `/tenants/${t.tenant}`, { status: suspending ? 'suspended' : 'active' });
        refresh();
      });
  };
  return [
    header('Tenants', {
      sub: 'Organisations using this platform.',
      actions: isSuper() ? button('New tenant', () => createNamed('New tenant', '/tenants'), 'primary', 'plus') : null,
    }),
    panel(null, dataTable({
      csv: 'tenants',
      empty: 'No tenants yet. Create one to start.',
      rows: tenants,
      columns: [
        { label: 'Tenant', value: (t) => t.tenant, cell: (t) => link(`#/t/${t.tenant}`, t.tenant) },
        { label: 'Name', value: (t) => t.name },
        { label: 'Status', value: (t) => t.status, cell: (t) => badge(t.status, t.status === 'active' ? 'ok' : 'bad') },
        { label: 'Apps', value: (t) => t.apps, num: true },
        { label: 'Keys', value: (t) => t.keys, num: true },
        { label: 'Users', value: (t) => t.users, num: true },
      ],
      actions: (t) => [
        h('a', { class: 'button small', href: `#/t/${t.tenant}` }, 'Open'),
        isSuper() ? button(t.status === 'active' ? 'Suspend' : 'Activate', () => toggle(t), 'small') : null,
        isSuper() ? button('Delete', () => confirmDelete('tenant', t.tenant, `/tenants/${t.tenant}`), 'small danger') : null,
      ],
    })),
  ];
}

const appColumns = (withTenant) => [
  ...(withTenant ? [{ label: 'Tenant', value: (a) => a.tenant, cell: (a) => link(`#/t/${a.tenant}`, a.tenant) }] : []),
  { label: 'App', value: (a) => a.app, cell: (a) => link(`#/t/${a.tenant}/a/${a.app}`, a.app) },
  { label: 'Name', value: (a) => a.name },
  { label: 'Modules', value: (a) => a.modules, num: true },
  { label: 'Keys', value: (a) => a.keys, num: true },
  { label: 'Secrets', value: (a) => a.secrets, num: true },
  { label: 'Storage', value: (a) => a.bytes, cell: (a) => bytes(a.bytes), num: true },
  { label: 'Active tokens', value: (a) => a.activeTokens, num: true },
  { label: 'Last change', value: (a) => a.lastChange || '', cell: (a) => date(a.lastChange) },
];

const appActions = (a) => (canWrite()
  ? button('Delete', () => confirmDelete('app', a.app, `/tenants/${a.tenant}/apps/${a.app}`), 'small danger') : null);

// Apps of one tenant.
export async function tenantPage([tenant]) {
  const { apps } = await call('GET', `/apps${query({ tenant })}`);
  return [
    header(isSuper() ? `Apps of ${tenant}` : 'Applications', {
      crumbs: trail(tenantsCrumb(), tenant),
      actions: canWrite()
        ? button('New app', () => createApp(`/tenants/${tenant}/apps`), 'primary', 'plus') : null,
    }),
    writeNotice(tenant),
    panel(null, dataTable({
      rows: apps, columns: appColumns(false), actions: canWrite() ? appActions : undefined, empty: 'No apps yet.',
    })),
  ];
}

// Apps across every tenant in view.
export async function applicationsPage(_, params) {
  const [filter, { apps }] = await Promise.all([
    tenantFilter(params, '#/applications'),
    call('GET', `/apps${query({ tenant: params.get('tenant') })}`),
  ]);
  const newApp = run(async () => {
    const { tenants } = await call('GET', '/tenants');
    if (!tenants.length) throw new Error('Create a tenant first');
    const chosen = isSuper() ? params.get('tenant') || tenants[0].slug : state.user.tenant;
    createApp((data) => `/tenants/${data.get('tenant') || chosen}/apps`,
      isSuper() ? [field('Tenant', select('tenant', tenants.map((t) => [t.slug, t.slug]), chosen))] : []);
  });
  return [
    header('Applications', {
      sub: 'Each application has its own modules, keys and API tokens.',
      actions: [filter, canWrite() ? button('New app', newApp, 'primary', 'plus') : null],
    }),
    writeNotice(params.get('tenant')),
    panel(null, dataTable({
      csv: 'applications', rows: apps, columns: appColumns(isSuper()),
      actions: canWrite() ? appActions : undefined, empty: 'No applications yet.',
    })),
  ];
}

function newToken(base, modules) {
  const picks = modules.map((m) => checkbox(m.slug, { name: 'module', value: m.slug, checked: true }));
  const group = h('fieldset', { hidden: true }, h('legend', null, 'Allowed modules'), picks);
  dialog({
    title: 'New API token',
    submit: 'Create token',
    body: [
      field('Name (where will it be used?)', h('input', { name: 'name', required: true, maxlength: 128 })),
      field('Permission', select('scope', [['read', 'Read only'], ['write', 'Read and write']], 'read')),
      checkbox('All modules, including ones created later', {
        name: 'all', checked: true, onchange: (e) => { group.hidden = e.target.checked; },
      }),
      group,
      field('Expires after (days, up to 730)', h('input', {
        name: 'days', type: 'number', min: 1, max: 730, value: 365, required: true,
      })),
    ],
    onSubmit: async (data) => {
      const created = await call('POST', `${base}/tokens`, {
        name: data.get('name'),
        scope: data.get('scope'),
        modules: data.get('all') ? null : data.getAll('module'),
        expiresInDays: Number(data.get('days')),
      });
      showOnce('Token created', 'Copy it now. It is stored only as a hash and cannot be shown again.', created.token);
      refresh();
    },
  });
}

const STATUS_KIND = { active: 'ok', revoked: 'bad', expired: 'warn', suspended: 'warn' };

export function tokenTable(tokens, { showApp = false, csv, empty = 'No tokens yet.' } = {}) {
  const revoke = (t) => confirmAction(`Revoke “${t.name}”`, 'Applications using this token lose access immediately.',
    'Revoke', async () => {
      await call('DELETE', `/tenants/${t.tenant}/apps/${t.app}/tokens/${t.id}`);
      refresh();
    });
  return dataTable({
    csv,
    empty,
    rows: tokens,
    columns: [
      { label: 'Token', value: (t) => t.name, cell: (t) => h('div', null, t.name, h('div', { class: 'muted mono' }, t.id)) },
      ...(showApp ? [{
        label: 'App', value: (t) => `${t.tenant}/${t.app}`, cell: (t) => link(`#/t/${t.tenant}/a/${t.app}`, `${t.tenant}/${t.app}`),
      }] : []),
      { label: 'Permission', value: (t) => (t.scope === 'write' ? 'read, write' : 'read') },
      { label: 'Modules', value: (t) => (t.modules === null ? 'all' : t.modules.join(', ') || 'none'), wide: true },
      { label: 'Status', value: (t) => t.status, cell: (t) => badge(t.status, STATUS_KIND[t.status]) },
      {
        label: 'Warnings', value: (t) => t.warnings.join(', '),
        cell: (t) => (t.warnings.length ? h('div', { class: 'stack' }, t.warnings.map((w) => badge(w, 'warn'))) : '—'),
      },
      { label: 'Expires', value: (t) => t.expiresAt, cell: (t) => date(t.expiresAt) },
      { label: 'Last used', value: (t) => t.lastUsedAt || '', cell: (t) => date(t.lastUsedAt) },
    ],
    actions: (t) => (t.status === 'revoked' ? null : button('Revoke', () => revoke(t), 'small danger')),
  });
}

export async function tokensPage(_, params) {
  const [filter, { tokens }] = await Promise.all([
    tenantFilter(params, '#/tokens'),
    call('GET', `/tokens${query({ tenant: params.get('tenant') })}`),
  ]);
  return [
    header('API tokens', { sub: 'Every credential applications use. Create new ones from an application’s page.', actions: filter }),
    panel(null, tokenTable(tokens, { showApp: true, csv: 'tokens' })),
  ];
}

function importDialog(base) {
  dialog({
    title: 'Import configuration',
    submit: 'Import',
    body: [
      field('Export file (.json)', h('input', { type: 'file', name: 'file', accept: '.json,application/json', required: true })),
      field('Mode', select('mode', [
        ['merge', 'Merge: add and update keys, keep the rest'],
        ['replace', 'Replace: delete all current keys in this app first'],
      ], 'merge')),
    ],
    onSubmit: async (data) => {
      let parsed;
      try {
        parsed = JSON.parse(await data.get('file').text());
      } catch {
        throw new Error('That file is not valid JSON');
      }
      const result = await call('POST', `${base}/import`, { modules: parsed.modules, mode: data.get('mode') });
      toast(`Imported ${result.imported} keys`);
      refresh();
    },
  });
}

const exportApp = (base, name) => confirmAction('Export configuration',
  'The file contains every value, including secrets, in plain text. Store it securely. The export is recorded in the audit log.',
  'Download', async () => {
    download(`${name}-config.json`, JSON.stringify(await call('GET', `${base}/export`)), 'application/json');
  });

// The application's settings, with a command that matches them.
function settingsPanel(base, info, modules) {
  const write = canWrite();
  const { allowHttp, encryptResponses } = info;
  const plain = allowHttp && info.httpPort !== null;
  const origin = plain ? `http://${location.hostname}:${info.httpPort}` : location.origin;
  const mod = modules[0]?.slug || '<module>';
  const lines = [
    'curl -s -H "Authorization: Bearer $CONFIG_TOKEN" \\',
    `  ${origin}/api/v1/config/${mod}`,
  ];
  if (encryptResponses) {
    lines[1] += ' \\';
    lines.push(`  | node configClient.js decrypt /config/${mod}   # needs CONFIG_RESPONSE_KEY`);
  }
  const command = lines.join('\n');

  const save = button('Save settings', () => {
    const next = readSettings(new FormData(form));
    confirmAction('Change application settings?',
      'This applies to every token of this application at once. Callers that do not match the new settings stop working.',
      'Change', async () => {
        const result = await call('PATCH', base, next);
        toast('Settings saved');
        if (result.responseKey) showResponseKey(result.responseKey);
        refresh();
      });
  }, 'primary');
  save.disabled = true;
  const form = h('form', {
    onsubmit: (e) => e.preventDefault(),
    onchange: () => {
      const next = readSettings(new FormData(form));
      save.disabled = next.allowHttp === allowHttp && next.encryptResponses === encryptResponses;
    },
  }, settingFields(info, !write));

  let warning = null;
  if (allowHttp && info.httpPort === null) {
    warning = banner('Plain HTTP is switched off on this server, so only the HTTPS address works. A test server enables it with ALLOW_HTTP=true in .env.');
  } else if (plain && !encryptResponses) {
    warning = banner('Over HTTP, anyone able to watch the network can read the token and every value, secrets included. Use this in test environments only.', 'warn');
  } else if (plain) {
    warning = banner('Over HTTP the values are encrypted but the token is not. Someone who copies it still cannot read values without the response key.', 'warn');
  }

  const keyButtons = encryptResponses && info.hasResponseKey ? [
    button('Show response key', run(async () => showResponseKey((await call('GET', `${base}/response-key`)).responseKey)), 'small', 'lock'),
    write ? button('Replace key', () => confirmAction('Replace the response key?',
      'Callers using the current key can no longer decrypt responses until you give them the new one.', 'Replace', async () => {
        showResponseKey((await call('POST', `${base}/response-key`)).responseKey);
      }), 'small danger') : null,
  ] : null;

  return panel('Application settings', h('div', null,
    form,
    warning,
    h('pre', null, command),
    h('div', { class: 'actions' }, copyButton(command), keyButtons),
    plain ? null : h('p', { class: 'muted note' }, 'No certificate file is needed when the calling machine trusts this server’s certificate.')),
  write ? save : null);
}

export async function appPage([tenant, app]) {
  const base = `/tenants/${tenant}/apps/${app}`;
  const [info, { modules }, { tokens }] = await Promise.all([
    call('GET', base), call('GET', `${base}/modules`), call('GET', `/tokens${query({ tenant })}`),
  ]);
  const write = canWrite();
  return [
    header(app, {
      crumbs: trail(tenantsCrumb(), link(`#/t/${tenant}`, tenant), app),
      actions: [
        button('Export', () => exportApp(base, `${tenant}-${app}`), '', 'download'),
        write ? button('Import', () => importDialog(base), '', 'upload') : null,
      ],
    }),
    writeNotice(tenant),
    settingsPanel(base, info, modules),
    panel('Modules', dataTable({
      rows: modules,
      empty: 'No modules yet.',
      columns: [
        { label: 'Module', value: (m) => m.slug, cell: (m) => link(`#/t/${tenant}/a/${app}/m/${m.slug}`, m.slug) },
        { label: 'Name', value: (m) => m.name },
        { label: 'Keys', value: (m) => m.keys, num: true },
        { label: 'Created', value: (m) => m.createdAt, cell: (m) => date(m.createdAt) },
      ],
      actions: write
        ? (m) => button('Delete', () => confirmDelete('module', m.slug, `${base}/modules/${m.slug}`), 'small danger')
        : undefined,
    }), write ? button('New module', () => createNamed('New module', `${base}/modules`), 'primary', 'plus') : null),
    panel('API tokens', tokenTable(tokens.filter((t) => t.app === app), {
      empty: 'No tokens yet. Applications need one to read this configuration.',
    }), write ? button('New token', () => newToken(base, modules), 'primary', 'plus') : null),
  ];
}

const typeOf = (v) => {
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return typeof v;
  return 'json';
};

function parseValue(type, text) {
  if (type === 'string') return text;
  if (type === 'number') {
    const n = Number(text);
    if (text.trim() === '' || !Number.isFinite(n)) throw new Error('Enter a valid number');
    return n;
  }
  if (type === 'boolean') {
    if (text.trim() !== 'true' && text.trim() !== 'false') throw new Error('Enter true or false');
    return text.trim() === 'true';
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Enter valid JSON');
  }
}

function editConfig(base, existing) {
  const type = existing ? typeOf(existing.value) : 'string';
  let text = '';
  if (existing) text = type === 'string' ? existing.value : JSON.stringify(existing.value, null, 2);
  dialog({
    title: existing ? `Edit ${existing.key}` : 'New key',
    body: [
      existing ? null : field('Key', h('input', {
        name: 'key', required: true, pattern: '[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,127}', autocomplete: 'off',
      })),
      field('Type', select('type', [['string', 'Text'], ['number', 'Number'], ['boolean', 'True / false'], ['json', 'JSON']], type)),
      field('Value', h('textarea', { name: 'value', spellcheck: 'false', value: text })),
      checkbox('Secret: hide in listings and audit each reveal', { name: 'secret', checked: existing?.secret }),
    ],
    onSubmit: async (data) => {
      const key = existing ? existing.key : data.get('key');
      // Browsers submit textarea line breaks as CRLF.
      const raw = data.get('value').replace(/\r\n/g, '\n');
      await call('PUT', `${base}/configs/${encodeURIComponent(key)}`, {
        value: parseValue(data.get('type'), raw),
        secret: data.get('secret') === 'on',
        expectedVersion: existing ? existing.version : 0,
      });
      toast('Saved');
      refresh();
    },
  });
}

// "Table" and "JSON" are two views of the same module.
const viewSwitch = (route, json) => h('div', { class: 'segmented', role: 'group', 'aria-label': 'View' },
  h('a', { href: route, class: json ? '' : 'active', 'aria-current': json ? null : 'true' }, 'Table'),
  h('a', { href: `${route}?view=json`, class: json ? 'active' : '', 'aria-current': json ? 'true' : null }, 'JSON'));

const moduleCrumbs = (tenant, app, mod) => trail(tenantsCrumb(), link(`#/t/${tenant}`, tenant),
  link(`#/t/${tenant}/a/${app}`, app), mod);

async function moduleJson([tenant, app, mod]) {
  const base = `/tenants/${tenant}/apps/${app}/modules/${mod}/document`;
  const route = `#/t/${tenant}/a/${app}/m/${mod}`;
  const write = canWrite();
  let doc = await call('GET', base);
  let original;

  const editor = h('textarea', {
    class: 'json-editor', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Module configuration as JSON',
    readonly: !write, oninput: () => check(),
  });
  const secretsInput = h('input', {
    name: 'secrets', autocomplete: 'off', readonly: !write, placeholder: 'e.g. gateway.key, smtp.password',
    oninput: () => check(),
  });
  const status = h('p', { class: 'json-status', role: 'status' });
  const save = button('Review and save', run(review), 'primary');
  const revealButton = button('Reveal secrets', (e) => reload(true)(e), 'small', 'lock');

  const secretKeys = () => secretsInput.value.split(',').map((s) => s.trim()).filter(Boolean);
  const snapshot = () => `${editor.value}\n${secretsInput.value}`;

  function parse() {
    let values;
    try {
      values = JSON.parse(editor.value);
    } catch (err) {
      throw new Error(`Invalid JSON: ${err.message}`);
    }
    if (typeof values !== 'object' || values === null || Array.isArray(values)) {
      throw new Error('The top level must be an object: { "key": value }');
    }
    return values;
  }

  function check() {
    const changed = snapshot() !== original;
    try {
      const count = Object.keys(parse()).length;
      status.textContent = `Valid JSON · ${count} keys${changed ? ' · unsaved changes' : ''}`;
      status.className = 'json-status';
      save.disabled = !changed;
    } catch (err) {
      status.textContent = err.message;
      status.className = 'json-status error';
      save.disabled = true;
    }
  }

  function load(next) {
    doc = next;
    editor.value = JSON.stringify(doc.values, null, 2);
    secretsInput.value = doc.secrets.join(', ');
    original = snapshot();
    revealButton.hidden = !doc.secrets.length;
    check();
  }

  async function review() {
    const body = { revision: doc.revision, values: parse(), secrets: secretKeys() };
    const diff = await call('PUT', base, { ...body, dryRun: true });
    const total = diff.added.length + diff.updated.length + diff.deleted.length;
    if (!total) {
      toast('Nothing to change');
      return;
    }
    const part = (label, keys, kind) => (keys.length
      ? h('div', null, h('p', null, badge(`${keys.length} ${label}`, kind)), h('pre', null, keys.join('\n'))) : null);
    dialog({
      title: 'Apply these changes?',
      submit: 'Save changes',
      danger: diff.deleted.length > 0,
      body: [
        part('added', diff.added, 'ok'), part('changed', diff.updated, 'warn'), part('deleted', diff.deleted, 'bad'),
        diff.deleted.length ? h('p', null, 'Applications will no longer receive the deleted keys.') : null,
      ],
      onSubmit: async () => {
        await call('PUT', base, body);
        load(await call('GET', base));
        toast('Saved');
      },
    });
  }

  const reload = (reveal) => run(async () => {
    const apply = async () => load(await call('GET', `${base}${reveal ? '?reveal=true' : ''}`));
    if (snapshot() === original) await apply();
    else confirmAction('Discard your edits?', 'The editor will be replaced with the stored configuration.', 'Discard', apply);
  });

  load(doc);
  return [
    header(mod, { crumbs: moduleCrumbs(tenant, app, mod), actions: viewSwitch(route, true) }),
    writeNotice(tenant),
    panel('JSON', h('div', null,
      h('p', { class: 'muted' }, write
        ? `The whole module as one object. Saving makes the module match it: removed keys are deleted. Secrets show as "${doc.placeholder}"; leave that text to keep the stored value.`
        : 'The whole module as one object (read only).'),
      editor,
      field('Secret keys (comma separated)', secretsInput),
      status),
    [
      write ? button('Format', run(async () => { editor.value = JSON.stringify(parse(), null, 2); check(); }), 'small') : null,
      button('Copy', run(async () => { await navigator.clipboard.writeText(editor.value); toast('Copied'); }), 'small'),
      revealButton,
      button('Reload', reload(false), 'small'),
      write ? save : null,
    ]),
  ];
}

export async function modulePage([tenant, app, mod], params) {
  if (params.get('view') === 'json') return moduleJson([tenant, app, mod]);
  const base = `/tenants/${tenant}/apps/${app}/modules/${mod}`;
  const { configs } = await call('GET', `${base}/configs`);
  const fetchOne = (key) => call('GET', `${base}/configs/${encodeURIComponent(key)}`);
  const write = canWrite();
  const valueCell = (cfg) => {
    if (!cfg.secret) return h('code', null, JSON.stringify(cfg.value));
    const holder = h('div', { class: 'actions' }, badge('secret', 'warn'), button('Reveal', run(async () => {
      holder.replaceChildren(h('code', null, JSON.stringify((await fetchOne(cfg.key)).value)));
    }), 'small'));
    return holder;
  };
  return [
    header(mod, {
      crumbs: moduleCrumbs(tenant, app, mod),
      actions: [
        viewSwitch(`#/t/${tenant}/a/${app}/m/${mod}`, false),
        write ? button('New key', () => editConfig(base, null), 'primary', 'plus') : null,
      ],
    }),
    writeNotice(tenant),
    panel(null, dataTable({
      rows: configs,
      empty: 'No keys yet.',
      columns: [
        { label: 'Key', value: (c) => c.key, cell: (c) => h('span', { class: 'mono' }, c.key) },
        { label: 'Value', value: (c) => (c.secret ? 'secret' : JSON.stringify(c.value)), cell: valueCell, wide: true },
        { label: 'Version', value: (c) => c.version, cell: (c) => `v${c.version}`, num: true },
        { label: 'Updated', value: (c) => c.updatedAt, cell: (c) => date(c.updatedAt) },
        { label: 'By', value: (c) => c.updatedBy },
      ],
      actions: write ? (c) => [
        button('Edit', run(async () => editConfig(base, await fetchOne(c.key))), 'small'),
        button('Delete', () => confirmAction(`Delete ${c.key}`, 'Applications will no longer receive this key.', 'Delete', async () => {
          await call('DELETE', `${base}/configs/${encodeURIComponent(c.key)}`);
          refresh();
        }), 'small danger'),
      ] : undefined,
    })),
  ];
}

export async function searchPage(_, params) {
  const q = params.get('q') || '';
  const [filter, data] = await Promise.all([
    tenantFilter(params, '#/search'),
    call('GET', `/search${query({ q, tenant: params.get('tenant') })}`),
  ]);
  const form = h('form', {
    class: 'filters',
    onsubmit: (e) => {
      e.preventDefault();
      const next = new URLSearchParams(params);
      next.set('q', new FormData(e.target).get('q'));
      location.hash = `#/search?${next}`;
    },
  }, field('Key, module or app name', h('input', { name: 'q', value: q, maxlength: 128 })),
  h('button', { type: 'submit', class: 'primary' }, icon('search'), 'Search'));
  return [
    header('Key search', { sub: 'Find keys by name. Values are encrypted and are not searched.', actions: filter }),
    panel(null, form),
    data.truncated ? banner('Showing the first 500 matches. Narrow the search to see the rest.', 'warn') : null,
    panel(`Results (${data.results.length})`, data.results.length ? dataTable({
      csv: 'keys',
      rows: data.results,
      columns: [
        { label: 'Tenant', value: (r) => r.tenant },
        { label: 'App', value: (r) => r.app },
        { label: 'Module', value: (r) => r.module, cell: (r) => link(`#/t/${r.tenant}/a/${r.app}/m/${r.module}`, r.module) },
        { label: 'Key', value: (r) => r.key, cell: (r) => h('span', { class: 'mono' }, r.key) },
        { label: 'Secret', value: (r) => (r.secret ? 'yes' : 'no'), cell: (r) => (r.secret ? badge('secret', 'warn') : '—') },
        { label: 'Updated', value: (r) => r.updatedAt, cell: (r) => date(r.updatedAt) },
        { label: 'By', value: (r) => r.updatedBy },
      ],
    }) : emptyState('No keys match.')),
  ];
}
