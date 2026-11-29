/* Users, audit log, system information, integration guide and own account. */
import {
  h, state, call, query, refresh, isSuper, button, field, badge, select, link, date, bytes, number, header, panel,
  stats, dataTable, dialog, showOnce, confirmAction, toast, run, copyButton,
} from './core.js';
import { tenantFilter } from './pages-config.js';
import { DECRYPT_SAMPLES } from './samples.js';

export function passwordForm(after) {
  const error = h('p', { class: 'error', role: 'alert' });
  const input = (name, autocomplete) => h('input', {
    name, type: 'password', autocomplete, required: true, minlength: name === 'currentPassword' ? null : 12,
  });
  const form = h('form', {
    onsubmit: async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      error.textContent = '';
      if (data.get('newPassword') !== data.get('repeat')) {
        error.textContent = 'The new passwords do not match';
        return;
      }
      try {
        await call('POST', '/auth/password', {
          currentPassword: data.get('currentPassword'), newPassword: data.get('newPassword'),
        });
        form.reset();
        toast('Password changed');
        after();
      } catch (err) {
        error.textContent = err.message;
      }
    },
  },
  field('Current password', input('currentPassword', 'current-password')),
  field('New password (at least 12 characters)', input('newPassword', 'new-password')),
  field('Repeat new password', input('repeat', 'new-password')),
  error, h('button', { type: 'submit', class: 'primary' }, 'Change password'));
  return form;
}

export async function usersPage() {
  const [{ users }, { tenants }] = await Promise.all([call('GET', '/users'), call('GET', '/tenants')]);

  const newUser = () => {
    const tenantField = field('Tenant', select('tenant', tenants.map((t) => [t.slug, t.slug]), tenants[0]?.slug));
    dialog({
      title: 'New user',
      submit: 'Create',
      body: [
        field('Username', h('input', { name: 'username', required: true, minlength: 3, maxlength: 64, autocomplete: 'off' })),
        isSuper() ? field('Role', select('role', [['tenantadmin', 'Tenant admin'], ['superadmin', 'Super admin']], 'tenantadmin', {
          onchange: (e) => { tenantField.hidden = e.target.value === 'superadmin'; },
        })) : null,
        isSuper() ? tenantField : null,
      ],
      onSubmit: async (data) => {
        const role = data.get('role') || 'tenantadmin';
        const created = await call('POST', '/users', {
          username: data.get('username'),
          role,
          tenant: isSuper() && role === 'tenantadmin' ? data.get('tenant') || undefined : undefined,
        });
        showOnce('User created', `One-time password for ${created.username}. Share it securely; it must be changed at first sign-in.`,
          created.temporaryPassword);
        refresh();
      },
    });
  };

  const update = (user, change, title, message) => confirmAction(title, message, 'Confirm', async () => {
    const result = await call('PATCH', `/users/${user.id}`, change);
    if (result.temporaryPassword) {
      showOnce('Password reset', `New one-time password for ${user.username}.`, result.temporaryPassword);
    }
    refresh();
  });

  return [
    header('Users', {
      sub: 'People who can sign in to this console.',
      actions: button('New user', newUser, 'primary', 'plus'),
    }),
    panel(null, dataTable({
      csv: 'users',
      rows: users,
      columns: [
        { label: 'Username', value: (u) => u.username },
        { label: 'Role', value: (u) => (u.role === 'superadmin' ? 'Super admin' : 'Tenant admin') },
        { label: 'Tenant', value: (u) => u.tenant || '—' },
        {
          label: 'Status', value: (u) => u.status, cell: (u) => h('div', { class: 'actions' },
            badge(u.status, u.status === 'active' ? 'ok' : 'bad'),
            u.locked ? badge('locked', 'warn') : null, u.mfaEnabled ? badge('2FA', 'ok') : null),
        },
        { label: 'Last sign-in', value: (u) => u.lastLoginAt || '', cell: (u) => date(u.lastLoginAt) },
      ],
      actions: (u) => (u.id === state.user.id ? link('#/account', 'You') : [
        u.locked ? button('Unlock', () => update(u, { unlock: true }, `Unlock ${u.username}`, 'Allow sign-in attempts again.'), 'small') : null,
        button('Reset password', () => update(u, { resetPassword: true }, `Reset password for ${u.username}`,
          'The current password stops working and the user is signed out.'), 'small'),
        u.mfaEnabled ? button('Reset 2FA', () => update(u, { resetMfa: true }, `Remove 2FA for ${u.username}`,
          'Verify who is asking before removing two-factor authentication.'), 'small') : null,
        button(u.status === 'active' ? 'Disable' : 'Enable', () => update(u,
          { status: u.status === 'active' ? 'disabled' : 'active' },
          `${u.status === 'active' ? 'Disable' : 'Enable'} ${u.username}`, 'Change whether this user can sign in.'), 'small'),
        button('Delete', () => confirmAction(`Delete ${u.username}`, 'This cannot be undone.', 'Delete', async () => {
          await call('DELETE', `/users/${u.id}`);
          refresh();
        }), 'small danger'),
      ]),
    })),
  ];
}

export async function auditPage(_, params) {
  const filter = await tenantFilter(params, '#/audit');
  const names = ['actor', 'action', 'from', 'to', 'tenant'];
  const current = Object.fromEntries(names.map((n) => [n, params.get(n) || '']));
  const rows = [];
  const holder = h('div');
  const more = button('Load older entries', run(() => load()));
  async function load() {
    const { entries } = await call('GET', `/audit${query({ ...current, limit: 200, before: rows.at(-1)?.id })}`);
    rows.push(...entries);
    holder.replaceChildren(dataTable({
      csv: 'audit-log',
      empty: 'No entries match.',
      rows,
      columns: [
        { label: 'When', value: (e) => e.ts, cell: (e) => date(e.ts) },
        { label: 'Who', value: (e) => e.actor },
        { label: 'Tenant', value: (e) => e.tenant || '—' },
        { label: 'Action', value: (e) => e.action, cell: (e) => h('code', null, e.action) },
        { label: 'Target', value: (e) => e.target, wide: true },
        { label: 'From', value: (e) => e.ip },
      ],
    }));
    more.hidden = entries.length < 200;
  }
  await load();

  const form = h('form', {
    class: 'filters',
    onsubmit: (e) => {
      e.preventDefault();
      const data = new FormData(e.target);
      const next = new URLSearchParams(Object.entries({
        ...current, ...Object.fromEntries(data),
      }).filter(([, v]) => v));
      const hash = `#/audit${next.size ? `?${next}` : ''}`;
      if (hash === location.hash) refresh(); else location.hash = hash;
    },
  },
  field('User or token', h('input', { name: 'actor', value: current.actor, placeholder: 'exact name' })),
  field('Action', select('action', [['', 'All actions'], ['auth.', 'Sign-in and accounts'], ['config.', 'Config keys'],
    ['app.', 'Applications'], ['module.', 'Modules'], ['token.', 'API tokens'], ['user.', 'Users'], ['tenant.', 'Tenants'],
    ['system.', 'Updates and restarts']],
  current.action)),
  field('From (UTC)', h('input', { name: 'from', type: 'date', value: current.from })),
  field('To (UTC)', h('input', { name: 'to', type: 'date', value: current.to })),
  h('button', { type: 'submit', class: 'primary' }, 'Apply'),
  link('#/audit', 'Clear'));

  return [
    header('Audit log', { sub: 'Sign-ins, changes, secret reveals and exports.', actions: filter }),
    panel(null, form),
    panel(null, [holder, h('p', null, more)]),
  ];
}

export async function systemPage() {
  const s = await call('GET', '/system');
  const uptime = `${Math.floor(s.uptimeSeconds / 3600)}h ${Math.floor((s.uptimeSeconds % 3600) / 60)}m`;
  const rows = [
    ['Version', s.version], ['Node.js', s.node],
    ['TLS', s.tlsMode === 'native' ? 'Served by this process' : 'Terminated by a reverse proxy'],
    ['Superadmin changes to tenant data', s.superadminTenantWrite ? 'Enabled' : 'Disabled'],
    ['Plain HTTP for the config API', s.allowHttp ? 'Enabled (test use)' : 'Disabled'],
    ['Largest value', bytes(s.limits.valueBytes)], ['Storage per app', bytes(s.limits.appBytes)],
    ['Keys per app', number(s.limits.appKeys)], ['Modules per app', number(s.limits.appModules)],
  ];
  return [
    header('System', { sub: 'Settings are read from .env when the server starts.' }),
    stats([['Uptime', uptime, 'clock'], ['Database size', bytes(s.databaseBytes), 'server']]),
    panel('Settings and limits', dataTable({
      rows, columns: [{ label: 'Setting', value: (r) => r[0] }, { label: 'Value', value: (r) => r[1] }],
    })),
    panel('Maintenance commands', h('pre', null, [
      'node scripts/manage.js backup',
      'node scripts/manage.js reset-password <user> [--reset-mfa]',
      'NEW_CONFIG_MASTER_KEY=... node scripts/manage.js rotate-master-key   # server stopped',
    ].join('\n'))),
  ];
}

const example = ([title, code]) => panel(title, h('pre', null, code), copyButton(code));

export async function guidePage() {
  const base = location.origin;
  const samples = [
    ['curl', `curl -H "Authorization: Bearer $CONFIG_TOKEN" \\\n  ${base}/api/v1/config/<module>`],
    ['Python (clients/python/config_client.py)', `from config_client import ConfigClient\n\nconfig = ConfigClient("${base}", os.environ["CONFIG_TOKEN"])\nvalue = config.get("<module>", "<key>", default=None)`],
    ['Node.js (clients/node/configClient.js)', `const { ConfigClient } = require('./configClient');\nconst config = new ConfigClient({ baseUrl: '${base}', token: process.env.CONFIG_TOKEN });\nconst value = await config.get('<module>', '<key>', null);`],
    ['PHP (clients/php/ConfigClient.php)', `require 'ConfigClient.php';\n$config = new ConfigClient('${base}', getenv('CONFIG_TOKEN'), ['apcu' => true]);\n$value = $config->get('<module>', '<key>', null);`],
  ];
  return [
    header('Integration guide', { sub: 'Connect an application. The full guide is in docs/integration.md.' }),
    panel('Steps', h('ol', null,
      h('li', null, 'Open an application and create modules and keys.'),
      h('li', null, 'Create an API token on the same page, read-only unless the application writes.'),
      h('li', null, 'Give the application the server URL and the token.'),
      h('li', null, 'Application settings control encrypted responses and plain HTTP, and show the matching command. No certificate file is needed when the machine trusts the server’s certificate.'))),
    samples.map(example),
    h('h2', { class: 'section' }, 'Decrypting responses'),
    panel('When “Encrypt responses” is on', h('div', null,
      h('p', null, 'Successful responses look like this. Errors stay readable.'),
      h('pre', null, '{ "encrypted": true, "alg": "A256GCM", "iv": "…", "tag": "…", "data": "…" }'),
      h('p', null, 'Give the application the response key, shown under Application settings. The samples below read it from CONFIG_RESPONSE_KEY, with the server address in CONFIG_URL and the token in CONFIG_TOKEN.'))),
    [
      ['curl', `curl -s -H "Authorization: Bearer $CONFIG_TOKEN" \\\n  ${base}/api/v1/config/billing \\\n  | node configClient.js decrypt /config/billing   # needs CONFIG_RESPONSE_KEY`],
      ['With the client libraries', [
        '# Python (needs: pip install cryptography)',
        `config = ConfigClient("${base}", token, response_key=os.environ["CONFIG_RESPONSE_KEY"])`,
        '',
        '// Node.js',
        `const config = new ConfigClient({ baseUrl: '${base}', token, responseKey: process.env.CONFIG_RESPONSE_KEY });`,
        '',
        '// PHP',
        `$config = new ConfigClient('${base}', $token, ['response_key' => getenv('CONFIG_RESPONSE_KEY')]);`,
      ].join('\n')],
    ].map(example),
    DECRYPT_SAMPLES.map(([title, code]) => example([`Without a client library: ${title}`, code])),
  ];
}

export async function accountPage() {
  await call('GET', '/auth/me');
  const askPassword = (title, submit, action) => dialog({
    title,
    submit,
    body: [field('Current password', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' }))],
    onSubmit: (data) => action(data.get('password')),
  });
  const enable = () => askPassword('Set up two-factor authentication', 'Continue', async (password) => {
    const setup = await call('POST', '/auth/mfa/setup', { password });
    dialog({
      title: 'Add to your authenticator app',
      submit: 'Enable',
      body: [
        h('p', null, 'Enter this key in your authenticator app (time-based, 6 digits):'),
        h('pre', { class: 'secret' }, setup.secret),
        h('p', null, link(setup.otpauthUrl, 'Or open it in an authenticator on this device')),
        field('Code shown by the app', h('input', { name: 'code', inputmode: 'numeric', required: true, maxlength: 6, autocomplete: 'one-time-code' })),
      ],
      onSubmit: async (data) => {
        await call('POST', '/auth/mfa/enable', { code: data.get('code') });
        toast('Two-factor authentication enabled');
        refresh();
      },
    });
  });
  const disable = () => askPassword('Disable two-factor authentication', 'Disable', async (password) => {
    await call('POST', '/auth/mfa/disable', { password });
    refresh();
  });
  return [
    header('My account'),
    h('div', { class: 'grid-2' },
      panel('Two-factor authentication', h('div', null,
        h('p', null, state.user.mfaEnabled ? badge('enabled', 'ok') : badge('not enabled', 'warn'), ' ',
          state.user.mfaEnabled ? 'Sign-in requires a code from your authenticator app.' : 'Strongly recommended for every administrator.'),
        state.user.mfaEnabled ? button('Disable', disable, 'danger') : button('Enable', enable, 'primary', 'shield'))),
      panel('Change password', passwordForm(refresh))),
  ];
}
