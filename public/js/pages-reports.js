/* Dashboard and reports. */
import {
  h, state, call, query, isSuper, link, badge, icon, date, bytes, number, select, header, panel, stats, dataTable,
  emptyState,
} from './core.js';
import { columnChart, barList, meter } from './charts.js';
import { tenantFilter, tokenTable } from './pages-config.js';

const describe = (entry) => h('div', { class: 'grow' },
  h('div', null, h('b', null, entry.actor), ' ', h('code', null, entry.action), ' ', entry.target),
  h('div', { class: 'muted' }, [entry.tenant, date(entry.ts)].filter(Boolean).join(' · ')));

export async function dashboardPage() {
  const data = await call('GET', '/overview');
  const c = data.counts;
  const items = [
    ...(isSuper() ? [['Tenants', c.tenants, 'tenants', '#/tenants']] : []),
    ['Applications', c.apps, 'apps', '#/applications'],
    ['Modules', c.modules, 'server', '#/applications'],
    ['Config keys', c.keys, 'key', '#/search'],
    ['Secrets', c.secrets, 'lock', '#/search'],
    ['Active tokens', c.activeTokens, 'token', '#/tokens'],
    ['Users', c.users, 'users', '#/users'],
  ];
  const a = data.attention;
  const checks = [
    [a.expiringTokens, 'tokens expire within 30 days', '#/reports/tokens', 'bad'],
    [a.lockedUsers, 'accounts are locked', '#/reports/security', 'bad'],
    [a.usersWithoutMfa, 'active users have no two-factor authentication', '#/reports/security', 'warn'],
    [a.failedSignIns, 'failed sign-ins in the last 7 days', '#/audit?action=auth.', 'warn'],
  ];
  const attention = checks.filter(([n]) => n > 0);
  return [
    header(`Welcome, ${state.user.username}`, {
      sub: isSuper() ? 'Platform overview across all tenants.' : `Overview of tenant “${state.user.tenant}”.`,
    }),
    stats(items),
    h('div', { class: 'grid-2' },
      panel('Configuration changes, last 14 days (UTC)', columnChart(data.activity, 'changes', 'changes'),
        link('#/reports/activity', 'Full report')),
      panel('Needs attention', attention.length ? h('ul', { class: 'list' }, attention.map(([n, text, href, kind]) => h('li', null,
        badge(String(n), kind), h('span', { class: 'grow' }, text), link(href, 'Review'))))
        : emptyState('Nothing needs attention.'))),
    panel('Recent activity', data.recent.length
      ? h('ul', { class: 'list' }, data.recent.map((e) => h('li', null, icon('clock'), describe(e))))
      : emptyState('No changes recorded yet.'), link('#/audit', 'Audit log')),
  ];
}

export async function usageReport(_, params) {
  const [filter, data] = await Promise.all([
    tenantFilter(params, '#/reports/usage'),
    call('GET', `/reports/usage${query({ tenant: params.get('tenant') })}`),
  ]);
  const sum = (field) => data.apps.reduce((n, a) => n + a[field], 0);
  const top = (field) => [...data.apps].sort((x, y) => y[field] - x[field]).slice(0, 10)
    .map((a) => ({ label: `${a.tenant}/${a.app}`, value: a[field] }));
  const quota = (value, max, label) => meter(value, max, label,
    (value / max >= 0.9 && 'bad') || (value / max >= 0.75 && 'warn') || '');
  return [
    header('Usage report', { sub: 'Inventory and quota use.', actions: filter }),
    stats([
      ['Applications', data.apps.length, 'apps'], ['Config keys', sum('keys'), 'key'],
      ['Secrets', sum('secrets'), 'lock'], ['Stored values', bytes(sum('bytes')), 'server'],
    ]),
    h('div', { class: 'grid-2' },
      panel('Keys by application (top 10)', barList(top('keys'))),
      panel('Storage by application (top 10)', barList(top('bytes'), bytes))),
    panel('By tenant', dataTable({
      csv: 'usage-by-tenant',
      rows: data.tenants,
      columns: [
        { label: 'Tenant', value: (t) => t.tenant, cell: (t) => link(`#/t/${t.tenant}`, t.tenant) },
        { label: 'Status', value: (t) => t.status, cell: (t) => badge(t.status, t.status === 'active' ? 'ok' : 'bad') },
        { label: 'Users', value: (t) => t.users, num: true },
        { label: 'Apps', value: (t) => t.apps, num: true },
        { label: 'Modules', value: (t) => t.modules, num: true },
        { label: 'Keys', value: (t) => t.keys, num: true },
        { label: 'Secrets', value: (t) => t.secrets, num: true },
        { label: 'Storage', value: (t) => t.bytes, cell: (t) => bytes(t.bytes), num: true },
        { label: 'Tokens', value: (t) => t.activeTokens, num: true },
        { label: 'Last change', value: (t) => t.lastChange || '', cell: (t) => date(t.lastChange) },
      ],
    })),
    panel('Quota use by application', dataTable({
      csv: 'usage-by-app',
      empty: 'No applications yet.',
      rows: data.apps,
      columns: [
        { label: 'Application', value: (a) => `${a.tenant}/${a.app}`, cell: (a) => link(`#/t/${a.tenant}/a/${a.app}`, `${a.tenant}/${a.app}`) },
        { label: 'Keys', value: (a) => a.keys, num: true },
        { label: `of ${number(data.limits.appKeys)} keys`, value: (a) => a.keys / data.limits.appKeys, cell: (a) => quota(a.keys, data.limits.appKeys, 'Key quota') },
        { label: 'Storage', value: (a) => a.bytes, cell: (a) => bytes(a.bytes), num: true },
        { label: `of ${bytes(data.limits.appBytes)}`, value: (a) => a.bytes / data.limits.appBytes, cell: (a) => quota(a.bytes, data.limits.appBytes, 'Storage quota') },
      ],
    })),
  ];
}

export async function activityReport(_, params) {
  const days = params.get('days') || '30';
  const [filter, data] = await Promise.all([
    tenantFilter(params, '#/reports/activity'),
    call('GET', `/reports/activity${query({ days, tenant: params.get('tenant') })}`),
  ]);
  const range = select('days', [['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days']], days, {
    'aria-label': 'Period',
    onchange: (e) => {
      const next = new URLSearchParams(params);
      next.set('days', e.target.value);
      location.hash = `#/reports/activity?${next}`;
    },
  });
  const sum = (field) => data.series.reduce((n, d) => n + d[field], 0);
  const ranked = (rows) => rows.map((r) => ({ label: r.name, value: r.count }));
  return [
    header('Activity report', { sub: 'What happened, and who did it. Days are in UTC.', actions: [range, filter] }),
    stats([
      ['Audit events', sum('events'), 'activity'], ['Configuration changes', sum('changes'), 'key'],
      ['Failed sign-ins', sum('failures'), 'alert'],
    ]),
    panel('All events per day', columnChart(data.series, 'events', 'events')),
    h('div', { class: 'grid-2' },
      panel('Configuration changes per day', columnChart(data.series, 'changes', 'changes')),
      panel('Failed sign-ins per day', columnChart(data.series, 'failures', 'failures'))),
    h('div', { class: 'grid-2' },
      panel('Most frequent actions', barList(ranked(data.byAction))),
      panel('Most active users and tokens', barList(ranked(data.byActor)))),
  ];
}

export async function tokenReport(_, params) {
  const [filter, { tokens }] = await Promise.all([
    tenantFilter(params, '#/reports/tokens'),
    call('GET', `/reports/tokens${query({ tenant: params.get('tenant') })}`),
  ]);
  const count = (status) => tokens.filter((t) => t.status === status).length;
  const flagged = tokens.filter((t) => t.warnings.length);
  return [
    header('Token health', { sub: 'Credentials that are expiring, unused or broader than they may need to be.', actions: filter }),
    stats([
      ['Active', count('active'), 'token'], ['Need review', flagged.length, 'alert'],
      ['Expired', count('expired'), 'clock'], ['Revoked', count('revoked'), 'lock'],
    ]),
    panel('Tokens to review', tokenTable(flagged, { showApp: true, csv: 'tokens-to-review', empty: 'No tokens need review.' })),
  ];
}

export async function securityReport(_, params) {
  const [filter, data] = await Promise.all([
    tenantFilter(params, '#/reports/security'),
    call('GET', `/reports/security${query({ tenant: params.get('tenant') })}`),
  ]);
  const active = data.users.filter((u) => u.status === 'active');
  const withMfa = active.filter((u) => u.mfaEnabled).length;
  const share = active.length ? Math.round((withMfa / active.length) * 100) : 0;
  return [
    header('Security report', { sub: 'Account protection and sign-in failures.', actions: filter }),
    h('div', { class: 'grid-2' },
      panel('Two-factor authentication coverage', h('div', null,
        h('div', { class: 'big' }, `${share}%`),
        h('p', { class: 'muted' }, `${withMfa} of ${active.length} active users`),
        meter(withMfa, active.length, 'Two-factor coverage'))),
      panel('Failed sign-ins, last 30 days', columnChart(data.series, 'failures', 'failures'))),
    panel('Accounts', dataTable({
      csv: 'security-accounts',
      rows: data.users,
      columns: [
        { label: 'Username', value: (u) => u.username },
        { label: 'Role', value: (u) => u.role },
        { label: 'Tenant', value: (u) => u.tenant || '—' },
        { label: 'Status', value: (u) => u.status, cell: (u) => badge(u.status, u.status === 'active' ? 'ok' : 'bad') },
        { label: 'Two-factor', value: (u) => (u.mfaEnabled ? 'on' : 'off'), cell: (u) => badge(u.mfaEnabled ? 'on' : 'off', u.mfaEnabled ? 'ok' : 'warn') },
        {
          label: 'Findings', value: (u) => u.findings.join(', '),
          cell: (u) => (u.findings.length ? h('div', { class: 'actions' }, u.findings.map((f) => badge(f, f === 'locked' ? 'bad' : 'warn'))) : '—'),
        },
        { label: 'Last sign-in', value: (u) => u.lastLoginAt || '', cell: (u) => date(u.lastLoginAt) },
      ],
    })),
  ];
}
