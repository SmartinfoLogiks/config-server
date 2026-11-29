/* Sign-in, navigation and routing. */
import {
  h, state, call, setRenderer, signedOut, isSuper, icon, button, field, select, header, panel, run,
} from './core.js';
import {
  tenantsPage, tenantPage, applicationsPage, appPage, modulePage, tokensPage, searchPage,
} from './pages-config.js';
import {
  dashboardPage, usageReport, activityReport, tokenReport, securityReport,
} from './pages-reports.js';
import {
  passwordForm, usersPage, auditPage, systemPage, guidePage, accountPage,
} from './pages-admin.js';
import { updatesPage } from './pages-update.js';

const root = document.getElementById('root');
let renderId = 0;

// ---------- theme ----------
const THEMES = [['auto', 'Auto'], ['light', 'Light'], ['dark', 'Dark']];
let theme = 'auto';
try { theme = localStorage.getItem('theme') || 'auto'; } catch { /* storage unavailable */ }
if (!THEMES.some(([value]) => value === theme)) theme = 'auto';
function applyTheme() {
  if (theme === 'auto') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}
const themeSelect = () => select('theme', THEMES, theme, {
  class: 'theme-select',
  'aria-label': 'Theme',
  title: 'Theme',
  onchange: (e) => {
    theme = e.target.value;
    try { localStorage.setItem('theme', theme); } catch { /* storage unavailable */ }
    applyTheme();
  },
});
applyTheme();

const brand = () => h('div', { class: 'brand' }, h('span', { class: 'mark' }, icon('apps')), 'Config Server');

// ---------- sign in ----------
function loginView() {
  const error = h('p', { class: 'error', role: 'alert' });
  const codeField = field('Authentication code', h('input', {
    name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6,
  }));
  codeField.hidden = true;
  const form = h('form', {
    class: 'card',
    onsubmit: async (event) => {
      event.preventDefault();
      const data = new FormData(form);
      error.textContent = '';
      try {
        await call('POST', '/auth/login', {
          username: data.get('username'), password: data.get('password'), code: data.get('code') || undefined,
        });
        render();
      } catch (err) {
        if (err.mfaRequired) {
          codeField.hidden = false;
          codeField.querySelector('input').focus();
        }
        error.textContent = err.message;
      }
    },
  },
  brand(), h('h1', null, 'Sign in'),
  field('Username', h('input', { name: 'username', autocomplete: 'username', required: true, autofocus: true })),
  field('Password', h('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true })),
  codeField, error,
  h('button', { type: 'submit', class: 'primary' }, 'Sign in'));
  return h('div', { class: 'center' }, form);
}

const forcedPasswordView = () => h('div', { class: 'center' }, h('div', { class: 'card' },
  brand(), h('h1', null, 'Set a new password'),
  h('p', { class: 'muted' }, 'You signed in with a one-time password. Choose your own to continue.'),
  passwordForm(render)));

// ---------- routing ----------
const SLUG = '([a-z0-9_-]+)';
const routes = [
  [/^#\/dashboard$/, dashboardPage],
  [/^#\/tenants$/, tenantsPage],
  [/^#\/applications$/, applicationsPage],
  [new RegExp(`^#/t/${SLUG}$`), tenantPage],
  [new RegExp(`^#/t/${SLUG}/a/${SLUG}$`), appPage],
  [new RegExp(`^#/t/${SLUG}/a/${SLUG}/m/${SLUG}$`), modulePage],
  [/^#\/tokens$/, tokensPage],
  [/^#\/search$/, searchPage],
  [/^#\/reports\/usage$/, usageReport],
  [/^#\/reports\/activity$/, activityReport],
  [/^#\/reports\/tokens$/, tokenReport],
  [/^#\/reports\/security$/, securityReport],
  [/^#\/users$/, usersPage],
  [/^#\/audit$/, auditPage],
  [/^#\/system$/, systemPage],
  [/^#\/updates$/, updatesPage],
  [/^#\/guide$/, guidePage],
  [/^#\/account$/, accountPage],
];

function navigation(path) {
  const groups = [
    ['Overview', [['#/dashboard', 'Dashboard', 'dashboard']]],
    ['Configuration', [
      isSuper() ? ['#/tenants', 'Tenants', 'tenants'] : null,
      ['#/applications', 'Applications', 'apps'],
      ['#/search', 'Key search', 'search'],
      ['#/tokens', 'API tokens', 'token'],
    ]],
    ['Reports', [
      ['#/reports/usage', 'Usage', 'chart'],
      ['#/reports/activity', 'Activity', 'activity'],
      ['#/reports/tokens', 'Token health', 'clock'],
      ['#/reports/security', 'Security', 'shield'],
    ]],
    ['Administration', [
      ['#/users', 'Users', 'users'],
      ['#/audit', 'Audit log', 'log'],
      isSuper() ? ['#/system', 'System', 'server'] : null,
      isSuper() ? ['#/updates', 'Updates', 'download'] : null,
    ]],
    ['Help', [['#/guide', 'Integration guide', 'book'], ['#/account', 'My account', 'account']]],
  ];
  const active = (href) => path === href || (href === '#/applications' && path.startsWith('#/t/'));
  return h('nav', { class: 'side', 'aria-label': 'Main' }, brand(), groups.map(([title, items]) => [
    h('div', { class: 'group' }, title),
    items.filter(Boolean).map(([href, label, name]) => h('a', {
      href, class: active(href) ? 'active' : '', 'aria-current': active(href) ? 'page' : null,
    }, icon(name), label)),
  ]));
}

function shell(path, params, content) {
  const layout = h('div', { class: 'layout' });
  const search = h('form', {
    role: 'search',
    onsubmit: (e) => {
      e.preventDefault();
      location.hash = `#/search?${new URLSearchParams({ q: new FormData(e.target).get('q') })}`;
    },
  }, icon('search'), h('input', {
    name: 'q', type: 'search', placeholder: 'Search keys, modules, apps…', 'aria-label': 'Search keys', maxlength: 128,
  }));
  // The label is hidden on narrow screens, where the icon stands for it.
  const signOut = button(h('span', { class: 'label' }, 'Sign out'), run(async () => {
    await call('POST', '/auth/logout');
    location.hash = '';
    signedOut();
  }), 'sign-out', 'logout');
  signOut.setAttribute('aria-label', 'Sign out');
  const top = h('div', { class: 'topbar' },
    button('', () => layout.classList.toggle('menu-open'), 'icon-button menu-button', 'menu'),
    search, h('div', { class: 'spacer' }), themeSelect(),
    h('div', { class: 'user' }, h('span', { class: 'avatar' }, state.user.username[0]),
      h('div', { class: 'user-text' }, h('b', null, state.user.username),
        h('small', null, state.user.tenant ? `Tenant admin · ${state.user.tenant}` : 'Super admin'))),
    signOut);
  top.querySelector('.menu-button').setAttribute('aria-label', 'Menu');
  layout.append(navigation(path), h('div', null, top, h('main', null, content)));
  // A click outside the open mobile menu closes it.
  layout.addEventListener('click', (e) => {
    if (e.target === layout.firstChild || e.target.closest('.menu-button') || e.target.closest('.side')) return;
    layout.classList.remove('menu-open');
  });
  return layout;
}

async function render() {
  const id = ++renderId;
  if (!state.user) return root.replaceChildren(loginView());
  if (state.user.mustChangePassword) return root.replaceChildren(forcedPasswordView());
  const [path, search] = location.hash.split(/\?(.*)/s);
  const params = new URLSearchParams(search || '');
  let match;
  const route = routes.find(([re]) => (match = re.exec(path)));
  if (!route) {
    location.replace('#/dashboard');
    return undefined;
  }
  let content;
  try {
    content = await route[1](match.slice(1), params);
  } catch (err) {
    if (!state.user) return undefined;
    content = [header('Something went wrong'), panel(null, h('p', { class: 'error' }, err.message))];
  }
  // Ignore a slow page if the user has navigated elsewhere since.
  if (id === renderId && state.user) root.replaceChildren(shell(path, params, content));
  return undefined;
}

setRenderer(render);
window.addEventListener('hashchange', () => {
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  window.scrollTo(0, 0);
  render();
});
call('GET', '/auth/me').catch(() => {}).finally(render);
