/* Software updates and restart (superadmin). */
import {
  h, call, button, field, badge, date, header, panel, banner, dataTable, dialog, toast, run, emptyState,
} from './core.js';

const POLL_MS = 1500;
const GIVE_UP_MS = 6 * 60_000;
const RESTART_LIMIT_MS = 90_000;

const KIND = { done: 'ok', succeeded: 'ok', failed: 'bad', running: 'warn' };

function jobView(job) {
  if (!job) return emptyState('No update has been run from the console.');
  return h('div', null,
    h('p', null, badge(job.status, KIND[job.status]), ' ',
      `Started by ${job.by}, ${date(job.startedAt)}`, job.to ? ` · ${job.from.slice(0, 7)} → ${job.to.slice(0, 7)}` : ''),
    job.error ? h('p', { class: 'error' }, job.error) : null,
    job.note ? banner(job.note, 'warn') : null,
    h('ul', { class: 'list' }, job.steps.map((step) => h('li', { class: 'step' },
      h('div', { class: 'actions' }, badge(step.status, KIND[step.status]), h('b', null, step.name)),
      step.output ? h('pre', null, step.output) : null))));
}

export async function updatesPage() {
  let data = await call('GET', '/update');
  const bootId = data.boot.id;
  const view = h('div');
  let watching = false;

  // Follows a running update or restart until it finishes or the new server answers.
  async function watch(restartExpected) {
    watching = true;
    const started = Date.now();
    let restartSince = restartExpected ? started : null;
    let message = restartExpected ? 'Restarting the server…' : null;
    render(message);
    while (view.isConnected && Date.now() - started < GIVE_UP_MS) {
      await new Promise((resolve) => { setTimeout(resolve, POLL_MS); });
      try {
        data = await call('GET', '/update');
        if (data.boot.id !== bootId) {
          watching = false;
          toast('The server restarted');
          render();
          return;
        }
        if (data.job?.restarting && data.job.status === 'succeeded') restartSince ??= Date.now();
        else if (!restartSince && data.job?.status !== 'running') break;
        message = restartSince ? 'Restarting the server…' : 'Updating…';
      } catch (err) {
        if (err.status === 401) return;
        restartSince ??= Date.now();
        message = 'Waiting for the server to come back…';
      }
      if (restartSince && Date.now() - restartSince > RESTART_LIMIT_MS) {
        watching = false;
        render(null, 'The server has not restarted. Check its logs on the server.');
        return;
      }
      render(message);
    }
    watching = false;
    render();
  }

  const askPassword = (title, note, submit, url, restartExpected) => dialog({
    title,
    submit,
    body: [h('p', null, note),
      field('Your password', h('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' }))],
    onSubmit: async (form) => {
      await call('POST', url, { password: form.get('password') });
      watch(restartExpected);
    },
  });

  const update = () => askPassword('Install the update?',
    `This backs up the database, downloads ${data.repository.behind} new commit(s), installs packages if they changed, updates the database${data.supervisor ? ' and restarts the server. Applications cannot reach it for a few seconds.' : '. You must then restart the server yourself.'}`,
    'Update', '/update/apply', false);
  const restartServer = () => askPassword('Restart the server?',
    'Applications and the console cannot reach it for a few seconds.', 'Restart', '/update/restart', true);

  function render(progress = null, problem = null) {
    const repo = data.repository;
    const running = watching || data.busy;
    const canUpdate = data.allowed && repo.ok && repo.upstream && repo.behind > 0 && !repo.dirty.length && !repo.ahead;
    const checkButton = button('Check for updates', run(async (e) => {
      e.target.disabled = true;
      try {
        data = await call('POST', '/update/check');
        toast(data.repository.behind ? `${data.repository.behind} update(s) available` : 'Up to date');
      } finally {
        render();
      }
    }), '', 'search');
    const updateButton = button('Update', update, 'primary', 'download');
    const restartButton = button('Restart', restartServer, 'danger', 'clock');
    checkButton.disabled = running || !repo.ok || !repo.upstream;
    updateButton.disabled = running || !canUpdate;
    restartButton.disabled = running || !data.allowed || !data.supervisor;

    let state = badge('unknown');
    if (repo.ok && repo.upstream) {
      if (repo.behind) state = badge(`${repo.behind} update(s) available`, 'warn');
      else state = badge(data.lastChecked ? 'up to date' : 'not checked yet', data.lastChecked ? 'ok' : '');
    }
    const rows = [
      ['Status', state],
      ['Installed version', repo.current ? `${repo.current.short} · ${repo.current.subject}` : 'unknown'],
      ['Committed', date(repo.current?.date)],
      ['Branch', repo.branch ? `${repo.branch}${repo.upstream ? ` → ${repo.upstream}` : ''}` : '—'],
      ['Remote', repo.remote || '—'],
      ['Last checked', date(data.lastChecked)],
      ['Running since', date(data.boot.startedAt)],
      ['Restarted by', data.supervisor || 'nothing detected'],
    ];

    view.replaceChildren(...[
      header('Updates', {
        sub: 'Update this server from its Git repository, or restart it.',
        actions: [checkButton, updateButton, restartButton],
      }),
      progress ? banner(progress, 'warn') : null,
      problem ? banner(problem, 'warn') : null,
      data.allowed ? null : banner('Updating and restarting from the console are turned off. To allow them, set ALLOW_WEB_UPDATE=true in .env and restart the server.'),
      repo.problem ? banner(repo.problem, 'warn') : null,
      repo.dirty?.length ? banner(`Updating is blocked: these files were changed on the server: ${repo.dirty.join(', ')}`, 'warn') : null,
      repo.ahead ? banner('Updating is blocked: the server has commits that the remote does not.', 'warn') : null,
      data.supervisor ? null : banner('No process manager (PM2 or systemd) was detected, so Restart is unavailable and an update needs a manual restart.'),
      data.restartNeeded && !running ? banner('The code on disk is newer than the running server. Restart to apply it.', 'warn') : null,
      panel('This server', h('div', { class: 'table-wrap' }, h('table', null, h('tbody', null,
        rows.map(([name, value]) => h('tr', null, h('th', { scope: 'row' }, name), h('td', { class: 'wide' }, value))))))),
      repo.incoming?.length ? panel('Incoming changes', dataTable({
        rows: repo.incoming,
        columns: [
          { label: 'Commit', value: (c) => c.short, cell: (c) => h('code', null, c.short) },
          { label: 'Change', value: (c) => c.subject, wide: true },
          { label: 'Author', value: (c) => c.author },
          { label: 'Date', value: (c) => c.date, cell: (c) => date(c.date) },
        ],
      })) : null,
      panel('Last update', jobView(data.job)),
    ].filter(Boolean));
  }

  render();
  // An update started elsewhere (or before a reload) is picked up here.
  if (data.job?.status === 'running') setTimeout(() => watch(false), 0);
  return view;
}
