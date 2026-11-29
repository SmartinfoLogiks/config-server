/* Small single-series charts built from HTML elements. */
import { h, number, emptyState } from './core.js';

function niceMax(value) {
  if (value <= 4) return 4;
  const unit = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 4, 5, 10].map((m) => m * unit).find((m) => m >= value);
}

const shortDay = (day) => new Date(`${day}T00:00:00Z`)
  .toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });

// Daily counts as columns, with a hover/focus readout and a table view.
export function columnChart(series, field, noun) {
  const values = series.map((d) => d[field]);
  const max = niceMax(Math.max(...values, 0));
  const tip = h('div', { class: 'tooltip', hidden: true });
  const wrap = h('div', { class: 'chart' });
  const show = (column, d) => {
    tip.replaceChildren(h('b', null, number(d[field])), `${noun} · ${shortDay(d.day)}`);
    tip.hidden = false;
    const x = column.offsetLeft + column.parentElement.offsetLeft + column.offsetWidth / 2;
    tip.style.left = `${Math.min(Math.max(x, 70), wrap.clientWidth - 70)}px`;
  };
  const hide = () => { tip.hidden = true; };
  const plot = h('div', { class: 'plot' }, [1, 0.5].map((f) => {
    const line = h('div', { class: 'gridline' });
    line.style.bottom = `${f * 100}%`;
    return line;
  }), series.map((d) => {
    const bar = h('div', { class: 'bar' });
    bar.style.height = d[field] ? `max(2px, ${(d[field] / max) * 100}%)` : '0';
    const column = h('button', {
      type: 'button',
      class: 'col',
      'aria-label': `${shortDay(d.day)}: ${d[field]} ${noun}`,
      onpointerenter: () => show(column, d),
      onpointerleave: hide,
      onfocus: () => show(column, d),
      onblur: hide,
    }, bar);
    return column;
  }));
  const ticks = [max, max / 2, 0].map((v, i) => {
    const tick = h('span', { class: 'tick' }, number(v));
    tick.style.top = `${i * 80}px`;
    return tick;
  });
  wrap.append(...ticks, plot, tip,
    h('div', { class: 'axis' }, h('span', null, shortDay(series[0].day)), h('span', null, shortDay(series.at(-1).day))),
    h('details', null, h('summary', null, 'Show as table'), h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Day (UTC)'), h('th', { class: 'num' }, noun))),
      h('tbody', null, series.map((d) => h('tr', null, h('td', null, d.day), h('td', { class: 'num' }, number(d[field])))))))));
  return wrap;
}

// Ranked horizontal bars with the value printed at the end.
export function barList(items, format = number, emptyText = 'No data yet.') {
  if (!items.length) return emptyState(emptyText);
  const max = Math.max(...items.map((i) => i.value), 1);
  return h('div', null, items.map((item) => {
    const fill = h('div', { class: 'fill' });
    fill.style.width = `${(item.value / max) * 100}%`;
    return h('div', { class: 'hbar' }, h('span', { class: 'name', title: item.label }, item.label),
      h('div', { class: 'track' }, fill), h('span', { class: 'mono' }, format(item.value)));
  }));
}

// A share of a limit. `severity` is 'warn', 'bad' or ''.
export function meter(value, max, label, severity = '') {
  const fill = h('div');
  fill.style.width = `${max ? Math.min((value / max) * 100, 100) : 0}%`;
  return h('div', {
    class: `meter ${severity}`, role: 'meter', 'aria-label': label,
    'aria-valuenow': value, 'aria-valuemin': 0, 'aria-valuemax': max,
  }, fill);
}
