'use strict';

const SLOW_AFTER = 2000;   // ms until the page says that the service is slow
const GIVE_UP_AFTER = 15000;
const ROWS = 50;

const byId = (id) => document.getElementById(id);
const page = {
  form: byId('opener'), token: byId('token'), refresh: byId('refresh'),
  error: byId('error'), problem: byId('problem'), problemTitle: byId('problem-title'),
  problemText: byId('problem-text'), status: byId('status'),
  welcome: byId('welcome'), loading: byId('loading'), fleet: byId('fleet'),
  readAt: byId('read-at'), ecosystem: byId('ecosystem'), list: byId('list'), count: byId('count'),
  columns: byId('columns'), exposures: byId('exposures'), listLoading: byId('list-loading'),
  nothing: byId('nothing'), nothingTitle: byId('nothing-title'), nothingText: byId('nothing-text'),
};

// Where each figure of GET /summary goes.
const FIGURES = {
  day: ['day', 'summary-day'],
  risk: ['risk', 'summary-risk'],
  exploited_open: ['exploited', 'summary-exploited-open'],
  overdue: ['overdue', 'summary-overdue'],
  open_exposures: ['open', 'summary-open-exposures'],
};

let token = null;    // the token last opened, until it is refused; kept here only
let latest = null;   // the AbortController of the latest read: older ones are ignored

class WrongToken extends Error {}
class ServiceProblem extends Error {}

// --- reading

async function get(path, headers, signal) {
  const response = await fetch(path, { headers, signal, cache: 'no-store', credentials: 'omit' });
  if (response.status === 401 || response.status === 403) throw new WrongToken();
  if (!response.ok) throw new ServiceProblem(`The service answered with status ${response.status}.`);
  const text = await response.text();
  try {
    // Days can be larger than a JavaScript number holds exactly: read long
    // integers as text. No string in these answers holds a comma or a brace.
    return JSON.parse(text.replace(/:(\d{16,})(?=[,}])/g, ':"$1"'));
  } catch {
    throw new ServiceProblem('The service gave an answer this page cannot read.');
  }
}

// read gets the fleet and shows it, unless a later read has started. kind says
// what to clear meanwhile: 'open' everything, 'refresh' all figures and rows,
// 'filter' the rows.
async function read(kind, withToken) {
  if (latest) latest.abort();
  const mine = latest = new AbortController();
  token = withToken; // at once, so that Refresh never goes back to an older one
  const timers = [
    setTimeout(() => showSlow(), SLOW_AFTER),
    setTimeout(() => mine.abort(), GIVE_UP_AFTER),
  ];
  const ecosystem = page.ecosystem.value;
  showLoading(kind);
  try {
    let headers;
    try {
      headers = new Headers({ Authorization: `Bearer ${withToken}` });
    } catch {
      throw new WrongToken(); // it has characters that no header can carry
    }
    const query = new URLSearchParams({ limit: ROWS });
    if (ecosystem) query.set('ecosystem', ecosystem);
    const [summary, listed] = await Promise.all([
      get('/summary', headers, mine.signal),
      get(`/exposures?${query}`, headers, mine.signal),
    ]);
    if (mine !== latest) return;
    showFleet(summary, listed, ecosystem);
  } catch (failure) {
    if (mine !== latest) return;
    if (failure instanceof WrongToken) {
      token = null;
      showWrongToken('This is not the ops token, so nothing is shown. Check it and open again.');
    } else {
      showProblem(failure);
    }
  } finally {
    timers.forEach(clearTimeout);
    if (mine === latest) mine.abort(); // the other request, when one has failed
  }
}

// --- showing

function showOnly(section) {
  for (const one of [page.welcome, page.loading, page.fleet]) one.hidden = one !== section;
}

function clearNotices() {
  page.error.hidden = true;
  page.error.textContent = '';
  page.problem.hidden = true;
  page.token.removeAttribute('aria-invalid');
  for (const note of document.querySelectorAll('.slow')) note.hidden = true;
}

function clearFigures() {
  for (const [place] of Object.values(FIGURES)) byId(place).replaceChildren();
  byId('exploited-figure').classList.remove('alarm');
  page.readAt.textContent = '';
}

function clearRows() {
  page.exposures.replaceChildren();
  page.count.textContent = '';
  page.nothing.hidden = true;
  page.columns.hidden = true;
}

function showLoading(kind) {
  const inPlace = kind !== 'open' && !page.fleet.hidden;
  // Keep the height, so that the page does not jump while the rows are away.
  page.list.style.minHeight = inPlace ? `${page.list.offsetHeight}px` : '';
  clearNotices();
  clearRows();
  if (kind !== 'filter') clearFigures();
  page.listLoading.hidden = !inPlace;
  showOnly(inPlace ? page.fleet : page.loading);
  page.status.textContent = 'Reading the fleet';
}

function showSlow() {
  for (const note of document.querySelectorAll('.slow')) note.hidden = false;
  page.status.textContent = 'The service is taking longer than usual. Still waiting.';
}

function clearFleet() {
  clearNotices();
  clearRows();
  clearFigures();
  page.status.textContent = '';
  page.refresh.disabled = token === null;
}

function showWrongToken(message) {
  clearFleet();
  showOnly(page.welcome);
  page.error.textContent = message;
  page.error.hidden = false;
  page.token.setAttribute('aria-invalid', 'true');
  page.token.focus();
}

function showProblem(failure) {
  clearFleet();
  showOnly(null);
  if (failure instanceof ServiceProblem) {
    page.problemTitle.textContent = 'The service could not give the fleet';
    page.problemText.textContent = `${failure.message} Choose Refresh to try again.`;
  } else {
    const late = failure.name === 'AbortError';
    page.problemTitle.textContent = late ? 'The service did not answer in time' : 'The service cannot be reached';
    page.problemText.textContent = 'Nothing is shown, because it could be out of date. Choose Refresh to try again.';
  }
  page.problem.hidden = false;
}

function element(name, className, text) {
  const made = document.createElement(name);
  if (className) made.className = className;
  if (text !== undefined) made.textContent = text;
  return made;
}

function tagged(made, testid) {
  made.dataset.testid = testid;
  return made;
}

function showFleet(summary, listed, ecosystem) {
  clearNotices();
  clearRows();
  for (const [field, [place, testid]] of Object.entries(FIGURES)) {
    byId(place).replaceChildren(tagged(element('span', '', String(summary[field])), testid));
  }
  byId('exploited-figure').classList.toggle('alarm', summary.exploited_open > 0);
  page.readAt.textContent = `Read at ${new Date().toLocaleTimeString('en-GB')}.`;

  const rows = listed.exposures;
  page.exposures.replaceChildren(...rows.map((one) => exposureRow(one, summary.day)));
  page.columns.hidden = rows.length === 0;
  page.nothing.hidden = rows.length > 0;
  if (rows.length === 0 && ecosystem) {
    page.nothingTitle.textContent = `Nothing open in ${ecosystem}`;
    page.nothingText.textContent = 'No deployment is exposed through a package of this ecosystem. Choose another one to see the rest.';
  } else if (rows.length === 0) {
    page.nothingTitle.textContent = 'Nothing is open';
    page.nothingText.textContent = 'No deployment runs a version that a published advisory covers.';
  } else {
    page.count.textContent = countText(rows.length, listed.has_more, ecosystem);
  }
  page.listLoading.hidden = true;
  page.list.style.minHeight = '';
  page.refresh.disabled = false;
  showOnly(page.fleet);
  page.status.textContent = `Fleet read, day ${summary.day}. ${page.count.textContent || page.nothingTitle.textContent}`;
}

function countText(shown, more, ecosystem) {
  const where = ecosystem ? ` in ${ecosystem}` : '';
  if (more) return `The first ${shown} exposures${where}, by deployment and then advisory. There are more.`;
  return `${shown} ${shown === 1 ? 'exposure' : 'exposures'}${where}, by deployment and then advisory.`;
}

function exposureRow(one, day) {
  const id = `exposure-${one.deployment_id}/${one.advisory_id}`;
  const row = tagged(element('div', 'row'), id);
  row.setAttribute('role', 'row');

  // The label is for narrow screens, where there are no column headers.
  const cell = (label, ...content) => {
    const made = element('div', 'cell');
    made.setAttribute('role', 'cell');
    made.append(element('span', 'label', label), ...content);
    row.append(made);
  };
  cell('Deployment', element('span', 'name', one.deployment_id));
  cell('Advisory', element('span', 'name', one.advisory_id));
  cell('Package', tagged(element('span', 'name', `${one.ecosystem} ${one.package}`), `${id}-package`));
  cell('Version', tagged(element('span', 'name', one.version), `${id}-version`));
  cell('Fix by day', tagged(element('span', 'fix', String(one.fix_by)), `${id}-due`),
    one.accepted_until === null ? element('span', 'when', untilText(one.fix_by, day))
      : tagged(element('span', 'when', `accepted until day ${one.accepted_until}`), `${id}-accepted`));

  const state = one.exploited ? 'exploited' : one.overdue ? 'overdue' : 'open';
  const badge = element('span', `state ${state}`);
  const mark = element('span', 'mark');
  mark.setAttribute('aria-hidden', 'true');
  badge.append(mark, tagged(element('span', '', state), `${id}-state`));
  cell('State', badge);
  return row;
}

function untilText(fixBy, day) {
  const left = BigInt(fixBy) - BigInt(day);
  const days = (n) => `${n} ${n === 1n ? 'day' : 'days'}`;
  if (left === 0n) return 'today';
  return left > 0n ? `in ${days(left)}` : `${days(-left)} late`;
}

// --- what the person does

page.form.addEventListener('submit', (event) => {
  event.preventDefault();
  const given = page.token.value;
  if (given.trim() === '') {
    if (latest) latest.abort();
    latest = null;
    token = null;
    showWrongToken('Enter the ops token to open the fleet.');
    return;
  }
  read('open', given);
});
page.refresh.addEventListener('click', () => read('refresh', token));
page.ecosystem.addEventListener('change', () => read('filter', token));
