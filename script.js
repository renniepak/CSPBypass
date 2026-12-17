import { parseInput, parsePageURL, analyzePolicy, effectiveSources, allowsAllInline, parseTSV, matchPayload, searchText } from './csp.js';

const searchInput = document.getElementById('search');
const originInput = document.getElementById('origin');
const originOptions = document.getElementById('origin-options');
const searchSummary = document.getElementById('search-summary');
const warningsList = document.getElementById('warnings');
const resultsList = document.getElementById('results');
const resultsCount = document.getElementById('resultsCount');
const creditsSpan = document.getElementById('credits');
const copyStatus = document.getElementById('copy-status');
const toast = document.getElementById('toast');
let items = [];
let datasetWarnings = [];
let loaded = false;
let loadError = '';
let debounceTimeout;
let toastTimeout;

function showWarnings(warnings, blockers = []) {
  const entries = [
    ...blockers.map(message => ({ message, blocking: true })),
    ...[...datasetWarnings, ...warnings].map(message => ({ message, blocking: false }))
  ];
  warningsList.replaceChildren(...entries.map(({ message, blocking }) => {
    const li = document.createElement('li');
    li.className = blocking ? 'result-warning result-blocker' : 'result-warning';
    if (blocking) {
      const label = document.createElement('strong');
      label.textContent = 'Allowlist-based payloads blocked: ';
      li.append(label);
    }
    li.append(document.createTextNode(message));
    return li;
  }));
}

function showScriptSources(analysis) {
  const lists = analysis.policies.map(policy => effectiveSources(policy));
  const sources = [...new Set(lists.flatMap(list => list ?? []))];
  searchSummary.textContent = analysis.preview ? 'Report-only preview (NOT enforced). ' : '';
  searchSummary.append('Script sources: ');
  if (!sources.length) {
    searchSummary.append(lists.every(list => list === null) ? 'unrestricted' : '(empty list)');
  }
  for (const source of sources) {
    const tag = document.createElement('span');
    tag.className = 'source-tag';
    tag.textContent = source;
    tag.title = source;
    searchSummary.append(tag, ' ');
  }
}

function displayResults(results) {
  resultsCount.textContent = results.length;
  resultsList.replaceChildren(...results.map(({ item, match }) => {
    const li = document.createElement('li');
    const title = document.createElement('strong');
    title.textContent = item.domain;
    li.append(title);
    const code = document.createElement('code');
    code.className = 'code';
    code.textContent = item.code;
    li.append(code);
    if (match?.status === 'redirect') {
      const note = document.createElement('p');
      note.className = 'match-note';
      const link = document.createElement('a');
      link.textContent = 'ignore path checks';
      link.href = 'https://book.jorianwoltjer.com/web/client-side/cross-site-scripting-xss/content-security-policy-csp#redirect-to-unrestricted-path';
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      note.append('Path not allowed directly. A script accessed through a redirect will ', link,
        ', so an open redirect is required for this payload.');
      li.append(note);
    }
    return li;
  }));
  if (!results.length) {
    const empty = document.createElement('li');
    empty.textContent = 'No matching external-script candidates found.';
    resultsList.append(empty);
  }
}

function applySearch() {
  const query = searchInput.value;
  const parsed = parseInput(query);
  const analysis = parsed.isPolicy ? analyzePolicy(parsed) : null;
  originOptions.hidden = !analysis?.originRelevant;
  originInput.removeAttribute('aria-invalid');
  resultsList.replaceChildren();
  resultsCount.textContent = '0';
  showWarnings([]);
  if (!query.trim()) {
    searchSummary.textContent = loaded ? '' : loadError || 'Loading dataset…';
    return;
  }
  if (!loaded) {
    searchSummary.textContent = loadError || 'Loading dataset…';
    return;
  }
  if (!parsed.isPolicy) {
    searchSummary.textContent = `Text search: ${JSON.stringify(query)}`;
    const results = searchText(items, query).map(item => ({ item }));
    displayResults(results);
    if (!results.length) resultsList.firstChild.textContent = 'No text matches found.';
    return;
  }
  try {
    // Keep saved values, but do not let an irrelevant hidden origin block a search.
    if (analysis.originRelevant) analysis.pageURL = parsePageURL(originInput.value);
  } catch {
    originInput.setAttribute('aria-invalid', 'true');
    searchSummary.textContent = 'Invalid protected page origin / URL';
    showWarnings(['Enter an HTTP(S) page URL without a username or password, or leave this field blank.']);
    return;
  }
  const results = items.map(item => ({ item, match: matchPayload(item, analysis) }))
    .filter(({ match }) => match.status !== 'blocked');
  const order = { match: 0, redirect: 1 };
  results.sort((a, b) => order[a.match.status] - order[b.match.status]);
  // Prefer a script example; use a handler only when inline elements are blocked.
  if (allowsAllInline(analysis.policies, 'script-src-elem')) {
    results.unshift({ item: { domain: 'Inline script', code: '<script>alert(1)</script>' } });
  } else if (allowsAllInline(analysis.policies, 'script-src-attr')) {
    results.unshift({ item: { domain: 'Inline event handler', code: '<img src onerror=alert(1)>' } });
  }
  showScriptSources(analysis);
  showWarnings(analysis.warnings, analysis.blockers);
  displayResults(results);
}

function saveSearch() {
  const query = searchInput.value;
  // Preserve existing shared links. Only use structured state when an origin
  // is present, keeping all pasted data in the fragment (never sent to servers).
  const fragment = originInput.value
    ? `?${new URLSearchParams({ q: query, origin: originInput.value })}`
    : encodeURIComponent(query);
  history.replaceState(null, '', `${location.pathname}${location.search}${fragment ? '#' + fragment : ''}`);
}

function restoreSearch() {
  const fragment = location.hash.slice(1);
  if (fragment.startsWith('?q=')) {
    const state = new URLSearchParams(fragment.slice(1));
    searchInput.value = state.get('q');
    originInput.value = state.get('origin') ?? '';
  } else {
    try { searchInput.value = decodeURIComponent(fragment); }
    catch { searchInput.value = fragment; }
    originInput.value = '';
  }
  applySearch();
}

for (const input of [searchInput, originInput]) {
  input.addEventListener('input', () => {
    clearTimeout(debounceTimeout);
    debounceTimeout = setTimeout(() => {
      applySearch();
      saveSearch();
    }, 150);
  });
}
window.addEventListener('hashchange', restoreSearch);

resultsList.addEventListener('click', async event => {
  if (event.target.closest('a')) return;
  const li = event.target.closest('li');
  if (!li || !resultsList.contains(li)) return;
  const code = li.querySelector('.code');
  if (!code) return;
  try {
    // Copy only the original payload, never its status or warning text.
    await navigator.clipboard.writeText(code.textContent);
    li.classList.add('copied');
    setTimeout(() => li.classList.remove('copied'), 800);
    toast.textContent = 'Payload copied 📋';
    copyStatus.textContent = 'Payload copied';
  } catch {
    toast.textContent = 'Could not copy. Select and copy the payload manually.';
  }
  toast.classList.add('show');
  clearTimeout(toastTimeout);
  toastTimeout = setTimeout(() => toast.classList.remove('show'), 2000);
});

async function fetchText(url) {
  const response = await fetch(url, { headers: { Accept: 'application/vnd.github.v3.raw' } });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

restoreSearch();
// Credits must never delay loading the searchable data or installing listeners.
fetchText('https://api.github.com/repos/renniepak/CSPBypass/contents/credits.txt?ref=main')
  .then(text => { creditsSpan.textContent = text.trim().split(/\r?\n/).join(', '); })
  .catch(() => { creditsSpan.textContent = 'See credits.txt on GitHub.'; });
fetchText('https://api.github.com/repos/renniepak/CSPBypass/contents/data.tsv?ref=main')
  .then(text => {
    items = parseTSV(text, document);
    datasetWarnings = items.flatMap(item => item.warnings.map(warning => `${item.domain}: ${warning}`));
    loaded = true;
    applySearch();
  })
  .catch(error => {
    console.error('Error loading dataset:', error);
    loadError = 'Could not load the dataset. Reload the page to retry.';
    applySearch();
  });
