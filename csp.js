// CSP3 parsing and matching for parser-inserted external script elements,
// with Chromium compatibility where its implementation differs (see README).
// https://www.w3.org/TR/2026/WD-CSP3-20261208/#matching-algorithms
// Targets are validated absolute HTTPS URLs on the default port, matching the
// bundled dataset. This checks sources, not whether a gadget executes.
const trimASCII = value => value.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '');
const words = value => trimASCII(value).split(/[\t\n\f\r ]+/).filter(Boolean);
const lower = value => value.replace(/[A-Z]/g, letter => letter.toLowerCase());
const has = (object, key) => Object.hasOwn(object, key);
const unique = values => [...new Set(values)];

const knownDirectives = new Set([
  'default-src', 'script-src', 'script-src-elem', 'script-src-attr',
  'child-src', 'connect-src', 'font-src', 'frame-src', 'fenced-frame-src', 'img-src',
  'manifest-src', 'media-src', 'object-src', 'style-src', 'style-src-elem',
  'style-src-attr', 'worker-src', 'base-uri', 'sandbox', 'form-action',
  'frame-ancestors', 'report-uri', 'report-to', 'upgrade-insecure-requests',
  'block-all-mixed-content', 'require-trusted-types-for', 'trusted-types'
]);
const keywords = new Set([
  "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'wasm-unsafe-eval'", "'wasm-eval'",
  "'strict-dynamic'", "'unsafe-hashes'", "'report-sample'", "'strict-dynamic-url'",
  "'inline-speculation-rules'", "'trusted-types-eval'", "'report-sha256'",
  "'report-sha384'", "'report-sha512'"
]);
const noncePattern = /^'nonce-([a-z0-9+/_-]+={0,2})'$/i;
const hashPattern = /^'(?:(url|eval)-)?(sha-?256|sha-?384|sha-?512|ed25519)-([a-z0-9+/_-]+={0,2})'$/i;
const decodeHash = value => {
  // Chromium's Base64UrlDecode(IGNORE_PADDING) also completes partial padding.
  value = value.replace(/-/g, '+').replace(/_/g, '/');
  try { return atob(value.padEnd(Math.ceil(value.length / 4) * 4, '=')); }
  catch { return null; }
};
const pchar = "(?:[a-z0-9\\-._~!$&'()*+=:@]|%[a-f0-9]{2})";
const hostPattern = new RegExp(
  '^(?:([a-z][a-z0-9+.-]*):\\/\\/)?' +
  '(\\*|(?:\\*\\.)?[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.?)' +
  '(?::(\\*|[0-9]+))?' +
  '(/[\\x21-\\x2b\\x2d-\\x3a\\x3c-\\x7e]*)?$', 'i'
);
const specPathPattern = new RegExp('^(?:/(?:' + pchar + '+(?:/' + pchar + '*)*)?)?$', 'i');

export function parseSource(token) {
  if (token === '*') return { type: 'wildcard' };
  if (keywords.has(lower(token))) return { type: 'keyword', value: lower(token) };
  const nonce = token.match(noncePattern);
  if (nonce) return { type: 'nonce', value: nonce[1] };
  const hash = token.match(hashPattern);
  if (hash) return decodeHash(hash[3]) === null ? null : {
    type: hash[1] ? `${lower(hash[1])}-hash` : 'hash',
    algorithm: lower(hash[2]).replace('-', ''), value: hash[3]
  };
  if (/^[a-z][a-z0-9+.-]*:$/i.test(token)) {
    return { type: 'scheme', scheme: lower(token.slice(0, -1)) };
  }
  const host = token.match(hostPattern);
  if (host?.[3] && host[3] !== '*' && Number(host[3]) > 2147483647) return null;
  return host ? {
    type: 'host', scheme: host[1] ? lower(host[1]) : null,
    host: lower(host[2]), port: host[3] ?? null,
    // Chromium accepts non-grammar paths and discards query/fragment parts,
    // but only when a slash introduced the path (host?query stays invalid).
    path: (host[4] ?? '').split(/[?#]/)[0],
    nonStandardPath: !specPathPattern.test(host[4] ?? '')
  } : null;
}

function parsePolicy(value, disposition, warnings) {
  const directives = Object.create(null);
  const seen = new Set();
  for (const part of value.split(';')) {
    const token = trimASCII(part);
    if (!token) continue;
    const [rawName, ...sources] = words(token);
    const name = lower(rawName);
    if (!knownDirectives.has(name)) {
      warnings.push(`Unknown rule ${rawName} ignored.`);
      continue;
    }
    if (seen.has(name)) {
      warnings.push(`Duplicate ${name} ignored. The first entry takes priority.`);
      continue;
    }
    // Chromium reserves the first name before validating its value. An
    // invalid value discards that directive, but not its duplicate marker.
    seen.add(name);
    if (/[^\t\n\f\r \x21-\x7e]/.test(token)) {
      warnings.push(`Unsupported characters in ${name}. The entire rule is ignored.`);
      continue;
    }
    directives[name] = sources;
    if (name.endsWith('-src') || ['script-src-elem', 'script-src-attr', 'style-src-elem', 'style-src-attr', 'base-uri', 'form-action', 'frame-ancestors'].includes(name)) {
      for (const source of sources) {
        const parsedSource = parseSource(source);
        if (keywords.has(`'${lower(source)}'`)) warnings.push(`${name} includes '${source}' but this keyword requires quotes. It is currently treated as a hostname.`);
        if (!parsedSource) warnings.push(`Invalid source ${source} in ${name} ignored.`);
        if (parsedSource?.nonStandardPath) warnings.push(`Chromium accepts ${source} but ignores any ?query or #fragment.`);
        if (knownDirectives.has(lower(source))) warnings.push(`Possible missing semicolon before ${source}.`);
      }
      if (sources.some(source => lower(source) === "'none'") &&
        sources.some(source => !["'none'", "'report-sample'"].includes(lower(source)))) {
        warnings.push(`'none' in ${name} is ignored when other values are present.`);
      }
    }
  }
  return { directives, disposition, recognized: seen.size > 0 };
}

// Read only the header section, never a response body. Obsolete HTTP folding
// is unfolded, but not confused with Chromium's separate display format.
function readHeaders(input) {
  let lines = input.split(/\r\n|\n|\r/);
  const first = lines.findIndex(line => trimASCII(line));
  lines = first < 0 ? [] : lines.slice(first);
  const indent = lines[0]?.match(/^[\t ]*/)[0].length ?? 0;
  lines = lines.map(line => line.slice(Math.min(indent, line.match(/^[\t ]*/)[0].length)));
  const hasStatus = /^HTTP\/\S+[\t ]+\d{3}\b/i.test(lines[0] ?? '');
  if (hasStatus) lines = lines.slice(1);
  const fields = [];
  let current = null;
  for (const line of lines) {
    if (!trimASCII(line)) break;
    if (/^[\t ]/.test(line) && current) {
      current.value += ` ${trimASCII(line)}`;
      continue;
    }
    const field = line.match(/^([!#$%&'*+\-.^_`|~a-z0-9]+):[\t ]*(.*)$/i);
    if (!field) break;
    current = { name: lower(field[1]), value: field[2] };
    fields.push(current);
  }
  return {
    fields: fields.filter(field => ['content-security-policy', 'content-security-policy-report-only'].includes(field.name)),
    headerBlock: hasStatus || fields.some(field => !knownDirectives.has(field.name))
  };
}

export function parseInput(input) {
  const warnings = [];
  const { fields, headerBlock } = readHeaders(input);
  let policies = [];
  let format = 'policy';
  if (fields.length) {
    format = 'headers';
    policies = fields.flatMap(field => field.value.split(',').map(value =>
      parsePolicy(value, field.name.endsWith('-report-only') ? 'report' : 'enforce', warnings)
    ));
  } else {
    const displayBlocks = input.replace(/\r\n?/g, '\n').split(/\n[\t ]*\n/).map(block =>
      block.split(/[;\n]+/).map(trimASCII).filter(Boolean)
        .map(line => line.match(/^([a-z0-9-]+)[\t ]*:[\t ]*(.*)$/i))
    ).filter(lines => lines.length);
    // Recognize the display format in its first block, never from text
    // appearing after an unrelated HTTP header section's body boundary.
    const chromium = displayBlocks.length > 0 && displayBlocks.every(lines => lines.every(Boolean)) &&
      displayBlocks[0].some(line => knownDirectives.has(lower(line[1])));
    if (chromium) {
      format = 'chromium';
      // A blank line preserves a boundary between separately copied policies.
      policies = displayBlocks.map(lines => {
        const value = lines.map(([, name, sources]) => `${name} ${sources.replace(/,/g, ' ')}`).join(';');
        return parsePolicy(value, 'enforce', warnings);
      });
    } else {
      policies = input.split(',').map(value => parsePolicy(value, 'enforce', warnings));
      if (headerBlock || !policies.some(policy => policy.recognized)) {
        const sources = words(input);
        // Lone hostnames/filenames are ambiguous: prefer literal text search.
        const clearSourceList = sources.length > 0 &&
          (sources.length > 1 || /^(?:['*]|[a-z][a-z0-9+.-]*:)/i.test(sources[0])) &&
          sources.every(source => {
            const parsedSource = parseSource(source);
            return parsedSource && (parsedSource.type !== 'host' || /[.*:/]/.test(source) || keywords.has(`'${lower(source)}'`));
          });
        if (!clearSourceList) return { isPolicy: false, policies: [], warnings: [], format: 'text' };
        format = 'sources';
        warnings.length = 0;
        policies = [parsePolicy(`script-src ${input}`, 'enforce', warnings)];
      }
    }
  }
  return { isPolicy: true, policies, warnings: unique(warnings), format };
}

export function effectiveSources(policy, directive = 'script-src-elem') {
  const name = [directive, 'script-src', 'default-src'].find(key => has(policy.directives, key));
  // null is unrestricted; [] is a present but empty source list (blocks all).
  return name === undefined ? null : policy.directives[name];
}

export function parsePageURL(value) {
  if (!value.trim()) return null;
  const url = new URL(value.trim());
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new Error('Enter an HTTP(S) page URL without a username or password.');
  }
  return url;
}

export function hostMatches(pattern, host) {
  // Chromium also accepts IPv4 host sources, unlike the current CSP3 draft.
  // Literal IPv6 source syntax is rejected by parseSource; '*' can match it.
  host = lower(host);
  return pattern === '*' || (pattern.startsWith('*.') ? host.endsWith(pattern.slice(1)) : pattern === host);
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
function percentDecode(value) {
  const bytes = value.replace(/%([a-f0-9]{2})/gi, (_, byte) => String.fromCharCode(parseInt(byte, 16)));
  // DecodeUrlMode::kUtf8OrIsomorphic falls back for the entire path, not
  // individual malformed sequences. Preserve a leading UTF-8 BOM as data.
  try { return utf8.decode(Uint8Array.from(bytes, char => char.charCodeAt(0))); }
  catch { return bytes; }
}
export function pathMatches(source, target) {
  if (!source) return true;
  // Chromium decodes the whole path before comparing (including %2F),
  // whereas the CSP3 draft splits segments before percent-decoding.
  source = percentDecode(source);
  target = percentDecode(target);
  return source.endsWith('/') ? target.startsWith(source) : source === target;
}

const result = (status, warnings = []) => ({ status, warnings });
const rank = { blocked: 0, redirect: 1, match: 2 };
function best(results) {
  return results.reduce((a, b) => rank[b.status] > rank[a.status] ? b : a, result('blocked'));
}

// url has already passed extractScripts' HTTPS/default-port validation.
export function matchSource(token, url, pageURL = null) {
  const source = parseSource(token);
  if (!source) return result('blocked');
  if (source.type === 'wildcard') return result('match');
  if (source.type === 'scheme') return result(['http', 'https'].includes(source.scheme) ? 'match' : 'blocked');
  if (source.type === 'keyword' && source.value === "'self'") {
    // Without an explicitly supplied origin, silently ignore this source.
    return result(pageURL && pageURL.hostname === url.hostname && pageURL.port === '' ? 'match' : 'blocked');
  }
  if (source.type !== 'host' || !hostMatches(source.host, url.hostname)) return result('blocked');
  // Inherit the supplied page scheme, or silently assume HTTPS.
  const sourceScheme = source.scheme ?? pageURL?.protocol.slice(0, -1) ?? 'https';
  if (!['http', 'https'].includes(sourceScheme)) return result('blocked');
  // For an HTTPS/default-port target, Chromium permits omitted/*/443 ports,
  // plus 80 only with an HTTP scheme upgrade.
  if (!(source.port === null || source.port === '*' || Number(source.port) === 443 ||
    (Number(source.port) === 80 && sourceScheme === 'http'))) return result('blocked');
  const wrongPath = !pathMatches(source.path, url.pathname);
  const warnings = wrongPath ? ['Path not allowed directly. A script accessed through a redirect will ignore path checks, so an open redirect is required for this payload.'] : [];
  return result(wrongPath ? 'redirect' : 'match', warnings);
}

function sandboxBlocks(policy) {
  return policy.disposition === 'enforce' && has(policy.directives, 'sandbox') &&
    !policy.directives.sandbox.some(value => lower(value) === 'allow-scripts');
}

export function allowsAllInline(policies, directive) {
  return !policies.some(sandboxBlocks) && policies.every(policy => {
    const sources = effectiveSources(policy, directive);
    return sources === null || (sources.some(source => lower(source) === "'unsafe-inline'") &&
      !sources.some(source => ['nonce', 'hash'].includes(parseSource(source)?.type) || lower(source) === "'strict-dynamic'"));
  });
}

export function analyzePolicy(parsed, pageURL = null) {
  const enforced = parsed.policies.filter(policy => policy.disposition === 'enforce');
  const reported = parsed.policies.filter(policy => policy.disposition === 'report');
  const preview = enforced.length === 0 && reported.length > 0;
  // Report-only policies never narrow an enforced policy. Only preview them
  // hypothetically when no enforced policy was supplied.
  const policies = preview ? reported : enforced;
  const warnings = [...parsed.warnings];
  const blockers = [];
  if (reported.length) warnings.push(preview
    ? 'Report-only: not enforced. Results show what these rules would allow if enforced.'
    : 'Report-only rules are not enforced and do not affect these results.');
  if (policies.length > 1) warnings.push('Multiple policies combine in the strictest way possible');
  const lists = policies.map(policy => effectiveSources(policy));
  for (const list of lists) {
    if (list === null) continue;
    const sources = list.map(parseSource).filter(Boolean);
    if (sources.some(source => source.value === "'strict-dynamic'")) {
      blockers.push("'strict-dynamic' disables URL allowlists for injected script tags.");
    } else if (!sources.some(source => ['wildcard', 'scheme', 'host'].includes(source.type) || source.value === "'self'")) {
      blockers.push("One script rule has no allowed URLs. Nonce/hash permissions can't be checked from URLs alone.");
    }
  }
  if (policies.some(sandboxBlocks)) blockers.push('sandbox blocks all scripts without allow-scripts.');
  if (preview) warnings.push(...blockers);
  if (lists.some(list => list?.some(token => {
    const source = parseSource(token);
    return source?.type === 'host' && (source.port === '80' || /^\d+\.\d+\.\d+\.\d+$/.test(source.host));
  }))) warnings.push('IP/port matching follows Chromium.');
  if (lists.some(list => list?.some(token => /%2f/i.test(parseSource(token)?.path ?? '')))) warnings.push('Chromium treats %2F as / in paths.');
  if (lists.some(list => list?.some(token => ['ws', 'wss'].includes(parseSource(token)?.scheme)))) warnings.push('ws: and wss: do not allow HTTPS scripts.');
  if (lists.some(list => list?.some(token => ['url-hash', 'eval-hash'].includes(parseSource(token)?.type) || lower(token) === "'strict-dynamic-url'"))) warnings.push('Experimental script-loading rules are not checked. Results assume default browser settings.');
  const inline = [['script-src-elem', 'inline scripts'], ['script-src-attr', 'event handlers']]
    .filter(([directive]) => allowsAllInline(policies, directive)).map(([, description]) => description);
  if (inline.length) warnings.push(`These policies already allow ${inline.join(' and ')}. A URL-based payload is likely not needed.`);
  const originRelevant = blockers.length === 0 && lists.some(list => list?.some(token => {
    const source = parseSource(token);
    return source?.value === "'self'" || (source?.type === 'host' && source.scheme === null);
  }));
  return { policies, preview, pageURL, originRelevant, warnings: unique(warnings), blockers: preview ? [] : unique(blockers) };
}

// Parse untrusted dataset HTML only in an inert template. Never insert its
// content into the live document: scripts, handlers and resource loads stay inert.
export function extractScripts(code, document) {
  const template = document.createElement('template');
  template.innerHTML = code;
  const warnings = [];
  const elements = [...template.content.querySelectorAll('script[src]')];
  const scripts = elements.flatMap(script => {
    const src = trimASCII(script.getAttribute('src'));
    try {
      // No base URL or browser URL-repair heuristics: relative URLs and
      // unsupported target shapes must never become source matches.
      if (!/^https:\/\/[^/\\]/i.test(src) || /[\x00-\x20\\]/.test(src)) throw new Error();
      const url = new URL(src);
      if (url.port) throw new Error();
      return [url];
    } catch {
      warnings.push(`Payload skipped: script src ${JSON.stringify(src)} must be a full, valid HTTPS URL on port 443.`);
      return [];
    }
  });
  if (!elements.length) warnings.push('Payload skipped: no <script src> URL found.');
  return { scripts, warnings: unique(warnings) };
}

export function parseTSV(tsv, document) {
  return tsv.replace(/^\uFEFF/, '').split(/\r?\n/).slice(1).flatMap(line => {
    const separator = line.indexOf('\t');
    if (separator < 1) return [];
    const domain = line.slice(0, separator).trim();
    const code = line.slice(separator + 1);
    return [{ domain, code, ...extractScripts(code, document) }];
  });
}

function matchScriptURL(url, analysis) {
  const { policies, pageURL } = analysis;
  const matches = policies.map(policy => {
    if (sandboxBlocks(policy)) return result('blocked');
    const sources = effectiveSources(policy);
    if (sources === null) return result('match');
    if (sources.some(source => lower(source) === "'strict-dynamic'")) return result('blocked');
    return best(sources.map(source => matchSource(source, url, pageURL)));
  });
  if (matches.some(match => match.status === 'blocked')) return result('blocked');
  const status = matches.some(match => match.status === 'redirect') ? 'redirect' : 'match';
  return result(status, matches.flatMap(match => match.warnings));
}

export function matchPayload(item, analysis) {
  if (item.warnings.length) return result('blocked', item.warnings);
  const matches = item.scripts.map(url => matchScriptURL(url, analysis));
  if (matches.some(match => match.status === 'blocked')) return result('blocked');
  const status = matches.some(match => match.status === 'redirect') ? 'redirect' : 'match';
  return result(status, unique(matches.flatMap(match => match.warnings)));
}

export function searchText(items, query) {
  // Ignore case, but keep punctuation and whitespace literal (no regex or fuzzy search).
  const text = query.toLowerCase();
  return items.filter(item => item.domain.toLowerCase().includes(text) || item.code.toLowerCase().includes(text));
}
