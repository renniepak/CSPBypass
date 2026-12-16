import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { JSDOM } from 'jsdom';
import { chromium } from 'playwright-core';
import { parseInput, analyzePolicy, extractScripts, matchPayload, allowsAllInline } from '../csp.js';

let browser;
let server;
let localURL;
const root = new URL('../', import.meta.url);
const scriptBody = 'window.executed = (window.executed || 0) + 1;';
const hash = createHash('sha256').update(scriptBody).digest('base64');
const document = new JSDOM('').window.document;
const payload = src => extractScripts(`<script src="${src}"></script>`, document);
before(async () => {
    browser = await chromium.launch({
        executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome',
        headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage']
    });
    server = createServer(async (request, response) => {
        const requested = new URL(request.url, 'http://localhost');
        const path = requested.pathname;
        if (path === '/redirect-case') {
            response.writeHead(200, { 'Content-Type': 'text/html', 'Content-Security-Policy': requested.searchParams.get('policy') });
            response.end(`<script src="${requested.searchParams.get('src')}"></script>`);
            return;
        }
        if (path === '/redirect') {
            response.writeHead(302, { Location: requested.searchParams.get('to') }).end();
            return;
        }
        if (path === '/other.js') {
            response.writeHead(200, { 'Content-Type': 'text/javascript' }).end(scriptBody);
            return;
        }
        const files = {
            '/': 'index.html', '/script.js': 'script.js', '/csp.js': 'csp.js',
            '/nested/': 'index.html', '/nested/script.js': 'script.js', '/nested/csp.js': 'csp.js'
        };
        if (!files[path]) { response.writeHead(404).end(); return; }
        response.setHeader('Content-Type', path.endsWith('.js') ? 'text/javascript' : 'text/html');
        response.end(await readFile(new URL(files[path], root)));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    localURL = `http://127.0.0.1:${server.address().port}`;
});
after(async () => {
    await browser?.close();
    if (server) await new Promise(resolve => server.close(resolve));
});

// All remote responses are synthetic. These tests never contact gadget hosts
// or execute real dataset payloads; only the harmless scriptBody above runs.
async function browserCheck({ policy, src, origin = 'https://target.example', attributes = '', report, markup }) {
    const context = await browser.newContext();
    const page = await context.newPage();
    const url = `${origin}/case`;
    await context.route('**/*', async route => {
        const requestURL = route.request().url();
        if (requestURL === url) {
            const headers = { 'content-type': 'text/html' };
            if (policy !== undefined) headers['content-security-policy'] = policy;
            if (report) headers['content-security-policy-report-only'] = report;
            await route.fulfill({ headers, body: markup ?? `<script src="${src}" ${attributes}></script>` });
        } else {
            await route.fulfill({ headers: { 'content-type': 'text/javascript', 'access-control-allow-origin': '*' }, body: scriptBody });
        }
    });
    await page.goto(url, { waitUntil: 'load' });
    const executed = await page.evaluate(() => window.executed || 0);
    await context.close();
    return executed > 0;
}

const cases = [
    { policy: "script-src 'none'", src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://a.example', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https://a.example', src: 'https://b.example/a', allowed: false },
    { policy: 'script-src https://*.a.example', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://*.a.example', src: 'https://x.y.a.example/a', allowed: true },
    { policy: 'script-src https://a.example', src: 'https://a.example:444/a', allowed: false, unsupported: true },
    { policy: 'script-src https://a.example:*', src: 'https://a.example:444/a', allowed: true, unsupported: true },
    { policy: 'script-src https://a.example:443', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src http://a.example', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https:', src: 'http://a.example/a', origin: 'http://target.example', allowed: false, unsupported: true },
    { policy: 'script-src http:', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src ws:', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src wss:', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src a.example', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src a.example', src: 'http://a.example/a', origin: 'http://target.example', allowed: true, unsupported: true },
    { policy: "script-src 'self'", src: 'https://target.example/a', allowed: true },
    { policy: "script-src 'self'", src: 'https://target.example/a', origin: 'http://target.example', allowed: true },
    { policy: "script-src 'self'", src: 'https://other.example/a', allowed: false },
    { policy: 'script-src https://a.example/A', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://a.example/a', src: 'https://a.example/a?x=1&amp;y=2', allowed: true },
    { policy: 'script-src https://a.example/a/', src: 'https://a.example/a/b', allowed: true },
    { policy: 'script-src https://a.example/a/', src: 'https://a.example/ab/b', allowed: false },
    { policy: 'script-src https://a.example/a', src: 'https://a.example/a/b', allowed: false },
    { policy: 'script-src https://a.example/%61', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https://a.example/a%2Fb', src: 'https://a.example/a/b', allowed: true },
    { policy: 'script-src https://a.example/a%2Fb', src: 'https://a.example/a%2fb', allowed: true },
    { policy: 'script-src https://a.example/a%2F', src: 'https://a.example/a/b', allowed: true },
    { policy: 'script-src https://a.example//a', src: 'https://a.example//a', allowed: true },
    { policy: 'script-src https://a.example/%zz', src: 'https://a.example/%zz', allowed: true },
    { policy: 'script-src https://a.example/a?x=1', src: 'https://a.example/b', allowed: false },
    { policy: 'script-src https://a.example/a#x', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https://a.example?x=1', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://a.example:80', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://8.8.8.8', src: 'https://8.8.8.8/a', allowed: true },
    { policy: 'script-src https://*', src: 'https://127.0.0.1/a', allowed: true },
    { policy: 'script-src https://[::1]', src: 'https://[::1]/a', allowed: false },
    { policy: "default-src 'none'; script-src https:", src: 'https://a.example/a', allowed: true },
    { policy: "script-src 'none'; script-src-elem https:", src: 'https://a.example/a', allowed: true },
    { policy: "script-src https:; script-src-elem 'none'", src: 'https://a.example/a', allowed: false },
    { policy: 'script-src; script-src https:', src: 'https://a.example/a', allowed: false },
    { policy: "script-src-attr 'none'", src: 'https://a.example/a', allowed: true },
    { policy: "script-src 'none' https:", src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https://a.example, script-src https://b.example', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://a.example, default-src https:', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https://a.example', report: "script-src 'none'", src: 'https://a.example/a', allowed: true },
    { policy: "script-src 'strict-dynamic' https:", src: 'https://a.example/a', allowed: false },
    { policy: 'script-src strict-dynamic https:', src: 'https://a.example/a', allowed: true },
    // Metadata can authorize real browser requests, but is deliberately outside
    // this tool's src-only matching. Keep these differences explicit in tests.
    { policy: "script-src 'strict-dynamic' 'nonce-AbC' https:", src: 'https://a.example/a', attributes: 'nonce="AbC"', allowed: true, sourceAllowed: false },
    { policy: "script-src 'strict-dynamic' 'nonce-AbC' https:", src: 'https://a.example/a', attributes: 'nonce="abc"', allowed: false },
    { policy: `script-src 'sha256-${hash}' 'strict-dynamic'`, src: 'https://a.example/a', attributes: `integrity="sha256-${hash}" crossorigin="anonymous"`, allowed: true, sourceAllowed: false },
    { policy: `script-src 'sha256-${hash}'`, src: 'https://a.example/a', allowed: false },
    { policy: `script-src 'sha256-${hash.replace(/=+$/, '')}'`, src: 'https://a.example/a', attributes: `integrity="sha256-${hash}" crossorigin="anonymous"`, allowed: true, sourceAllowed: false },
    { policy: `script-src 'sha256-${hash}'`, src: 'https://a.example/a', attributes: `integrity="SHA256-${hash}" crossorigin="anonymous"`, allowed: false },
    { policy: 'script-src https:; sandbox', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https:; sandbox allow-scripts', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https:; upgrade-insecure-requests', src: 'http://a.example/a', allowed: true, unsupported: true },
    { policy: 'script-src https://a.example', src: '//a.example/a', allowed: true, unsupported: true },
    { policy: 'script-src http://a.example:8080', src: 'https://a.example:8080/a', allowed: false, unsupported: true },
    { policy: 'script-src http://a.example:80', src: 'https://a.example:80/a', allowed: false, unsupported: true },
    { policy: 'script-src http://a.example:443', src: 'https://a.example/a', allowed: true },
    { policy: 'script-src http://a.example:*', src: 'https://a.example:8080/a', allowed: true, unsupported: true },
    { policy: 'script-src a.example:8080', origin: 'http://target.example', src: 'https://a.example:8080/a', allowed: false, unsupported: true },
    { policy: "script-src 'self'", origin: 'http://a.example', src: 'https://a.example:80/a', allowed: true, unsupported: true },
    { policy: "script-src 'self'", origin: 'http://a.example:443', src: 'https://a.example/a', allowed: false },
    { policy: 'script-src https://a.example/%E9', src: 'https://a.example/%C3%A9', allowed: true },
    { policy: 'script-src https://a.example/%C3%A9', src: 'https://a.example/%E9', allowed: true },
    { policy: 'script-src https://a.example/%C3%A9/', src: 'https://a.example/%C3%A9/%FF', allowed: false },
    { policy: "script-src https://é.example; script-src 'none'", src: 'https://a.example/a', allowed: true },
    { policy: "default-src 'none'; script-src https: \x7f", src: 'https://a.example/a', allowed: false },
    { policy: "script-src https://a.example\x7f", src: 'https://a.example/a', allowed: true },
    { policy: 'script-src https:; upgrade-insecure-requests', src: 'http://localhost/a', allowed: false, unsupported: true },
    { policy: 'script-src https:; upgrade-insecure-requests', src: 'http://127.0.0.1/a', allowed: false, unsupported: true }
];

for (const entry of cases) {
    test(`Chromium enforcement: ${entry.policy} → ${entry.src} ${entry.attributes ?? ''}`, async () => {
        assert.equal(await browserCheck(entry), entry.allowed, 'actual browser enforcement');
        const headers = `Content-Security-Policy: ${entry.policy}` +
            (entry.report ? `\nContent-Security-Policy-Report-Only: ${entry.report}` : '');
        const item = payload(entry.src);
        const analysis = analyzePolicy(parseInput(headers), new URL(entry.origin ?? 'https://target.example'));
        const result = matchPayload(item, analysis);
        // Unsupported targets are excluded with a dataset warning, not described
        // as CSP-blocked: Chromium may allow them outside this checker's scope.
        if (entry.unsupported) {
            assert.equal(result.status, 'blocked');
            assert.match(result.warnings.join(' '), /full, valid HTTPS URL on port 443/);
        } else {
            assert.deepEqual(item.warnings, []);
            assert.equal(result.status === 'match', entry.sourceAllowed ?? entry.allowed, 'src-only matcher agrees');
        }
    });
}

test('source scheme, port and self matrix agrees with Chromium for supported targets', async () => {
    const entries = [];
    for (const scheme of ['http', 'https']) {
        for (const sourcePort of ['', ':80', ':443', ':8080', ':*']) {
            for (const targetPort of ['', ':443']) {
                const src = `https://a.example${targetPort}/a`;
                entries.push({ policy: `script-src ${scheme}://a.example${sourcePort}`, origin: 'http://target.example', src });
                entries.push({ policy: `script-src a.example${sourcePort}`, origin: `${scheme}://target.example`, src });
                if (sourcePort !== ':*') entries.push({ policy: "script-src 'self'", origin: new URL(`${scheme}://a.example${sourcePort}`).origin, src });
            }
        }
    }
    for (const entry of entries) {
        const actual = await browserCheck(entry);
        const analysis = analyzePolicy(parseInput(entry.policy), new URL(entry.origin));
        const result = matchPayload(payload(entry.src), analysis);
        assert.equal(result.status === 'match', actual, JSON.stringify(entry));
    }
});

test('Trusted Types browser enforcement is separate from script URL matching', async () => {
    for (const [value, enforced] of [['', false], ['script', false], ["'SCRIPT'", false], ["'script'", true]]) {
        const context = await browser.newContext();
        try {
            const page = await context.newPage();
            const policy = `script-src https:; require-trusted-types-for ${value}`;
            await context.route('**/*', route => route.fulfill({ headers: { 'content-type': 'text/html', 'content-security-policy': policy }, body: '<div></div>' }));
            await page.goto('https://target.example/');
            const blocked = await page.evaluate(() => {
                try { document.querySelector('div').innerHTML = '<p>test</p>'; return false; }
                catch { return true; }
            });
            assert.equal(blocked, enforced, value);
            const analysis = analyzePolicy(parseInput(policy));
            assert.deepEqual(analysis.warnings, [], value);
            assert.deepEqual(analysis.blockers, [], value);
            assert.equal(matchPayload(payload('https://a.example/a'), analysis).status, 'match', value);
        } finally {
            await context.close();
        }
    }
});

test('experimental URL hashes are not mislabeled invalid or enabled by default', async () => {
    const src = 'https://a.example/a';
    const urlHash = createHash('sha256').update(src).digest('base64');
    const policy = `script-src 'url-sha256-${urlHash}'`;
    assert.equal(await browserCheck({ policy, src }), false);
    const analysis = analyzePolicy(parseInput(policy));
    assert.doesNotMatch(analysis.warnings.join(' '), /Invalid source/);
    assert.match(analysis.warnings.join(' '), /Experimental script-loading rules are not checked/);
    assert.equal(matchPayload(payload(src), analysis).status, 'blocked');
});

test('a path mismatch becomes allowed only after an initially allowed redirect', async () => {
    // Use actual local HTTP redirects: Playwright routing only handles the
    // first request in a redirect chain, so mocking the final response is unsafe.
    const target = localURL.replace('127.0.0.1', 'localhost');
    const policy = `script-src 'self' ${target}/allowed.js`;
    const context = await browser.newContext();
    const page = await context.newPage();
    for (const [src, allowed] of [
        [`${target}/other.js`, false],
        [`/redirect?to=${encodeURIComponent(target + '/other.js')}`, true],
        [`${target}/redirect?to=${encodeURIComponent(target + '/other.js')}`, false],
        ['/redirect?to=http%3A%2F%2Funlisted.invalid%2Fother.js', false]
    ]) {
        await page.goto(`${localURL}/redirect-case?${new URLSearchParams({ policy, src })}`);
        assert.equal(await page.evaluate(() => !!window.executed), allowed, src);
    }
    await context.close();
});

test('report-only is genuinely not enforced, unlike its hypothetical UI preview', async () => {
    assert.equal(await browserCheck({ report: "script-src 'none'", src: 'https://a.example/a' }), true);
});

test('inline warnings agree with Chromium for elements, handlers and nonce/hash suppression', async () => {
    for (const [policy, directive, allowed] of [
        ["script-src 'unsafe-inline'", 'script-src-elem', true],
        ["script-src 'unsafe-inline' 'sha256-abc'", 'script-src-elem', false],
        ["script-src 'unsafe-inline' 'sha256-a'", 'script-src-elem', true],
        ["script-src 'unsafe-inline' 'sha-256-YWJj'", 'script-src-elem', false],
        ["script-src 'unsafe-inline' 'sha-384-YWJj'", 'script-src-attr', false],
        ["script-src 'unsafe-inline' 'sha-512-YWJj'", 'script-src-elem', false],
        ["script-src 'unsafe-inline' 'sha256-YQ='", 'script-src-elem', false],
        ["script-src 'unsafe-inline' 'ed25519-YWJj'", 'script-src-elem', false],
        ["script-src 'unsafe-inline' 'nonce-abc'", 'script-src-attr', false],
        ["script-src-attr 'unsafe-inline' 'strict-dynamic'", 'script-src-attr', false],
        ["script-src-attr 'unsafe-inline' 'nonce-abc'", 'script-src-attr', false],
        ["script-src 'none'; script-src-attr 'unsafe-inline'", 'script-src-attr', true],
        ["script-src 'unsafe-inline', script-src 'none'", 'script-src-elem', false]
    ]) {
        const markup = directive === 'script-src-elem'
            ? '<script>window.executed = 1</script>'
            : '<img src="/not-an-image" onerror="window.executed = 1">';
        assert.equal(await browserCheck({ policy, markup }), allowed, policy);
        assert.equal(allowsAllInline(analyzePolicy(parseInput(policy)).policies, directive), allowed, policy);
    }
});

test('Chromium-specific matching warnings explain the relevant behavior', async () => {
    for (const entry of [
        { policy: 'script-src http://a.example:80', src: 'https://a.example/a', warning: /IP\/port matching follows Chromium/ },
        { policy: 'script-src https://127.0.0.1', src: 'https://127.0.0.1/a', warning: /IP\/port matching follows Chromium/ },
        { policy: 'script-src https://a.example/a?x=1', src: 'https://a.example/a?x=2', warning: /Chromium accepts .*ignores any \?query or #fragment/ },
        { policy: 'script-src https://a.example/a%2Fb', src: 'https://a.example/a/b', warning: /Chromium treats %2F as \/ in paths/ }
    ]) {
        const actual = await browserCheck(entry);
        const analysis = analyzePolicy(parseInput(entry.policy), new URL('https://target.example'));
        assert.equal(actual, true);
        assert.match(analysis.warnings.join(' '), entry.warning, entry.policy);
        assert.equal(matchPayload(payload(entry.src), analysis).status, 'match');
    }
});

const redirectURL = 'https://book.jorianwoltjer.com/web/client-side/cross-site-scripting-xss/content-security-policy-csp#redirect-to-unrestricted-path';

async function openSearchPage(t) {
    const context = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'] });
    const errors = [];
    t.after(async () => {
        await context.close();
        assert.deepEqual(errors, []);
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    const data = 'Domain\tCode\n' +
        'cdn.example\t<script src="https://cdn.example/Allowed.js"></script>\n' +
        'cdn.example\t<script src="https://cdn.example/other.js"></script>\n' +
        'other.example\t<script src="https://other.example/a"></script>\n';
    await context.route('https://api.github.com/**', route => route.fulfill({
        contentType: 'text/plain', body: 'Test contributor'
    }));
    await context.route(`${localURL}/nested/data.tsv`, route => route.fulfill({ contentType: 'text/plain', body: data }));
    await page.goto(`${localURL}/nested/`);
    return { context, page };
}

test('UI loads page-relative data and distinguishes direct matches from redirect candidates', async t => {
    const { page } = await openSearchPage(t);
    await page.locator('#search').fill('script-src https://cdn.example/Allowed.js');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    assert.deepEqual(await page.locator('#results .code').allTextContents(), [
        '<script src="https://cdn.example/Allowed.js"></script>',
        '<script src="https://cdn.example/other.js"></script>'
    ]);
    assert.equal(await page.locator('#results li').first().locator('.match-label, .match-note').count(), 0);
    assert.equal(await page.locator('#results .match-label').count(), 0);
    assert.equal(await page.locator('#results .match-note').count(), 1);
    assert.match(await page.locator('#results .match-note').textContent(), /open redirect/i);
    assert.equal(await page.locator('#results .match-note a').getAttribute('href'), redirectURL);
    assert.equal(await page.locator('#results script').count(), 0);
});

test('UI adds one inline example first, preferring scripts over event handlers', async t => {
    const { page } = await openSearchPage(t);
    const script = '<script>alert(1)</script>';
    const handler = '<img src onerror=alert(1)>';
    for (const [query, example, count] of [
        ["script-src 'unsafe-inline' https://cdn.example/Allowed.js", script, 3],
        ["script-src 'unsafe-inline'", script, 1],
        ["script-src 'unsafe-inline'; script-src-attr 'none'", script, 1],
        ["script-src 'none'; script-src-elem 'unsafe-inline'", script, 1],
        ["script-src 'none'; script-src-attr 'unsafe-inline'", handler, 1],
        ["script-src 'unsafe-inline'; script-src-elem https://cdn.example", handler, 3],
        ["default-src 'unsafe-inline'", script, 1],
        ["default-src 'none'; script-src-attr 'unsafe-inline'", handler, 1],
        ["script-src 'unsafe-inline'; sandbox allow-scripts", script, 1],
        ["img-src 'none'", script, 4],
        ["script-src 'unsafe-inline', script-src 'unsafe-inline'; script-src-elem 'none'", handler, 1]
    ]) {
        await page.locator('#search').fill(query);
        await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), query);
        const codes = await page.locator('#results .code').allTextContents();
        assert.equal(codes[0], example, query);
        assert.equal(codes.filter(code => code === script || code === handler).length, 1, query);
        assert.equal(codes.length, count, query);
        assert.equal(await page.locator('#resultsCount').textContent(), String(count), query);
        assert.equal(await page.locator('#results li').first().locator('strong').textContent(),
            example === script ? 'Inline script' : 'Inline event handler', query);
        assert.equal(await page.locator('#results li').first().locator('.match-note').count(), 0, query);
        assert.equal(await page.locator('#results script, #results img').count(), 0, 'examples remain inert text');
        assert.match(await page.locator('#warnings').textContent(), /already allow.*URL-based payload/, query);
    }
});

test('UI omits inline examples when permissions are blocked or input is not a policy', async t => {
    const { page } = await openSearchPage(t);
    for (const [query, count] of [
        ["script-src 'none'", 0],
        ['script-src https://cdn.example', 2],
        ["script-src 'unsafe-inline' 'nonce-abc'", 0],
        ["script-src 'unsafe-inline' 'sha256-YWJj'", 0],
        ["script-src 'unsafe-inline' 'strict-dynamic'", 0],
        ["script-src 'none'; script-src-attr 'unsafe-hashes' 'sha256-YWJj'", 0],
        ["script-src 'unsafe-inline'; script-src-elem 'none'; script-src-attr 'none'", 0],
        ["script-src 'unsafe-inline'; sandbox", 0],
        ["script-src 'unsafe-inline', script-src 'none'", 0],
        ["script-src 'none'; script-src-elem 'unsafe-inline', script-src 'none'; script-src-attr 'unsafe-inline'", 0],
        ['alert(1)', 0],
        ['', 0]
    ]) {
        // Start with a visible example to also check that changing input removes it.
        await page.locator('#search').fill("script-src 'unsafe-inline'");
        await page.waitForFunction(() => document.querySelector('#results .code')?.textContent === '<script>alert(1)</script>');
        await page.locator('#search').fill(query);
        await page.waitForFunction(value => location.hash === (value ? '#' + encodeURIComponent(value) : ''), query);
        assert.equal(await page.locator('#resultsCount').textContent(), String(count), query);
        assert.equal(await page.locator('#results .code').count(), count, query);
        assert.doesNotMatch(await page.locator('#results').textContent(), /Inline script|Inline event handler|alert\(1\)/, query);
    }
});

test('UI inline examples follow report-only previews without overriding enforced policies', async t => {
    const { page } = await openSearchPage(t);
    for (const [query, examples, preview] of [
        ["Content-Security-Policy-Report-Only: script-src 'unsafe-inline'", ['<script>alert(1)</script>'], true],
        ["Content-Security-Policy-Report-Only: script-src 'none'; script-src-attr 'unsafe-inline'", ['<img src onerror=alert(1)>'], true],
        ["Content-Security-Policy-Report-Only: script-src 'unsafe-inline'; sandbox", ['<script>alert(1)</script>'], true],
        ["Content-Security-Policy-Report-Only: script-src 'unsafe-inline' 'nonce-abc'", [], true],
        ["Content-Security-Policy: script-src 'none'\nContent-Security-Policy-Report-Only: script-src 'unsafe-inline'", [], false],
        ["Content-Security-Policy: script-src 'unsafe-inline'\nContent-Security-Policy-Report-Only: script-src 'none'", ['<script>alert(1)</script>'], false]
    ]) {
        await page.locator('#search').fill(query);
        await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), query);
        assert.deepEqual(await page.locator('#results .code').allTextContents(), examples, query);
        assert.equal(await page.locator('#resultsCount').textContent(), String(examples.length), query);
        assert.equal(/preview.*not enforced/i.test(await page.locator('#search-summary').textContent()), preview, query);
    }
});

test('UI copies inline examples without executing them or including labels', async t => {
    const { page } = await openSearchPage(t);
    await page.evaluate(() => {
        window.inlineAlerts = [];
        window.alert = value => window.inlineAlerts.push(value);
    });
    for (const [query, example] of [
        ["script-src 'unsafe-inline'", '<script>alert(1)</script>'],
        ["script-src 'none'; script-src-attr 'unsafe-inline'", '<img src onerror=alert(1)>']
    ]) {
        await page.locator('#search').fill(query);
        await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), query);
        await page.evaluate(() => {
            document.getElementById('copy-status').textContent = '';
        });
        await page.locator('#results .code').click();
        await page.waitForFunction(() => document.getElementById('copy-status').textContent === 'Payload copied');
        assert.equal(await page.evaluate(() => navigator.clipboard.readText()), example);
        assert.equal(await page.locator('#results script, #results img').count(), 0);
        assert.deepEqual(await page.evaluate(() => window.inlineAlerts), []);
    }
});

test('UI shows parsed effective script sources as summary tags instead of an interpretation warning', async t => {
    const { page } = await openSearchPage(t);
    for (const [query, sources] of [
        ["'self' https://cdn.example https://other.example", ["'self'", 'https://cdn.example', 'https://other.example']],
        ['default-src https:; img-src https://images.example', ['https:']],
        ['default-src https:; script-src https://other.example; script-src-elem https://cdn.example/Allowed.js', ['https://cdn.example/Allowed.js']],
        ['script-src https://cdn.example https://cdn.example, script-src https://other.example', ['https://cdn.example', 'https://other.example']],
        ['Content-Security-Policy: script-src https://cdn.example\nContent-Security-Policy-Report-Only: script-src https://other.example', ['https://cdn.example']],
        ["script-src: 'self', https://cdn.example\nimg-src: https://images.example", ["'self'", 'https://cdn.example']],
        ['script-src', []],
        ["img-src 'none'", []]
    ]) {
        await page.locator('#search').fill(query);
        await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), query);
        assert.deepEqual(await page.locator('#search-summary span.source-tag').allTextContents(), sources, query);
        assert.match(await page.locator('#search-summary').textContent(), /^Script sources: /);
        assert.doesNotMatch(await page.locator('#warnings').textContent(), /Treating this list as script-src/);
        if (!sources.length) {
            assert.match(await page.locator('#search-summary').textContent(), query === 'script-src' ? /empty list/ : /unrestricted/);
        }
    }
    await page.locator('#search').fill('Allowed.js');
    await page.waitForFunction(() => document.getElementById('search-summary').textContent.startsWith('Text search'));
    assert.equal(await page.locator('#search-summary .source-tag').count(), 0);
});

test('UI source tags truncate long values while preserving full safe text on hover', async t => {
    const { page } = await openSearchPage(t);
    await page.setViewportSize({ width: 375, height: 800 });
    const source = `https://cdn.example/${'long-path-'.repeat(30)}<img>`;
    await page.locator('#search').fill(`script-src ${source}`);
    const tag = page.locator('#search-summary .source-tag');
    await tag.waitFor();
    assert.equal(await tag.textContent(), source);
    assert.equal(await tag.getAttribute('title'), source);
    assert.equal(await page.locator('#search-summary img').count(), 0);
    assert.equal(await tag.evaluate(element => element.scrollWidth > element.clientWidth), true);
    assert.equal(await tag.evaluate(element => getComputedStyle(element).textOverflow), 'ellipsis');
    assert.equal(await tag.evaluate(element => getComputedStyle(element).borderStyle), 'solid');
});

test('UI never substitutes response-body policies for the actual headers', async t => {
    const { page } = await openSearchPage(t);
    const body = 'Example response:\nHTTP/2 200\nContent-Security-Policy: script-src *';
    const query = `HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'none'\n\n${body}`;
    await page.locator('#search').fill(query);
    await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), query);
    assert.equal(await page.locator('#resultsCount').textContent(), '0');
    assert.equal(await page.locator('#warnings .result-blocker').count(), 1);
    assert.doesNotMatch(await page.locator('#warnings').textContent(), /Multiple responses|last response/);

    const emptyHeaders = "HTTP/1.1 200 OK\n\nContent-Security-Policy: script-src 'none'";
    await page.locator('#search').fill(emptyHeaders);
    await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), emptyHeaders);
    assert.equal(await page.locator('#warnings .result-blocker').count(), 0);
    assert.match(await page.locator('#search-summary').textContent(), /Text search/);
});

test('UI copies only payload text and opens redirect documentation without copying', async t => {
    const { context, page } = await openSearchPage(t);
    await page.locator('#search').fill('script-src https://cdn.example/Allowed.js');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    await page.locator('#results li').last().locator('.code').click();
    await page.waitForFunction(() => document.getElementById('copy-status').textContent.trim());
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), '<script src="https://cdn.example/other.js"></script>');

    const redirectLink = page.locator('#results .match-note a');
    assert.ok((await redirectLink.textContent()).trim());
    assert.equal(await redirectLink.getAttribute('href'), redirectURL);
    assert.equal(await redirectLink.getAttribute('target'), '_blank');
    const rel = (await redirectLink.getAttribute('rel')).split(/\s+/);
    assert.ok(rel.includes('noopener'));
    assert.ok(rel.includes('noreferrer'));
    await context.route(redirectURL.split('#')[0], route => route.fulfill({ contentType: 'text/html', body: 'Redirect documentation' }));
    await page.evaluate(() => navigator.clipboard.writeText('unchanged clipboard'));
    const popupPromise = page.waitForEvent('popup');
    await redirectLink.click();
    const popup = await popupPromise;
    await popup.waitForLoadState();
    assert.equal(popup.url(), redirectURL);
    await popup.close();
    await page.bringToFront();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'unchanged clipboard');
});

test('UI distinguishes unquoted keywords from enforced strict-dynamic', async t => {
    const { page } = await openSearchPage(t);
    const search = page.locator('#search');
    await search.fill('script-src strict-dynamic https://cdn.example');
    await page.waitForFunction(() => document.getElementById('warnings').textContent.includes('hostname'));
    assert.match(await page.locator('#warnings').textContent(), /'strict-dynamic'/);
    assert.match(await page.locator('#warnings').textContent(), /quotes.*hostname/i);
    assert.equal(await page.locator('#resultsCount').textContent(), '2');
    assert.equal(await page.locator('#warnings .result-blocker').count(), 0);
    await search.fill("script-src 'strict-dynamic' https://cdn.example");
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '0');
    assert.equal(await page.locator('#warnings .result-blocker').count(), 1);
    assert.doesNotMatch(await page.locator('#warnings').textContent(), /hostname/i);
});

test('UI explains report-only results globally without per-result preview labels', async t => {
    const { page } = await openSearchPage(t);
    const search = page.locator('#search');
    await search.fill("Content-Security-Policy-Report-Only: script-src 'none'");
    await page.waitForFunction(() => /report-only/i.test(document.getElementById('search-summary').textContent));
    assert.match(await page.locator('#search-summary').textContent(), /preview.*not enforced/i);
    assert.equal(await page.locator('#resultsCount').textContent(), '0');
    assert.equal(await page.locator('#results .code').count(), 0);
    assert.match(await page.locator('#results').textContent(), /no .*candidates/i);
    assert.match(await page.locator('#warnings').textContent(), /not enforced/i);
    assert.equal(await page.locator('#warnings .result-blocker').count(), 0);

    await search.fill('Content-Security-Policy-Report-Only: script-src https://cdn.example/Allowed.js');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    assert.equal(await page.locator('#results .match-label').count(), 0);
    assert.doesNotMatch(await page.locator('#results').textContent(), /preview \(not enforced\)/i);
    assert.match(await page.locator('#search-summary').textContent(), /preview.*not enforced/i);
    assert.match(await page.locator('#warnings').textContent(), /not enforced/i);
    assert.deepEqual(await page.locator('#search-summary .source-tag').allTextContents(), ['https://cdn.example/Allowed.js']);
    assert.equal(await page.locator('#results .match-note a').getAttribute('href'), redirectURL);
});

test('UI text search ignores case without changing payloads or showing policy annotations', async t => {
    const { page } = await openSearchPage(t);
    const search = page.locator('#search');
    for (const query of ['Allowed.js', 'allowed.js', 'ALLOWED.JS']) {
        await search.fill(query);
        await page.waitForFunction(value => location.hash === '#' + encodeURIComponent(value), query);
        assert.equal(await page.locator('#resultsCount').textContent(), '1');
        assert.equal(await page.locator('#results .code').textContent(), '<script src="https://cdn.example/Allowed.js"></script>');
        assert.equal(await page.locator('#search-summary').textContent(), `Text search: ${JSON.stringify(query)}`);
        assert.equal(await page.locator('#results .match-label, #results .match-note').count(), 0);
    }
    await search.fill('CDN.EXAMPLE');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    await search.fill('missing.js');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '0');
    assert.equal(await page.locator('#results').textContent(), 'No text matches found.');
});

test('UI ignores an empty origin and restores the query and origin on reload', async t => {
    const { page } = await openSearchPage(t);
    const search = page.locator('#search');
    await search.fill("script-src 'self'");
    await page.waitForFunction(() => !document.getElementById('origin-options').hidden);
    assert.equal(await page.locator('#resultsCount').textContent(), '0');
    assert.equal(await page.locator('#warnings').textContent(), '');
    assert.equal(await page.locator('#origin').isVisible(), true);
    await page.locator('#origin').fill('https://cdn.example');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    assert.equal(await page.locator('#results .match-label').count(), 0);
    await page.locator('#origin').fill('');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '0');
    assert.equal(await page.locator('#warnings').textContent(), '');
    await page.locator('#origin').fill('https://cdn.example');
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    await page.reload();
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
    assert.equal(await search.inputValue(), "script-src 'self'");
    assert.equal(await page.locator('#origin').inputValue(), 'https://cdn.example');
});

test('UI distinguishes enforced blockers from previews and ordinary warnings in both themes', async () => {
    const context = await browser.newContext();
    try {
        const page = await context.newPage();
        const data = 'Domain\tCode\na.example\t<script src="https://a.example/a"></script>\n';
        await context.route('https://api.github.com/**', route => route.fulfill({ contentType: 'text/plain', body: 'Test contributor' }));
        await context.route(`${localURL}/data.tsv`, route => route.fulfill({ contentType: 'text/plain', body: data }));
        await page.goto(localURL);
        const setQuery = async query => {
            await page.locator('#search').fill(query);
            await page.waitForFunction(value => location.hash === (value ? '#' + encodeURIComponent(value) : ''), query);
        };
        for (const [query, count, matches] of [
            ["script-src 'strict-dynamic' https:", 1, 0],
            ['script-src https:; sandbox', 1, 0],
            ["script-src 'strict-dynamic'; sandbox", 2, 0],
            ["script-src 'none'", 1, 0],
            ['script-src', 1, 0],
            ["script-src 'nonce-AbC'", 1, 0],
            ["script-src 'sha256-YWJj'", 1, 0],
            ["default-src 'strict-dynamic'; script-src https:", 0, 1],
            ["script-src 'none'; script-src-elem https:", 0, 1],
            ['script-src https:; sandbox allow-scripts', 0, 1],
            ['script-src strict-dynamic https:', 0, 1],
            ["script-src https:; require-trusted-types-for 'script'", 0, 1],
            ['script-src https://not-in-dataset.example', 0, 0],
            ["script-src 'self'", 0, 0],
            ["Content-Security-Policy-Report-Only: script-src 'strict-dynamic' https:; sandbox", 0, 0],
            ["Content-Security-Policy: script-src https:\nContent-Security-Policy-Report-Only: script-src 'none'; sandbox", 0, 1]
        ]) {
            await setQuery(query);
            assert.equal(await page.locator('#warnings .result-blocker').count(), count, query);
            assert.equal(await page.locator('#resultsCount').textContent(), String(matches), query);
            for (const label of await page.locator('#warnings .result-blocker strong').allTextContents()) {
                assert.match(label, /allowlist.*blocked/i);
            }
            if (count) assert.equal(await page.locator('#warnings li:first-child.result-blocker').count(), 1);
        }

        await setQuery("script-src 'strict-dynamic' https:; script-src https:");
        const blocker = page.locator('#warnings .result-blocker');
        const ordinary = page.locator('#warnings .result-warning:not(.result-blocker)');
        assert.equal(await blocker.count(), 1);
        assert.equal(await ordinary.count(), 1);
        assert.match(await blocker.textContent(), /strict-dynamic.*URL allowlists/i);
        assert.match(await ordinary.textContent(), /Duplicate script-src.*first entry/i);
        for (const colorScheme of ['dark', 'light']) {
            await page.emulateMedia({ colorScheme });
            assert.notEqual(await blocker.evaluate(element => getComputedStyle(element).color),
                await ordinary.evaluate(element => getComputedStyle(element).color), colorScheme);
        }

        await setQuery("Content-Security-Policy-Report-Only: script-src 'strict-dynamic'");
        assert.equal(await blocker.count(), 0);
        const warnings = await page.locator('#warnings li').allTextContents();
        assert.equal(warnings.length, 2);
        assert.match(warnings[0], /report-only.*not enforced/i);
        assert.match(warnings[1], /strict-dynamic.*URL allowlists/i);
        await setQuery("script-src 'none'");
        assert.equal(await blocker.count(), 1);
        await setQuery('a.example');
        assert.equal(await page.locator('#warnings li').count(), 0, 'literal search clears policy blockers');
        await setQuery("script-src 'none'");
        await setQuery('');
        assert.equal(await page.locator('#warnings li').count(), 0, 'empty search clears policy blockers');
    } finally {
        await context.close();
    }
});

test('UI shows origin options only when relevant and preserves hidden values without validating them', async () => {
    const context = await browser.newContext();
    try {
        const page = await context.newPage();
        const data = 'Domain\tCode\na.example\t<script src="https://a.example/a"></script>\n';
        await context.route('https://api.github.com/**', route => route.fulfill({ contentType: 'text/plain', body: 'Test contributor' }));
        await context.route(`${localURL}/data.tsv`, route => route.fulfill({ contentType: 'text/plain', body: data }));
        await page.goto(localURL);
        const options = page.locator('#origin-options');
        const origin = page.locator('#origin');
        assert.equal(await options.isVisible(), false);
        const setQuery = async query => {
            await page.locator('#search').fill(query);
            await page.waitForFunction(value => {
                const fragment = location.hash.slice(1);
                const saved = fragment.startsWith('?q=')
                    ? new URLSearchParams(fragment.slice(1)).get('q') : decodeURIComponent(fragment);
                return saved === value;
            }, query);
        };
        for (const [query, visible] of [
            ["script-src 'self'", true],
            ['script-src a.example:80', true],
            ['a.example', false],
            ['script-src https://a.example', false],
            ['script-src *', false],
            ["img-src 'self'", false],
            ["default-src 'self'; script-src https:", false],
            ["script-src 'self' 'strict-dynamic'", false],
            ["script-src 'self'; sandbox", false],
            ["Content-Security-Policy-Report-Only: script-src 'self'", true],
            ["Content-Security-Policy: script-src https:\nContent-Security-Policy-Report-Only: script-src 'self'", false]
        ]) {
            await setQuery(query);
            assert.equal(await options.isVisible(), visible, query);
            assert.equal(await origin.isVisible(), visible, query);
        }

        await setQuery("script-src 'self'");
        await origin.fill('https://a.example');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '1');
        await setQuery('script-src https:');
        assert.equal(await options.isVisible(), false);
        assert.equal(await origin.inputValue(), 'https://a.example');
        await page.reload();
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '1');
        assert.equal(await options.isVisible(), false, 'shared origin does not reveal irrelevant options');
        await setQuery("script-src 'self'");
        assert.equal(await origin.isVisible(), true);
        assert.equal(await origin.inputValue(), 'https://a.example');
        assert.equal(await page.locator('#resultsCount').textContent(), '1');

        await origin.fill('not-a-url');
        await page.waitForFunction(() => document.getElementById('origin').getAttribute('aria-invalid') === 'true');
        await setQuery('script-src https:');
        assert.equal(await options.isVisible(), false);
        assert.equal(await origin.getAttribute('aria-invalid'), null);
        assert.equal(await page.locator('#resultsCount').textContent(), '1');
        assert.equal(await page.locator('#warnings').textContent(), '');
        await page.reload();
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '1');
        assert.equal(await origin.inputValue(), 'not-a-url');
        assert.equal(await options.isVisible(), false);
        await setQuery("script-src 'self'");
        assert.equal(await origin.isVisible(), true);
        assert.equal(await origin.getAttribute('aria-invalid'), 'true');
        assert.match(await page.locator('#warnings').textContent(), /Enter an HTTP\(S\) page URL/);
        await setQuery('a.example');
        assert.equal(await options.isVisible(), false);
        assert.equal(await page.locator('#warnings').textContent(), '');
        await setQuery('');
        assert.equal(await options.isVisible(), false);
    } finally {
        await context.close();
    }
});

test('UI silently assumes HTTPS for policy sources and honors an HTTP origin', async () => {
    const context = await browser.newContext();
    try {
        const page = await context.newPage();
        const data = 'Domain\tCode\n' +
            'cdn.example\t<script src="https://cdn.example/secure.js"></script>\n' +
            'cdn.example\t<script src="https://cdn.example/other.js"></script>\n';
        await context.route('https://api.github.com/**', route => route.fulfill({
            contentType: 'text/plain', body: 'Test contributor'
        }));
        await context.route(`${localURL}/data.tsv`, route => route.fulfill({ contentType: 'text/plain', body: data }));
        // The tool itself is served over HTTP; its scheme must not be inherited.
        await page.goto(`${localURL}/#${encodeURIComponent('script-src cdn.example')}`);
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
        assert.equal(await page.locator('#results .match-label').count(), 0);
        assert.equal(await page.locator('#results .match-note').count(), 0);
        assert.equal(await page.locator('#warnings').textContent(), '');
        await page.locator('#search').fill('script-src cdn.example:80');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '0');
        assert.equal(await page.locator('#origin').isVisible(), true);
        await page.locator('#origin').fill('http://target.example');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
        await page.locator('#search').fill('script-src https://cdn.example:80');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '0');
        await page.locator('#search').fill('script-src cdn.example:80');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
        await page.locator('#origin').fill('');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '0');
        await page.locator('#search').fill('script-src cdn.example');
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '2');
        assert.equal(await page.locator('#results .match-label').count(), 0);
        assert.equal(await page.locator('#results .match-note').count(), 0);
        assert.equal(await page.locator('#warnings').textContent(), '');
    } finally {
        await context.close();
    }
});

test('browser HTML extraction stays inert and respects entities, comments, raw text and duplicate attributes', async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    await context.route('https://api.github.com/**', route => route.fulfill({ contentType: 'text/plain', body: 'Test contributor' }));
    await context.route(`${localURL}/data.tsv`, route => route.fulfill({ contentType: 'text/plain', body: 'Domain\tCode\na\t<script src="https://a.example/a"></script>' }));
    await page.goto(`${localURL}/#${encodeURIComponent('script-src https:')}`);
    // Finish the app's initial dataset fetch before observing extraction loads.
    await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '1');
    const requests = [];
    page.on('request', request => requests.push(request.url()));
    const extracted = await page.evaluate(async () => {
        const { extractScripts } = await import('/csp.js');
        const item = extractScripts(`<!-- <script src="https://ignored.example"></script> -->
            <img src="https://no-fetch.example/a" onerror="window.oops=1">
            <script>window.oops=2</script>
            <script src='https://a.example/a?x=1&amp;y=2' src='https://duplicate.example'></script>
            <textarea><script src='https://ignored.example'></script></textarea>
            <script src=https://b.example/b nonce="abc" integrity="sha256-YWJj" type="module" nomodule></script>`, document);
        return { urls: item.scripts.map(url => url.href), warnings: item.warnings };
    });
    assert.deepEqual(extracted.urls, ['https://a.example/a?x=1&y=2', 'https://b.example/b']);
    assert.deepEqual(extracted.warnings, []);
    assert.equal(await page.evaluate(() => window.oops), undefined);
    assert.ok(requests.every(url => url.startsWith(localURL)), requests.join('\n'));
    await context.close();
});

test('dataset validation warnings stay visible and invalid payloads never become CSP matches', async () => {
    const context = await browser.newContext();
    try {
        const page = await context.newPage();
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        const data = 'Domain\tCode\n' +
            'good.example\t<script src="https://good.example/a"></script>\n' +
            'relative.example\t<script src="https://good.example/a"></script><script src="//relative.example/a"></script>\n' +
            'invalid.example\t<script src="&lt;img src=x onerror=alert(1)&gt;"></script>\n' +
            'port.example\t<script src="https://port.example:8080/a"></script>\n' +
            'http.example\t<script src="http://http.example/a"></script>\n';
        await context.route('https://api.github.com/**', route => route.fulfill({
            contentType: 'text/plain', body: 'Test contributor'
        }));
        await context.route(`${localURL}/data.tsv`, route => route.fulfill({ contentType: 'text/plain', body: data }));
        await page.goto(localURL);
        await page.waitForFunction(() => document.querySelectorAll('#warnings li').length === 4);
        const warnings = await page.locator('#warnings').textContent();
        assert.match(warnings, /relative\.example/);
        assert.match(warnings, /full, valid HTTPS URL on port 443/);
        assert.match(warnings, /<img src=x onerror=alert\(1\)>/);
        assert.equal(await page.locator('#warnings img').count(), 0);

        await page.locator('#search').fill("script-src 'self' https:");
        await page.waitForFunction(() => document.getElementById('resultsCount').textContent === '1');
        assert.equal(await page.locator('#results strong').textContent(), 'good.example');
        assert.equal(await page.locator('#warnings').textContent(), warnings);
        assert.equal(await page.locator('#origin').isVisible(), true);
        await page.locator('#origin').fill('https://relative.example/dir/page');
        await page.waitForFunction(() => location.hash.includes('origin='));
        assert.equal(await page.locator('#resultsCount').textContent(), '1');
        assert.equal(await page.locator('#warnings').textContent(), warnings);

        await page.locator('#search').fill('relative.example');
        await page.waitForFunction(() => document.getElementById('search-summary').textContent.startsWith('Text search'));
        assert.equal(await page.locator('#results strong').textContent(), 'relative.example');
        assert.equal(await page.locator('#results .match-label').count(), 0);
        assert.equal(await page.locator('#warnings').textContent(), warnings);
        assert.deepEqual(errors, []);
    } finally {
        await context.close();
    }
});
