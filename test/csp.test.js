import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { JSDOM } from 'jsdom';
import {
    parseInput, parseSource, parsePageURL, effectiveSources, analyzePolicy,
    matchSource, pathMatches, extractScripts, parseTSV,
    matchPayload, allowsAllInline, searchText
} from '../csp.js';

const document = new JSDOM('').window.document;
const page = new URL('https://target.example/dir/page');
const payload = (code, domain = 'label.invalid') => ({ domain, code, ...extractScripts(code, document) });
const check = (policy, src, origin = page, attributes = '') => matchPayload(
    payload(`<script src="${src}" ${attributes}></script>`), analyzePolicy(parseInput(policy), origin)
);

for (const input of [
    "script-src https://a.example https://b.example; default-src 'none'",
    "Content-Security-Policy: script-src https://a.example https://b.example; default-src 'none'",
    "HTTP/2 200\r\nDate: Wed, 16 Dec 2026 00:00:00 GMT\r\nContent-Security-Policy: script-src https://a.example https://b.example; default-src 'none'\r\nContent-Type: text/html\r\n\r\n<script>body</script>",
    "script-src: https://a.example, https://b.example\ndefault-src: 'none'",
    "https://a.example https://b.example"
]) {
    test(`supported format: ${input.slice(0, 65)}`, () => {
        const parsed = parseInput(input);
        assert.equal(parsed.isPolicy, true);
        assert.deepEqual(effectiveSources(parsed.policies[0]), ['https://a.example', 'https://b.example']);
    });
}

for (const query of [
    'angular.min.js', 'cdn.example.com', 'alert(1)', 'hello world', '/ajax/libs/',
    'foo,bar', 'https://a.example,https://b.example', 'not-a-directive https://a.example',
    '<script src="https://a.example"></script>', 'SCRIPT',
    'HTTP/1.1 200 OK\nContent-Type: text/html\n\nscript-src https://a.example',
    'X-Note: irrelevant\n\nscript-src https://a.example',
    'HTTP/1.1 200 OK\nContent-Type: text/html\n\ntext; script-src https://a.example',
    'X-Note: irrelevant\n\nscript-src: https://a.example'
]) {
    test(`literal fallback: ${JSON.stringify(query)}`, () => assert.equal(parseInput(query).isPolicy, false));
}

test('literal search ignores case while preserving punctuation, whitespace and original data', () => {
    const items = [{ domain: 'A.Example', code: 'x Alert(1)  y' }, { domain: 'b.example', code: 'alert(1)' }];
    for (const query of ['Alert(1)', 'alert(1)', 'ALERT(1)']) {
        assert.deepEqual(searchText(items, query), items);
    }
    assert.deepEqual(searchText(items, 'a.EXAMPLE'), [items[0]]);
    assert.deepEqual(searchText(items, 'B.EXAMPLE'), [items[1]]);
    assert.deepEqual(searchText(items, '(1)  '), [items[0]]);
    assert.deepEqual(searchText(items, 'Alert.*'), []);
    assert.deepEqual(searchText(items, 'alert (1)'), []);
    assert.deepEqual(searchText(items, '  alert(1)'), []);
    assert.deepEqual(items, [{ domain: 'A.Example', code: 'x Alert(1)  y' }, { domain: 'b.example', code: 'alert(1)' }]);
});

test('bare scheme lists are not mistaken for HTTP headers', () => {
    for (const input of ['https: data:', 'https: https://a.example', "https: 'self'", 'a.example b.example']) {
        const parsed = parseInput(input);
        assert.equal(parsed.isPolicy, true, input);
        assert.equal(parsed.format, 'sources', input);
        assert.deepEqual(parsed.warnings, [], input);
    }
});

test('unquoted CSP keywords warn without being corrected or changing matching', () => {
    for (const keyword of [
        'self', 'none', 'unsafe-inline', 'unsafe-eval', 'wasm-unsafe-eval', 'wasm-eval',
        'strict-dynamic', 'unsafe-hashes', 'report-sample', 'strict-dynamic-url',
        'inline-speculation-rules', 'trusted-types-eval', 'report-sha256',
        'report-sha384', 'report-sha512'
    ]) {
        const parsed = parseInput(`script-src ${keyword}`);
        assert.equal(parsed.warnings.length, 1);
        assert.match(parsed.warnings[0], /script-src/);
        assert.ok(parsed.warnings[0].includes(`'${keyword}'`));
        assert.match(parsed.warnings[0], /quotes.*hostname/i);
        assert.deepEqual(effectiveSources(parsed.policies[0]), [keyword]);
        assert.equal(parseSource(keyword).type, 'host');
        assert.deepEqual(parseInput(`script-src '${keyword}'`).warnings, []);
    }
    assert.equal(check('script-src strict-dynamic https://a.example', 'https://a.example/a').status, 'match');
    assert.equal(check("script-src 'strict-dynamic' https://a.example", 'https://a.example/a').status, 'blocked');
    assert.equal(check('script-src strict-dynamic', 'https://strict-dynamic/a').status, 'match');
});

test('unquoted keyword warnings cover input formats, casing and source-list directives', () => {
    for (const input of [
        'script-src STRICT-DYNAMIC https://a.example',
        'Content-Security-Policy: script-src STRICT-DYNAMIC https://a.example',
        'Content-Security-Policy-Report-Only: script-src STRICT-DYNAMIC https://a.example',
        'HTTP/2 200\nContent-Security-Policy: script-src STRICT-DYNAMIC https://a.example\n\nbody',
        'script-src: STRICT-DYNAMIC, https://a.example',
        'STRICT-DYNAMIC https://a.example'
    ]) {
        const parsed = parseInput(input);
        assert.equal(parsed.isPolicy, true, input);
        assert.deepEqual(effectiveSources(parsed.policies[0]), ['STRICT-DYNAMIC', 'https://a.example']);
        assert.match(parsed.warnings.join(' '), /script-src/);
        assert.match(parsed.warnings.join(' '), /'STRICT-DYNAMIC'/);
        assert.match(parsed.warnings.join(' '), /quotes.*hostname/i);
    }
    for (const directive of ['default-src', 'script-src-elem', 'script-src-attr', 'style-src', 'img-src', 'base-uri', 'frame-ancestors']) {
        const warnings = parseInput(`${directive} self`).warnings.join(' ');
        assert.ok(warnings.includes(directive));
        assert.match(warnings, /'self'/);
        assert.match(warnings, /quotes.*hostname/i);
    }
});

test('keyword quote warnings do not flag URLs, other directive values or literal searches', () => {
    for (const input of [
        'script-src strict-dynamic.example https://strict-dynamic https://a.example/strict-dynamic',
        'script-src strict-dynamic:443 *.strict-dynamic strict-dynamic:',
        'trusted-types self; sandbox allow-scripts; report-uri /strict-dynamic',
        "script-src 'STRICT-DYNAMIC'"
    ]) {
        assert.deepEqual(parseInput(input).warnings, [], input);
    }
    for (const input of ['strict-dynamic', 'self', 'none', 'not-a-directive strict-dynamic']) {
        const parsed = parseInput(input);
        assert.equal(parsed.isPolicy, false, input);
        assert.deepEqual(parsed.warnings, []);
    }
});

test('first directive wins, even empty; directive names are ASCII case-insensitive', () => {
    const parsed = parseInput('SCRIPT-src; script-src https://a.example; default-src *');
    assert.deepEqual(effectiveSources(parsed.policies[0]), []);
    assert.match(parsed.warnings.join(' '), /first entry/);
    assert.equal(check('SCRIPT-src; script-src *', 'https://a.example/a').status, 'blocked');
});

test('prototype-like directive names are harmless', () => {
    const parsed = parseInput('Content-Security-Policy: constructor x; __proto__ x; script-src https:');
    assert.deepEqual(effectiveSources(parsed.policies[0]), ['https:']);
    assert.equal(Object.getPrototypeOf(parsed.policies[0].directives), null);
});

test('non-ASCII discards the whole directive, not just the source', () => {
    const parsed = parseInput("default-src 'none'; script-src https://é.example");
    assert.deepEqual(effectiveSources(parsed.policies[0]), ["'none'"]);
    assert.match(parsed.warnings.join(' '), /Unsupported characters/);
    assert.equal(parseInput("Content-Security-Policy: script-src\u00a0'none'").isPolicy, true);
    assert.equal(effectiveSources(parseInput("Content-Security-Policy: script-src\u00a0'none'").policies[0]), null);
});

test('only ASCII whitespace splits directive values', () => {
    const parsed = parseInput("script-src\t\n\f\r https://a.example\t'self'");
    assert.deepEqual(effectiveSources(parsed.policies[0]), ['https://a.example', "'self'"]);
});

test('folded headers, header casing, ignored unrelated headers and body', () => {
    const parsed = parseInput("  HTTP/1.1 200 OK\n  content-security-POLICY: script-src\n    https://a.example;\n    default-src 'none'\n  Location: https://bad.example\n  Content-Security-Policy-Report-Only: script-src *\n\nContent-Security-Policy: script-src https://body.example");
    assert.equal(parsed.policies.length, 2);
    assert.deepEqual(effectiveSources(parsed.policies[0]), ['https://a.example']);
    assert.equal(parsed.policies[1].disposition, 'report');
});

test('header parsing stops at the body, including status lines and apparent headers', () => {
    for (const newline of ['\n', '\r\n', '\r']) {
        for (const status of ['', `HTTP/1.1 200 OK${newline}`]) {
            for (const body of [
                "Content-Security-Policy: script-src *",
                `HTTP/2 200${newline}Content-Security-Policy: script-src *`,
                `Example response:${newline}HTTP/1.1 200 OK${newline}Content-Security-Policy: script-src *`
            ]) {
                const input = `${status}Content-Security-Policy: script-src 'none'${newline}${newline}${body}`;
                const parsed = parseInput(input);
                assert.equal(parsed.policies.length, 1, input);
                assert.deepEqual(effectiveSources(parsed.policies[0]), ["'none'"], input);
                assert.deepEqual(parsed.warnings, [], input);
                assert.equal(check(input, 'https://a.example/a').status, 'blocked', input);
            }
        }
    }
});

test('an empty HTTP header section never consumes the body as headers', () => {
    for (const prefix of ['', '\n\n', '\r\n  ']) {
        const input = `${prefix}HTTP/1.1 200 OK\r\n\r\nContent-Security-Policy: script-src 'none'`;
        assert.equal(parseInput(input).isPolicy, false, input);
        assert.deepEqual(parseInput(input).policies, [], input);
    }
    assert.equal(parseInput("HTTP/2 200\n\nHTTP/2 200\nContent-Security-Policy: script-src *").isPolicy, false);
});

test('leading blank lines are ignored before the first status or header line only', () => {
    for (const input of [
        "\n\nContent-Security-Policy: script-src https://a.example\n\nContent-Security-Policy: script-src *",
        "\n  HTTP/2 200\n  Content-Security-Policy: script-src https://a.example\n\n  Content-Security-Policy: script-src *"
    ]) {
        assert.equal(parseInput(input).format, 'headers');
        assert.deepEqual(effectiveSources(parseInput(input).policies[0]), ['https://a.example']);
    }
});

test('HTTP newlines are whitespace, not semicolons', () => {
    const parsed = parseInput("script-src https://a.example\ndefault-src 'none'");
    assert.equal(hasOwn(parsed.policies[0].directives, 'default-src'), false);
    assert.match(parsed.warnings.join(' '), /missing semicolon/);
});
const hasOwn = (object, key) => Object.hasOwn(object, key);

test('HTTP commas mean distinct policies, never sources', () => {
    const parsed = parseInput('Content-Security-Policy: script-src https://a.example, script-src https://b.example');
    assert.equal(parsed.policies.length, 2);
    assert.equal(check('script-src https://a.example, script-src https://b.example', 'https://a.example/a').status, 'blocked');
});

test('raw headers never get Chromium colon/comma normalization', () => {
    const parsed = parseInput('Content-Security-Policy: script-src: https://a.example, https://b.example');
    assert.equal(parsed.format, 'headers');
    assert.equal(parsed.policies.length, 2);
    assert.equal(effectiveSources(parsed.policies[0]), null);
    assert.match(parsed.warnings.join(' '), /Unknown rule/);
});

test('Chromium sources are alternatives; blank lines delimit separate policies', () => {
    const parsed = parseInput("script-src: https://a.example, https://b.example\nobject-src: 'none'\n\nscript-src: https://a.example");
    assert.equal(parsed.format, 'chromium');
    assert.equal(parsed.policies.length, 2);
    assert.equal(check("script-src: https://a.example, https://b.example\nobject-src: 'none'", 'https://b.example/a').status, 'match');
    assert.deepEqual(parsed.warnings, []);
    assert.equal(parseInput("unknown-rule: ignored\nscript-src: https://a.example").format, 'chromium');
    assert.equal(parseInput("unknown-rule: ignored; script-src: https://a.example").format, 'chromium');
});

for (const [policy, expected] of [
    ["default-src 'none'; script-src https:", 'match'],
    ["script-src 'none'; script-src-elem https:", 'match'],
    ["default-src https:; script-src 'none'", 'blocked'],
    ['script-src https:; script-src-elem', 'blocked'],
    ["script-src-attr 'none'; img-src 'none'", 'match'],
    ["worker-src 'none'; child-src 'none'", 'match'],
    ["script-src 'none' https://a.example", 'match'],
    ["script-src 'none'", 'blocked'],
    ["script-src 'unsafe-inline' 'unsafe-eval'", 'blocked'],
    ['Content-Security-Policy:', 'match'],
    ['script-src https:; sandbox', 'blocked'],
    ['script-src https:; sandbox allow-scripts', 'match'],
    ['script-src https:; sandbox ALLOW-SCRIPTS', 'match']
]) {
    test(`fallback / blocking: ${policy}`, () => assert.equal(check(policy, 'https://a.example/a').status, expected));
}

test('repeated enforced headers intersect, rather than union', () => {
    const policy = 'Content-Security-Policy: script-src https://a.example https://b.example\nContent-Security-Policy: default-src https://b.example';
    assert.equal(check(policy, 'https://a.example/a').status, 'blocked');
    assert.equal(check(policy, 'https://b.example/a').status, 'match');
});

test('report-only neither restricts nor relaxes enforced CSP', () => {
    const policy = "Content-Security-Policy: script-src https://a.example\nContent-Security-Policy-Report-Only: script-src 'none'";
    assert.equal(check(policy, 'https://a.example/a').status, 'match');
    assert.equal(check(policy, 'https://b.example/a').status, 'blocked');
    const analysis = analyzePolicy(parseInput(policy));
    assert.equal(analysis.preview, false);
    assert.match(analysis.warnings.join(' '), /not enforced/);
});

test('report-only-only input is explicitly hypothetical', () => {
    const input = 'Content-Security-Policy-Report-Only: script-src https://a.example; sandbox';
    const analysis = analyzePolicy(parseInput(input));
    assert.equal(analysis.preview, true);
    assert.equal(check(input, 'https://a.example/a').status, 'match');
    assert.equal(check(input, 'https://b.example/a').status, 'blocked');
    assert.match(analysis.warnings.join(' '), /Report-only: not enforced/);
    assert.doesNotMatch(analysis.warnings.join(' '), /sandbox/);
});

test('empty enforced header still prevents hypothetical report-only filtering', () => {
    const input = "Content-Security-Policy:\nContent-Security-Policy-Report-Only: script-src 'none'";
    assert.equal(analyzePolicy(parseInput(input)).preview, false);
    assert.equal(check(input, 'https://a.example/a').status, 'match');
});

for (const [source, url, expected] of [
    ['*', 'https://a.example/a', 'match'],
    ['https:', 'https://a.example/a', 'match'],
    ['http:', 'https://a.example/a', 'match'],
    ['ws:', 'https://a.example/a', 'blocked'],
    ['wss:', 'https://a.example/a', 'blocked'],
    ['data:', 'https://a.example/a', 'blocked'],
    ['blob:', 'https://a.example/a', 'blocked'],
    ['https://a.example', 'https://a.example/a?x=1#f', 'match'],
    ['https://a.example', 'https://sub.a.example/a', 'blocked'],
    ['https://*.a.example', 'https://a.example/a', 'blocked'],
    ['https://*.a.example', 'https://x.y.a.example/a', 'match'],
    ['https://*.a.example', 'https://not-a.example/a', 'blocked'],
    ['HTTPS://A.EXAMPLE', 'https://a.example/a', 'match'],
    ['https://a.example.', 'https://a.example/a', 'blocked'],
    ['https://a.example.', 'https://a.example./a', 'match'],
    ['https://a.example:444', 'https://a.example/a', 'blocked'],
    ['https://a.example:*', 'https://a.example/a', 'match'],
    ['https://a.example:443', 'https://a.example/a', 'match'],
    ['https://a.example:00443', 'https://a.example/a', 'match'],
    ['https://a.example:80', 'https://a.example/a', 'blocked'],
    ['http://a.example', 'https://a.example/a', 'match'],
    ['http://a.example:80', 'https://a.example/a', 'match'],
    ['https://a.example:0', 'https://a.example/a', 'blocked'],
    ['https://a.example:99999', 'https://a.example/a', 'blocked'],
    ['https://127.0.0.1', 'https://127.0.0.1/a', 'match'],
    ['https://*', 'https://127.0.0.1/a', 'match'],
    ['https://[::1]', 'https://[::1]/a', 'blocked'],
    ["'self'", 'https://target.example/a', 'match'],
    ["'self'", 'https://other.example/a', 'blocked'],
    ['a.example', 'https://a.example/a', 'match'],
    ['https://a.example/A', 'https://a.example/a', 'redirect'],
    ['https://a.example/a', 'https://a.example/a?query=ignored#fragment', 'match'],
    ['https://a.example/a/', 'https://a.example/a/file', 'match'],
    ['https://a.example/a', 'https://a.example/a/file', 'redirect'],
    ['https://a.example/a/', 'https://a.example/ab/file', 'redirect'],
    ['https://a.example/%61', 'https://a.example/a', 'match'],
    ['https://a.example/a%2Fb', 'https://a.example/a/b', 'match'],
    ['https://a.example/a%2F', 'https://a.example/a/b', 'match'],
    ['https://a.example/a%2Fb', 'https://a.example/a%2fb', 'match'],
    ['https://a.example/%FF', 'https://a.example/%ff', 'match'],
    ['https://a.example/a.js?x=1', 'https://a.example/a.js?x=2', 'match'],
    ['https://a.example/a.js#f', 'https://a.example/a.js', 'match'],
    ['https://a.example//a', 'https://a.example//a', 'match'],
    ['https://a.example/%zz', 'https://a.example/%zz', 'match'],
    ['https://a.example/*', 'https://a.example/a', 'redirect'],
    ['https://a.example/', 'https://a.example/a/../b', 'match'],
    ['https://a.example/a/../b', 'https://a.example/b', 'redirect']
]) {
    test(`URL source ${source} → ${url}`, () => assert.equal(matchSource(source, new URL(url), page).status, expected));
}

test('Chromium path matching decodes before comparison and never throws on invalid UTF-8', () => {
    assert.equal(pathMatches('/a/', '/a'), false);
    assert.equal(pathMatches('/', '/a'), true);
    assert.equal(pathMatches('/%FE', '/%FF'), false);
    assert.equal(pathMatches('/%252F', '/%2F'), false);
    assert.equal(pathMatches('/a//', '/a//b'), true);
    assert.equal(pathMatches('/a//', '/a/b'), false);
});

test('self permits safe upgrades with matching/default ports', () => {
    assert.equal(matchSource("'self'", new URL('https://a.example'), new URL('http://a.example')).status, 'match');
    assert.equal(matchSource("'self'", new URL('https://a.example'), new URL('https://a.example:443')).status, 'match');
    assert.equal(matchSource("'self'", new URL('https://a.example'), new URL('http://a.example:8080')).status, 'blocked');
});

test('origin relevance follows active script sources, fallbacks and report-only previews', () => {
    for (const input of [
        "'self'",
        "script-src 'self'",
        "default-src 'SELF'",
        "default-src https:; script-src-elem 'self'",
        'script-src a.example',
        'script-src *.example',
        'script-src a.example:80',
        'script-src strict-dynamic',
        "script-src: 'self', https://a.example",
        "script-src 'self'; sandbox allow-scripts",
        "Content-Security-Policy-Report-Only: script-src 'self'; sandbox",
        'Content-Security-Policy-Report-Only: script-src a.example',
        "Content-Security-Policy: script-src 'self'\nContent-Security-Policy-Report-Only: script-src 'none'"
    ]) {
        assert.equal(analyzePolicy(parseInput(input)).originRelevant, true, input);
        assert.equal(analyzePolicy(parseInput(input), page).originRelevant, true, input);
    }
    for (const input of [
        '', 'self', 'a.example',
        'script-src *',
        'script-src https:',
        'script-src https://a.example/self',
        "img-src 'self'",
        "script-src-attr 'self'",
        "script-src 'nonce-self'",
        "default-src 'self'; script-src https:",
        "script-src 'self'; script-src-elem https:",
        "script-src https:; script-src 'self'",
        "script-src 'self' https://é.example",
        "script-src 'strict-dynamic' 'self' a.example",
        "script-src 'self'; sandbox",
        "script-src 'self', script-src 'none'",
        "Content-Security-Policy: script-src https:\nContent-Security-Policy-Report-Only: script-src 'self'",
        "Content-Security-Policy:\nContent-Security-Policy-Report-Only: script-src 'self'",
        "Content-Security-Policy-Report-Only: script-src 'strict-dynamic' 'self'"
    ]) assert.equal(analyzePolicy(parseInput(input)).originRelevant, false, input);
});

test('self is silently ignored without an origin, including fallbacks', () => {
    for (const policy of ["script-src 'self'", "default-src 'SELF'", "default-src *; script-src 'self'"]) {
        assert.deepEqual(analyzePolicy(parseInput(policy)).warnings, []);
        for (const src of ['https://a.example/a', 'https://b.example/b']) {
            assert.deepEqual(check(policy, src, null), { status: 'blocked', warnings: [] });
        }
    }
    const policy = "script-src 'self' https://a.example/a";
    assert.deepEqual(analyzePolicy(parseInput(policy)).warnings, []);
    assert.deepEqual(check(policy, 'https://a.example/a', null), { status: 'match', warnings: [] });
    assert.equal(check(policy, 'https://b.example/a', null).status, 'blocked');
    assert.equal(check("Content-Security-Policy-Report-Only: script-src 'self'", 'https://a.example/a', null).status, 'blocked');
});

test('scheme-less policy sources silently default to HTTPS without an origin', () => {
    assert.deepEqual(analyzePolicy(parseInput('script-src a.example')).warnings, []);
    for (const directive of ['script-src', 'script-src-elem', 'default-src']) {
        assert.deepEqual(check(`${directive} a.example`, 'https://a.example/a', null), { status: 'match', warnings: [] });
    }
    assert.equal(check('script-src a.example', 'https://b.example/a', null).status, 'blocked');
    assert.deepEqual(check('script-src a.example:443', 'https://a.example/a', null), { status: 'match', warnings: [] });
    assert.equal(check('script-src a.example:80', 'https://a.example/a', null).status, 'blocked');
    assert.deepEqual(check('script-src a.example:80', 'https://a.example/a', new URL('http://target.example')), { status: 'match', warnings: [] });
    assert.equal(check('script-src a.example:80', 'https://a.example/a', page).status, 'blocked');
    assert.deepEqual(check('script-src http://a.example:80', 'https://a.example/a', null), { status: 'match', warnings: [] });
    const redirect = check('script-src a.example/allowed.js', 'https://a.example/other.js', null);
    assert.equal(redirect.status, 'redirect');
    assert.equal(redirect.warnings.length, 1);
    assert.match(redirect.warnings[0], /open redirect/);
});

test('known URL alternatives match alongside ignored self or redirect candidates', () => {
    assert.equal(check("script-src 'self' https://a.example/a", 'https://a.example/a', null).status, 'match');
    assert.equal(check('script-src https://a.example/x https://a.example/a', 'https://a.example/a').status, 'match');
});

test('redirect candidates must still satisfy every scheme, host and port', () => {
    assert.equal(check('script-src https://a.example/x, script-src https://a.example/y', 'https://a.example/z').status, 'redirect');
    assert.equal(check('script-src https://a.example/x, script-src https://b.example/y', 'https://a.example/z').status, 'blocked');
    const match = check('script-src https://a.example/x', 'https://a.example/y');
    assert.match(match.warnings.join(' '), /Path not allowed directly/);
    assert.match(match.warnings.join(' '), /redirect will ignore path checks/);
});

test('strict-dynamic suppresses URL fallbacks even without a nonce/hash', () => {
    for (const sources of ["'strict-dynamic' https:", "'nonce-abc' 'strict-dynamic' * 'unsafe-inline'"]) {
        assert.equal(check(`script-src ${sources}`, 'https://a.example/a').status, 'blocked');
    }
    assert.equal(check("script-src 'strict-dynamic'; script-src-elem https:", 'https://a.example/a').status, 'match');
    assert.match(analyzePolicy(parseInput("script-src 'strict-dynamic' https:")).blockers.join(' '), /disables URL allowlists for injected script tags/);
});

test('policy-wide blockers identify effective strict-dynamic, sandbox and lists without URL sources', () => {
    for (const [input, reason] of [
        ["script-src 'strict-dynamic' https:", /'strict-dynamic'/],
        ["default-src 'STRICT-DYNAMIC' *", /'strict-dynamic'/],
        ["script-src https:; script-src-elem 'strict-dynamic'", /'strict-dynamic'/],
        ["'nonce-AbC' 'strict-dynamic' https:", /'strict-dynamic'/],
        ['sandbox', /sandbox blocks all scripts without allow-scripts/],
        ['script-src *; sandbox allow-same-origin', /sandbox blocks all scripts without allow-scripts/],
        ['sandbox; sandbox allow-scripts', /sandbox blocks all scripts without allow-scripts/],
        ['script-src', /no allowed URLs/],
        ['script-src; script-src *', /no allowed URLs/],
        ["default-src 'none'", /no allowed URLs/],
        ["script-src https:; script-src-elem 'none'", /no allowed URLs/],
        ["script-src 'none' 'report-sample'", /no allowed URLs/],
        ["script-src 'nonce-AbC'", /no allowed URLs/],
        ["script-src 'sha256-YWJj'", /no allowed URLs/],
        ["script-src 'unsafe-inline' 'unsafe-eval'", /no allowed URLs/],
        ["script-src 'not-a-keyword'", /no allowed URLs/],
        ["Content-Security-Policy: script-src https:\nContent-Security-Policy: script-src 'none'", /no allowed URLs/],
        ["script-src: 'strict-dynamic', https:\nobject-src: 'none'", /'strict-dynamic'/]
    ]) {
        const analysis = analyzePolicy(parseInput(input));
        assert.equal(analysis.blockers.length, 1, input);
        assert.match(analysis.blockers[0], reason, input);
        for (const src of ['https://a.example/a', 'https://other.example/b']) {
            assert.equal(check(input, src).status, 'blocked', input);
        }
    }
    const combined = analyzePolicy(parseInput("script-src 'strict-dynamic'; sandbox, script-src 'strict-dynamic'"));
    assert.equal(combined.blockers.length, 2, 'duplicate reasons are consolidated; independent blockers are retained');
});

test('blockers are not inferred from unrelated directives, overridden sources or missing dataset matches', () => {
    for (const input of [
        "script-src 'strict-dynamic'; script-src-elem https:",
        "default-src 'strict-dynamic'; script-src https:",
        "default-src 'none'; script-src https:",
        "script-src 'none'; script-src-elem https:",
        "script-src https:; script-src 'strict-dynamic'",
        "script-src 'strict-dynamic' https://é.example",
        "script-src-attr 'strict-dynamic'; img-src 'none'",
        "object-src 'none'; style-src 'strict-dynamic'",
        'script-src strict-dynamic',
        "script-src 'none' https://a.example",
        "script-src 'nonce-AbC' https://a.example",
        "script-src 'sha256-YWJj' *",
        "script-src 'self'",
        'script-src https://not-in-dataset.example',
        'script-src https://a.example/other.js',
        'script-src data:',
        'script-src https://a.example:8080',
        'sandbox ALLOW-SCRIPTS',
        'sandbox allow-scripts; sandbox',
        "script-src https:; require-trusted-types-for 'script'",
        'Content-Security-Policy:'
    ]) assert.deepEqual(analyzePolicy(parseInput(input)).blockers, [], input);
});

test('report-only blockers are hypothetical warnings, never enforced blockers', () => {
    for (const policy of ["script-src 'strict-dynamic' https:", "script-src 'none'", "script-src 'nonce-AbC'"]) {
        const report = `Content-Security-Policy-Report-Only: ${policy}; sandbox`;
        const preview = analyzePolicy(parseInput(report));
        assert.equal(preview.preview, true);
        assert.deepEqual(preview.blockers, []);
        assert.match(preview.warnings[0], /Report-only: not enforced/);
        const expected = analyzePolicy(parseInput(policy)).blockers;
        assert.ok(expected.length);
        for (const message of expected) assert.ok(preview.warnings.includes(message));
        assert.ok(preview.warnings.every(message => !message.startsWith('If enforced')));
        const mixed = analyzePolicy(parseInput(`Content-Security-Policy: script-src https:\n${report}`));
        assert.equal(mixed.preview, false);
        assert.deepEqual(mixed.blockers, []);
        for (const message of expected) assert.ok(!mixed.warnings.includes(message));
        assert.doesNotMatch(mixed.warnings.join(' '), /blocks all scripts/);
    }
    const preview = analyzePolicy(parseInput('Content-Security-Policy-Report-Only: sandbox'));
    assert.deepEqual(preview.blockers, []);
    assert.doesNotMatch(preview.warnings.join(' '), /blocks all scripts/);
    const enforced = analyzePolicy(parseInput("Content-Security-Policy: sandbox\nContent-Security-Policy-Report-Only: script-src *; sandbox allow-scripts"));
    assert.match(enforced.blockers.join(' '), /sandbox blocks all scripts without allow-scripts/);
});

test('nonce attributes never authorize a payload in this src-only checker', () => {
    assert.deepEqual(analyzePolicy(parseInput("script-src 'nonce-AbC'")).warnings, []);
    assert.equal(check("script-src 'nonce-AbC' 'strict-dynamic'", 'https://a.example/a', page, 'nonce="AbC"').status, 'blocked');
    assert.equal(check("script-src 'nonce-AbC'", 'https://a.example/a', page, 'nonce="abc"').status, 'blocked');
    assert.equal(check("script-src 'nonce-AbC'", 'https://a.example/a').status, 'blocked');
    assert.equal(check("script-src 'nonce-AbC', script-src 'nonce-other'", 'https://a.example/a', page, 'nonce="AbC"').status, 'blocked');
});

test('integrity attributes never authorize a payload in this src-only checker', () => {
    assert.deepEqual(analyzePolicy(parseInput("script-src 'sha256-AbC='")).warnings, []);
    const input = "script-src 'sha256-AbC=' 'sha384-DeF=' 'strict-dynamic'";
    assert.equal(check(input, 'https://a.example/a').status, 'blocked');
    assert.equal(check(input, 'https://a.example/a', page, 'integrity="sha256-AbC="').status, 'blocked');
    assert.equal(check(input, 'https://a.example/a', page, 'integrity="sha256-AbC= sha384-DeF="').status, 'blocked');
    assert.equal(check(input, 'https://a.example/a', page, 'integrity="sha256-AbC= sha384-T3RoZXI="').status, 'blocked');
    assert.equal(check(input, 'https://a.example/a', page, 'integrity="sha256-abc="').status, 'blocked');
    assert.equal(check("script-src 'sha256-+/A='", 'https://a.example/a', page, 'integrity="sha256--_A="').status, 'blocked');
    assert.equal(check("script-src 'sha256-AbC'", 'https://a.example/a', page, 'integrity="sha256-AbC="').status, 'blocked');
    assert.equal(check("script-src 'sha256-AbC='", 'https://a.example/a', page, 'integrity="SHA256-AbC="').status, 'blocked');
});

for (const [policy, elem, attr] of [
    ["script-src 'unsafe-inline'", true, true],
    ["script-src 'unsafe-inline' 'nonce-abc'", false, false],
    ["script-src 'unsafe-inline' 'sha256-abc'", false, false],
    ["script-src 'unsafe-inline' 'sha256-a'", true, true],
    ["script-src 'unsafe-inline' 'strict-dynamic'", false, false],
    ["script-src 'none'; script-src-attr 'unsafe-inline'", false, true],
    ["script-src 'none'; script-src-elem 'unsafe-inline'", true, false],
    ["script-src 'unsafe-inline', script-src 'none'", false, false],
    ["script-src 'unsafe-inline'; sandbox", false, false],
    ["default-src 'none'; script-src-attr 'unsafe-inline' 'unsafe-hashes'", false, true],
    ["img-src 'none'", true, true]
]) {
    test(`inline behavior: ${policy}`, () => {
        const { policies } = analyzePolicy(parseInput(policy));
        assert.equal(allowsAllInline(policies, 'script-src-elem'), elem);
        assert.equal(allowsAllInline(policies, 'script-src-attr'), attr);
    });
}

test('script URLs come from an HTML parser, not regex or domain labels', () => {
    const item = payload(`<!-- <script src="https://comment.example"></script> -->
        <textarea><script src="https://text.example"></script></textarea>
        <SCRIPT data-test=">" SRC='https://a.example/a?x=1&amp;y=2'></SCRIPT>
        <script src=https://b.example/b src=https://ignored.example></script>
        <script>const text = '<script src="https://string.example">';</script>
        <template><script src="https://inert.example"></script></template>`);
    assert.deepEqual(item.scripts.map(url => url.href), ['https://a.example/a?x=1&y=2', 'https://b.example/b']);
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src https://a.example'), page)).status, 'blocked');
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src https://a.example https://b.example'), page)).status, 'match');
    assert.deepEqual(item.warnings, []);
});

test('all external scripts are required; a single allowed domain label is insufficient', () => {
    const item = payload('<script src="https://a.example/a"></script><script src="https://b.example/b"></script>', 'a.example');
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src https://a.example'), page)).status, 'blocked');
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src https://a.example https://b.example/wrong'), page)).status, 'redirect');
    assert.equal(matchPayload(payload('<img src=x>'), analyzePolicy(parseInput('script-src *'), page)).status, 'blocked');
    assert.equal(check('script-src *', '').status, 'blocked');
    assert.equal(check('script-src *', 'https://[invalid').status, 'blocked');
});

test('query parameters decoded from HTML do not affect source paths', () => {
    assert.equal(check('script-src https://a.example/a', 'https://a.example/a?x=1&amp;y=2').status, 'match');
});

test('HTTPS dataset sources do not require request upgrades', () => {
    for (const input of ['script-src https:; upgrade-insecure-requests', 'Content-Security-Policy-Report-Only: script-src https:; upgrade-insecure-requests']) {
        assert.deepEqual(check(input, 'https://a.example/a'), { status: 'match', warnings: [] });
    }
    assert.deepEqual(analyzePolicy(parseInput('script-src https:; upgrade-insecure-requests')).warnings, []);
});

test('page URL validation rejects invalid or opaque origins and credentials', () => {
    for (const value of ['example.com', 'data:text/html,1', 'javascript:1', 'ftp://example.com', 'https://u:p@example.com']) {
        assert.throws(() => parsePageURL(value));
    }
    assert.equal(parsePageURL(''), null);
    assert.equal(parsePageURL('https://example.com/dir/page').pathname, '/dir/page');
});

test('TSV keeps tabs in code and does not split payload URLs on whitespace', () => {
    const items = parseTSV('\uFEFFDomain\tCode\r\na.example\t<script\tsrc="https://a.example/a"></script>\r\nbroken\r\n', document);
    assert.equal(items.length, 1);
    assert.equal(items[0].scripts[0].href, 'https://a.example/a');
    assert.match(items[0].code, /\t/);
});

test('complete bundled dataset is parsed, including the two-script gadget', async () => {
    const tsv = await readFile(new URL('../data.tsv', import.meta.url), 'utf8');
    const items = parseTSV(tsv, document);
    assert.equal(items.length, tsv.trim().split('\n').length - 1);
    assert.ok(items.length > 350);
    assert.ok(items.every(item => item.scripts.length > 0));
    assert.equal(items.find(item => item.domain === 'yandex.st').scripts.length, 2);
    for (const item of items) {
        assert.deepEqual(item.warnings, [], item.domain);
        for (const url of item.scripts) {
            assert.equal(url.protocol, 'https:', item.domain);
            assert.equal(url.port, '', item.domain);
        }
        assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src https:'))).status, 'match', item.domain);
    }
});

test('source grammar rejects invalid hosts, paths, keywords and nonces', () => {
    for (const source of ['https://a_example', '//a.example', '/a', "'nonce-'", "'sha1-abc'", "'none", 'https://a.example?x=1', 'https://a.example#x']) {
        assert.equal(parseSource(source), null, source);
    }
    for (const source of ["'nonce-Ab_9/+='", "'sha256-Ab_9/w=='", 'https://xn--bcher-kva.example', '*.example.com', 'https://a.example:*/a%20b']) {
        assert.ok(parseSource(source), source);
    }
});

test('source schemes and ports match HTTPS/default-port targets as Chromium does', () => {
    for (const [source, url, status] of [
        ['http://a.example:8080', 'https://a.example/a', 'blocked'],
        ['http://a.example:80', 'https://a.example/a', 'match'],
        ['https://a.example:80', 'https://a.example/a', 'blocked'],
        ['http://a.example:443', 'https://a.example/a', 'match'],
        ['http://a.example:*', 'https://a.example/a', 'match'],
        ['ws://a.example:443', 'https://a.example/a', 'blocked'],
        ['wss://a.example:80', 'https://a.example/a', 'blocked']
    ]) assert.equal(matchSource(source, new URL(url), page).status, status, source);
    assert.equal(check('script-src a.example:8080', 'https://a.example/a', new URL('http://target.example')).status, 'blocked');
    assert.equal(check('script-src a.example:8080', 'https://a.example/a', null).status, 'blocked');
});

test('self uses effective ports and Chromium upgrade rules', () => {
    for (const [origin, src, status] of [
        ['http://a.example', 'https://a.example/a', 'match'],
        ['http://a.example:443', 'https://a.example/a', 'blocked'],
        ['https://a.example:80', 'https://a.example/a', 'blocked'],
        ['http://a.example:8080', 'https://a.example/a', 'blocked']
    ]) assert.equal(check("script-src 'self'", src, new URL(origin)).status, status, origin);
});

test('only src is extracted, and all other attributes and payload content are ignored', () => {
    for (const attributes of [
        'nonce=" \tAbC\n "',
        'integrity="sha256-YWJj" crossorigin="anonymous"',
        'type="module" nomodule onload="alert(1)"',
        'nonce="AbC" data-x="one" DATA-X="two"',
        'nonce="AbC" nonce="AbC"',
        'nonce="AbC" data-x="<ScRiPt"',
        'nonce="AbC" data-x="&lt;style"',
        'nonce="AbC" data-x="<link"'
    ]) {
        assert.deepEqual(extractScripts(`<script src="https://a.example/a" ${attributes}></script><script>alert(1)</script><iframe></iframe>`, document), {
            scripts: [new URL('https://a.example/a')], warnings: []
        });
        assert.equal(check("script-src 'nonce-AbC'", 'https://a.example/a', page, attributes).status, 'blocked', attributes);
        assert.equal(check('script-src https:', 'https://a.example/a', page, attributes).status, 'match', attributes);
    }
});

test('Chromium hash aliases, public keys and partial padding are recognized', () => {
    for (const token of ["'sha-256-YWJj'", "'sha-384-YWJj'", "'sha-512-YWJj'", "'ed25519-YWJj'", "'sha256-YQ='"]) {
        assert.equal(parseSource(token)?.type, 'hash', token);
        const analysis = analyzePolicy(parseInput(`script-src 'unsafe-inline' ${token}`));
        assert.equal(allowsAllInline(analysis.policies, 'script-src-elem'), false, token);
        assert.equal(allowsAllInline(analysis.policies, 'script-src-attr'), false, token);
        assert.deepEqual(analysis.warnings, []);
    }
});

test('invalid directive values still reserve the first occurrence and permit fallback', () => {
    for (const bad of ['https://é.example', '\x7f', '\v', '\x01']) {
        const parsed = parseInput(`script-src ${bad}; script-src 'none'`);
        assert.equal(parsed.isPolicy, true, bad);
        assert.equal(effectiveSources(parsed.policies[0]), null, bad);
        assert.match(parsed.warnings.join(' '), /Duplicate script-src/);
        assert.equal(check(`script-src ${bad}; script-src 'none'`, 'https://a.example/a').status, 'match');
        assert.equal(check(`default-src 'none'; script-src https: ${bad}`, 'https://a.example/a').status, 'blocked');
    }
});

test('path decoding uses UTF-8 with whole-path isomorphic fallback', () => {
    assert.equal(pathMatches('/%E9', '/%C3%A9'), true);
    assert.equal(pathMatches('/%C3%A9', '/%E9'), true);
    assert.equal(pathMatches('/%E9/', '/%C3%A9/a'), true);
    assert.equal(pathMatches('/%C3%A9/', '/%C3%A9/%FF'), false);
    assert.equal(pathMatches('/%EF%BB%BFa', '/a'), false);
});

test('warning conditions follow Chromium keyword and directive recognition', () => {
    for (const input of ["script-src 'none' 'report-sample'", "script-src 'none' 'none'", "fenced-frame-src 'none'; script-src https:", "script-src https: 'wasm-eval'"]) {
        assert.deepEqual(parseInput(input).warnings, [], input);
    }
    for (const token of ["'unsafe-allow-redirects'", "'unsafe-webtransport-hashes'"]) {
        assert.equal(parseSource(token), null);
        assert.match(parseInput(`script-src https: ${token}`).warnings.join(' '), /Invalid source/);
    }
    assert.match(parseInput("webrtc 'none'; script-src https:").warnings.join(' '), /Unknown rule webrtc/);
});

test('blocker messages identify the restriction and its scope', () => {
    for (const [policy, reason] of [
        ["script-src 'strict-dynamic' https:", /strict-dynamic.*URL allowlists.*script/i],
        ['script-src https:; sandbox', /sandbox.*blocks.*scripts.*allow-scripts/i],
        ["script-src 'nonce-AbC'", /no allowed URLs.*Nonce\/hash.*URLs alone/i]
    ]) {
        const { blockers } = analyzePolicy(parseInput(policy));
        assert.equal(blockers.length, 1);
        assert.match(blockers[0], reason);
    }
});

test('inline permissions are summarized once without losing element and handler distinctions', () => {
    for (const [policy, allowed] of [
        ["script-src 'unsafe-inline'", ['inline scripts', 'event handlers']],
        ["script-src 'unsafe-inline'; script-src-attr 'none'", ['inline scripts']],
        ["script-src 'none'; script-src-attr 'unsafe-inline'", ['event handlers']]
    ]) {
        const { warnings } = analyzePolicy(parseInput(policy));
        assert.equal(warnings.length, 1);
        for (const description of ['inline scripts', 'event handlers']) {
            assert.equal(warnings[0].includes(description), allowed.includes(description));
        }
        assert.match(warnings[0], /allow.*URL-based payload/i);
        const preview = analyzePolicy(parseInput(`Content-Security-Policy-Report-Only: ${policy}`));
        assert.ok(preview.warnings.includes(warnings[0]));
        assert.ok(preview.warnings.every(message => !message.startsWith('If enforced')));
    }
});

test('Trusted Types values are preserved without warnings or changes to script URL matching', () => {
    for (const [value, sources] of [
        ['', []],
        ['script', ['script']],
        ["'SCRIPT'", ["'SCRIPT'"]],
        ['script invalid', ['script', 'invalid']],
        ["'script'", ["'script'"]],
        ["'script' invalid", ["'script'", 'invalid']]
    ]) {
        const policy = `script-src https://a.example; require-trusted-types-for ${value}`;
        const parsed = parseInput(policy);
        assert.deepEqual(parsed.policies[0].directives['require-trusted-types-for'], sources, policy);
        assert.deepEqual(parsed.warnings, [], policy);
        const analysis = analyzePolicy(parsed);
        assert.deepEqual(analysis.warnings, [], policy);
        assert.deepEqual(analysis.blockers, [], policy);
        assert.equal(check(policy, 'https://a.example/a').status, 'match', policy);
        assert.equal(check(policy, 'https://b.example/a').status, 'blocked', policy);
    }
});

test('experimental hash expressions are parsed but not enabled by default', () => {
    for (const token of ["'url-sha256-YWJj'", "'eval-sha256-YWJj'", "'strict-dynamic-url'"]) {
        const parsed = parseInput(`script-src https: ${token}`);
        assert.doesNotMatch(parsed.warnings.join(' '), /Invalid source/);
        assert.match(analyzePolicy(parsed).warnings.join(' '), /Experimental script-loading rules are not checked/);
        assert.equal(check(`script-src ${token}`, 'https://a.example/a').status, 'blocked');
        assert.equal(check(`script-src https: ${token}`, 'https://a.example/a').status, 'match');
    }
});

test('relative, invalid and unsupported sources warn instead of being resolved or matched', () => {
    for (const src of [
        '', ' ', '//a.example/a', '/a', '../a', 'a.js', 'https://', 'https://[invalid',
        'http://a.example/a', 'http://localhost/a', 'ws://a.example/a', 'wss://a.example/a',
        'ftp://a.example/a', 'data:text/javascript,1', 'blob:https://a.example/id',
        'https://a.example:80/a', 'https://a.example:8080/a', 'https://a.example:65536/a',
        'https:a.example/a', 'https:/a.example/a', 'https:///a.example/a',
        'https://a.exa\tmple/a', 'https://a.example\\a'
    ]) {
        for (const origin of [null, page, new URL('http://a.example/dir/page')]) {
            for (const policy of ['script-src *; upgrade-insecure-requests', "script-src 'none'", "script-src 'self'", 'img-src https:']) {
                const result = check(policy, src, origin);
                assert.equal(result.status, 'blocked', src);
                assert.match(result.warnings.join(' '), /full, valid HTTPS URL on port 443/, src);
            }
        }
    }
});

test('validation accepts explicit default ports and does not inspect other payload content', () => {
    const item = payload('<script src=" HTTPS://A.EXAMPLE:443/a?x=1&amp;y=2 "></script><img src="/relative.png"><iframe src="http://other.example"></iframe>');
    assert.deepEqual(item.warnings, []);
    assert.deepEqual(item.scripts.map(url => url.href), ['https://a.example/a?x=1&y=2']);
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src https://a.example'))).status, 'match');
});

test('one invalid source excludes the entire payload, not just that script', () => {
    const item = payload('<script src="https://a.example/a"></script><script src="//b.example/b"></script>');
    assert.equal(item.scripts.length, 1);
    assert.equal(item.warnings.length, 1);
    assert.match(item.warnings[0], /\/\/b\.example\/b/);
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src *'))).status, 'blocked');
});

test('empty payloads receive a dataset warning rather than matching vacuously', () => {
    const [item] = parseTSV('Domain\tCode\na.example\t\n', document);
    assert.match(item.warnings.join(' '), /Payload skipped: no <script src> URL/);
    assert.equal(matchPayload(item, analyzePolicy(parseInput('script-src *'))).status, 'blocked');
});
