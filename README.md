# CSP Bypass

Welcome to **CSPBypass.com**, a tool designed to help ethical hackers bypass restrictive Content Security Policies (CSP) and exploit XSS (Cross-Site Scripting) vulnerabilities on sites where injections are blocked by CSPs that only allow certain whitelisted domains.

## Website

Visit [CSPBypass.com](https://cspbypass.com) to search for existing CSP bypass gadgets that allow you to gain XSS, or contribute your own findings.

## Searching and interpreting results

The main input accepts:

- Raw `Content-Security-Policy` and `Content-Security-Policy-Report-Only` response headers, including repeated fields and a full HTTP header block. Paste one response at a time. Other headers are ignored. After an optional leading HTTP status line, the first blank line ends the header section; the response body is never checked.
- A header value, such as `default-src 'none'; script-src https://cdn.example`.
- A directive's source list, such as `'self' https://cdn.example` (interpreted as `script-src`).
- Chromium Application-tab output, for example:

  ```text
  default-src: 'self'
  script-src: 'self', https://cdn.example
  object-src: 'none'
  ```

  Only this display format uses commas as source separators. Separate copied policies with a blank line. It does not include enforcement status, so paste the actual headers when report-only matters.

Unrecognized input is a **literal, case-insensitive substring search** across domain labels and payloads, without regex or whitespace normalization. Ambiguous lone names such as `cdn.example` or `angular.min.js` remain text searches. Use `script-src cdn.example` to explicitly select CSP matching.

For CSP input, the effective script source lists are shown as small tags below the input. Long values are truncated; hover to see the full value. These show what was parsed, not a guarantee that each source is allowed by every policy.

Recognized CSP keywords without single quotes in source lists, such as `script-src strict-dynamic`, produce a warning. They are not automatically corrected: unquoted keywords remain host sources rather than gaining their keyword behavior.

Red **Allowlist-based payloads blocked** warnings identify enforced blockers for URL-based authorization of parser-inserted external scripts: effective `'strict-dynamic'`, `sandbox` without `allow-scripts`, or an effective script source list with no URL sources (such as an empty list, `'none'`, or nonce/hash-only permissions). Other warnings remain amber, including hypothetical report-only blockers and context-dependent restrictions such as Trusted Types. No dataset matches alone does not trigger a red warning. Absence of red warnings does not guarantee a working payload. Warnings summarize the practical impact. Detailed matching rules and browser differences are documented below.

When the analyzed policies permit arbitrary inline scripts, a copyable `<script>alert(1)</script>` example appears first in the results. If only event-handler attributes are permitted, it uses `<img src onerror=alert(1)>` instead. Only one inline example is added, and it counts as a result. The same policy intersection, nonce/hash suppression, sandbox and report-only preview rules apply. These examples are displayed as inert text, never executed; allowlist-based blockers can still appear because they concern external script URLs, not inline permissions.

An optional **protected page origin** field appears for `'self'` and scheme-less sources in the active script rules. It stays hidden for text searches, unrelated or overridden rules, and policies that block all allowlist-based payloads. Its value is preserved while hidden, but is only used and validated when relevant. A full HTTP(S) page URL is also accepted, but its path is not used: payload URLs must already be absolute. When the field is blank, **`'self'` is silently ignored** and **HTTPS is assumed for scheme-less policy sources**, without warnings. Explicit schemes are unchanged. No hostname is assumed from the site hosting this tool. Shared links preserve both fields in the URL fragment. These values are not sent to the dataset server.

### Matching rules

- Each dataset payload is parsed as inert HTML, and **every external `<script src>`** is checked using its actual URL, not its domain label. Only `src` is inspected: nonce, integrity, type and other attributes, inline code and other payload content are not analyzed. Payloads are never executed and script endpoints are never fetched.
- The matcher is intentionally scoped to the bundled dataset: **absolute HTTPS URLs on the default port (443)**. Relative URLs (including `//…`), malformed URLs, other schemes and non-default ports produce a visible dataset warning and exclude the **whole payload** from CSP results. They are not resolved against the optional origin or described as CSP-blocked. A row without an external script also produces a warning. Original payload text remains available through literal search. All 386 script URLs in the current 385-row dataset satisfy this requirement.
- `script-src-elem` takes precedence over `script-src`, which takes precedence over `default-src`. A present empty directive blocks all sources. An absent fallback chain leaves script URLs unrestricted.
- Within a policy, the **first occurrence** of a recognized directive reserves its name, even if its value is invalid. Invalid non-ASCII/control characters discard the whole directive, permitting fallback, but subsequent duplicates remain ignored. Sources in a directive are alternatives. Repeated headers and comma-separated HTTP policies are **intersected**, never combined into a more permissive allowlist.
- Report-only policies never restrict enforced policies. If only report-only headers are supplied, results are a prominently labeled **hypothetical source-list preview**, not a claim that those restrictions are enforced. Report-only `sandbox` and request upgrades have no effect.
- `'strict-dynamic'` suppresses URL allowlists for parser-inserted scripts, even without a nonce/hash. URLs are only legacy-browser fallbacks. Browsers can authorize scripts using nonces, integrity metadata or trusted dynamic loading, but **this src-only checker does not model those authorization routes**. Nonce/hash expressions in the policy are still parsed to correctly determine whether `'unsafe-inline'` is suppressed.
- Policy-source checks include schemes, hostname boundaries, wildcard subdomains (not the apex), source ports and case-sensitive paths. A trailing slash permits a directory prefix. Otherwise the path is exact. Query parameters on a script URL do not affect path matching.
- Path-only mismatches remain **conditional** candidates. An open redirect must start at a URL allowed by **every** policy and redirect to the script. After a redirect, path checks are skipped, but scheme, host and port checks remain. If there is no common allowed starting URL, that route is impossible. See [paths and redirects](https://book.jorianwoltjer.com/web/client-side/cross-site-scripting-xss/content-security-policy-csp#redirect-to-unrestricted-path).

### Browser baseline and limits

The baseline is **Chromium**, using [CSP3](https://www.w3.org/TR/2026/WD-CSP3-20261208/) where it agrees with browser behavior. Matching is specialized for the HTTPS/default-port target scope above, rather than a general-purpose URL matcher:

- IPv4 host sources work. Literal IPv6 host-source syntax is rejected.
- HTTP and HTTPS policy schemes can match HTTPS targets. Other schemes cannot. Host sources accept omitted ports, `*`, or 443. Port 80 matches only **with an HTTP-to-HTTPS scheme upgrade**. `https://host:80` does not match. For these targets, `'self'` requires the same hostname and a protected HTTP(S) page using its default port. For example, `http://host` can authorize `https://host/`, but `http://host:443` cannot.
- Paths are percent-decoded before comparison, including encoded slashes, using UTF-8 with a whole-path isomorphic fallback for malformed sequences. Chromium also accepts some paths outside the CSP3 grammar and strips query/fragment components after a path's leading slash. Warnings identify non-standard syntax and encoded slashes.
- WebSocket schemes are not interchangeable with HTTP(S) schemes and cannot authorize these HTTPS script URLs.
- Policy hashes recognize Chromium's `sha256`/`sha-256`, `sha384`/`sha-384`, `sha512`/`sha-512` and `ed25519` forms, including omitted/partial padding. They affect inline-policy warnings, not payload authorization.
- `upgrade-insecure-requests` does not change the supported targets, which are already HTTPS. HTTP upgrading, localhost exceptions, mixed-content URL checks and non-web target matching are not modeled.
- Experimental URL/eval hashes and `'strict-dynamic-url'` are recognized but not enabled for matching. They require Chromium's CSPHashesV1 feature or its origin trial. A warning notes that results assume default browser settings, not experimental authorization.

A source match is **not a guaranteed working bypass**, and no matches is **not proof of security**. The tool checks parser-inserted external script sources, not arbitrary JavaScript execution. Policy warnings cover sandbox, valid Trusted Types requirements, arbitrary inline permissions and mixed content where relevant. Injection context, nonce/integrity authorization, library behavior/`eval`, other resource directives, existing/meta policies, endpoint availability, CORS, response MIME types and actual script bytes still need validation on the target. Nothing can infer omitted policies or prove exploitability from CSP text alone. Other browsers and future versions may differ.

The matching/parsing implementation was checked against Chromium source revision `70599783e59d4d04d72c572d8331c7b20944b12e` (2026-12-14), principally `services/network/public/cpp/content_security_policy/` and Blink's `core/frame/csp/`. The regression tests were also exercised with Chrome 159.0.8154.58.

## Development and tests

The application is static JavaScript with no runtime dependencies or build step. `csp.js` contains parsing/matching and inert HTML extraction. `script.js` handles the UI. The dataset loads from `./data.tsv`, relative to the page URL. Serve the directory over HTTP (ES modules do not run from `file://`).

With Node.js 24+:

```sh
npm ci
npm test
npm run test:browser
```

Browser tests use `/usr/bin/google-chrome` by default. Set `CHROME_PATH` to another Chromium executable if needed. They test real CSP enforcement using synthetic responses and local HTTP redirects, as well as UI rendering, copying, shared links, safe HTML extraction and visible dataset-validation warnings. Tests explicitly distinguish unsupported targets from CSP denial. They never fetch or execute real gadget payloads. Unit tests cover all input formats, precedence/intersection, report-only, malformed inputs, source matching and validation of the complete bundled dataset.

## Offline Usage

Build the Docker image and run it locally to serve the static UI with the bundled dataset:

```
docker build -t cspbypass .
docker run --rm -p 8080:80 cspbypass
```

Browse to http://localhost:8080/ and you can query the dataset without any external calls.

## What is a "CSP Bypass gadget"?

Modern websites often use **Content Security Policies (CSP)** to protect against XSS attacks by restricting the sources of executable scripts and other content. In those cases, even when an attacker can inject HTML/javascript into a site, the CSP blocks the payload, allowing only certain whitelisted domains or resources to load.

A **CSP bypass gadget** is a technique that allows the attacker to execute JavaScript despite the restrictive policy, exploiting loopholes in the policy configuration. These are often JSONP endpoints or Javascript libraries hosted on any of the whitelisted domains.

## Purpose

This project is purely for **ethical purposes**. The tool and techniques shared here are intended to help security researchers, ethical hackers, and penetration testers identify potential CSP misconfigurations, responsibly disclose vulnerabilities, and improve web security overall.

**Note:** Always ensure that you have permission to test any website or system and follow all applicable laws and responsible disclosure practices. 

## Responsible Disclosure

This tool is intended to help protect web applications by identifying weaknesses in their CSP configuration. If you discover a new vulnerability, always follow responsible disclosure practices to report the issue to the site owner or developer before making it public.

## How to Contribute

We welcome contributions from the community! If you've discovered a new CSP bypass gadget, we would love for you to share it.

Here’s how you can contribute:
1. Check that the domain used in your bypass is listed here: [https://cspbypass.com/csp-domains.html](https://cspbypass.com/csp-domains.html). This list is curated to domains commonly found in real-world CSP headers, if your domain isn't on it, we won't be able to merge the contribution.
2. Fork this repository.
3. Add your CSP bypass gadget in the appropriate format:
    ```
    www.example.com[TAB]<script src=https://www.example.com?cb=alert(1)></script>
    ```
    The minimum viable PoC is an alert box without the ability to pass any arguments, or an alert box showing arbitrary data (caused by a JSONP response). However, if you have the possibility to pass arguments (like `alert(1)`), please submit a PoC that reflects that. Please try to keep data.tsv in alphabetical order. This helps to spot duplicates. Add your handle in credits.txt if you like to be credited on cspbypass.com
4. Submit a pull request with your findings.

Your contributions will help make the web safer for everyone by improving understanding of CSPs and how they can be strengthened against bypass techniques.

## csp_domains.json

This file contains every domain extracted from `Content-Security-Policy` headers across a full Common Crawl dataset. Specifically, all `script-src` directives were collected, falling back to `default-src` where no `script-src` was present.

The website at [csp-domains.html](https://cspbypass.com/csp-domains.html) only displays domains appearing in 10 or more CSPs for readability. The full unfiltered list is published here for anyone who finds it useful.

## Contact

For any inquiries, reach out to [@renniepak.nl on Bluesky](https://bsky.app/profile/renniepak.nl).
