document.addEventListener('DOMContentLoaded', () => {
    /**
     * Elements from the DOM
     */
    const searchInput = document.getElementById('search');
    const searchSummary = document.getElementById('search-summary');
    const resultsList = document.getElementById('results');
    const resultsCount = document.getElementById('resultsCount');
    const creditsSpan = document.getElementById('credits');
    const copyStatus = document.getElementById('copy-status'); // Screen‑reader only
    const toast = document.getElementById('toast');            // Visible toast

    /**
     * Data variables
     */
    let tsvData = [];
    let debounceTimeout;

    /**
     * Encodes a string to prevent HTML injection.
     * @param {string} str - The string to encode.
     * @returns {string} - The encoded string.
     */
    const htmlEncode = (str) => {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    };

    /**
     * Debounces a function to limit the rate at which it can fire.
     * @param {Function} func - The function to debounce.
     * @param {number} delay - The delay in milliseconds.
     * @returns {Function} - The debounced function.
     */
    const debounce = (func, delay) => {
        return (...args) => {
            clearTimeout(debounceTimeout);
            debounceTimeout = setTimeout(() => func(...args), delay);
        };
    };

    /**
     * Parses TSV data into an array of objects.
     * @param {string} tsv - The TSV data as a string.
     * @returns {Array} - An array of parsed objects.
     */
    const parseTSV = (tsv) => {
        return tsv
            .trim()
            // Split on newlines, then ignore the first line (which is presumably headers)
            .split('\n')
            .slice(1)
            .map(line => {
                line = line.trim();
                // This regex captures:
                //   ^(\S+)       => first sequence of non-whitespace (domain)
                //   \s+          => the first block of whitespace
                //   (.*)         => everything else (the code) as the second capture
                const match = line.match(/^(\S+)\s+(.*)$/);

                // If the line doesn't match our pattern, skip it
                if (!match) return null;

                // match[1] = domain, match[2] = entire code block
                const domain = match[1];
                const code = match[2];

                return domain && code ? {
                    domain,
                    code
                } : null;
            })
            .filter(Boolean);
    };

    /**
     * Shows a short-lived toast message.
     * @param {string} message - The message to display.
     */
    const showToast = (message) => {
        toast.textContent = message;
        toast.classList.add('show');
        clearTimeout(showToast.timeoutId);
        showToast.timeoutId = setTimeout(() => toast.classList.remove('show'), 1500);
    };

    /**
     * Fetches and displays credits from GitHub.
     */
    const fetchCredits = async () => {
        try {
            const response = await fetch('https://api.github.com/repos/renniepak/CSPBypass/contents/credits.txt?ref=main', {
                headers: {
                    'Accept': 'application/vnd.github.v3.raw'
                }
            });
            const data = await response.text();
            creditsSpan.textContent = data.trim().split(/\r?\n/).join(', ');
        } catch (error) {
            console.error('Error fetching credits:', error);
        }
    };

    const showSearchSummary = text => {
        searchSummary.textContent = text;
        searchSummary.title = text;
    };

    /**
     * Displays the search results in the results list.
     * @param {Array} data - The data to display.
     */
    const displayResults = (data, options = {}) => {
        const { showUnsafeInline } = options;
        const warningRow = showUnsafeInline
            ? `<li class="result-warning"><strong>NOTICE</strong><br><br><span class="code">'unsafe-inline' allows inline JavaScript execution.</span></li>`
            : '';
        resultsList.innerHTML = warningRow + data.map(item =>
            `<li><strong>${htmlEncode(item.domain)}</strong><br><br><span class="code">${htmlEncode(item.code)}</span></li>`
        ).join('') || '<li>No results found</li>';
        resultsCount.textContent = data.length;
    };

    /**
     * Copy handler (event delegation on the results <ul>).
     */
    resultsList.addEventListener('click', (event) => {
        const li = event.target.closest('li');
        if (!li || !resultsList.contains(li)) return;
        if (li.classList.contains('result-warning')) return;

        const codeSpan = li.querySelector('.code');
        if (!codeSpan) return;

        const payload = codeSpan.textContent;

        const onCopySuccess = () => {
            // Visual feedback
            li.classList.add('copied');
            setTimeout(() => li.classList.remove('copied'), 800);
            showToast('Payload copied 📋');
            // Screen‑reader feedback
            copyStatus.textContent = 'Payload copied';
        };

        if (!navigator.clipboard || !navigator.clipboard.writeText) {
            console.error('Clipboard API not available.');
            return;
        }

        navigator.clipboard.writeText(payload)
            .then(onCopySuccess)
            .catch(err => console.error('Clipboard copy failed:', err));
    });

    /**
     * CSP3 parsing and domain-only matching.
     * https://www.w3.org/TR/2026/WD-CSP3-20261208/
     */
    const trimASCII = value => value.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '');
    const splitASCII = value => trimASCII(value).split(/[\t\n\f\r ]+/).filter(Boolean);
    const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
    const knownDirectives = new Set([
        'default-src', 'script-src', 'script-src-elem', 'script-src-attr',
        'child-src', 'connect-src', 'font-src', 'frame-src', 'img-src',
        'manifest-src', 'media-src', 'object-src', 'style-src', 'style-src-elem',
        'style-src-attr', 'worker-src', 'base-uri', 'sandbox', 'form-action',
        'frame-ancestors', 'report-uri', 'report-to', 'upgrade-insecure-requests',
        'block-all-mixed-content', 'require-trusted-types-for', 'trusted-types',
        'webrtc'
    ]);

    // CSP3 §2.2.1: ASCII whitespace only, non-ASCII directives ignored,
    // and the FIRST occurrence of each directive wins (including empty ones).
    const parseCSPDirectives = value => {
        const directives = Object.create(null);
        for (const part of value.split(';')) {
            const token = trimASCII(part);
            if (!token || /[^\t\n\f\r\x20-\x7e]/.test(token)) continue;
            const [name, ...sources] = splitASCII(token);
            const key = name.toLowerCase();
            if (!/^[a-z0-9-]+$/.test(key)) continue;
            if (!has(directives, key)) directives[key] = sources;
        }
        return directives;
    };

    const cspHeaderNames = new Set([
        'content-security-policy',
        'content-security-policy-report-only'
    ]);
    const httpHeaderPattern = /(?:^|[\r\n])([\t\f ]*)([!#$%&'*+\-.^_`|~a-z0-9]+)[\t ]*:[\t ]*/gi;

    // Accept HTTP policies, Chromium's "directive: source, source" display,
    // and bare source lists. Regular and report-only headers are matched alike.
    // When a response header block is pasted, only CSP fields are parsed.
    const parseCSP = input => {
        const headerFields = [...input.matchAll(httpHeaderPattern)];
        const cspHeaders = headerFields.filter(header =>
            cspHeaderNames.has(header[2].toLowerCase())
        );
        const fields = cspHeaders.length ? cspHeaders.map(header => {
            const index = headerFields.indexOf(header);
            // A more-indented field-like line is a continuation of this value.
            const nextHeader = headerFields.slice(index + 1).find(candidate =>
                candidate[1].length <= header[1].length
            );
            return input.slice(
                header.index + header[0].length,
                nextHeader?.index ?? input.length
            );
        }) : [input];
        const policies = [];
        let isPolicy = cspHeaders.length > 0;
        for (let field of fields) {
            let chromium = false;
            field = field.replace(/(^|[;\r\n])[\t\f ]*([a-z0-9-]+)[\t\f ]*:[\t\f ]*/gi, (match, separator, name) => {
                if (!knownDirectives.has(name.toLowerCase())) return match;
                chromium = true;
                return `${separator ? ';' : ''}${name} `;
            });
            // Chromium uses commas between sources; HTTP uses them between policies.
            const values = chromium ? [field.replace(/,/g, ' ')] : field.split(',');
            for (const value of values) {
                const directives = parseCSPDirectives(value);
                if (Object.keys(directives).some(name => knownDirectives.has(name))) isPolicy = true;
                policies.push(directives);
            }
        }
        const sourceValue = input.replace(/,/g, ' ');
        if (!isPolicy && isCSPSourceList(splitASCII(sourceValue), input.includes(','))) {
            return { policies: [parseCSPDirectives(`script-src ${sourceValue}`)], isPolicy: true };
        }
        return { policies, isPolicy };
    };

    const effectiveSources = (policy, directive = 'script-src-elem') => {
        const name = [directive, 'script-src', 'default-src'].find(key => has(policy, key));
        // null means unrestricted; [] means block everything.
        return name === undefined ? null : policy[name];
    };

    const allowsUnsafeInline = parsed => ['script-src-elem', 'script-src-attr'].some(directive => {
        const lists = parsed.policies.map(policy => effectiveSources(policy, directive));
        return lists.some(sources => sources !== null) && lists.every(sources => sources === null || (
            sources.some(token => token.toLowerCase() === "'unsafe-inline'") &&
            !sources.some(token => token.toLowerCase() === "'strict-dynamic'" ||
                /^'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'$/i.test(token))
        ));
    });

    // Validate source syntax, retaining only the hostname or wildcard.
    const pchar = "(?:[a-z0-9\\-._~!$&'()*+=:@]|%[a-f0-9]{2})";
    const hostSource = new RegExp(
        '^(?:[a-z][a-z0-9+.-]*:\\/\\/)?' +
        '(\\*|(?:\\*\\.)?[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.?)' +
        '(?::(?:\\*|[0-9]+))?' +
        '(?:/(?:' + pchar + '+(?:/' + pchar + '*)*)?)?$', 'i'
    );
    const sourceHost = token => {
        if (token === '*' || /^https?:$/i.test(token)) return '*';
        return token.match(hostSource)?.[1].toLowerCase() ?? null;
    };

    const sourceKeywords = new Set([
        "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'wasm-unsafe-eval'",
        "'strict-dynamic'", "'unsafe-hashes'", "'report-sample'",
        "'unsafe-allow-redirects'", "'inline-speculation-rules'", "'trusted-types-eval'"
    ]);
    // Recognize bare source lists, but keep ambiguous single terms such as
    // angular.min.js and ordinary phrases available for literal text searches.
    const isCSPSourceList = (sources, commaSeparated = false) => sources.length > 0 &&
        (commaSeparated || sources.length > 1 || /^(?:['*]|[a-z][a-z0-9+.-]*:)/i.test(sources[0])) &&
        sources.every(token =>
            sourceKeywords.has(token.toLowerCase()) ||
            /^'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'$/i.test(token) ||
            /^[a-z][a-z0-9+.-]*:$/i.test(token) ||
            (hostSource.test(token) && /[.*:/]/.test(token))
        );

    const matchesCSPDomain = (domain, host) => host === '*' ||
        (host.startsWith('*.') ? domain.endsWith(host.slice(1)) : domain === host);

    const getCSPDomains = parsed => {
        const lists = parsed.policies.map(policy => {
            const tokens = effectiveSources(policy);
            return tokens === null ? ['*'] : tokens.map(sourceHost).filter(Boolean);
        });
        // Host/wildcard patterns only overlap when one contains the other.
        // Keep patterns allowed by every policy, then drop redundant narrower ones.
        const candidates = [...new Set(lists.flat())];
        const domains = candidates.filter(host => lists.every(list =>
            list.some(source => matchesCSPDomain(host, source))
        ));
        return domains.filter(host => !domains.some(other =>
            host !== other && matchesCSPDomain(host, other)
        ));
    };

    const createCSPMatcher = domains => domain =>
        domains.some(host => matchesCSPDomain(domain.toLowerCase(), host));

    const showCSPDomainSummary = domains => {
        if (domains.length === 0) return showSearchSummary('Script domains: none');
        if (domains.includes('*')) return showSearchSummary('Script domains: all');
        showSearchSummary('Script domains: ');
        domains.forEach((domain, index) => {
            if (index > 0) searchSummary.append(' ');
            const tag = document.createElement('span');
            tag.className = 'search-domain';
            tag.textContent = domain;
            searchSummary.append(tag);
        });
        searchSummary.title = searchSummary.textContent;
    };

    /**
     * Applies the search logic based on the query.
     * @param {string} query - The search query.
     */
    const applySearch = (query) => {
        const trimmedQuery = query.trim().toLowerCase();
        if (!trimmedQuery) {
            showSearchSummary('');
            resultsList.innerHTML = '';
            resultsCount.textContent = 0;
            return;
        }

        // CSP parsing uses ASCII whitespace and separate repeated headers.
        const parsed = parseCSP(query);
        if (parsed.isPolicy) {
            const domains = getCSPDomains(parsed);
            const matchesDomain = createCSPMatcher(domains);
            showCSPDomainSummary(domains);
            displayResults(tsvData.filter(data => matchesDomain(data.domain)), {
                showUnsafeInline: allowsUnsafeInline(parsed)
            });
            return;
        }

        showSearchSummary(`Text search: ${JSON.stringify(query.trim())}`);
        const results = tsvData.filter(item =>
            item.domain.toLowerCase().includes(trimmedQuery) ||
            item.code.toLowerCase().includes(trimmedQuery)
        );
        displayResults(results);
    };

    /**
     * Initializes the application by fetching data and setting up event listeners.
     */
    const initialize = async () => {
        await fetchCredits();
        try {
            const response = await fetch('https://api.github.com/repos/renniepak/CSPBypass/contents/data.tsv?ref=main', {
                headers: {
                    'Accept': 'application/vnd.github.v3.raw'
                }
            });
            const data = await response.text();
            tsvData = parseTSV(data);

            if (window.location.hash) {
                const query = decodeURIComponent(window.location.hash.substring(1));
                searchInput.value = query;
                applySearch(query);
            }
        } catch (error) {
            console.error('Error fetching TSV data:', error);
        }

        searchInput.addEventListener('input', debounce(() => {
            const query = searchInput.value;
            applySearch(query);
            window.location.hash = encodeURIComponent(query);
        }, 300));
    };

    // Start the application
    initialize();
});
