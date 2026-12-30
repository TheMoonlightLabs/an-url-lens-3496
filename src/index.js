const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function isPrivateIPv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (octets.some((n) => n > 255)) return null;
  const [a, b] = octets;
  if (a === 127) return 'Loopback (127.0.0.0/8)';
  if (a === 10) return 'RFC1918 Private (10.0.0.0/8)';
  if (a === 172 && b >= 16 && b <= 31) return 'RFC1918 Private (172.16.0.0/12)';
  if (a === 192 && b === 168) return 'RFC1918 Private (192.168.0.0/16)';
  if (a === 169 && b === 254) return 'Link-Local / Cloud Metadata (169.254.0.0/16)';
  if (a === 0) return 'Unspecified / Local (0.0.0.0/8)';
  if (a === 100 && b >= 64 && b <= 127) return 'CGNAT (100.64.0.0/10)';
  return 'Public IPv4 Literal';
}

function isPrivateIPv6(host) {
  if (!host.startsWith('[') || !host.endsWith(']')) return null;
  const inner = host.slice(1, -1).toLowerCase();
  if (inner === '::1' || inner === '0:0:0:0:0:0:0:1') return 'IPv6 Loopback (::1)';
  if (inner === '::' || inner === '0:0:0:0:0:0:0:0') return 'IPv6 Unspecified (::)';
  if (inner.startsWith('fc') || inner.startsWith('fd')) return 'IPv6 Unique Local (fc00::/7)';
  if (inner.startsWith('fe80:')) return 'IPv6 Link-Local (fe80::/10)';
  if (inner.startsWith('::ffff:')) return 'IPv4-Mapped IPv6 (::ffff:0:0/96)';
  return 'IPv6 Literal';
}

function inspectUrl(rawInput, baseInput) {
  const raw = String(rawInput || '').trim();
  const base = String(baseInput || '').trim();
  if (!raw) {
    return { ok: false, error: 'URL input is required.' };
  }
  if (raw.length > 8192 || base.length > 4096) {
    return { ok: false, error: 'Input exceeds maximum allowed length.' };
  }

  let parsed;
  try {
    parsed = base ? new URL(raw, base) : new URL(raw);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Invalid URL',
      hint: !base && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)
        ? 'Missing scheme. Provide a protocol (e.g. https://) or set a Base URL.'
        : 'Check syntax, brackets, or port range.'
    };
  }

  const findings = [];
  const addFinding = (severity, code, message) => findings.push({ severity, code, message });

  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && proto !== 'http:') {
    const dangerous = ['javascript:', 'data:', 'file:', 'vbscript:', 'blob:'].includes(proto);
    addFinding(dangerous ? 'high' : 'medium', 'NON_HTTP_SCHEME', `Non-HTTP scheme detected: ${proto}`);
  } else if (proto === 'http:') {
    addFinding('low', 'CLEARTEXT_HTTP', 'Unencrypted HTTP scheme; consider enforcing HTTPS.');
  }

  if (parsed.username || parsed.password) {
    addFinding('high', 'EMBEDDED_CREDENTIALS', 'URL contains embedded userinfo credentials (RFC 3986 deprecated & leak risk).');
  }

  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    addFinding('high', 'LOCAL_HOSTNAME', `Internal or loopback hostname detected: ${host}`);
  }

  const v4 = isPrivateIPv4(host);
  if (v4) {
    const isPriv = v4 !== 'Public IPv4 Literal';
    addFinding(isPriv ? 'high' : 'medium', isPriv ? 'SSRF_PRIVATE_IPV4' : 'IPV4_LITERAL', `IPv4 host literal: ${v4}`);
  }

  const v6 = isPrivateIPv6(host);
  if (v6) {
    const isPriv = v6 !== 'IPv6 Literal';
    addFinding(isPriv ? 'high' : 'medium', isPriv ? 'SSRF_PRIVATE_IPV6' : 'IPV6_LITERAL', `IPv6 host literal: ${v6}`);
  }

  if (host.includes('xn--')) {
    addFinding('medium', 'PUNYCODE_IDN', 'Hostname contains Punycode (IDN) label; verify against homograph spoofing.');
  }

  if (raw.includes('\\')) {
    addFinding('medium', 'BACKSLASH_NORMALIZED', 'Raw input contained backslashes (\\) which WHATWG URL normalizes to forward slashes.');
  }

  if (/(?:^|[\/])\.\.(?:[\/]|$)|%2e%2e/i.test(raw)) {
    addFinding('medium', 'PATH_TRAVERSAL_PATTERN', 'Dot-segment traversal (.. or %2e%2e) detected in raw input.');
  }

  const params = [];
  const keyCounts = new Map();
  const redirectKeys = new Set(['redirect', 'redirect_uri', 'redirect_url', 'next', 'url', 'return', 'returnto', 'return_to', 'callback', 'dest', 'destination', 'continue']);
  for (const [k, v] of parsed.searchParams.entries()) {
    params.push({ key: k, value: v });
    keyCounts.set(k, (keyCounts.get(k) || 0) + 1);
    if (redirectKeys.has(k.toLowerCase()) && /^(https?:\/\/|\/\/)/i.test(v)) {
      addFinding('medium', 'OPEN_REDIRECT_CANDIDATE', `Query parameter "${k}" contains an external or protocol-relative URL.`);
    }
  }

  const duplicateKeys = [];
  for (const [k, count] of keyCounts.entries()) {
    if (count > 1) duplicateKeys.push({ key: k, count });
  }
  if (duplicateKeys.length > 0) {
    addFinding('low', 'DUPLICATE_QUERY_KEYS', `Duplicate query parameter keys detected (${duplicateKeys.map((d) => d.key).join(', ')}); parsers may disagree on precedence.`);
  }

  const normalizedChanged = raw !== parsed.href;
  const riskScore = findings.reduce((acc, f) => acc + (f.severity === 'high' ? 35 : f.severity === 'medium' ? 15 : 5), 0);
  const riskLevel = riskScore >= 35 ? 'HIGH' : riskScore >= 15 ? 'MEDIUM' : 'LOW';

  return {
    ok: true,
    input: { raw, base: base || null, byteLength: new TextEncoder().encode(raw).length },
    normalized: {
      href: parsed.href,
      changed: normalizedChanged,
      byteLength: new TextEncoder().encode(parsed.href).length
    },
    parts: {
      origin: parsed.origin,
      protocol: parsed.protocol,
      username: parsed.username || '',
      passwordPresent: Boolean(parsed.password),
      hostname: parsed.hostname,
      port: parsed.port || '(default)',
      pathname: parsed.pathname,
      search: parsed.search,
      hash: parsed.hash
    },
    query: {
      count: params.length,
      duplicateKeys,
      params
    },
    security: {
      riskLevel,
      riskScore: Math.min(100, riskScore),
      findings
    }
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>URL Lens — WHATWG URL &amp; SSRF Inspector</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #192234;
      --border: #263248;
      --text: #e6edf7;
      --muted: #93a4bd;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f8;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #16a34a;
      --warn: #d97706;
      --danger: #dc2626;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      width: 100%;
      max-width: 980px;
      margin: 0 auto;
      padding: 20px 16px 48px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 18px;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 2px 0 0;
      font-size: 0.9rem;
      color: var(--muted);
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 13px;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      transition: border-color 0.15s, opacity 0.15s;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #06131f;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
      max-width: 100%;
    }
    label {
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 6px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    input, textarea {
      width: 100%;
      max-width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      font-family: var(--mono);
      font-size: 0.88rem;
    }
    input:focus, textarea:focus {
      outline: none;
      border-color: var(--accent);
    }
    .row {
      display: grid;
      grid-template-columns: 1fr;
      gap: 12px;
    }
    @media (min-width: 680px) {
      .row-2 { grid-template-columns: 1fr 1fr; }
    }
    .presets {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 12px;
    }
    .chip {
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--muted);
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      cursor: pointer;
    }
    .chip:hover { color: var(--text); border-color: var(--accent); }
    .actions {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      margin-top: 14px;
      align-items: center;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      font-family: var(--mono);
    }
    .b-high { background: rgba(239,68,68,0.18); color: var(--danger); border: 1px solid rgba(239,68,68,0.4); }
    .b-med { background: rgba(245,158,11,0.18); color: var(--warn); border: 1px solid rgba(245,158,11,0.4); }
    .b-low { background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid rgba(34,197,94,0.35); }
    .kv {
      display: grid;
      grid-template-columns: 120px 1fr;
      gap: 8px 12px;
      font-size: 0.86rem;
      align-items: baseline;
    }
    .kv .k { color: var(--muted); font-family: var(--mono); font-size: 0.8rem; }
    .kv .v { font-family: var(--mono); word-break: break-all; overflow-wrap: anywhere; }
    .finding {
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      margin-bottom: 8px;
      font-size: 0.86rem;
    }
    .finding-head {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
      flex-wrap: wrap;
    }
    .code { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); }
    .empty { color: var(--muted); font-size: 0.88rem; }
    .error-box {
      padding: 12px;
      border-radius: 8px;
      border: 1px solid rgba(239,68,68,0.45);
      background: rgba(239,68,68,0.12);
      color: var(--danger);
      font-size: 0.88rem;
    }
    h2 {
      margin: 0 0 12px;
      font-size: 1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>URL Lens</h1>
        <p>WHATWG URL canonicalizer, query decoder &amp; SSRF auditor</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Light Mode</button>
    </header>

    <section class="card">
      <div class="row">
        <div>
          <label for="urlInput">Target URL</label>
          <input id="urlInput" type="text" spellcheck="false" value="https://api.example.com:443/v1/../v2/callback?redirect=https://evil.test&scope=read&scope=admin#frag">
        </div>
        <div>
          <label for="baseInput">Optional Base URL (for relative resolution)</label>
          <input id="baseInput" type="text" spellcheck="false" placeholder="https://service.internal/app/">
        </div>
      </div>

      <div class="presets" aria-label="Example presets">
        <button class="chip" type="button" data-url="http://169.254.169.254/latest/meta-data/iam/security-credentials/" data-base="">SSRF Metadata</button>
        <button class="chip" type="button" data-url="https://user:s3cr3t@xn--bcher-kva.example/search?q=edge&next=//attacker.test" data-base="">Creds + Punycode</button>
        <button class="chip" type="button" data-url="../../admin\config?debug=1&debug=true" data-base="https://app.example.com/v1/users/profile">Relative + Traversal</button>
        <button class="chip" type="button" data-url="http://[::1]:8080/healthz" data-base="">IPv6 Loopback</button>
      </div>

      <div class="actions">
        <button id="inspectBtn" class="btn btn-primary" type="button">Inspect URL</button>
        <button id="copyBtn" class="btn" type="button">Copy Canonical</button>
        <span id="statusText" class="code"></span>
      </div>
    </section>

    <div id="output"></div>
  </div>

  <script>
    const urlInput = document.getElementById('urlInput');
    const baseInput = document.getElementById('baseInput');
    const inspectBtn = document.getElementById('inspectBtn');
    const copyBtn = document.getElementById('copyBtn');
    const statusText = document.getElementById('statusText');
    const output = document.getElementById('output');
    const themeBtn = document.getElementById('themeBtn');
    let lastCanonical = '';

    function esc(s) {
      return String(s).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[c]));
    }

    themeBtn.addEventListener('click', () => {
      const root = document.documentElement;
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
    });

    document.querySelectorAll('.chip').forEach((btn) => {
      btn.addEventListener('click', () => {
        urlInput.value = btn.getAttribute('data-url') || '';
        baseInput.value = btn.getAttribute('data-base') || '';
        runInspect();
      });
    });

    copyBtn.addEventListener('click', async () => {
      if (!lastCanonical) return;
      try {
        await navigator.clipboard.writeText(lastCanonical);
        statusText.textContent = 'Copied canonical URL';
      } catch {
        statusText.textContent = 'Clipboard unavailable';
      }
    });

    async function runInspect() {
      statusText.textContent = 'Inspecting...';
      try {
        const res = await fetch('/api/inspect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: urlInput.value, base: baseInput.value })
        });
        const data = await res.json();
        if (!data.ok) {
          lastCanonical = '';
          statusText.textContent = 'Parse error';
          output.innerHTML = '<div class="card"><div class="error-box"><strong>Invalid URL:</strong> ' + esc(data.error) + (data.hint ? '<br><span>' + esc(data.hint) + '</span>' : '') + '</div></div>';
          return;
        }
        lastCanonical = data.normalized.href;
        statusText.textContent = 'Parsed (' + data.normalized.byteLength + ' bytes)';
        renderResult(data);
      } catch (err) {
        statusText.textContent = 'Request failed';
        output.innerHTML = '<div class="card"><div class="error-box">Network error while contacting /api/inspect</div></div>';
      }
    }

    function badgeClass(sev) {
      if (sev === 'high' || sev === 'HIGH') return 'b-high';
      if (sev === 'medium' || sev === 'MEDIUM') return 'b-med';
      return 'b-low';
    }

    function renderResult(d) {
      const findingsHtml = d.security.findings.length === 0
        ? '<p class="empty">No SSRF, credential, punycode, or traversal issues detected.</p>'
        : d.security.findings.map((f) =>
            '<div class="finding"><div class="finding-head"><span class="badge ' + badgeClass(f.severity) + '">' + esc(f.severity.toUpperCase()) + '</span><span class="code">' + esc(f.code) + '</span></div><div>' + esc(f.message) + '</div></div>'
          ).join('');

      const paramsHtml = d.query.params.length === 0
        ? '<p class="empty">No query parameters.</p>'
        : '<div class="kv">' + d.query.params.map((p) => '<div class="k">' + esc(p.key) + '</div><div class="v">' + esc(p.value) + '</div>').join('') + '</div>';

      output.innerHTML =
        '<section class="card">' +
          '<h2>Security &amp; SSRF Audit <span class="badge ' + badgeClass(d.security.riskLevel) + '">RISK: ' + esc(d.security.riskLevel) + ' (' + d.security.riskScore + '/100)</span></h2>' +
          findingsHtml +
        '</section>' +
        '<div class="row row-2">' +
          '<section class="card">' +
            '<h2>WHATWG Components</h2>' +
            '<div class="kv">' +
              '<div class="k">canonical</div><div class="v">' + esc(d.normalized.href) + '</div>' +
              '<div class="k">changed</div><div class="v">' + (d.normalized.changed ? 'Yes (normalized)' : 'No') + '</div>' +
              '<div class="k">origin</div><div class="v">' + esc(d.parts.origin) + '</div>' +
              '<div class="k">protocol</div><div class="v">' + esc(d.parts.protocol) + '</div>' +
              '<div class="k">hostname</div><div class="v">' + esc(d.parts.hostname) + '</div>' +
              '<div class="k">port</div><div class="v">' + esc(d.parts.port) + '</div>' +
              '<div class="k">pathname</div><div class="v">' + esc(d.parts.pathname) + '</div>' +
              '<div class="k">search</div><div class="v">' + esc(d.parts.search || '(none)') + '</div>' +
              '<div class="k">hash</div><div class="v">' + esc(d.parts.hash || '(none)') + '</div>' +
            '</div>' +
          '</section>' +
          '<section class="card">' +
            '<h2>Query Parameters (' + d.query.count + ')</h2>' +
            paramsHtml +
          '</section>' +
        '</div>';
    }

    inspectBtn.addEventListener('click', runInspect);
    urlInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runInspect(); });
    baseInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runInspect(); });
    runInspect();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'GET' && pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'POST' && pathname === '/api/inspect') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON request body.' }, 400);
      }
      const result = inspectUrl(body?.url, body?.base);
      return jsonResponse(result, result.ok ? 200 : 400);
    }

    if (request.method === 'GET' && pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'public, max-age=60',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ ok: false, error: 'Not Found' }, 404);
  }
};