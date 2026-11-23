const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');
const { sendHttpRequest } = require('./repeater');

const TEMPLATES_DIR = path.join(process.cwd(), 'templates');

function loadTemplates() {
  if (!fs.existsSync(TEMPLATES_DIR)) return [];
  const files = fs.readdirSync(TEMPLATES_DIR).filter((f) => f.endsWith('.json')).sort();
  const templates = [];
  for (const file of files) {
    try {
      const raw = fs.readFileSync(path.join(TEMPLATES_DIR, file), 'utf8');
      templates.push(JSON.parse(raw));
    } catch {
      // skip malformed template
    }
  }
  return templates;
}

function normalizeHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

function evaluateMatchers(matchers, res, probePayload) {
  if (!matchers) return false;
  const status = Number(res.status || 0);
  const body = String(res.body || '');
  const headers = normalizeHeaders(res.headers);

  if (Array.isArray(matchers.status) && matchers.status.length > 0) {
    if (!matchers.status.includes(status)) return false;
  }

  if (Array.isArray(matchers.statusNot) && matchers.statusNot.length > 0) {
    if (matchers.statusNot.includes(status)) return false;
  }

  if (Array.isArray(matchers.headerMissing) && matchers.headerMissing.length > 0) {
    const anyMissing = matchers.headerMissing.some((h) => !headers[h.toLowerCase()]);
    if (!anyMissing) return false;
  }

  if (matchers.headerContains && typeof matchers.headerContains === 'object') {
    for (const [hdr, expected] of Object.entries(matchers.headerContains)) {
      const val = headers[hdr.toLowerCase()] || '';
      if (!val.toLowerCase().includes(String(expected).toLowerCase())) return false;
    }
  }

  if (Array.isArray(matchers.bodyContains) && matchers.bodyContains.length > 0) {
    const matched = matchers.bodyContains.some((needle) => {
      const target = needle === '{{PAYLOAD}}' ? probePayload : needle;
      return target && body.includes(target);
    });
    if (!matched) return false;
  }

  if (Array.isArray(matchers.bodyRegex) && matchers.bodyRegex.length > 0) {
    const matched = matchers.bodyRegex.some((pat) => {
      try {
        return new RegExp(pat, 'i').test(body);
      } catch {
        return false;
      }
    });
    if (!matched) return false;
  }

  return true;
}

function extractQueryParams(reqPath) {
  try {
    const u = new URL('http://dummy' + (reqPath.startsWith('/') ? reqPath : '/' + reqPath));
    const params = [];
    u.searchParams.forEach((value, name) => params.push({ name, value }));
    return { pathname: u.pathname, params };
  } catch {
    return { pathname: reqPath || '/', params: [] };
  }
}

function buildInjectedPath(reqPath, paramName, payload) {
  try {
    const u = new URL('http://dummy' + (reqPath.startsWith('/') ? reqPath : '/' + reqPath));
    u.searchParams.set(paramName, payload);
    return u.pathname + u.search;
  } catch {
    return `${reqPath}${reqPath.includes('?') ? '&' : '?'}${encodeURIComponent(paramName)}=${encodeURIComponent(payload)}`;
  }
}

/**
 * Runs ProxyBox's BountyBox-compatible JSON template scanner against a captured history entry.
 * Returns the standard BountyBox result shape.
 */
async function scanHistoryEntry(entry) {
  const startedAt = new Date().toISOString();
  const templates = loadTemplates();
  const findings = [];
  let errorsCount = 0;

  const { params } = extractQueryParams(entry.path || '/');
  const baseHeaders = { ...(entry.request?.headers || {}) };
  delete baseHeaders['content-length'];

  // Baseline response length for comparison
  const baselineLen = entry.size || 0;

  for (const tpl of templates) {
    try {
      if (tpl.probeType === 'param') {
        const targetParams = params.length > 0 ? params : [{ name: 'q', value: '' }];
        for (const p of targetParams) {
          const probePath = buildInjectedPath(entry.path || '/', p.name, tpl.payload || '');
          const res = await sendHttpRequest({
            protocol: entry.protocol || 'https',
            host: entry.host,
            port: entry.port,
            method: tpl.method || 'GET',
            path: probePath,
            headers: { ...baseHeaders, ...(tpl.headers || {}) },
            body: ''
          });
          if (evaluateMatchers(tpl.matchers, res, tpl.payload)) {
            findings.push({
              id: crypto.randomUUID(),
              timestamp: new Date().toISOString(),
              source: 'template scan',
              templateId: tpl.id,
              severity: tpl.severity || 'info',
              title: `${tpl.name} (param: ${p.name})`,
              host: entry.host,
              requestId: entry.id,
              requestUrl: `${entry.protocol}://${entry.host}${probePath}`,
              detail: tpl.description || '',
              evidence: `HTTP ${res.status}, length ${res.size} B (baseline ${baselineLen} B, diff ${res.size - baselineLen} B)`
            });
            break; // one finding per template per request
          }
        }
      } else {
        const targetPath = tpl.path === '{{REQUEST_PATH}}' ? (entry.path || '/') : (tpl.path || '/');
        const res = await sendHttpRequest({
          protocol: entry.protocol || 'https',
          host: entry.host,
          port: entry.port,
          method: tpl.method || 'GET',
          path: targetPath,
          headers: { ...baseHeaders, ...(tpl.headers || {}) },
          body: ''
        });
        if (evaluateMatchers(tpl.matchers, res, tpl.payload)) {
          findings.push({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            source: 'template scan',
            templateId: tpl.id,
            severity: tpl.severity || 'info',
            title: tpl.name,
            host: entry.host,
            requestId: entry.id,
            requestUrl: `${entry.protocol}://${entry.host}${targetPath}`,
            detail: tpl.description || '',
            evidence: `HTTP ${res.status}, length ${res.size} B (baseline ${baselineLen} B)`
          });
        }
      }
    } catch {
      errorsCount += 1;
    }
  }

  const finishedAt = new Date().toISOString();
  const status = errorsCount === templates.length && templates.length > 0
    ? 'error'
    : errorsCount > 0
      ? 'partial'
      : 'ok';

  const summary = findings.length === 0
    ? 'No findings for this request'
    : `Found ${findings.length} issue(s) across ${templates.length} templates`;

  return {
    tool: 'ProxyBox Scanner',
    target: entry.url,
    startedAt,
    finishedAt,
    status,
    summary,
    findings,
    source: 'template scan',
    meta: {
      templatesRun: templates.length,
      errorsCount,
      requestId: entry.id
    }
  };
}

module.exports = {
  loadTemplates,
  scanHistoryEntry
};
