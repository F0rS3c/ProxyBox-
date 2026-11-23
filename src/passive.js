const crypto = require('crypto');

const SECURITY_HEADERS = [
  { name: 'strict-transport-security', label: 'Strict-Transport-Security', weight: 20 },
  { name: 'content-security-policy', label: 'Content-Security-Policy', weight: 25 },
  { name: 'x-frame-options', label: 'X-Frame-Options', weight: 15 },
  { name: 'x-content-type-options', label: 'X-Content-Type-Options', weight: 15 },
  { name: 'referrer-policy', label: 'Referrer-Policy', weight: 15 },
  { name: 'permissions-policy', label: 'Permissions-Policy', weight: 10 }
];

const SENSITIVE_PATTERNS = [
  { type: 'password', regex: /\b(password|passwd|pwd)\s*[:=]\s*["']?[^"'\s,;}{]{3,}/i },
  { type: 'api_key', regex: /\b(api[_-]?key|x-api-key|apikey)\s*[:=]\s*["']?[A-Za-z0-9_\-]{8,}/i },
  { type: 'token', regex: /\b(access[_-]?token|auth[_-]?token|bearer|jwt|secret[_-]?key)\s*[:=]\s*["']?[A-Za-z0-9._\-]{8,}/i },
  { type: 'private_key', regex: /-----BEGIN\s+(RSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----/i }
];

function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 80) return 'A';
  if (score >= 65) return 'B';
  if (score >= 50) return 'C';
  if (score >= 30) return 'D';
  return 'F';
}

function normalizeHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k.toLowerCase()] = v;
  }
  return out;
}

/**
 * Runs passive security checks on a captured HTTP/S entry without sending any new requests.
 * Never stores or exposes secret values — only type and location.
 */
function runPassiveChecks(entry) {
  const findings = [];
  const now = new Date().toISOString();
  const resHeaders = normalizeHeaders(entry.response?.headers);
  const resBody = String(entry.response?.body || '');
  const mime = String(entry.mime || '').toLowerCase();

  // 1. Security Headers Score (for HTML/JSON/document responses)
  if (mime.includes('text/html') || mime.includes('application/json') || !mime) {
    let score = 0;
    const missing = [];
    for (const h of SECURITY_HEADERS) {
      if (resHeaders[h.name]) {
        score += h.weight;
      } else {
        missing.push(h.label);
      }
    }
    if (missing.length > 0) {
      const grade = scoreToGrade(score);
      findings.push({
        id: crypto.randomUUID(),
        timestamp: now,
        source: 'passive check',
        severity: score < 50 ? 'medium' : 'low',
        title: `Missing security headers (Score ${score}/100, Grade ${grade})`,
        host: entry.host,
        requestId: entry.id,
        requestUrl: entry.url,
        detail: `Missing: ${missing.join(', ')}`,
        evidence: `Score: ${score}/100 (Grade ${grade}) on ${entry.method} ${entry.path}`
      });
    }
  }

  // 2. Cookies without Secure / HttpOnly / SameSite
  const setCookie = resHeaders['set-cookie'];
  if (setCookie) {
    const cookieList = Array.isArray(setCookie) ? setCookie : [setCookie];
    for (const rawCookie of cookieList) {
      const parts = String(rawCookie).split(';').map((p) => p.trim());
      const cookieName = (parts[0] || '').split('=')[0].trim() || '(unnamed)';
      const attrs = parts.slice(1).map((p) => p.toLowerCase());
      const missingFlags = [];
      if (!attrs.some((a) => a === 'secure')) missingFlags.push('Secure');
      if (!attrs.some((a) => a === 'httponly')) missingFlags.push('HttpOnly');
      if (!attrs.some((a) => a.startsWith('samesite='))) missingFlags.push('SameSite');
      if (missingFlags.length > 0) {
        findings.push({
          id: crypto.randomUUID(),
          timestamp: now,
          source: 'passive check',
          severity: 'medium',
          title: `Cookie "${cookieName}" missing security flags`,
          host: entry.host,
          requestId: entry.id,
          requestUrl: entry.url,
          detail: `Set-Cookie for "${cookieName}" is missing: ${missingFlags.join(', ')}`,
          evidence: `Response header Set-Cookie (${missingFlags.join(', ')} absent — value omitted)`
        });
      }
    }
  }

  // 3. Sensitive keywords in response headers or body (type + location ONLY, never value)
  for (const [hdrName, hdrVal] of Object.entries(resHeaders)) {
    const lineStr = `${hdrName}: ${Array.isArray(hdrVal) ? hdrVal.join(', ') : hdrVal}`;
    for (const pat of SENSITIVE_PATTERNS) {
      if (pat.regex.test(lineStr)) {
        findings.push({
          id: crypto.randomUUID(),
          timestamp: now,
          source: 'passive check',
          severity: 'info',
          title: `Potential sensitive keyword (${pat.type}) in response header`,
          host: entry.host,
          requestId: entry.id,
          requestUrl: entry.url,
          detail: `Matched ${pat.type} pattern in response header "${hdrName}". Value is redacted by policy.`,
          evidence: `Location: response header "${hdrName}"`
        });
      }
    }
  }

  if (resBody) {
    const lines = resBody.split(/\r?\n/);
    for (let i = 0; i < Math.min(lines.length, 2000); i++) {
      const line = lines[i];
      for (const pat of SENSITIVE_PATTERNS) {
        if (pat.regex.test(line)) {
          findings.push({
            id: crypto.randomUUID(),
            timestamp: now,
            source: 'passive check',
            severity: pat.type === 'private_key' ? 'high' : 'medium',
            title: `Potential sensitive keyword (${pat.type}) in response body`,
            host: entry.host,
            requestId: entry.id,
            requestUrl: entry.url,
            detail: `Matched ${pat.type} pattern in response body. Value is never stored or displayed.`,
            evidence: `Location: response body, line ${i + 1}`
          });
          break; // one finding per line
        }
      }
    }
  }

  // 4. Plain HTTP carrying a login form
  if (entry.protocol === 'http' && /<form[\s\S]*?type=["']?password["']?/i.test(resBody)) {
    findings.push({
      id: crypto.randomUUID(),
      timestamp: now,
      source: 'passive check',
      severity: 'high',
      title: 'Login form served over unencrypted HTTP',
      host: entry.host,
      requestId: entry.id,
      requestUrl: entry.url,
      detail: 'A password input form was delivered over plain HTTP, exposing credentials to interception.',
      evidence: `Protocol: http, matched <form> with password input on ${entry.url}`
    });
  }

  return findings;
}

module.exports = { runPassiveChecks };
