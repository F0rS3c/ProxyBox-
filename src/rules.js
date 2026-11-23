const crypto = require('crypto');
const { getRules, saveRules } = require('./store');

function addRule({ name, phase, target, pattern, replacement }) {
  if (!pattern) throw new Error('Regex pattern is required');
  // Validate regex
  new RegExp(pattern);

  const rules = getRules();
  const rule = {
    id: crypto.randomUUID(),
    name: String(name || pattern).trim(),
    phase: phase === 'response' ? 'response' : 'request',
    target: ['headers', 'body', 'url'].includes(target) ? target : 'headers',
    pattern: String(pattern),
    replacement: String(replacement ?? ''),
    enabled: true,
    createdAt: new Date().toISOString()
  };
  rules.push(rule);
  saveRules(rules);
  return rule;
}

function toggleRule(id, enabled) {
  const rules = getRules();
  const rule = rules.find((r) => r.id === id);
  if (!rule) return null;
  rule.enabled = typeof enabled === 'boolean' ? enabled : !rule.enabled;
  saveRules(rules);
  return rule;
}

function deleteRule(id) {
  const rules = getRules();
  const next = rules.filter((r) => r.id !== id);
  if (next.length === rules.length) return false;
  saveRules(next);
  return true;
}

function headersToText(headers) {
  return Object.entries(headers || {})
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
    .join('\n');
}

function textToHeaders(text) {
  const out = {};
  for (const line of String(text || '').split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

function applyMatchReplace(phase, data) {
  const rules = getRules().filter((r) => r.enabled && r.phase === phase);
  if (rules.length === 0) return data;

  let { urlPath, headers, body } = data;
  headers = { ...(headers || {}) };

  for (const rule of rules) {
    let re;
    try {
      re = new RegExp(rule.pattern, 'gi');
    } catch {
      continue;
    }

    if (rule.target === 'url' && typeof urlPath === 'string') {
      urlPath = urlPath.replace(re, rule.replacement);
    } else if (rule.target === 'headers') {
      const updatedText = headersToText(headers).replace(re, rule.replacement);
      headers = textToHeaders(updatedText);
    } else if (rule.target === 'body' && typeof body === 'string') {
      body = body.replace(re, rule.replacement);
    }
  }

  return { urlPath, headers, body };
}

module.exports = {
  addRule,
  toggleRule,
  deleteRule,
  applyMatchReplace
};
