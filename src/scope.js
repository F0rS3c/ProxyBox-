const crypto = require('crypto');
const { getScope, saveScope } = require('./store');

/**
 * Normalizes a host pattern (strips protocol/path/port if accidentally pasted).
 */
function normalizePattern(input) {
  let raw = String(input || '').trim().toLowerCase();
  raw = raw.replace(/^https?:\/\//, '');
  raw = raw.split('/')[0];
  raw = raw.split(':')[0];
  return raw;
}

function stripPort(hostHeader) {
  if (!hostHeader) return '';
  const str = String(hostHeader).trim().toLowerCase();
  // IPv6 [::1]:8080
  if (str.startsWith('[')) {
    const endIdx = str.indexOf(']');
    return endIdx !== -1 ? str.slice(0, endIdx + 1) : str;
  }
  return str.split(':')[0];
}

function matchesPattern(hostname, pattern) {
  const host = stripPort(hostname);
  const pat = normalizePattern(pattern);
  if (!host || !pat) return false;

  if (pat.startsWith('*.')) {
    const suffix = pat.slice(2);
    return host === suffix || host.endsWith('.' + suffix);
  }
  return host === pat;
}

function isHostInScope(hostname) {
  const scopeList = getScope();
  if (!Array.isArray(scopeList) || scopeList.length === 0) return false;
  return scopeList.some((rule) => rule.enabled && matchesPattern(hostname, rule.pattern));
}

function addScopeRule(patternInput) {
  const pattern = normalizePattern(patternInput);
  if (!pattern) {
    throw new Error('Invalid host pattern');
  }
  const list = getScope();
  const existing = list.find((item) => item.pattern === pattern);
  if (existing) {
    existing.enabled = true;
    saveScope(list);
    return existing;
  }
  const rule = {
    id: crypto.randomUUID(),
    pattern,
    enabled: true,
    createdAt: new Date().toISOString()
  };
  list.push(rule);
  saveScope(list);
  return rule;
}

function toggleScopeRule(id, enabled) {
  const list = getScope();
  const item = list.find((r) => r.id === id);
  if (!item) return null;
  item.enabled = typeof enabled === 'boolean' ? enabled : !item.enabled;
  saveScope(list);
  return item;
}

function removeScopeRule(id) {
  const list = getScope();
  const next = list.filter((r) => r.id !== id);
  if (next.length === list.length) return false;
  saveScope(next);
  return true;
}

module.exports = {
  normalizePattern,
  stripPort,
  matchesPattern,
  isHostInScope,
  addScopeRule,
  toggleScopeRule,
  removeScopeRule
};
