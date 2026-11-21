const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(process.cwd(), 'data');
const HISTORY_PATH = path.join(DATA_DIR, 'history.json');
const SCOPE_PATH = path.join(DATA_DIR, 'scope.json');
const FINDINGS_PATH = path.join(DATA_DIR, 'findings.json');
const NOTES_PATH = path.join(DATA_DIR, 'notes.json');
const RULES_PATH = path.join(DATA_DIR, 'rules.json');
const WS_PATH = path.join(DATA_DIR, 'ws.json');

const MAX_HISTORY = 1000;
const MAX_FINDINGS = 1000;
const MAX_WS = 500;

function ensureDataFiles() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const defaults = [
    [HISTORY_PATH, []],
    [SCOPE_PATH, []],
    [FINDINGS_PATH, []],
    [NOTES_PATH, {}],
    [RULES_PATH, []],
    [WS_PATH, []]
  ];
  for (const [filePath, defaultValue] of defaults) {
    if (!fs.existsSync(filePath)) {
      fs.writeFileSync(filePath, JSON.stringify(defaultValue, null, 2), 'utf8');
    }
  }
}

function readJson(filePath, fallback) {
  ensureDataFiles();
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function writeJson(filePath, value) {
  ensureDataFiles();
  fs.writeFileSync(filePath, JSON.stringify(value, null, 2), 'utf8');
}

function getHistory() {
  return readJson(HISTORY_PATH, []);
}

function addHistoryEntry(entry) {
  const history = getHistory();
  history.unshift(entry);
  if (history.length > MAX_HISTORY) {
    history.length = MAX_HISTORY;
  }
  writeJson(HISTORY_PATH, history);
  return entry;
}

function clearHistory() {
  writeJson(HISTORY_PATH, []);
}

function getScope() {
  return readJson(SCOPE_PATH, []);
}

function saveScope(scopeList) {
  writeJson(SCOPE_PATH, scopeList);
  return scopeList;
}

function getRules() {
  return readJson(RULES_PATH, []);
}

function saveRules(rules) {
  writeJson(RULES_PATH, rules);
  return rules;
}

function getFindings() {
  return readJson(FINDINGS_PATH, []);
}

function addFindings(newItems) {
  if (!Array.isArray(newItems) || newItems.length === 0) return [];
  const list = getFindings();
  const added = [];
  for (const item of newItems) {
    list.unshift(item);
    added.push(item);
  }
  if (list.length > MAX_FINDINGS) list.length = MAX_FINDINGS;
  writeJson(FINDINGS_PATH, list);
  return added;
}

function clearFindings() {
  writeJson(FINDINGS_PATH, []);
}

function getNotes() {
  return readJson(NOTES_PATH, {});
}

function setHostNote(host, markdown) {
  const notes = getNotes();
  const cleanHost = String(host || '').trim().toLowerCase();
  if (!cleanHost) throw new Error('Host is required');
  if (!markdown || !String(markdown).trim()) {
    delete notes[cleanHost];
  } else {
    notes[cleanHost] = {
      markdown: String(markdown),
      updatedAt: new Date().toISOString()
    };
  }
  writeJson(NOTES_PATH, notes);
  return notes;
}

function getWsMessages() {
  return readJson(WS_PATH, []);
}

function addWsMessage(msg) {
  const list = getWsMessages();
  list.unshift(msg);
  if (list.length > MAX_WS) list.length = MAX_WS;
  writeJson(WS_PATH, list);
  return msg;
}

function clearWsMessages() {
  writeJson(WS_PATH, []);
}

module.exports = {
  ensureDataFiles,
  MAX_HISTORY,
  getHistory,
  addHistoryEntry,
  clearHistory,
  getScope,
  saveScope,
  getRules,
  saveRules,
  getFindings,
  addFindings,
  clearFindings,
  getNotes,
  setHostNote,
  getWsMessages,
  addWsMessage,
  clearWsMessages
};
