const crypto = require('crypto');
const { sendHttpRequest } = require('./repeater');

const PAYLOAD_LISTS = {
  'numbers-20': Array.from({ length: 20 }, (_, i) => String(i + 1)),
  'numbers-100': Array.from({ length: 100 }, (_, i) => String(i + 1)),
  'common-strings': ['admin', 'test', 'guest', 'root', 'dev', 'staging', 'debug', 'backup', 'true', 'false', '0', '1', '-1', 'null', 'undefined'],
  'sqli-canary': ["'", '"', "' OR '1'='1", "1' ORDER BY 1--", "1 AND 1=1", "1 AND 1=2"],
  'xss-canary': ['pbx_canary_7391', '"><pbx_canary>', "'pbx_canary'", '${pbx_canary}']
};

const runs = new Map();

function getPayloadListsMeta() {
  return Object.entries(PAYLOAD_LISTS).map(([id, items]) => ({
    id,
    count: items.length
  }));
}

function parsePositions(templateStr) {
  const regex = /§([^§]*)§/g;
  const positions = [];
  let match;
  while ((match = regex.exec(templateStr)) !== null) {
    positions.push({
      start: match.index,
      end: match.index + match[0].length,
      original: match[1]
    });
  }
  return positions;
}

function stripMarkers(str) {
  return String(str || '').replace(/§([^§]*)§/g, '$1');
}

function replacePosition(str, pos, payload) {
  return str.slice(0, pos.start) + payload + str.slice(pos.end);
}

function parseRawTemplate(rawText) {
  const normalized = String(rawText || '').replace(/\r\n/g, '\n');
  const splitIdx = normalized.indexOf('\n\n');
  const headPart = splitIdx === -1 ? normalized : normalized.slice(0, splitIdx);
  const bodyPart = splitIdx === -1 ? '' : normalized.slice(splitIdx + 2);

  const lines = headPart.split('\n');
  const firstLine = (lines.shift() || 'GET / HTTP/1.1').trim();
  const [method = 'GET', path = '/'] = firstLine.split(/\s+/);
  const headers = {};
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) headers[k] = v;
  }
  return { method, path, headers, body: bodyPart };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function startIntruderAttack({
  protocol = 'https',
  host,
  port,
  rawTemplate,
  payloadListId = 'numbers-20',
  customPayloads = [],
  delayMs = 300,
  onProgress
}) {
  const payloads =
    payloadListId === 'custom' && Array.isArray(customPayloads) && customPayloads.length > 0
      ? customPayloads.map(String)
      : PAYLOAD_LISTS[payloadListId] || PAYLOAD_LISTS['numbers-20'];

  const positions = parsePositions(rawTemplate);
  const delay = Math.max(50, Math.min(10000, Number(delayMs) || 300));
  const runId = crypto.randomUUID();

  const runState = {
    id: runId,
    status: 'running',
    total: Math.max(1, positions.length) * payloads.length,
    completed: 0,
    baseline: null,
    results: []
  };
  runs.set(runId, runState);

  (async () => {
    try {
      // 1. Baseline request (original markers stripped)
      const baseParsed = parseRawTemplate(stripMarkers(rawTemplate));
      const baseRes = await sendHttpRequest({
        protocol,
        host,
        port,
        method: baseParsed.method,
        path: baseParsed.path,
        headers: baseParsed.headers,
        body: baseParsed.body
      });
      runState.baseline = { status: baseRes.status, length: baseRes.size };

      if (positions.length === 0) {
        runState.status = 'done';
        if (onProgress) onProgress({ runId, done: true, baseline: runState.baseline });
        return;
      }

      // 2. Sniper: one position at a time
      for (let posIdx = 0; posIdx < positions.length; posIdx++) {
        const pos = positions[posIdx];
        for (const payload of payloads) {
          if (runState.status === 'stopped') break;

          const replacedRaw = stripMarkers(replacePosition(rawTemplate, pos, payload));
          const parsed = parseRawTemplate(replacedRaw);

          let row;
          try {
            const res = await sendHttpRequest({
              protocol,
              host,
              port,
              method: parsed.method,
              path: parsed.path,
              headers: parsed.headers,
              body: parsed.body
            });
            const differs =
              res.status !== runState.baseline.status || res.size !== runState.baseline.length;
            row = {
              index: runState.results.length + 1,
              position: posIdx + 1,
              payload,
              status: res.status,
              length: res.size,
              durationMs: res.durationMs,
              differs,
              response: res
            };
          } catch (err) {
            row = {
              index: runState.results.length + 1,
              position: posIdx + 1,
              payload,
              status: 0,
              length: 0,
              durationMs: 0,
              differs: true,
              error: err.message,
              response: { status: 0, headers: {}, body: err.message, size: 0, durationMs: 0 }
            };
          }

          runState.results.push(row);
          runState.completed += 1;
          if (onProgress) {
            onProgress({ runId, row, completed: runState.completed, total: runState.total, baseline: runState.baseline });
          }
          await sleep(delay);
        }
      }

      runState.status = 'done';
      if (onProgress) {
        onProgress({ runId, done: true, completed: runState.completed, total: runState.total, baseline: runState.baseline });
      }
    } catch (err) {
      runState.status = 'error';
      if (onProgress) {
        onProgress({ runId, done: true, error: err.message });
      }
    }
  })();

  return { runId, total: runState.total, payloadCount: payloads.length, positionCount: positions.length };
}

function stopIntruderAttack(runId) {
  const run = runs.get(runId);
  if (!run) return false;
  run.status = 'stopped';
  return true;
}

module.exports = {
  getPayloadListsMeta,
  startIntruderAttack,
  stopIntruderAttack
};
