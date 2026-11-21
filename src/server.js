const path = require('path');
const express = require('express');
const { getCaStatus, getCaCertPem } = require('./certs');
const {
  getHistory,
  clearHistory,
  getScope,
  getRules,
  getFindings,
  addFindings,
  clearFindings,
  getNotes,
  setHostNote,
  getWsMessages,
  clearWsMessages
} = require('./store');
const { addScopeRule, toggleScopeRule, removeScopeRule, isHostInScope } = require('./scope');
const { addRule, toggleRule, deleteRule } = require('./rules');
const { sendHttpRequest } = require('./repeater');
const { getPayloadListsMeta, startIntruderAttack, stopIntruderAttack } = require('./intruder');
const { loadTemplates, scanHistoryEntry } = require('./scanner');
const { replayWsMessage } = require('./ws');

const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX = 20;

function createRateLimiter() {
  const hits = new Map();

  return (req, res, next) => {
    // Allow long-lived SSE stream connection without counting against API call quota
    if (req.path === '/events') return next();

    const ip = req.ip || req.socket.remoteAddress || '127.0.0.1';
    const now = Date.now();
    const record = hits.get(ip);

    if (!record || now > record.resetAt) {
      hits.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
      return next();
    }

    if (record.count >= RATE_LIMIT_MAX) {
      return res.status(429).json({
        error: 'Rate limit exceeded (max 20 API requests per minute).'
      });
    }

    record.count += 1;
    return next();
  };
}

function headersToHarList(headersObj) {
  const list = [];
  for (const [name, value] of Object.entries(headersObj || {})) {
    if (Array.isArray(value)) {
      for (const v of value) list.push({ name, value: String(v) });
    } else if (value !== undefined) {
      list.push({ name, value: String(value) });
    }
  }
  return list;
}

function buildHar(history) {
  return {
    log: {
      version: '1.2',
      creator: {
        name: 'ProxyBox',
        version: '1.0.0'
      },
      entries: history.map((item) => {
        let queryString = [];
        try {
          const u = new URL(item.url);
          u.searchParams.forEach((value, name) => queryString.push({ name, value }));
        } catch {
          queryString = [];
        }
        return {
          startedDateTime: item.timestamp,
          time: item.durationMs || 0,
          request: {
            method: item.method,
            url: item.url,
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: headersToHarList(item.request?.headers),
            queryString,
            postData: item.request?.body
              ? {
                  mimeType: item.request?.headers?.['content-type'] || 'text/plain',
                  text: item.request.body
                }
              : undefined,
            headersSize: -1,
            bodySize: item.request?.body ? Buffer.byteLength(item.request.body, 'utf8') : 0
          },
          response: {
            status: item.status || 0,
            statusText: item.statusMessage || '',
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: headersToHarList(item.response?.headers),
            content: {
              size: item.size || 0,
              mimeType: item.mime || 'application/octet-stream',
              text: item.response?.body || ''
            },
            redirectURL: '',
            headersSize: -1,
            bodySize: item.size || 0
          },
          cache: {},
          timings: {
            send: 0,
            wait: item.durationMs || 0,
            receive: 0
          }
        };
      })
    }
  };
}

function createAppServer({ port = 3004, host = '127.0.0.1', proxyController, interceptManager }) {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  const sseClients = new Set();

  function broadcastEvent(eventName, payload) {
    const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of sseClients) {
      client.write(data);
    }
  }

  // Static UI
  app.use(express.static(path.join(process.cwd(), 'public')));

  // API rate limiting (20 req/min/IP)
  app.use('/api', createRateLimiter());

  app.get('/api/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
    sseClients.add(res);

    const heartbeat = setInterval(() => {
      res.write(': heartbeat\n\n');
    }, 25000);

    req.on('close', () => {
      clearInterval(heartbeat);
      sseClients.delete(res);
    });
  });

  app.get('/api/state', (req, res) => {
    const scope = getScope();
    const history = getHistory();
    res.json({
      proxy: proxyController.getStatus(),
      ca: getCaStatus(),
      scope,
      history,
      intercept: interceptManager ? interceptManager.getStatus() : { enabled: false, queueCount: 0, queue: [] },
      rules: getRules(),
      payloadLists: getPayloadListsMeta(),
      findings: getFindings(),
      notes: getNotes(),
      wsMessages: getWsMessages(),
      templatesCount: loadTemplates().length
    });
  });

  app.get('/api/ca/download', (req, res) => {
    const pem = getCaCertPem();
    res.setHeader('Content-Type', 'application/x-x509-ca-cert');
    res.setHeader('Content-Disposition', 'attachment; filename="proxybox-ca.crt"');
    res.send(pem);
  });

  app.post('/api/ca/test', (req, res) => {
    const targetHost = String(req.body?.host || 'example.com').trim().toLowerCase();
    const inScope = isHostInScope(targetHost);
    const history = getHistory();
    const match = history.find(
      (entry) =>
        entry.host &&
        entry.host.toLowerCase() === targetHost &&
        entry.protocol === 'https'
    );

    if (match) {
      return res.json({
        ok: true,
        message: `Verified! Decrypted HTTPS traffic for ${targetHost} was captured at ${match.timestamp}.`,
        entryId: match.id
      });
    }

    if (!inScope) {
      return res.json({
        ok: false,
        reason: 'not_in_scope',
        message: `${targetHost} is not in Scope yet. Add "${targetHost}" to Scope first, then visit https://${targetHost} with your browser proxy set to 127.0.0.1:${proxyController.getStatus().port}.`
      });
    }

    return res.json({
      ok: false,
      reason: 'no_traffic_yet',
      message: `${targetHost} is in Scope, but no decrypted HTTPS request was seen yet. Make sure your browser proxy is set to 127.0.0.1:${proxyController.getStatus().port} and ca.crt is installed in Trusted Root Certification Authorities, then visit https://${targetHost}.`
    });
  });

  app.get('/api/scope', (req, res) => {
    res.json({ scope: getScope() });
  });

  app.post('/api/scope', (req, res) => {
    try {
      const rule = addScopeRule(req.body?.pattern);
      broadcastEvent('scope', { scope: getScope() });
      res.status(201).json({ rule, scope: getScope() });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.patch('/api/scope/:id', (req, res) => {
    const updated = toggleScopeRule(req.params.id, req.body?.enabled);
    if (!updated) return res.status(404).json({ error: 'Scope rule not found' });
    broadcastEvent('scope', { scope: getScope() });
    return res.json({ rule: updated, scope: getScope() });
  });

  app.delete('/api/scope/:id', (req, res) => {
    const removed = removeScopeRule(req.params.id);
    if (!removed) return res.status(404).json({ error: 'Scope rule not found' });
    broadcastEvent('scope', { scope: getScope() });
    return res.json({ ok: true, scope: getScope() });
  });

  app.get('/api/history', (req, res) => {
    res.json({ history: getHistory() });
  });

  app.delete('/api/history', (req, res) => {
    clearHistory();
    broadcastEvent('history_cleared', {});
    res.json({ ok: true });
  });

  app.get('/api/history/export/har', (req, res) => {
    const har = buildHar(getHistory());
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="proxybox-history.har"');
    res.send(JSON.stringify(har, null, 2));
  });

  // --- Phase 2: Intercept ---
  app.post('/api/intercept/toggle', (req, res) => {
    if (!interceptManager) return res.status(503).json({ error: 'Intercept unavailable' });
    const wantEnabled = Boolean(req.body?.enabled);
    if (wantEnabled && req.body?.permissionConfirmed !== true) {
      return res.status(403).json({ error: 'Permission confirmation checkbox must be ticked.' });
    }
    const status = interceptManager.setEnabled(wantEnabled, req.body?.interceptResponses);
    res.json({ intercept: status });
  });

  app.post('/api/intercept/:id/resolve', (req, res) => {
    if (!interceptManager) return res.status(503).json({ error: 'Intercept unavailable' });
    if (req.body?.permissionConfirmed !== true) {
      return res.status(403).json({ error: 'Permission confirmation checkbox must be ticked.' });
    }
    const ok = interceptManager.resolveItem(req.params.id, req.body?.action, req.body?.payload);
    if (!ok) return res.status(404).json({ error: 'Intercept item not found in queue' });
    res.json({ ok: true, intercept: interceptManager.getStatus() });
  });

  // --- Phase 2: Repeater ---
  app.post('/api/repeater/send', async (req, res) => {
    if (req.body?.permissionConfirmed !== true) {
      return res.status(403).json({ error: 'Permission confirmation checkbox must be ticked.' });
    }
    const { protocol, host: targetHost, port: targetPort, method, path: reqPath, headers, body } = req.body || {};
    if (!targetHost) return res.status(400).json({ error: 'Target host is required' });
    try {
      const response = await sendHttpRequest({
        protocol: protocol || 'https',
        host: targetHost,
        port: targetPort,
        method: method || 'GET',
        path: reqPath || '/',
        headers: headers || {},
        body: body || ''
      });
      res.json({ response });
    } catch (err) {
      res.status(502).json({ error: err.message });
    }
  });

  // --- Phase 2: Intruder ---
  app.post('/api/intruder/start', async (req, res) => {
    if (req.body?.permissionConfirmed !== true) {
      return res.status(403).json({ error: 'Permission confirmation checkbox must be ticked.' });
    }
    const { protocol, host: targetHost, port: targetPort, rawTemplate, payloadListId, customPayloads, delayMs } = req.body || {};
    if (!targetHost || !rawTemplate) {
      return res.status(400).json({ error: 'Target host and rawTemplate are required' });
    }
    try {
      const info = await startIntruderAttack({
        protocol: protocol || 'https',
        host: targetHost,
        port: targetPort,
        rawTemplate,
        payloadListId,
        customPayloads,
        delayMs,
        onProgress: (progress) => broadcastEvent('intruder', progress)
      });
      res.status(202).json(info);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/intruder/:runId/stop', (req, res) => {
    const ok = stopIntruderAttack(req.params.runId);
    res.json({ ok });
  });

  // --- Phase 2: Match & Replace ---
  app.get('/api/rules', (req, res) => {
    res.json({ rules: getRules() });
  });

  app.post('/api/rules', (req, res) => {
    try {
      const rule = addRule(req.body || {});
      broadcastEvent('rules', { rules: getRules() });
      res.status(201).json({ rule, rules: getRules() });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.patch('/api/rules/:id', (req, res) => {
    const updated = toggleRule(req.params.id, req.body?.enabled);
    if (!updated) return res.status(404).json({ error: 'Rule not found' });
    broadcastEvent('rules', { rules: getRules() });
    res.json({ rule: updated, rules: getRules() });
  });

  app.delete('/api/rules/:id', (req, res) => {
    const ok = deleteRule(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Rule not found' });
    broadcastEvent('rules', { rules: getRules() });
    res.json({ ok: true, rules: getRules() });
  });

  // --- Phase 3: Scanner ---
  app.post('/api/scanner/scan', async (req, res) => {
    if (req.body?.permissionConfirmed !== true) {
      return res.status(403).json({ error: 'Permission confirmation checkbox must be ticked.' });
    }
    const entryId = req.body?.entryId;
    const entry = getHistory().find((h) => h.id === entryId);
    if (!entry) return res.status(404).json({ error: 'History entry not found' });

    const result = await scanHistoryEntry(entry);
    if (result.findings.length > 0) {
      addFindings(result.findings);
      broadcastEvent('findings', { added: result.findings });
    }
    res.json(result);
  });

  // --- Phase 3: Findings & Exports ---
  app.get('/api/findings', (req, res) => {
    res.json({ findings: getFindings() });
  });

  app.delete('/api/findings', (req, res) => {
    clearFindings();
    broadcastEvent('findings_cleared', {});
    res.json({ ok: true });
  });

  app.get('/api/findings/export/json', (req, res) => {
    const payload = {
      exportedAt: new Date().toISOString(),
      scope: getScope(),
      findings: getFindings(),
      notes: getNotes()
    };
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="proxybox-findings.json"');
    res.send(JSON.stringify(payload, null, 2));
  });

  app.get('/api/findings/export/markdown', (req, res) => {
    const scope = getScope();
    const findings = getFindings();
    const notes = getNotes();

    const lines = [
      '# ProxyBox Security Report',
      '',
      `Generated: ${new Date().toISOString()}`,
      '',
      '## Scope',
      scope.length === 0 ? '- (empty)' : scope.map((s) => `- \`${s.pattern}\` (${s.enabled ? 'enabled' : 'disabled'})`).join('\n'),
      '',
      `## Findings (${findings.length})`,
      ''
    ];

    if (findings.length === 0) {
      lines.push('No findings recorded.');
    } else {
      for (const f of findings) {
        lines.push(`### [${String(f.severity || 'info').toUpperCase()}] ${f.title}`);
        lines.push(`- **Host:** ${f.host || '—'}`);
        lines.push(`- **URL:** ${f.requestUrl || '—'}`);
        lines.push(`- **Source:** ${f.source || '—'}`);
        lines.push(`- **Time:** ${f.timestamp || '—'}`);
        lines.push(`- **Detail:** ${f.detail || '—'}`);
        lines.push(`- **Evidence:** ${f.evidence || '—'}`);
        lines.push('');
      }
    }

    lines.push('## Host Notes', '');
    const noteEntries = Object.entries(notes);
    if (noteEntries.length === 0) {
      lines.push('No host notes recorded.');
    } else {
      for (const [hostKey, noteVal] of noteEntries) {
        const md = typeof noteVal === 'string' ? noteVal : (noteVal?.markdown || '');
        lines.push(`### ${hostKey}`, '', md, '');
      }
    }

    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="proxybox-report.md"');
    res.send(lines.join('\n'));
  });

  // --- Phase 3: WebSockets ---
  app.get('/api/ws', (req, res) => {
    res.json({ messages: getWsMessages() });
  });

  app.delete('/api/ws', (req, res) => {
    clearWsMessages();
    res.json({ ok: true });
  });

  app.post('/api/ws/replay', async (req, res) => {
    if (req.body?.permissionConfirmed !== true) {
      return res.status(403).json({ error: 'Permission confirmation checkbox must be ticked.' });
    }
    const { url: wsUrl, payload } = req.body || {};
    if (!wsUrl) return res.status(400).json({ error: 'WebSocket URL is required' });
    try {
      const result = await replayWsMessage(wsUrl, payload ?? '');
      res.json(result);
    } catch (err) {
      res.status(502).json({ error: err.message });
    }
  });

  // --- Phase 3: Notes ---
  app.get('/api/notes', (req, res) => {
    res.json({ notes: getNotes() });
  });

  app.put('/api/notes', (req, res) => {
    try {
      const notes = setHostNote(req.body?.host, req.body?.markdown);
      res.json({ notes });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  let httpServer = null;

  function start() {
    return new Promise((resolve, reject) => {
      httpServer = app.listen(port, host, () => {
        resolve({ host, port });
      });
      httpServer.once('error', reject);
    });
  }

  function stop() {
    return new Promise((resolve) => {
      for (const client of sseClients) {
        client.end();
      }
      sseClients.clear();
      if (!httpServer) return resolve();
      httpServer.closeAllConnections?.();
      httpServer.close(() => resolve());
    });
  }

  return {
    app,
    start,
    stop,
    broadcastEvent
  };
}

module.exports = { createAppServer };
