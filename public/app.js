(() => {
  const state = {
    lang: 'en',
    feedPaused: false,
    permissionConfirmed: false,
    proxy: null,
    ca: null,
    scope: [],
    history: [],
    selectedId: null,
    reqTab: 'pretty',
    resTab: 'pretty',
    intercept: { enabled: false, interceptResponses: false, queueCount: 0, queue: [] },
    rules: [],
    repeaterTabs: [
      {
        id: 'tab-1',
        name: 'Tab 1',
        protocol: 'https',
        host: 'example.com',
        port: 443,
        method: 'GET',
        path: '/',
        headersText: 'Host: example.com',
        body: '',
        response: null
      }
    ],
    activeRepeaterTabId: 'tab-1',
    intruderRunId: null,
    intruderResults: [],
    findings: [],
    findingsLimit: 20,
    notes: {},
    wsMessages: [],
    templatesCount: 20
  };

  const els = {
    proxyStatusDot: document.getElementById('proxyStatusDot'),
    proxyStatusText: document.getElementById('proxyStatusText'),
    sessionCapturedCount: document.getElementById('sessionCapturedCount'),
    proxyBadge: document.getElementById('proxyBadge'),
    statProxyAddr: document.getElementById('statProxyAddr'),
    statCaState: document.getElementById('statCaState'),
    statScopeCount: document.getElementById('statScopeCount'),
    statCapturedPair: document.getElementById('statCapturedPair'),
    caFingerprint: document.getElementById('caFingerprint'),
    testSetupBtn: document.getElementById('testSetupBtn'),
    testSetupResult: document.getElementById('testSetupResult'),
    scopeForm: document.getElementById('scopeForm'),
    scopeInput: document.getElementById('scopeInput'),
    scopeList: document.getElementById('scopeList'),
    liveFeedBadge: document.getElementById('liveFeedBadge'),
    toggleFeedBtn: document.getElementById('toggleFeedBtn'),
    filterSearch: document.getElementById('filterSearch'),
    filterMethod: document.getElementById('filterMethod'),
    filterStatus: document.getElementById('filterStatus'),
    clearHistoryBtn: document.getElementById('clearHistoryBtn'),
    historyTbody: document.getElementById('historyTbody'),
    viewerPanel: document.getElementById('viewerPanel'),
    viewerMethod: document.getElementById('viewerMethod'),
    viewerUrl: document.getElementById('viewerUrl'),
    viewerSource: document.getElementById('viewerSource'),
    reqViewerContent: document.getElementById('reqViewerContent'),
    resViewerContent: document.getElementById('resViewerContent'),
    copyCurlBtn: document.getElementById('copyCurlBtn'),
    copyRawBtn: document.getElementById('copyRawBtn'),
    closeViewerBtn: document.getElementById('closeViewerBtn'),
    sendToRepeaterBtn: document.getElementById('sendToRepeaterBtn'),
    sendToIntruderBtn: document.getElementById('sendToIntruderBtn'),
    sitemapTree: document.getElementById('sitemapTree'),
    clearSitemapFilterBtn: document.getElementById('clearSitemapFilterBtn'),
    ruleForm: document.getElementById('ruleForm'),
    rulePhase: document.getElementById('rulePhase'),
    ruleTarget: document.getElementById('ruleTarget'),
    rulePattern: document.getElementById('rulePattern'),
    ruleReplacement: document.getElementById('ruleReplacement'),
    rulesList: document.getElementById('rulesList'),
    interceptToggleBtn: document.getElementById('interceptToggleBtn'),
    interceptResponsesChk: document.getElementById('interceptResponsesChk'),
    interceptQueueBadge: document.getElementById('interceptQueueBadge'),
    interceptEmpty: document.getElementById('interceptEmpty'),
    interceptEditor: document.getElementById('interceptEditor'),
    interceptKindBadge: document.getElementById('interceptKindBadge'),
    interceptMethod: document.getElementById('interceptMethod'),
    interceptPath: document.getElementById('interceptPath'),
    interceptHeaders: document.getElementById('interceptHeaders'),
    interceptBody: document.getElementById('interceptBody'),
    interceptForwardBtn: document.getElementById('interceptForwardBtn'),
    interceptDropBtn: document.getElementById('interceptDropBtn'),
    repeaterTabsBar: document.getElementById('repeaterTabsBar'),
    newRepeaterTabBtn: document.getElementById('newRepeaterTabBtn'),
    compareRepeaterBtn: document.getElementById('compareRepeaterBtn'),
    repeaterSendBtn: document.getElementById('repeaterSendBtn'),
    repProtocol: document.getElementById('repProtocol'),
    repHost: document.getElementById('repHost'),
    repPort: document.getElementById('repPort'),
    repMethod: document.getElementById('repMethod'),
    repPath: document.getElementById('repPath'),
    repHeaders: document.getElementById('repHeaders'),
    repBody: document.getElementById('repBody'),
    repResMeta: document.getElementById('repResMeta'),
    repResBox: document.getElementById('repResBox'),
    repeaterDiffPanel: document.getElementById('repeaterDiffPanel'),
    diffTabA: document.getElementById('diffTabA'),
    diffTabB: document.getElementById('diffTabB'),
    diffOutA: document.getElementById('diffOutA'),
    diffOutB: document.getElementById('diffOutB'),
    closeDiffBtn: document.getElementById('closeDiffBtn'),
    intProtocol: document.getElementById('intProtocol'),
    intHost: document.getElementById('intHost'),
    intPort: document.getElementById('intPort'),
    intPayloadList: document.getElementById('intPayloadList'),
    intDelayMs: document.getElementById('intDelayMs'),
    intMarkBtn: document.getElementById('intMarkBtn'),
    intStartBtn: document.getElementById('intStartBtn'),
    intStopBtn: document.getElementById('intStopBtn'),
    intTemplate: document.getElementById('intTemplate'),
    intCustomPayloads: document.getElementById('intCustomPayloads'),
    intStatusBar: document.getElementById('intStatusBar'),
    intResultsTbody: document.getElementById('intResultsTbody'),
    intDetailBox: document.getElementById('intDetailBox'),
    scanFromViewerBtn: document.getElementById('scanFromViewerBtn'),
    scanEntrySelect: document.getElementById('scanEntrySelect'),
    templatesCountBadge: document.getElementById('templatesCountBadge'),
    runScanBtn: document.getElementById('runScanBtn'),
    scanStatusText: document.getElementById('scanStatusText'),
    scanResultsList: document.getElementById('scanResultsList'),
    findingsCountBadge: document.getElementById('findingsCountBadge'),
    findingsSeverityFilter: document.getElementById('findingsSeverityFilter'),
    clearFindingsBtn: document.getElementById('clearFindingsBtn'),
    findingsList: document.getElementById('findingsList'),
    loadMoreFindingsBtn: document.getElementById('loadMoreFindingsBtn'),
    wsMessagesList: document.getElementById('wsMessagesList'),
    clearWsBtn: document.getElementById('clearWsBtn'),
    noteHostInput: document.getElementById('noteHostInput'),
    noteMarkdownInput: document.getElementById('noteMarkdownInput'),
    saveNoteBtn: document.getElementById('saveNoteBtn'),
    savedNotesList: document.getElementById('savedNotesList'),
    toastContainer: document.getElementById('toastContainer')
  };

  function t(key) {
    const dict = window.PROXYBOX_I18N[state.lang] || window.PROXYBOX_I18N.en;
    return dict[key] || window.PROXYBOX_I18N.en[key] || key;
  }

  function applyLanguage(lang) {
    state.lang = lang;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
    document.querySelectorAll('.lang-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.lang === lang);
    });
    document.querySelectorAll('[data-i18n]').forEach((node) => {
      const key = node.getAttribute('data-i18n');
      if (key) node.textContent = t(key);
    });
    els.toggleFeedBtn.textContent = state.feedPaused ? t('resumeFeed') : t('pauseFeed');
    renderStatus();
  }

  function showToast(msg) {
    if (!els.toastContainer) return;
    const item = document.createElement('div');
    item.className = 'toast';
    item.setAttribute('role', 'status');
    item.textContent = msg;
    els.toastContainer.appendChild(item);
    requestAnimationFrame(() => item.classList.add('show'));
    setTimeout(() => item.classList.remove('show'), 3600);
    setTimeout(() => item.remove(), 4000);
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatTime(iso) {
    try {
      return new Date(iso).toLocaleTimeString([], { hour12: false });
    } catch {
      return iso;
    }
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderStatus() {
    const p = state.proxy;
    if (!p) return;
    els.proxyStatusDot.classList.toggle('online', Boolean(p.running));
    els.proxyStatusText.textContent = p.running ? t('statusOnline') : t('statusOffline');
    els.proxyBadge.textContent = p.running ? 'ONLINE' : 'OFFLINE';
    els.statProxyAddr.textContent = `${p.host}:${p.port}`;
    els.sessionCapturedCount.textContent = `${p.sessionCaptured} captured`;

    const activeScope = state.scope.filter((r) => r.enabled).length;
    els.statScopeCount.textContent = String(activeScope);
    els.statCapturedPair.textContent = `${p.sessionCaptured} / ${state.history.length}`;

    if (state.ca) {
      els.statCaState.textContent = state.ca.exists ? 'Generated' : 'Not yet';
      els.caFingerprint.textContent = state.ca.fingerprint
        ? `SHA-256: ${state.ca.fingerprint}`
        : 'SHA-256: —';
    }
  }

  function renderScope() {
    els.scopeList.innerHTML = '';
    if (state.scope.length === 0) {
      return;
    }
    for (const rule of state.scope) {
      const li = document.createElement('li');
      li.className = 'scope-item';
      li.innerHTML = `
        <label>
          <input type="checkbox" ${rule.enabled ? 'checked' : ''} data-toggle-id="${escapeHtml(rule.id)}" />
          <span class="mono">${escapeHtml(rule.pattern)}</span>
        </label>
        <button type="button" class="btn btn-ghost btn-sm" data-del-id="${escapeHtml(rule.id)}" aria-label="Remove">✕</button>
      `;
      els.scopeList.appendChild(li);
    }
  }

  function getFilteredHistory() {
    const q = els.filterSearch.value.trim().toLowerCase();
    const method = els.filterMethod.value;
    const statusBucket = els.filterStatus.value;

    return state.history.filter((item) => {
      if (method && item.method !== method) return false;
      if (statusBucket) {
        const s = Number(item.status || 0);
        if (statusBucket === '2xx' && (s < 200 || s >= 300)) return false;
        if (statusBucket === '3xx' && (s < 300 || s >= 400)) return false;
        if (statusBucket === '4xx' && (s < 400 || s >= 500)) return false;
        if (statusBucket === '5xx' && (s < 500 || s >= 600)) return false;
      }
      if (q) {
        const hay = `${item.host} ${item.path} ${item.status} ${item.method}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function statusClass(code) {
    const s = Number(code || 0);
    if (s >= 200 && s < 300) return 'status-2xx';
    if (s >= 300 && s < 400) return 'status-3xx';
    if (s >= 400 && s < 500) return 'status-4xx';
    if (s >= 500) return 'status-5xx';
    return '';
  }

  function renderHistory(animateFirstId = null) {
    const rows = getFilteredHistory();
    if (rows.length === 0) {
      els.historyTbody.innerHTML = `<tr class="empty-row"><td colspan="7">${escapeHtml(t('historyEmpty'))}</td></tr>`;
      return;
    }

    els.historyTbody.innerHTML = rows
      .map((item) => {
        const selected = item.id === state.selectedId ? 'selected' : '';
        const enter = item.id === animateFirstId ? 'row-enter' : '';
        return `
          <tr class="${selected} ${enter}" data-id="${escapeHtml(item.id)}">
            <td class="mono" data-label="Time">${escapeHtml(formatTime(item.timestamp))}</td>
            <td class="mono" data-label="Method">${escapeHtml(item.method)}</td>
            <td class="mono" data-label="Host">${escapeHtml(item.host)}</td>
            <td class="mono" data-label="Path" title="${escapeHtml(item.path)}">${escapeHtml(item.path)}</td>
            <td class="mono ${statusClass(item.status)}" data-label="Status">${escapeHtml(item.status)}</td>
            <td class="mono" data-label="Size">${escapeHtml(formatBytes(item.size))}</td>
            <td class="mono" data-label="MIME">${escapeHtml(item.mime || '—')}</td>
          </tr>
        `;
      })
      .join('');
  }

  function formatHeadersBlock(headers) {
    return Object.entries(headers || {})
      .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
      .join('\n');
  }

  function prettyJsonOrText(text) {
    if (!text) return '';
    const trimmed = text.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2);
      } catch {
        return text;
      }
    }
    return text;
  }

  function base64ToHexDump(b64) {
    if (!b64) return '(empty body)';
    const bin = atob(b64);
    const lines = [];
    const maxBytes = Math.min(bin.length, 4096);
    for (let i = 0; i < maxBytes; i += 16) {
      const offset = i.toString(16).padStart(8, '0');
      let hexPart = '';
      let asciiPart = '';
      for (let j = 0; j < 16; j++) {
        if (i + j < maxBytes) {
          const code = bin.charCodeAt(i + j);
          hexPart += code.toString(16).padStart(2, '0') + ' ';
          asciiPart += code >= 32 && code <= 126 ? String.fromCharCode(code) : '.';
        } else {
          hexPart += '   ';
        }
      }
      lines.push(`${offset}  ${hexPart} |${asciiPart}|`);
    }
    if (bin.length > maxBytes) {
      lines.push(`… (${bin.length - maxBytes} more bytes)`);
    }
    return lines.join('\n');
  }

  function renderViewer() {
    const entry = state.history.find((h) => h.id === state.selectedId);
    if (!entry) {
      els.viewerPanel.hidden = true;
      return;
    }

    els.viewerPanel.hidden = false;
    els.viewerMethod.textContent = entry.method;
    els.viewerUrl.textContent = entry.url;
    els.viewerSource.textContent = `${entry.source} · ${entry.durationMs || 0} ms${entry.error ? ` · ${entry.error}` : ''}`;

    const reqHead = `${entry.method} ${entry.path} HTTP/1.1\n${formatHeadersBlock(entry.request?.headers)}`;
    const reqBody = entry.request?.body || '';
    els.reqViewerContent.textContent =
      state.reqTab === 'pretty'
        ? `${reqHead}\n\n${prettyJsonOrText(reqBody)}`.trim()
        : `${reqHead}\n\n${reqBody}`.trim();

    const resHead = `HTTP/1.1 ${entry.status} ${entry.statusMessage || ''}\n${formatHeadersBlock(entry.response?.headers)}`;
    if (state.resTab === 'hex') {
      els.resViewerContent.textContent = `${resHead}\n\n${base64ToHexDump(entry.response?.bodyBase64)}`;
    } else if (state.resTab === 'pretty') {
      els.resViewerContent.textContent = `${resHead}\n\n${prettyJsonOrText(entry.response?.body || '')}`.trim();
    } else {
      els.resViewerContent.textContent = `${resHead}\n\n${entry.response?.body || ''}`.trim();
    }
  }

  function buildCurl(entry) {
    const parts = [`curl -i -X ${entry.method} '${entry.url.replace(/'/g, "'\\''")}'`];
    for (const [k, v] of Object.entries(entry.request?.headers || {})) {
      if (k.toLowerCase() === 'host' || k.toLowerCase() === 'content-length') continue;
      const val = String(Array.isArray(v) ? v.join(', ') : v).replace(/'/g, "'\\''");
      parts.push(`  -H '${k}: ${val}'`);
    }
    if (entry.request?.body) {
      const body = entry.request.body.replace(/'/g, "'\\''");
      parts.push(`  --data-raw '${body}'`);
    }
    return parts.join(' \\\n');
  }

  function buildRawHttp(entry) {
    return `${entry.method} ${entry.path} HTTP/1.1\r\n${formatHeadersBlock(entry.request?.headers)}\r\n\r\n${entry.request?.body || ''}`;
  }

  async function api(url, options = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json' },
      ...options
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  async function loadInitialState() {
    try {
      const data = await api('/api/state');
      state.proxy = data.proxy;
      state.ca = data.ca;
      state.scope = data.scope || [];
      state.history = data.history || [];
      state.intercept = data.intercept || state.intercept;
      state.rules = data.rules || [];
      state.findings = data.findings || [];
      state.notes = data.notes || {};
      state.wsMessages = data.wsMessages || [];
      state.templatesCount = data.templatesCount || 20;
      els.templatesCountBadge.textContent = `${state.templatesCount} templates`;
      renderStatus();
      renderScope();
      renderHistory();
      renderSitemap();
      renderRules();
      renderIntercept();
      renderRepeaterTabs();
      loadActiveRepeaterTab();
      renderScanSelect();
      renderFindings();
      renderWsMessages();
      renderSavedNotes();
      const initialNoteHost = els.noteHostInput.value.trim().toLowerCase();
      if (initialNoteHost && state.notes[initialNoteHost]) {
        const val = state.notes[initialNoteHost];
        els.noteMarkdownInput.value = typeof val === 'string' ? val : (val.markdown || '');
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  function connectSse() {
    const evtSource = new EventSource('/api/events');

    evtSource.addEventListener('history', (ev) => {
      const payload = JSON.parse(ev.data);
      if (state.proxy && typeof payload.sessionCaptured === 'number') {
        state.proxy.sessionCaptured = payload.sessionCaptured;
      }
      if (!state.feedPaused && payload.entry) {
        state.history.unshift(payload.entry);
        if (state.history.length > 1000) state.history.length = 1000;
        renderHistory(payload.entry.id);
        renderSitemap();
        renderScanSelect();
      }
      renderStatus();
    });

    evtSource.addEventListener('findings', (ev) => {
      const payload = JSON.parse(ev.data);
      if (Array.isArray(payload.added)) {
        state.findings = [...payload.added, ...state.findings].slice(0, 1000);
        renderFindings();
      }
    });

    evtSource.addEventListener('findings_cleared', () => {
      state.findings = [];
      renderFindings();
    });

    evtSource.addEventListener('ws_message', (ev) => {
      const payload = JSON.parse(ev.data);
      if (payload.message) {
        state.wsMessages.unshift(payload.message);
        if (state.wsMessages.length > 500) state.wsMessages.length = 500;
        renderWsMessages();
      }
    });

    evtSource.addEventListener('scope', (ev) => {
      const payload = JSON.parse(ev.data);
      state.scope = payload.scope || [];
      renderScope();
      renderStatus();
    });

    evtSource.addEventListener('history_cleared', () => {
      state.history = [];
      state.selectedId = null;
      renderHistory();
      renderViewer();
      renderSitemap();
      renderStatus();
    });

    evtSource.addEventListener('intercept_queue', (ev) => {
      state.intercept = JSON.parse(ev.data);
      renderIntercept();
    });

    evtSource.addEventListener('rules', (ev) => {
      const payload = JSON.parse(ev.data);
      state.rules = payload.rules || [];
      renderRules();
    });

    evtSource.addEventListener('intruder', (ev) => {
      const data = JSON.parse(ev.data);
      if (data.row) {
        state.intruderResults.push(data.row);
        renderIntruderResults();
      }
      if (data.done) {
        els.intStartBtn.hidden = false;
        els.intStopBtn.hidden = true;
        els.intStatusBar.textContent = data.error
          ? `Error: ${data.error}`
          : `Done: ${data.completed || state.intruderResults.length}/${data.total || state.intruderResults.length} (Baseline: ${data.baseline?.status ?? '—'} / ${data.baseline?.length ?? 0} B)`;
      } else if (data.total) {
        els.intStatusBar.textContent = `Running: ${data.completed}/${data.total} (Baseline: ${data.baseline?.status ?? '—'} / ${data.baseline?.length ?? 0} B)`;
      }
    });
  }

  // Event Listeners
  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => applyLanguage(btn.dataset.lang));
  });

  els.scopeForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pattern = els.scopeInput.value.trim();
    if (!pattern) return;
    try {
      const data = await api('/api/scope', {
        method: 'POST',
        body: JSON.stringify({ pattern })
      });
      state.scope = data.scope;
      els.scopeInput.value = '';
      renderScope();
      renderStatus();
    } catch (err) {
      showToast(err.message);
    }
  });

  els.scopeList.addEventListener('change', async (e) => {
    const id = e.target.getAttribute('data-toggle-id');
    if (!id) return;
    try {
      const data = await api(`/api/scope/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: e.target.checked })
      });
      state.scope = data.scope;
      renderStatus();
    } catch (err) {
      showToast(err.message);
    }
  });

  els.scopeList.addEventListener('click', async (e) => {
    const id = e.target.getAttribute('data-del-id');
    if (!id) return;
    try {
      const data = await api(`/api/scope/${id}`, { method: 'DELETE' });
      state.scope = data.scope;
      renderScope();
      renderStatus();
    } catch (err) {
      showToast(err.message);
    }
  });

  els.testSetupBtn.addEventListener('click', async () => {
    els.testSetupResult.className = 'test-result';
    els.testSetupResult.textContent = 'Checking…';
    try {
      const data = await api('/api/ca/test', {
        method: 'POST',
        body: JSON.stringify({ host: 'example.com' })
      });
      els.testSetupResult.className = `test-result ${data.ok ? 'ok' : 'err'}`;
      els.testSetupResult.textContent = data.message;
    } catch (err) {
      els.testSetupResult.className = 'test-result err';
      els.testSetupResult.textContent = err.message;
    }
  });

  els.toggleFeedBtn.addEventListener('click', () => {
    state.feedPaused = !state.feedPaused;
    els.toggleFeedBtn.textContent = state.feedPaused ? t('resumeFeed') : t('pauseFeed');
    els.liveFeedBadge.textContent = state.feedPaused ? 'PAUSED' : 'LIVE SSE';
  });

  els.clearHistoryBtn.addEventListener('click', async () => {
    try {
      await api('/api/history', { method: 'DELETE' });
      state.history = [];
      state.selectedId = null;
      renderHistory();
      renderViewer();
      renderStatus();
    } catch (err) {
      showToast(err.message);
    }
  });

  [els.filterSearch, els.filterMethod, els.filterStatus].forEach((input) => {
    input.addEventListener('input', () => renderHistory());
  });

  els.historyTbody.addEventListener('click', (e) => {
    const row = e.target.closest('tr[data-id]');
    if (!row) return;
    state.selectedId = row.dataset.id;
    renderHistory();
    renderViewer();
  });

  document.querySelectorAll('.tab-group').forEach((group) => {
    group.addEventListener('click', (e) => {
      const btn = e.target.closest('.tab-btn');
      if (!btn) return;
      group.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      if (group.dataset.pane === 'req') state.reqTab = btn.dataset.tab;
      if (group.dataset.pane === 'res') state.resTab = btn.dataset.tab;
      renderViewer();
    });
  });

  els.copyCurlBtn.addEventListener('click', async () => {
    const entry = state.history.find((h) => h.id === state.selectedId);
    if (!entry) return;
    await navigator.clipboard.writeText(buildCurl(entry));
    showToast('Copied as cURL');
  });

  els.copyRawBtn.addEventListener('click', async () => {
    const entry = state.history.find((h) => h.id === state.selectedId);
    if (!entry) return;
    await navigator.clipboard.writeText(buildRawHttp(entry));
    showToast('Copied raw HTTP');
  });

  els.closeViewerBtn.addEventListener('click', () => {
    state.selectedId = null;
    renderHistory();
    renderViewer();
  });

  // --- Phase 2 Helpers & Listeners ---
  function parseHeadersTextarea(text) {
    const out = {};
    for (const line of String(text || '').split(/\r?\n/)) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k) out[k] = v;
    }
    return out;
  }

  function syncPermissionCheckboxes(checked) {
    state.permissionConfirmed = Boolean(checked);
    document.querySelectorAll('.perm-checkbox').forEach((cb) => {
      cb.checked = state.permissionConfirmed;
    });
    document.querySelectorAll('.active-gated').forEach((btn) => {
      btn.disabled = !state.permissionConfirmed;
    });
  }

  document.querySelectorAll('.perm-checkbox').forEach((cb) => {
    cb.addEventListener('change', (e) => syncPermissionCheckboxes(e.target.checked));
  });

  // Sitemap
  function renderSitemap() {
    if (state.history.length === 0) {
      els.sitemapTree.innerHTML = '<div class="muted-note">No hosts captured yet.</div>';
      return;
    }
    const tree = new Map();
    for (const item of state.history) {
      if (!tree.has(item.host)) tree.set(item.host, new Set());
      const pathOnly = (item.path || '/').split('?')[0];
      tree.get(item.host).add(pathOnly);
    }
    let html = '';
    for (const [host, paths] of tree.entries()) {
      html += `<div class="sitemap-host" data-filter="${escapeHtml(host)}">${escapeHtml(host)}</div>`;
      for (const p of paths) {
        html += `<div class="sitemap-path" data-filter="${escapeHtml(p)}">${escapeHtml(p)}</div>`;
      }
    }
    els.sitemapTree.innerHTML = html;
  }

  els.sitemapTree.addEventListener('click', (e) => {
    const node = e.target.closest('[data-filter]');
    if (!node) return;
    els.filterSearch.value = node.dataset.filter;
    renderHistory();
  });

  els.clearSitemapFilterBtn.addEventListener('click', () => {
    els.filterSearch.value = '';
    renderHistory();
  });

  // Match & Replace
  function renderRules() {
    els.rulesList.innerHTML = '';
    for (const rule of state.rules) {
      const li = document.createElement('li');
      li.className = 'scope-item';
      li.innerHTML = `
        <label>
          <input type="checkbox" ${rule.enabled ? 'checked' : ''} data-rule-toggle="${escapeHtml(rule.id)}" />
          <span class="mono">[${escapeHtml(rule.phase)}/${escapeHtml(rule.target)}] ${escapeHtml(rule.pattern)} → ${escapeHtml(rule.replacement)}</span>
        </label>
        <button type="button" class="btn btn-ghost btn-sm" data-rule-del="${escapeHtml(rule.id)}">✕</button>
      `;
      els.rulesList.appendChild(li);
    }
  }

  els.ruleForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/rules', {
        method: 'POST',
        body: JSON.stringify({
          phase: els.rulePhase.value,
          target: els.ruleTarget.value,
          pattern: els.rulePattern.value,
          replacement: els.ruleReplacement.value
        })
      });
      state.rules = data.rules;
      els.rulePattern.value = '';
      els.ruleReplacement.value = '';
      renderRules();
    } catch (err) {
      showToast(err.message);
    }
  });

  els.rulesList.addEventListener('change', async (e) => {
    const id = e.target.getAttribute('data-rule-toggle');
    if (!id) return;
    const data = await api(`/api/rules/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: e.target.checked })
    });
    state.rules = data.rules;
  });

  els.rulesList.addEventListener('click', async (e) => {
    const id = e.target.getAttribute('data-rule-del');
    if (!id) return;
    const data = await api(`/api/rules/${id}`, { method: 'DELETE' });
    state.rules = data.rules;
    renderRules();
  });

  // Intercept
  function renderIntercept() {
    const ic = state.intercept;
    els.interceptToggleBtn.textContent = ic.enabled ? 'Intercept: ON' : 'Intercept: OFF';
    els.interceptToggleBtn.classList.toggle('btn-primary', ic.enabled);
    els.interceptToggleBtn.classList.toggle('btn-secondary', !ic.enabled);
    els.interceptQueueBadge.textContent = `${ic.queueCount || 0} waiting`;
    els.interceptResponsesChk.checked = Boolean(ic.interceptResponses);

    const first = ic.queue && ic.queue[0];
    if (!first) {
      els.interceptEmpty.hidden = false;
      els.interceptEditor.hidden = true;
      return;
    }
    els.interceptEmpty.hidden = true;
    els.interceptEditor.hidden = false;
    els.interceptEditor.dataset.itemId = first.id;
    els.interceptKindBadge.textContent = first.kind.toUpperCase();
    els.interceptMethod.value = first.kind === 'response' ? String(first.payload.status || 200) : (first.payload.method || 'GET');
    els.interceptPath.value = first.payload.path || '/';
    els.interceptHeaders.value = formatHeadersBlock(first.payload.headers);
    els.interceptBody.value = first.payload.body || '';
  }

  els.interceptToggleBtn.addEventListener('click', async () => {
    try {
      const next = !state.intercept.enabled;
      const data = await api('/api/intercept/toggle', {
        method: 'POST',
        body: JSON.stringify({
          enabled: next,
          interceptResponses: els.interceptResponsesChk.checked,
          permissionConfirmed: state.permissionConfirmed
        })
      });
      state.intercept = data.intercept;
      renderIntercept();
    } catch (err) {
      showToast(err.message);
    }
  });

  async function resolveCurrentIntercept(action) {
    const id = els.interceptEditor.dataset.itemId;
    if (!id) return;
    const first = state.intercept.queue[0];
    const isRes = first && first.kind === 'response';
    const editedPayload = {
      ...(first ? first.payload : {}),
      headers: parseHeadersTextarea(els.interceptHeaders.value),
      body: els.interceptBody.value
    };
    if (isRes) {
      editedPayload.status = Number(els.interceptMethod.value) || 200;
    } else {
      editedPayload.method = els.interceptMethod.value.trim() || 'GET';
      editedPayload.path = els.interceptPath.value.trim() || '/';
    }

    try {
      const data = await api(`/api/intercept/${id}/resolve`, {
        method: 'POST',
        body: JSON.stringify({
          action,
          payload: editedPayload,
          permissionConfirmed: state.permissionConfirmed
        })
      });
      state.intercept = data.intercept;
      renderIntercept();
    } catch (err) {
      showToast(err.message);
    }
  }

  els.interceptForwardBtn.addEventListener('click', () => resolveCurrentIntercept('forward'));
  els.interceptDropBtn.addEventListener('click', () => resolveCurrentIntercept('drop'));

  // Repeater
  function saveCurrentRepeaterInputs() {
    const tab = state.repeaterTabs.find((tItem) => tItem.id === state.activeRepeaterTabId);
    if (!tab) return;
    tab.protocol = els.repProtocol.value;
    tab.host = els.repHost.value.trim();
    tab.port = Number(els.repPort.value) || (tab.protocol === 'https' ? 443 : 80);
    tab.method = els.repMethod.value.trim() || 'GET';
    tab.path = els.repPath.value.trim() || '/';
    tab.headersText = els.repHeaders.value;
    tab.body = els.repBody.value;
  }

  function loadActiveRepeaterTab() {
    const tab = state.repeaterTabs.find((tItem) => tItem.id === state.activeRepeaterTabId);
    if (!tab) return;
    els.repProtocol.value = tab.protocol;
    els.repHost.value = tab.host;
    els.repPort.value = tab.port;
    els.repMethod.value = tab.method;
    els.repPath.value = tab.path;
    els.repHeaders.value = tab.headersText;
    els.repBody.value = tab.body;
    if (tab.response) {
      els.repResMeta.textContent = `HTTP ${tab.response.status} · ${tab.response.durationMs} ms · ${formatBytes(tab.response.size)}`;
      els.repResBox.textContent = `${formatHeadersBlock(tab.response.headers)}\n\n${tab.response.body || ''}`.trim();
    } else {
      els.repResMeta.textContent = 'No response yet';
      els.repResBox.textContent = '';
    }
  }

  function renderRepeaterTabs() {
    els.repeaterTabsBar.innerHTML = state.repeaterTabs
      .map(
        (tab) =>
          `<button type="button" class="rep-tab ${tab.id === state.activeRepeaterTabId ? 'active' : ''}" data-rep-tab="${escapeHtml(tab.id)}">${escapeHtml(tab.name)}</button>`
      )
      .join('');
  }

  els.repeaterTabsBar.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-rep-tab]');
    if (!btn) return;
    saveCurrentRepeaterInputs();
    state.activeRepeaterTabId = btn.dataset.repTab;
    renderRepeaterTabs();
    loadActiveRepeaterTab();
  });

  els.newRepeaterTabBtn.addEventListener('click', () => {
    saveCurrentRepeaterInputs();
    const num = state.repeaterTabs.length + 1;
    const id = `tab-${Date.now()}`;
    state.repeaterTabs.push({
      id,
      name: `Tab ${num}`,
      protocol: els.repProtocol.value,
      host: els.repHost.value,
      port: Number(els.repPort.value) || 443,
      method: els.repMethod.value,
      path: els.repPath.value,
      headersText: els.repHeaders.value,
      body: els.repBody.value,
      response: null
    });
    state.activeRepeaterTabId = id;
    renderRepeaterTabs();
    loadActiveRepeaterTab();
  });

  els.sendToRepeaterBtn.addEventListener('click', () => {
    const entry = state.history.find((h) => h.id === state.selectedId);
    if (!entry) return;
    saveCurrentRepeaterInputs();
    const num = state.repeaterTabs.length + 1;
    const id = `tab-${Date.now()}`;
    state.repeaterTabs.push({
      id,
      name: `Tab ${num} (${entry.method})`,
      protocol: entry.protocol || 'https',
      host: entry.host,
      port: entry.port || (entry.protocol === 'https' ? 443 : 80),
      method: entry.method,
      path: entry.path,
      headersText: formatHeadersBlock(entry.request?.headers),
      body: entry.request?.body || '',
      response: null
    });
    state.activeRepeaterTabId = id;
    renderRepeaterTabs();
    loadActiveRepeaterTab();
    document.getElementById('band-02').scrollIntoView({ behavior: 'smooth' });
  });

  els.repeaterSendBtn.addEventListener('click', async () => {
    saveCurrentRepeaterInputs();
    const tab = state.repeaterTabs.find((tItem) => tItem.id === state.activeRepeaterTabId);
    if (!tab) return;
    const parsedHeaders = parseHeadersTextarea(tab.headersText);
    if (!tab.host) {
      const hdrHost = Object.entries(parsedHeaders).find(([k]) => k.toLowerCase() === 'host')?.[1];
      if (hdrHost) {
        tab.host = hdrHost.split(':')[0].trim();
        els.repHost.value = tab.host;
      }
    }
    if (!tab.host) return showToast('Enter a target host');
    els.repResMeta.textContent = 'Sending…';
    try {
      const data = await api('/api/repeater/send', {
        method: 'POST',
        body: JSON.stringify({
          protocol: tab.protocol,
          host: tab.host,
          port: tab.port,
          method: tab.method,
          path: tab.path,
          headers: parsedHeaders,
          body: tab.body,
          permissionConfirmed: state.permissionConfirmed
        })
      });
      tab.response = data.response;
      loadActiveRepeaterTab();
      refreshDiffSelectors();
    } catch (err) {
      els.repResMeta.textContent = `Error: ${err.message}`;
    }
  });

  function refreshDiffSelectors() {
    const tabsWithRes = state.repeaterTabs.filter((tab) => Boolean(tab.response));
    const list = tabsWithRes.length > 0 ? tabsWithRes : state.repeaterTabs;
    const prevA = els.diffTabA.value;
    const prevB = els.diffTabB.value;
    const opts = list
      .map((tab) => `<option value="${escapeHtml(tab.id)}">${escapeHtml(tab.name)}${tab.response ? ` (${tab.response.status})` : ''}</option>`)
      .join('');
    els.diffTabA.innerHTML = opts;
    els.diffTabB.innerHTML = opts;
    if (prevA && list.some((tItem) => tItem.id === prevA)) {
      els.diffTabA.value = prevA;
    }
    if (prevB && list.some((tItem) => tItem.id === prevB)) {
      els.diffTabB.value = prevB;
    } else if (list.length > 1) {
      els.diffTabB.selectedIndex = list.length - 1;
    }
    if (!els.repeaterDiffPanel.hidden) {
      renderRepeaterDiff();
    }
  }

  function renderRepeaterDiff() {
    const tabA = state.repeaterTabs.find((x) => x.id === els.diffTabA.value);
    const tabB = state.repeaterTabs.find((x) => x.id === els.diffTabB.value);
    const textA = tabA?.response ? `${formatHeadersBlock(tabA.response.headers)}\n\n${tabA.response.body || ''}` : '(no response)';
    const textB = tabB?.response ? `${formatHeadersBlock(tabB.response.headers)}\n\n${tabB.response.body || ''}` : '(no response)';
    const linesA = textA.split('\n');
    const linesB = textB.split('\n');
    const maxLen = Math.max(linesA.length, linesB.length);
    let htmlA = '';
    let htmlB = '';
    for (let i = 0; i < maxLen; i++) {
      const a = linesA[i] ?? '';
      const b = linesB[i] ?? '';
      if (a !== b) {
        htmlA += `<span class="diff-removed">- ${escapeHtml(a)}</span>\n`;
        htmlB += `<span class="diff-added">+ ${escapeHtml(b)}</span>\n`;
      } else {
        htmlA += `  ${escapeHtml(a)}\n`;
        htmlB += `  ${escapeHtml(b)}\n`;
      }
    }
    els.diffOutA.innerHTML = htmlA;
    els.diffOutB.innerHTML = htmlB;
  }

  els.compareRepeaterBtn.addEventListener('click', () => {
    els.repeaterDiffPanel.hidden = false;
    refreshDiffSelectors();
    renderRepeaterDiff();
  });

  els.diffTabA.addEventListener('change', renderRepeaterDiff);
  els.diffTabB.addEventListener('change', renderRepeaterDiff);
  els.closeDiffBtn.addEventListener('click', () => {
    els.repeaterDiffPanel.hidden = true;
  });

  // Intruder
  els.sendToIntruderBtn.addEventListener('click', () => {
    const entry = state.history.find((h) => h.id === state.selectedId);
    if (!entry) return;
    els.intProtocol.value = entry.protocol || 'https';
    els.intHost.value = entry.host;
    els.intPort.value = entry.port || (entry.protocol === 'https' ? 443 : 80);
    els.intTemplate.value = `${entry.method} ${entry.path} HTTP/1.1\n${formatHeadersBlock(entry.request?.headers)}\n\n${entry.request?.body || ''}`.trim();
    document.getElementById('band-03').scrollIntoView({ behavior: 'smooth' });
  });

  els.intPayloadList.addEventListener('change', () => {
    els.intCustomPayloads.hidden = els.intPayloadList.value !== 'custom';
  });

  els.intMarkBtn.addEventListener('click', () => {
    const ta = els.intTemplate;
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    if (start === end) return showToast('Select text in the template first');
    const selected = ta.value.slice(start, end);
    ta.value = ta.value.slice(0, start) + `§${selected}§` + ta.value.slice(end);
  });

  function renderIntruderResults() {
    if (state.intruderResults.length === 0) {
      els.intResultsTbody.innerHTML = '<tr class="empty-row"><td colspan="6">No Intruder results yet.</td></tr>';
      return;
    }
    els.intResultsTbody.innerHTML = state.intruderResults
      .map(
        (r) => `
        <tr class="${r.differs ? 'diff-row' : ''}" data-int-idx="${r.index}">
          <td class="mono" data-label="#">${r.index}</td>
          <td class="mono" data-label="Pos">${r.position}</td>
          <td class="mono" data-label="Payload">${escapeHtml(r.payload)}</td>
          <td class="mono ${statusClass(r.status)}" data-label="Status">${r.status}</td>
          <td class="mono" data-label="Length">${r.length}</td>
          <td class="mono" data-label="Time (ms)">${r.durationMs}</td>
        </tr>
      `
      )
      .join('');
  }

  els.intStartBtn.addEventListener('click', async () => {
    const host = els.intHost.value.trim();
    const rawTemplate = els.intTemplate.value;
    if (!host || !rawTemplate) return showToast('Host and template are required');
    state.intruderResults = [];
    renderIntruderResults();
    els.intDetailBox.hidden = true;
    els.intStartBtn.hidden = true;
    els.intStopBtn.hidden = false;
    els.intStatusBar.textContent = 'Starting Sniper attack…';

    try {
      const data = await api('/api/intruder/start', {
        method: 'POST',
        body: JSON.stringify({
          protocol: els.intProtocol.value,
          host,
          port: Number(els.intPort.value) || (els.intProtocol.value === 'https' ? 443 : 80),
          rawTemplate,
          payloadListId: els.intPayloadList.value,
          customPayloads: els.intCustomPayloads.value.split(/\r?\n/).filter(Boolean),
          delayMs: Number(els.intDelayMs.value) || 300,
          permissionConfirmed: state.permissionConfirmed
        })
      });
      state.intruderRunId = data.runId;
    } catch (err) {
      els.intStartBtn.hidden = false;
      els.intStopBtn.hidden = true;
      els.intStatusBar.textContent = `Error: ${err.message}`;
    }
  });

  els.intStopBtn.addEventListener('click', async () => {
    if (!state.intruderRunId) return;
    await api(`/api/intruder/${state.intruderRunId}/stop`, { method: 'POST' });
    els.intStartBtn.hidden = false;
    els.intStopBtn.hidden = true;
  });

  els.intResultsTbody.addEventListener('click', (e) => {
    const row = e.target.closest('tr[data-int-idx]');
    if (!row) return;
    const idx = Number(row.dataset.intIdx);
    const item = state.intruderResults.find((r) => r.index === idx);
    if (!item || !item.response) return;
    els.intDetailBox.hidden = false;
    els.intDetailBox.textContent = `Payload: ${item.payload} | HTTP ${item.status} | ${item.length} B\n\n${formatHeadersBlock(item.response.headers)}\n\n${item.response.body || ''}`.trim();
  });

  // --- Phase 3: Scanner, Findings, WebSockets & Notes ---
  function renderScanSelect() {
    if (state.history.length === 0) {
      els.scanEntrySelect.innerHTML = '<option value="">No captured requests available</option>';
      return;
    }
    const prev = els.scanEntrySelect.value;
    els.scanEntrySelect.innerHTML = state.history
      .slice(0, 100)
      .map((h) => `<option value="${escapeHtml(h.id)}">[${escapeHtml(h.method)}] ${escapeHtml(h.url)} (${h.status})</option>`)
      .join('');
    if (prev && state.history.some((h) => h.id === prev)) {
      els.scanEntrySelect.value = prev;
    }
  }

  function renderFindingCard(f) {
    const sev = String(f.severity || 'info').toLowerCase();
    return `
      <div class="finding-card">
        <div class="finding-head">
          <div>
            <span class="sev-badge sev-${escapeHtml(sev)} mono">${escapeHtml(sev)}</span>
            <strong>${escapeHtml(f.title)}</strong>
          </div>
          <span class="finding-meta mono">${escapeHtml(f.source || '—')} · ${escapeHtml(formatTime(f.timestamp))}</span>
        </div>
        <div class="finding-meta mono">${escapeHtml(f.requestUrl || f.host || '')}</div>
        <div style="margin-top:4px;">${escapeHtml(f.detail || '')}</div>
        <div class="finding-meta mono" style="margin-top:4px;">Evidence: ${escapeHtml(f.evidence || '—')}</div>
      </div>
    `;
  }

  async function runScanForEntry(entryId) {
    if (!entryId) return showToast('Select a captured request first');
    els.scanStatusText.textContent = 'Scanning request against templates…';
    els.scanResultsList.innerHTML = '';
    try {
      const result = await api('/api/scanner/scan', {
        method: 'POST',
        body: JSON.stringify({ entryId, permissionConfirmed: state.permissionConfirmed })
      });
      els.scanStatusText.textContent = `${result.summary} (${result.meta?.templatesRun || 0} templates, status: ${result.status})`;
      if (!result.findings || result.findings.length === 0) {
        els.scanResultsList.innerHTML = '<div class="muted-note">No findings for this request.</div>';
      } else {
        els.scanResultsList.innerHTML = result.findings.map(renderFindingCard).join('');
      }
    } catch (err) {
      els.scanStatusText.textContent = `Error: ${err.message}`;
    }
  }

  els.runScanBtn.addEventListener('click', () => runScanForEntry(els.scanEntrySelect.value));

  els.scanFromViewerBtn.addEventListener('click', () => {
    if (!state.selectedId) return;
    renderScanSelect();
    els.scanEntrySelect.value = state.selectedId;
    document.getElementById('band-04').scrollIntoView({ behavior: 'smooth' });
    runScanForEntry(state.selectedId);
  });

  function renderFindings() {
    const sevFilter = els.findingsSeverityFilter.value;
    const filtered = sevFilter
      ? state.findings.filter((f) => String(f.severity || '').toLowerCase() === sevFilter)
      : state.findings;
    els.findingsCountBadge.textContent = String(filtered.length);
    if (filtered.length === 0) {
      els.findingsList.innerHTML = '<div class="muted-note">No findings recorded yet.</div>';
      if (els.loadMoreFindingsBtn) els.loadMoreFindingsBtn.hidden = true;
      return;
    }
    const visible = filtered.slice(0, state.findingsLimit);
    els.findingsList.innerHTML = visible.map(renderFindingCard).join('');
    if (els.loadMoreFindingsBtn) {
      const remaining = filtered.length - visible.length;
      els.loadMoreFindingsBtn.hidden = remaining <= 0;
      els.loadMoreFindingsBtn.textContent = `Load more (${visible.length}/${filtered.length})`;
    }
  }

  if (els.loadMoreFindingsBtn) {
    els.loadMoreFindingsBtn.addEventListener('click', () => {
      state.findingsLimit += 20;
      renderFindings();
    });
  }

  els.findingsSeverityFilter.addEventListener('change', () => {
    state.findingsLimit = 20;
    renderFindings();
  });
  els.clearFindingsBtn.addEventListener('click', async () => {
    await api('/api/findings', { method: 'DELETE' });
    state.findings = [];
    state.findingsLimit = 20;
    renderFindings();
  });

  function renderWsMessages() {
    if (state.wsMessages.length === 0) {
      els.wsMessagesList.innerHTML = '<div class="muted-note">No WebSocket messages captured yet.</div>';
      return;
    }
    els.wsMessagesList.innerHTML = state.wsMessages
      .map(
        (m) => `
        <div class="finding-card">
          <div class="finding-head">
            <span class="pill pill-aqua mono">${escapeHtml(m.direction)}</span>
            <span class="finding-meta mono">${escapeHtml(formatTime(m.timestamp))}</span>
            <button type="button" class="btn btn-secondary btn-sm active-gated" ${state.permissionConfirmed ? '' : 'disabled'} data-ws-replay="${escapeHtml(m.id)}">Replay message</button>
          </div>
          <div class="finding-meta mono">${escapeHtml(m.url)}</div>
          <pre class="code-box mono" style="max-height:120px;padding:8px 0 0;">${escapeHtml(prettyJsonOrText(m.payload))}</pre>
        </div>
      `
      )
      .join('');
  }

  els.wsMessagesList.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-ws-replay]');
    if (!btn) return;
    const msg = state.wsMessages.find((m) => m.id === btn.dataset.wsReplay);
    if (!msg) return;
    try {
      await api('/api/ws/replay', {
        method: 'POST',
        body: JSON.stringify({
          url: msg.url,
          payload: msg.payload,
          permissionConfirmed: state.permissionConfirmed
        })
      });
      showToast('WebSocket message replayed');
    } catch (err) {
      showToast(err.message);
    }
  });

  els.clearWsBtn.addEventListener('click', async () => {
    await api('/api/ws', { method: 'DELETE' });
    state.wsMessages = [];
    renderWsMessages();
  });

  function renderSavedNotes() {
    const entries = Object.entries(state.notes || {});
    if (entries.length === 0) {
      els.savedNotesList.innerHTML = '<div class="muted-note">No saved notes yet.</div>';
      return;
    }
    els.savedNotesList.innerHTML = entries
      .map(([hostKey, val]) => {
        const md = typeof val === 'string' ? val : (val?.markdown || '');
        const updated = typeof val === 'object' && val?.updatedAt ? formatTime(val.updatedAt) : '';
        return `
          <div class="finding-card">
            <div class="finding-head">
              <strong class="mono note-load-host" data-note-host="${escapeHtml(hostKey)}" style="cursor:pointer;color:var(--accent-aqua);">${escapeHtml(hostKey)}</strong>
              <span class="finding-meta mono">${escapeHtml(updated)}</span>
              <button type="button" class="btn btn-danger btn-sm" data-note-del="${escapeHtml(hostKey)}">Delete</button>
            </div>
            <div style="white-space:pre-wrap;word-break:break-word;">${escapeHtml(md)}</div>
          </div>
        `;
      })
      .join('');
  }

  els.savedNotesList.addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-note-del]');
    if (delBtn) {
      const host = delBtn.dataset.noteDel;
      try {
        const data = await api('/api/notes', {
          method: 'PUT',
          body: JSON.stringify({ host, markdown: '' })
        });
        state.notes = data.notes || {};
        renderSavedNotes();
        if (els.noteHostInput.value.trim().toLowerCase() === host) {
          els.noteMarkdownInput.value = '';
        }
        showToast(`Deleted note for ${host}`);
      } catch (err) {
        showToast(err.message);
      }
      return;
    }
    const loadEl = e.target.closest('[data-note-host]');
    if (loadEl) {
      const host = loadEl.dataset.noteHost;
      const val = state.notes[host];
      els.noteHostInput.value = host;
      els.noteMarkdownInput.value = typeof val === 'string' ? val : (val?.markdown || '');
    }
  });

  els.noteHostInput.addEventListener('input', () => {
    const h = els.noteHostInput.value.trim().toLowerCase();
    const val = state.notes[h];
    els.noteMarkdownInput.value = typeof val === 'string' ? val : (val?.markdown || '');
  });

  els.saveNoteBtn.addEventListener('click', async () => {
    const host = els.noteHostInput.value.trim().toLowerCase();
    if (!host) return showToast('Enter a host name');
    try {
      const data = await api('/api/notes', {
        method: 'PUT',
        body: JSON.stringify({ host, markdown: els.noteMarkdownInput.value })
      });
      state.notes = data.notes || {};
      renderSavedNotes();
      showToast(`Saved note for ${host}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  // Boot
  loadInitialState();
  connectSse();
})();
