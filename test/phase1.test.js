const assert = require('assert');
const http = require('http');
const https = require('https');
const tls = require('tls');
const fs = require('fs');
const path = require('path');

const { initCA, getCaCertPem, getHostSecureContext } = require('../src/certs');
const { ensureDataFiles, clearHistory, saveScope, getHistory } = require('../src/store');
const { createProxyServer } = require('../src/proxy');
const { createAppServer } = require('../src/server');

async function requestViaProxyHttps({ proxyPort, targetHost, targetPort, path: reqPath, ca }) {
  return new Promise((resolve, reject) => {
    const connectReq = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`
    });

    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return reject(new Error(`CONNECT failed with ${res.statusCode}`));
      }
      const tlsSocket = tls.connect({
        socket,
        servername: targetHost,
        ca,
        rejectUnauthorized: false // Target uses self-signed test cert; MITM uses ProxyBox CA
      }, () => {
        const req = https.request({
          createConnection: () => tlsSocket,
          agent: false,
          hostname: targetHost,
          port: targetPort,
          path: reqPath,
          method: 'GET',
          headers: { Host: `${targetHost}:${targetPort}`, Connection: 'close' }
        }, (res2) => {
          let body = '';
          res2.on('data', (c) => { body += c.toString('utf8'); });
          res2.on('end', () => resolve({ status: res2.statusCode, body, peerCert: tlsSocket.getPeerCertificate() }));
        });
        req.on('error', reject);
        req.end();
      });
      tlsSocket.on('error', reject);
    });

    connectReq.on('error', reject);
    connectReq.end();
  });
}

async function run() {
  ensureDataFiles();
  clearHistory();
  saveScope([]);

  const caStatus = initCA();
  assert.strictEqual(caStatus.exists, true, 'CA should be generated');
  const caPem = getCaCertPem();
  assert.ok(caPem.includes('BEGIN CERTIFICATE'), 'CA cert should be PEM');

  // Allow Node's https client in this test process to trust the test target cert signed by ProxyBox CA
  https.globalAgent = new https.Agent({ ca: [...tls.rootCertificates, caPem] });

  // Create a local HTTPS target server for testing
  const leaf = getHostSecureContext('localhost');
  const targetServer = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });

  await new Promise((r) => targetServer.listen(0, '127.0.0.1', r));
  const targetPort = targetServer.address().port;

  // Start ProxyBox on fixed test ports to avoid collision with running instances
  const testProxyPort = 18080;
  const testUiPort = 13004;

  const proxyCtrl = createProxyServer({ host: '127.0.0.1', port: testProxyPort });
  const appCtrl = createAppServer({ host: '127.0.0.1', port: testUiPort, proxyController: proxyCtrl });

  await proxyCtrl.start();
  await appCtrl.start();

  try {
    // 1. Out-of-scope test: scope is empty, request succeeds via tunnel and is NOT logged
    const outRes = await requestViaProxyHttps({
      proxyPort: testProxyPort,
      targetHost: 'localhost',
      targetPort,
      path: '/out-of-scope',
      ca: caPem
    });
    assert.strictEqual(outRes.status, 200);
    assert.strictEqual(getHistory().length, 0, 'Out-of-scope traffic must NOT be logged');

    // 2. Add localhost to scope via API
    const scopeRes = await fetch(`http://127.0.0.1:${testUiPort}/api/scope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pattern: 'localhost' })
    });
    assert.strictEqual(scopeRes.status, 201);

    // 3. In-scope test: MITM decrypts and logs request + response
    const inRes = await requestViaProxyHttps({
      proxyPort: testProxyPort,
      targetHost: 'localhost',
      targetPort,
      path: '/in-scope-check',
      ca: caPem
    });
    assert.strictEqual(inRes.status, 200);
    assert.strictEqual(inRes.peerCert.issuer.CN, 'ProxyBox Local Root CA', 'Leaf cert must be signed by ProxyBox CA');

    // Wait briefly for async write
    await new Promise((r) => setTimeout(r, 100));
    const history = getHistory();
    assert.strictEqual(history.length, 1, 'In-scope request must be logged');
    assert.strictEqual(history[0].path, '/in-scope-check');
    assert.strictEqual(history[0].source, 'live proxy capture');
    assert.ok(history[0].response.body.includes('/in-scope-check'));

    // 4. HAR export test
    const harRes = await fetch(`http://127.0.0.1:${testUiPort}/api/history/export/har`);
    assert.strictEqual(harRes.status, 200);
    const har = await harRes.json();
    assert.strictEqual(har.log.version, '1.2');
    assert.strictEqual(har.log.entries.length, 1);

    // 5. CA download test
    const caDl = await fetch(`http://127.0.0.1:${testUiPort}/api/ca/download`);
    assert.strictEqual(caDl.status, 200);
    const caText = await caDl.text();
    assert.ok(caText.includes('BEGIN CERTIFICATE'));

    // 6. UI root page loads
    const uiRes = await fetch(`http://127.0.0.1:${testUiPort}/`);
    assert.strictEqual(uiRes.status, 200);
    const uiHtml = await uiRes.text();
    assert.ok(uiHtml.includes('ProxyBox'));

    // 7. Ensure no child_process usage in src/ or server.js
    const srcFiles = ['server.js', ...fs.readdirSync(path.join(process.cwd(), 'src')).map((f) => path.join('src', f))];
    for (const f of srcFiles) {
      const content = fs.readFileSync(path.join(process.cwd(), f), 'utf8');
      assert.ok(!content.includes('child_process'), `${f} must not use child_process`);
    }

    console.log('ALL PHASE 1 CHECKS PASSED');
  } finally {
    // Clean up test data so default scope remains empty
    clearHistory();
    saveScope([]);
    await proxyCtrl.stop();
    await appCtrl.stop();
    targetServer.closeAllConnections?.();
    await new Promise((r) => targetServer.close(r));
  }
}

run().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
