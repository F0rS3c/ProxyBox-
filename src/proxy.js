const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const zlib = require('zlib');
const crypto = require('crypto');
const { URL } = require('url');

const { getHostSecureContext } = require('./certs');
const { isHostInScope } = require('./scope');
const { addHistoryEntry, addFindings, addWsMessage } = require('./store');
const { applyMatchReplace } = require('./rules');
const { runPassiveChecks } = require('./passive');
const { createWsFrameDecoder } = require('./ws');

const MAX_BODY_CAPTURE = 2 * 1024 * 1024; // 2 MB cap per body
const OUTBOUND_TIMEOUT_MS = 10000;

function updateContentLength(headers, bodyBuf) {
  const out = { ...headers };
  const hasCl = Object.keys(out).some((k) => k.toLowerCase() === 'content-length');
  if (hasCl || (bodyBuf && bodyBuf.length > 0)) {
    for (const k of Object.keys(out)) {
      if (k.toLowerCase() === 'content-length') delete out[k];
    }
    if (bodyBuf && bodyBuf.length > 0) {
      out['content-length'] = String(bodyBuf.length);
    }
  }
  return out;
}

function sanitizeHeadersForUpstream(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lower = k.toLowerCase();
    if (lower === 'proxy-connection' || lower === 'proxy-authenticate' || lower === 'proxy-authorization') {
      continue;
    }
    out[k] = v;
  }
  return out;
}

function decodeBodyForDisplay(buffer, headers) {
  if (!buffer || buffer.length === 0) return '';
  const encoding = String(headers['content-encoding'] || '').toLowerCase();
  try {
    let decoded = buffer;
    if (encoding.includes('gzip')) {
      decoded = zlib.gunzipSync(buffer);
    } else if (encoding.includes('deflate')) {
      decoded = zlib.inflateSync(buffer);
    } else if (encoding.includes('br') && zlib.brotliDecompressSync) {
      decoded = zlib.brotliDecompressSync(buffer);
    }
    return decoded.toString('utf8');
  } catch {
    return buffer.toString('utf8');
  }
}

function extractMime(headers) {
  const ct = headers['content-type'];
  if (!ct) return '';
  return String(ct).split(';')[0].trim().toLowerCase();
}

function parseConnectTarget(urlStr) {
  const idx = urlStr.lastIndexOf(':');
  if (idx === -1) {
    return { hostname: urlStr, port: 443 };
  }
  const hostname = urlStr.slice(0, idx).replace(/^\[|\]$/g, '');
  const port = parseInt(urlStr.slice(idx + 1), 10) || 443;
  return { hostname, port };
}

function createProxyServer({ port = 8080, host = '127.0.0.1', onHistory, onFindings, onWsMessage, interceptManager } = {}) {
  let sessionCaptured = 0;
  let isRunning = false;

  function recordCapture(entry, { skipPassive = false } = {}) {
    sessionCaptured += 1;
    addHistoryEntry(entry);
    if (typeof onHistory === 'function') {
      onHistory(entry, sessionCaptured);
    }
    if (!skipPassive) {
      const passive = runPassiveChecks(entry);
      if (passive.length > 0) {
        addFindings(passive);
        if (typeof onFindings === 'function') {
          onFindings(passive);
        }
      }
    }
  }

  function handleHttpForward(protocol, req, res, targetHost, targetPort, targetPath) {
    const startedAt = Date.now();
    const inScope = isHostInScope(targetHost);
    const transport = protocol === 'https' ? https : http;
    let clientClosed = false;

    res.on('close', () => {
      if (!res.writableFinished) {
        clientClosed = true;
      }
    });

    const reqChunks = [];
    let reqBytes = 0;
    let reqTruncated = false;

    req.on('data', (chunk) => {
      if (inScope) {
        if (reqBytes + chunk.length <= MAX_BODY_CAPTURE) {
          reqChunks.push(chunk);
          reqBytes += chunk.length;
        } else {
          reqTruncated = true;
        }
      }
    });

    req.on('end', async () => {
      let reqMethod = req.method;
      let reqPath = targetPath;
      let reqBodyBuf = Buffer.concat(reqChunks);
      let forwardHeaders = sanitizeHeadersForUpstream(req.headers);

      if (inScope) {
        const mrReq = applyMatchReplace('request', {
          urlPath: reqPath,
          headers: forwardHeaders,
          body: reqBodyBuf.toString('utf8')
        });
        reqPath = mrReq.urlPath;
        forwardHeaders = mrReq.headers;
        reqBodyBuf = Buffer.from(mrReq.body || '', 'utf8');

        if (interceptManager) {
          const held = await interceptManager.hold('request', {
            protocol,
            host: targetHost,
            port: targetPort,
            method: reqMethod,
            path: reqPath,
            headers: forwardHeaders,
            body: reqBodyBuf.toString('utf8')
          });
          if (held.action === 'drop') {
            const dropMsg = 'ProxyBox: Request dropped by user.';
            res.writeHead(403, { 'Content-Type': 'text/plain' });
            res.end(dropMsg);
            const defaultPort = protocol === 'https' ? 443 : 80;
            const portSuffix = targetPort === defaultPort ? '' : `:${targetPort}`;
            recordCapture({
              id: crypto.randomUUID(),
              timestamp: new Date().toISOString(),
              source: 'live proxy capture',
              protocol,
              method: reqMethod,
              host: targetHost,
              port: targetPort,
              path: reqPath,
              url: `${protocol}://${targetHost}${portSuffix}${reqPath}`,
              status: 403,
              statusMessage: 'Dropped by user',
              mime: 'text/plain',
              size: Buffer.byteLength(dropMsg),
              durationMs: Date.now() - startedAt,
              error: 'Dropped by user',
              request: {
                headers: forwardHeaders,
                body: reqBodyBuf.toString('utf8'),
                bodyBase64: reqBodyBuf.toString('base64'),
                truncated: reqTruncated
              },
              response: {
                headers: { 'content-type': 'text/plain' },
                body: dropMsg,
                bodyBase64: Buffer.from(dropMsg, 'utf8').toString('base64'),
                truncated: false
              }
            }, { skipPassive: true });
            return;
          }
          if (held.data) {
            reqMethod = held.data.method || reqMethod;
            reqPath = held.data.path || reqPath;
            forwardHeaders = sanitizeHeadersForUpstream(held.data.headers || forwardHeaders);
            reqBodyBuf = Buffer.from(held.data.body ?? '', 'utf8');
          }
        }
        forwardHeaders = updateContentLength(forwardHeaders, reqBodyBuf);
      }

      const options = {
        hostname: targetHost,
        port: targetPort,
        path: reqPath,
        method: reqMethod,
        headers: forwardHeaders,
        timeout: OUTBOUND_TIMEOUT_MS
      };

      if (protocol === 'https') {
        // HTTP/1.1 only in Phase 1
        options.ALPNProtocols = ['http/1.1'];
      }

      const upstreamReq = transport.request(options, (upstreamRes) => {
        const resChunks = [];
        let resBytes = 0;
        let resTotalBytes = 0;
        let resTruncated = false;

        const shouldBufferForIntercept =
          inScope && interceptManager && interceptManager.getStatus().enabled && interceptManager.getStatus().interceptResponses;

        if (!shouldBufferForIntercept && !res.destroyed && !res.writableEnded) {
          res.writeHead(upstreamRes.statusCode || 502, upstreamRes.statusMessage, upstreamRes.headers);
          if (typeof res.flushHeaders === 'function') res.flushHeaders();
        }

        upstreamRes.on('data', (chunk) => {
          resTotalBytes += chunk.length;
          if (inScope) {
            if (resBytes + chunk.length <= MAX_BODY_CAPTURE) {
              resChunks.push(chunk);
              resBytes += chunk.length;
            } else {
              resTruncated = true;
            }
          }
          if (!shouldBufferForIntercept && !res.destroyed && !res.writableEnded) {
            res.write(chunk);
          }
        });

        upstreamRes.on('end', async () => {
          let finalStatus = upstreamRes.statusCode || 0;
          let finalStatusMsg = upstreamRes.statusMessage || '';
          let finalResHeaders = upstreamRes.headers;
          const resBodyBuf = Buffer.concat(resChunks);
          let finalResBodyText = inScope ? decodeBodyForDisplay(resBodyBuf, upstreamRes.headers) : '';
          let finalResBuf = resBodyBuf;

          if (inScope) {
            const mrRes = applyMatchReplace('response', {
              urlPath: reqPath,
              headers: finalResHeaders,
              body: finalResBodyText
            });
            finalResHeaders = mrRes.headers;
            if (mrRes.body !== finalResBodyText) {
              finalResBodyText = mrRes.body;
              finalResBuf = Buffer.from(finalResBodyText, 'utf8');
              delete finalResHeaders['content-encoding'];
              finalResHeaders = updateContentLength(finalResHeaders, finalResBuf);
            }

            if (shouldBufferForIntercept) {
              const heldRes = await interceptManager.hold('response', {
                protocol,
                host: targetHost,
                port: targetPort,
                method: reqMethod,
                path: reqPath,
                status: finalStatus,
                headers: finalResHeaders,
                body: finalResBodyText
              });
              if (heldRes.action === 'drop') {
                res.writeHead(403, { 'Content-Type': 'text/plain' });
                res.end('ProxyBox: Response dropped by user.');
                return;
              }
              if (heldRes.data) {
                finalStatus = Number(heldRes.data.status) || finalStatus;
                finalResHeaders = heldRes.data.headers || finalResHeaders;
                finalResBodyText = heldRes.data.body ?? finalResBodyText;
                finalResBuf = Buffer.from(finalResBodyText, 'utf8');
                delete finalResHeaders['content-encoding'];
                finalResHeaders = updateContentLength(finalResHeaders, finalResBuf);
              }
              if (!res.destroyed && !res.writableEnded) {
                res.writeHead(finalStatus, finalStatusMsg, finalResHeaders);
                res.end(finalResBuf);
              }
            } else if (!res.destroyed && !res.writableEnded) {
              res.end();
            }

            const defaultPort = protocol === 'https' ? 443 : 80;
            const portSuffix = targetPort === defaultPort ? '' : `:${targetPort}`;
            const entry = {
              id: crypto.randomUUID(),
              timestamp: new Date().toISOString(),
              source: 'live proxy capture',
              protocol,
              method: reqMethod,
              host: targetHost,
              port: targetPort,
              path: reqPath,
              url: `${protocol}://${targetHost}${portSuffix}${reqPath}`,
              status: finalStatus,
              statusMessage: finalStatusMsg,
              mime: extractMime(finalResHeaders),
              size: shouldBufferForIntercept ? finalResBuf.length : resTotalBytes,
              durationMs: Date.now() - startedAt,
              error: clientClosed ? 'Client closed connection before response arrived' : '',
              request: {
                headers: forwardHeaders,
                body: reqBodyBuf.toString('utf8'),
                bodyBase64: reqBodyBuf.toString('base64'),
                truncated: reqTruncated
              },
              response: {
                headers: finalResHeaders,
                body: finalResBodyText,
                bodyBase64: finalResBuf.toString('base64'),
                truncated: resTruncated
              }
            };
            recordCapture(entry);
          } else {
            res.end();
          }
        });

        upstreamRes.on('error', (err) => {
          const errMsg = `ProxyBox: Upstream response error (${err?.message || 'unknown'})`;
          if (!res.headersSent && !res.destroyed && !res.writableEnded) {
            res.writeHead(502, { 'Content-Type': 'text/plain' });
          }
          if (!res.destroyed && !res.writableEnded) {
            res.end(errMsg);
          }
          if (inScope) {
            const defaultPort = protocol === 'https' ? 443 : 80;
            const portSuffix = targetPort === defaultPort ? '' : `:${targetPort}`;
            recordCapture({
              id: crypto.randomUUID(),
              timestamp: new Date().toISOString(),
              source: 'live proxy capture',
              protocol,
              method: reqMethod,
              host: targetHost,
              port: targetPort,
              path: reqPath,
              url: `${protocol}://${targetHost}${portSuffix}${reqPath}`,
              status: 502,
              statusMessage: err?.message || 'Upstream response error',
              mime: 'text/plain',
              size: Buffer.byteLength(errMsg),
              durationMs: Date.now() - startedAt,
              error: err?.message || 'Upstream response error',
              request: {
                headers: forwardHeaders,
                body: reqBodyBuf.toString('utf8'),
                bodyBase64: reqBodyBuf.toString('base64'),
                truncated: reqTruncated
              },
              response: {
                headers: { 'content-type': 'text/plain' },
                body: errMsg,
                bodyBase64: Buffer.from(errMsg, 'utf8').toString('base64'),
                truncated: false
              }
            }, { skipPassive: true });
          }
        });
      });

      upstreamReq.on('timeout', () => {
        upstreamReq.destroy(new Error('Upstream request timeout (10s)'));
      });

      upstreamReq.on('error', (err) => {
        const code = err.message.includes('timeout') ? 504 : 502;
        const errMsg = `ProxyBox: ${err.message}`;
        if (!res.headersSent) {
          res.writeHead(code, { 'Content-Type': 'text/plain' });
        }
        res.end(errMsg);
        if (inScope) {
          const defaultPort = protocol === 'https' ? 443 : 80;
          const portSuffix = targetPort === defaultPort ? '' : `:${targetPort}`;
          recordCapture({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            source: 'live proxy capture',
            protocol,
            method: reqMethod,
            host: targetHost,
            port: targetPort,
            path: reqPath,
            url: `${protocol}://${targetHost}${portSuffix}${reqPath}`,
            status: code,
            statusMessage: err.message,
            mime: 'text/plain',
            size: Buffer.byteLength(errMsg),
            durationMs: Date.now() - startedAt,
            error: err.message,
            request: {
              headers: forwardHeaders,
              body: reqBodyBuf.toString('utf8'),
              bodyBase64: reqBodyBuf.toString('base64'),
              truncated: reqTruncated
            },
            response: {
              headers: { 'content-type': 'text/plain' },
              body: errMsg,
              bodyBase64: Buffer.from(errMsg, 'utf8').toString('base64'),
              truncated: false
            }
          }, { skipPassive: true });
        }
      });

      if (reqBodyBuf.length > 0) {
        upstreamReq.write(reqBodyBuf);
      }
      upstreamReq.end();
    });

    req.on('error', () => {
      if (!res.writableEnded) res.end();
    });
  }

  function handleWsUpgrade(protocol, req, clientSocket, head, targetHost, targetPort) {
    const startedAt = Date.now();
    const inScope = isHostInScope(targetHost);
    const wsProto = protocol === 'https' ? 'wss' : 'ws';
    const defaultPort = protocol === 'https' ? 443 : 80;
    const portSuffix = targetPort === defaultPort ? '' : `:${targetPort}`;
    const wsUrl = `${wsProto}://${targetHost}${portSuffix}${req.url || '/'}`;

    const connectOpts = {
      host: targetHost,
      port: targetPort,
      timeout: OUTBOUND_TIMEOUT_MS
    };
    const transport = protocol === 'https' ? tls : net;
    if (protocol === 'https') {
      connectOpts.servername = targetHost;
      connectOpts.ALPNProtocols = ['http/1.1'];
    }

    const upstreamSocket = transport.connect(connectOpts, () => {
      const forwardHeaders = sanitizeHeadersForUpstream(req.headers);
      // Disable permessage-deflate so captured frames remain uncompressed UTF-8 text
      for (const k of Object.keys(forwardHeaders)) {
        if (k.toLowerCase() === 'sec-websocket-extensions') {
          delete forwardHeaders[k];
        }
      }

      let rawReq = `${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`;
      for (const [k, v] of Object.entries(forwardHeaders)) {
        if (Array.isArray(v)) {
          for (const val of v) rawReq += `${k}: ${val}\r\n`;
        } else if (v !== undefined) {
          rawReq += `${k}: ${v}\r\n`;
        }
      }
      rawReq += '\r\n';
      upstreamSocket.write(rawReq);
      if (head && head.length) upstreamSocket.write(head);

      clientSocket.pipe(upstreamSocket);

      let clientDecoder = null;
      let serverDecoder = null;
      if (inScope) {
        const connectionId = crypto.randomUUID();
        const emitFrame = (direction) => ({ opcode, payload }) => {
          const msg = {
            id: crypto.randomUUID(),
            connectionId,
            host: targetHost,
            url: wsUrl,
            direction,
            opcode,
            payload,
            timestamp: new Date().toISOString()
          };
          addWsMessage(msg);
          if (typeof onWsMessage === 'function') onWsMessage(msg);
        };

        clientDecoder = createWsFrameDecoder(emitFrame('client->server'));
        serverDecoder = createWsFrameDecoder(emitFrame('server->client'));
        clientSocket.on('data', clientDecoder);
      }

      let handshakeDone = false;
      let handshakeBuf = Buffer.alloc(0);

      function onUpstreamData(chunk) {
        if (handshakeDone) return;
        clientSocket.write(chunk);
        handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
        const headerEnd = handshakeBuf.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;

        handshakeDone = true;
        const rawHandshake = handshakeBuf.subarray(0, headerEnd).toString('utf8');
        const leftover = handshakeBuf.subarray(headerEnd + 4);
        handshakeBuf = Buffer.alloc(0);

        if (inScope) {
          const lines = rawHandshake.split('\r\n');
          const statusLine = lines.shift() || 'HTTP/1.1 101 Switching Protocols';
          const statusMatch = statusLine.match(/^HTTP\/\S+\s+(\d+)\s*(.*)$/i);
          const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : 101;
          const statusMsg = statusMatch ? statusMatch[2].trim() : 'Switching Protocols';
          const resHeaders = {};
          for (const line of lines) {
            const idx = line.indexOf(':');
            if (idx > 0) {
              resHeaders[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
            }
          }

          recordCapture({
            id: crypto.randomUUID(),
            timestamp: new Date().toISOString(),
            source: 'live proxy capture',
            protocol: wsProto,
            method: req.method || 'GET',
            host: targetHost,
            port: targetPort,
            path: req.url || '/',
            url: wsUrl,
            status: statusCode,
            statusMessage: statusMsg,
            mime: 'websocket',
            size: 0,
            durationMs: Date.now() - startedAt,
            request: {
              headers: forwardHeaders,
              body: '',
              bodyBase64: '',
              truncated: false
            },
            response: {
              headers: resHeaders,
              body: '',
              bodyBase64: '',
              truncated: false
            }
          }, { skipPassive: true });

          if (leftover.length > 0 && serverDecoder) {
            serverDecoder(leftover);
          }
        }

        upstreamSocket.removeListener('data', onUpstreamData);
        upstreamSocket.pipe(clientSocket);
        if (inScope && serverDecoder) {
          upstreamSocket.on('data', serverDecoder);
        }
      }

      upstreamSocket.on('data', onUpstreamData);
    });

    upstreamSocket.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => upstreamSocket.destroy());
  }

  // Internal HTTP server for decrypted MITM TLS connections
  const mitmServer = http.createServer();
  mitmServer.timeout = 0;
  mitmServer.requestTimeout = 0;
  mitmServer.headersTimeout = 0;
  mitmServer.keepAliveTimeout = 600000;
  mitmServer.on('request', (req, res) => {
    const meta = req.socket._proxyTarget;
    if (!meta) {
      res.writeHead(500);
      res.end('ProxyBox: Missing MITM target metadata');
      return;
    }
    handleHttpForward('https', req, res, meta.hostname, meta.port, req.url || '/');
  });

  mitmServer.on('upgrade', (req, socket, head) => {
    const meta = socket._proxyTarget;
    if (!meta) {
      socket.destroy();
      return;
    }
    handleWsUpgrade('https', req, socket, head, meta.hostname, meta.port);
  });

  // Main proxy server
  const proxyServer = http.createServer((req, res) => {
    let targetHost = '';
    let targetPort = 80;
    let targetPath = '/';

    try {
      if (req.url.startsWith('http://') || req.url.startsWith('https://')) {
        const parsed = new URL(req.url);
        targetHost = parsed.hostname;
        targetPort = parsed.port ? parseInt(parsed.port, 10) : 80;
        targetPath = (parsed.pathname || '/') + (parsed.search || '');
      } else {
        const hostHeader = req.headers.host || '';
        const parsed = parseConnectTarget(hostHeader);
        targetHost = parsed.hostname;
        targetPort = hostHeader.includes(':') ? parsed.port : 80;
        targetPath = req.url || '/';
      }
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('ProxyBox: Invalid proxy URL');
      return;
    }

    if (!targetHost) {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('ProxyBox: Missing target host');
      return;
    }

    handleHttpForward('http', req, res, targetHost, targetPort, targetPath);
  });

  proxyServer.on('connect', (req, clientSocket, head) => {
    const { hostname, port: targetPort } = parseConnectTarget(req.url || '');
    if (!hostname) {
      clientSocket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    // Scope check: out-of-scope hosts tunnel through untouched and are NEVER logged
    if (!isHostInScope(hostname)) {
      const serverSocket = net.connect({ host: hostname, port: targetPort, timeout: OUTBOUND_TIMEOUT_MS }, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) serverSocket.write(head);
        serverSocket.pipe(clientSocket);
        clientSocket.pipe(serverSocket);
      });
      serverSocket.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => serverSocket.destroy());
      return;
    }

    // In-scope: MITM with dynamically generated leaf cert signed by local root CA
    let leaf;
    try {
      leaf = getHostSecureContext(hostname);
    } catch {
      clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    clientSocket.setTimeout(0);
    clientSocket.setNoDelay(true);
    clientSocket.setKeepAlive(true, 10000);
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');

    if (head && head.length) {
      clientSocket.unshift(head);
    }

    const tlsSocket = new tls.TLSSocket(clientSocket, {
      isServer: true,
      cert: leaf.cert,
      key: leaf.key,
      ALPNProtocols: ['http/1.1']
    });

    tlsSocket.setTimeout(0);
    tlsSocket.setNoDelay(true);
    tlsSocket._proxyTarget = { hostname, port: targetPort };

    tlsSocket.on('error', () => {
      clientSocket.destroy();
    });

    mitmServer.emit('connection', tlsSocket);
  });

  proxyServer.on('upgrade', (req, clientSocket, head) => {
    try {
      const parsed = new URL(req.url.startsWith('http') ? req.url : `http://${req.headers.host}${req.url}`);
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : 80;
      handleWsUpgrade('http', req, clientSocket, head, parsed.hostname, targetPort);
    } catch {
      clientSocket.destroy();
    }
  });

  function start() {
    proxyServer.timeout = 0;
    proxyServer.requestTimeout = 0;
    proxyServer.headersTimeout = 0;
    return new Promise((resolve, reject) => {
      proxyServer.once('error', reject);
      proxyServer.listen(port, host, () => {
        isRunning = true;
        resolve({ host, port });
      });
    });
  }

  function stop() {
    return new Promise((resolve) => {
      isRunning = false;
      mitmServer.closeAllConnections?.();
      mitmServer.close();
      proxyServer.closeAllConnections?.();
      proxyServer.close(() => resolve());
    });
  }

  function getStatus() {
    return {
      running: isRunning,
      host,
      port,
      sessionCaptured
    };
  }

  return {
    start,
    stop,
    getStatus
  };
}

module.exports = { createProxyServer };
