const http = require('http');
const https = require('https');
const zlib = require('zlib');

const OUTBOUND_TIMEOUT_MS = 10000;

function decodeBody(buf, headers) {
  if (!buf || buf.length === 0) return '';
  const enc = String(headers['content-encoding'] || '').toLowerCase();
  try {
    if (enc.includes('gzip')) return zlib.gunzipSync(buf).toString('utf8');
    if (enc.includes('deflate')) return zlib.inflateSync(buf).toString('utf8');
    if (enc.includes('br') && zlib.brotliDecompressSync) {
      return zlib.brotliDecompressSync(buf).toString('utf8');
    }
    return buf.toString('utf8');
  } catch {
    return buf.toString('utf8');
  }
}

function sendHttpRequest({ protocol = 'https', host, port, method = 'GET', path = '/', headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const isHttps = protocol === 'https';
    const transport = isHttps ? https : http;
    const targetPort = Number(port) || (isHttps ? 443 : 80);
    const bodyBuf = Buffer.from(body || '', 'utf8');

    const cleanHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
      const lower = k.toLowerCase();
      if (lower === 'content-length' || lower === 'proxy-connection') continue;
      cleanHeaders[k] = v;
    }
    if (!Object.keys(cleanHeaders).some((k) => k.toLowerCase() === 'host')) {
      cleanHeaders.host = targetPort === (isHttps ? 443 : 80) ? host : `${host}:${targetPort}`;
    }
    if (bodyBuf.length > 0) {
      cleanHeaders['content-length'] = String(bodyBuf.length);
    }

    const startedAt = Date.now();
    const options = {
      hostname: host,
      port: targetPort,
      path: path.startsWith('/') ? path : `/${path}`,
      method: method.toUpperCase(),
      headers: cleanHeaders,
      timeout: OUTBOUND_TIMEOUT_MS
    };
    if (isHttps) {
      options.ALPNProtocols = ['http/1.1'];
    }

    const req = transport.request(options, (res) => {
      const chunks = [];
      let totalBytes = 0;
      res.on('data', (c) => {
        totalBytes += c.length;
        if (totalBytes <= 2 * 1024 * 1024) chunks.push(c);
      });
      res.on('end', () => {
        const rawBuf = Buffer.concat(chunks);
        resolve({
          status: res.statusCode || 0,
          statusMessage: res.statusMessage || '',
          headers: res.headers,
          body: decodeBody(rawBuf, res.headers),
          size: totalBytes,
          durationMs: Date.now() - startedAt,
          timestamp: new Date().toISOString()
        });
      });
    });

    req.on('timeout', () => req.destroy(new Error('Request timed out after 10s')));
    req.on('error', reject);

    if (bodyBuf.length > 0) req.write(bodyBuf);
    req.end();
  });
}

module.exports = { sendHttpRequest };
