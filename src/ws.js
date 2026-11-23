const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { URL } = require('url');

/**
 * Minimal RFC 6455 WebSocket frame parser for passive capture on a passthrough stream.
 */
function createWsFrameDecoder(onFrame) {
  let buffer = Buffer.alloc(0);

  return function pushChunk(chunk) {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 2) {
      const b0 = buffer[0];
      const b1 = buffer[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (buffer.length < 4) return;
        payloadLen = buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (buffer.length < 10) return;
        payloadLen = Number(buffer.readBigUInt64BE(2));
        offset = 10;
      }

      const maskLen = masked ? 4 : 0;
      if (buffer.length < offset + maskLen + payloadLen) return;

      let payload = buffer.subarray(offset + maskLen, offset + maskLen + payloadLen);
      if (masked) {
        const mask = buffer.subarray(offset, offset + 4);
        const unmasked = Buffer.alloc(payloadLen);
        for (let i = 0; i < payloadLen; i++) {
          unmasked[i] = payload[i] ^ mask[i % 4];
        }
        payload = unmasked;
      }

      buffer = buffer.subarray(offset + maskLen + payloadLen);

      // Only emit text (1) and binary (2) frames for UI clarity
      if (opcode === 1 || opcode === 2) {
        onFrame({
          opcode,
          payload: opcode === 1 ? payload.toString('utf8') : `[binary ${payload.length} bytes]`
        });
      }
    }
  };
}

function encodeWsTextFrame(text) {
  const data = Buffer.from(String(text ?? ''), 'utf8');
  const mask = crypto.randomBytes(4);
  let header;
  if (data.length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = 0x80 | data.length;
  } else if (data.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(data.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(data.length), 2);
  }

  const masked = Buffer.alloc(data.length);
  for (let i = 0; i < data.length; i++) {
    masked[i] = data[i] ^ mask[i % 4];
  }
  return Buffer.concat([header, mask, masked]);
}

/**
 * Replays a single WebSocket text message on a fresh connection to wsUrl.
 */
function replayWsMessage(wsUrl, payload) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(wsUrl);
    const isTls = parsed.protocol === 'wss:';
    const port = parsed.port ? Number(parsed.port) : (isTls ? 443 : 80);
    const transport = isTls ? tls : net;
    const key = crypto.randomBytes(16).toString('base64');

    const socket = transport.connect({ host: parsed.hostname, port, servername: parsed.hostname, timeout: 10000 }, () => {
      const reqPath = (parsed.pathname || '/') + (parsed.search || '');
      const handshake =
        `GET ${reqPath} HTTP/1.1\r\n` +
        `Host: ${parsed.host}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${key}\r\n` +
        `Sec-WebSocket-Version: 13\r\n\r\n`;
      socket.write(handshake);
    });

    let upgraded = false;
    socket.on('data', (chunk) => {
      if (!upgraded) {
        const str = chunk.toString('utf8');
        if (str.includes('101 ')) {
          upgraded = true;
          socket.write(encodeWsTextFrame(payload));
          setTimeout(() => {
            socket.end();
            resolve({ ok: true, sent: payload });
          }, 400);
        } else {
          socket.destroy();
          reject(new Error('WebSocket upgrade rejected'));
        }
      }
    });

    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error('WebSocket replay timeout'));
    });
    socket.on('error', reject);
  });
}

module.exports = {
  createWsFrameDecoder,
  replayWsMessage
};
