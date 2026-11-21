const { initCA } = require('./src/certs');
const { ensureDataFiles } = require('./src/store');
const { createInterceptManager } = require('./src/intercept');
const { createProxyServer } = require('./src/proxy');
const { createAppServer } = require('./src/server');

const UI_PORT = parseInt(process.env.PORT, 10) || 3004;
const PROXY_PORT = parseInt(process.env.PROXY_PORT, 10) || 8080;
const LOCALHOST = '127.0.0.1';

async function main() {
  ensureDataFiles();
  const caStatus = initCA();

  let appServer = null;

  const interceptManager = createInterceptManager({
    onQueueChange: (status) => {
      if (appServer) {
        appServer.broadcastEvent('intercept_queue', status);
      }
    }
  });

  const proxyController = createProxyServer({
    port: PROXY_PORT,
    host: LOCALHOST,
    interceptManager,
    onHistory: (entry, sessionCaptured) => {
      if (appServer) {
        appServer.broadcastEvent('history', { entry, sessionCaptured });
      }
    },
    onFindings: (added) => {
      if (appServer) {
        appServer.broadcastEvent('findings', { added });
      }
    },
    onWsMessage: (msg) => {
      if (appServer) {
        appServer.broadcastEvent('ws_message', { message: msg });
      }
    }
  });

  appServer = createAppServer({
    port: UI_PORT,
    host: LOCALHOST,
    proxyController,
    interceptManager
  });

  await proxyController.start();
  await appServer.start();

  console.log(`ProxyBox CA:    ${caStatus.exists ? 'Ready' : 'Not found'} (${caStatus.certPath})`);
  console.log(`ProxyBox Proxy: http://${LOCALHOST}:${PROXY_PORT}`);
  console.log(`ProxyBox UI:    http://${LOCALHOST}:${UI_PORT}`);

  const shutdown = async () => {
    await proxyController.stop();
    await appServer.stop();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('ProxyBox failed to start:', err);
  process.exit(1);
});
