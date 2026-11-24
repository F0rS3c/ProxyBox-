const crypto = require('crypto');

function createInterceptManager({ onQueueChange } = {}) {
  let enabled = false;
  let interceptResponses = false;
  const queue = [];

  function notify() {
    if (typeof onQueueChange === 'function') {
      onQueueChange(getStatus());
    }
  }

  function setEnabled(nextEnabled, nextInterceptResponses) {
    enabled = Boolean(nextEnabled);
    if (typeof nextInterceptResponses === 'boolean') {
      interceptResponses = nextInterceptResponses;
    }
    // If turned off while items are waiting, auto-forward all pending items
    if (!enabled) {
      while (queue.length > 0) {
        const item = queue.shift();
        item.resolve({ action: 'forward', data: item.payload });
      }
    }
    notify();
    return getStatus();
  }

  function hold(kind, payload) {
    if (!enabled) {
      return Promise.resolve({ action: 'forward', data: payload });
    }
    if (kind === 'response' && !interceptResponses) {
      return Promise.resolve({ action: 'forward', data: payload });
    }

    return new Promise((resolve) => {
      const item = {
        id: crypto.randomUUID(),
        kind, // 'request' | 'response'
        createdAt: new Date().toISOString(),
        payload,
        resolve
      };
      queue.push(item);
      notify();
    });
  }

  function resolveItem(id, action, editedPayload) {
    const idx = queue.findIndex((q) => q.id === id);
    if (idx === -1) return false;
    const [item] = queue.splice(idx, 1);
    item.resolve({
      action: action === 'drop' ? 'drop' : 'forward',
      data: editedPayload || item.payload
    });
    notify();
    return true;
  }

  function getStatus() {
    return {
      enabled,
      interceptResponses,
      queueCount: queue.length,
      queue: queue.map((q) => ({
        id: q.id,
        kind: q.kind,
        createdAt: q.createdAt,
        payload: q.payload
      }))
    };
  }

  return {
    setEnabled,
    hold,
    resolveItem,
    getStatus
  };
}

module.exports = { createInterceptManager };
