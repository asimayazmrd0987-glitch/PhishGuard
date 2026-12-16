// The desktop edition uses a loopback API. This build only talks to a local worker.
window.PhishBrowser = (() => {
  let sequence = 0;
  let worker;
  const requests = new Map();
  let loaded, failed;
  const ready = new Promise((resolve, reject) => {
    loaded = resolve;
    failed = reject;
  });
  function stop() {
    worker?.terminate();
    worker = null;
    failed(new Error('Runtime unavailable'));
    for (const { resolve, timer } of requests.values()) {
      clearTimeout(timer);
      resolve({ error: 'The scanner stopped. Refresh this page and try a smaller input.' });
    }
    requests.clear();
  }
  const timeout = setTimeout(stop, 120000);
  try {
    worker = new Worker('/worker.mjs', { type: 'module', name: 'PhishGuard Python' });
    worker.onerror = stop;
    worker.onmessage = ({ data }) => {
      if (data.bootFailed) {
        stop();
        return;
      }
      if (data.config) {
        clearTimeout(timeout);
        loaded(data.config);
        return;
      }
      const request = requests.get(data.id);
      if (!request) return;
      clearTimeout(request.timer);
      requests.delete(data.id);
      request.resolve(data.result);
    };
  } catch {
    stop();
  }
  return {
    ready,
    scan(payload) {
      if (!worker) return Promise.resolve({ error: 'Reload this page to restart the scanner.' });
      if (requests.size >= 2) return Promise.resolve({ error: 'Let the current scan finish first.' });
      return new Promise((resolve) => {
        const id = ++sequence;
        requests.set(id, { resolve, timer: setTimeout(stop, 45000) });
        worker.postMessage({ id, payload });
      });
    },
  };
})();
