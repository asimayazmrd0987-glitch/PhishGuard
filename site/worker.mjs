// Keep Python in a dedicated thread. Messages cross into Python as JSON data only.
import { loadPyodide } from './runtime/pyodide.mjs';

async function start() {
  const indexURL = new URL('./runtime/', self.location.href).href;
  const [py, response] = await Promise.all([
    loadPyodide({ indexURL, packages: [], fullStdLib: false }),
    fetch('./engine.json'),
  ]);
  if (!response.ok) throw Error('Could not load the bundled scanner');
  const files = await response.json();
  for (const folder of ['phishguard', 'phishguard/web', 'data']) py.FS.mkdirTree('/app/' + folder);
  for (const [name, source] of Object.entries(files))
    py.FS.writeFile('/app/' + name, source, { encoding: 'utf8' });
  py.runPython(`
import json, sys
sys.path.insert(0, "/app")
from phishguard import DetectionData
from phishguard.scanner_api import analyze, configuration
_data = DetectionData.load_from_directory("/app/data", strict_config=True)
def _dispatch(serialized):
    try:
        request = json.loads(serialized)
        output = analyze(_data, request)
        return json.dumps(output)
    except ValueError as err:
        return json.dumps({"error":str(err)[:160]})
    except Exception:
        return json.dumps({"error":"Scan incomplete. Try a shorter sample or plain text."})
`);
  const dispatch = py.globals.get('_dispatch');
  const config = JSON.parse(py.runPython('json.dumps(configuration(_data))'));
  self.onmessage = ({ data }) => {
    try {
      const result = JSON.parse(dispatch(JSON.stringify(data.payload)));
      self.postMessage({ id: data.id, result });
    } catch {
      self.postMessage({
        id: data.id,
        result: { error: 'Unable to complete the scan. Try a smaller input.' },
      });
    }
  };
  self.postMessage({ config });
}
start().catch((error) => {
  console.error('PhishGuard startup failed', error);
  self.postMessage({ bootFailed: true });
});
