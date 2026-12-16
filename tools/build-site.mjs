// No build-time Python installation required. Bundle reviewed text files only.
import { readFile, writeFile, mkdir, copyFile, rm, readdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
process.chdir(fileURLToPath(new URL('../', import.meta.url)));
const out = 'dist';
await rm(out, { recursive: true, force: true });
for (const dir of [out, out + '/runtime', out + '/licenses']) await mkdir(dir, { recursive: true });
const assets = 'phishguard/web/';
const read = (file) => readFile(file, 'utf8');
const modules = [
  '__init__',
  'version',
  'ds',
  'types',
  'errors',
  'engine',
  'files',
  'storage',
  'detection_data',
  'logging_setup',
  'text_utils',
  'constants',
  'algorithms',
  'analyzers',
  'mail',
  'signals',
  'reporting',
  'scanner_api',
  'url_parser',
  'lab',
  'batch',
];
const rules = [
  'known_tlds',
  'public_suffixes',
  'sample_threats',
  'risk_config',
  'suspicious_keywords',
  'suspicious_phrases',
  'suspicious_tlds',
  'trusted_domains',
  'url_shorteners',
];
const names = [
  ...modules.map((n) => 'phishguard/' + n + '.py'),
  ...rules.map((n) => 'data/' + n + '.txt'),
  assets + 'samples.json',
];
const files = {};
for (const n of names) files[n] = await read(n);
await writeFile(out + '/engine.json', JSON.stringify(files));
for (const f of [
  'app.css',
  'app.js',
  'mark.svg',
  'bank.svg',
  'school.svg',
  'parcel.svg',
  'radar.svg',
  'bold.woff',
  'sans.woff',
]) {
  await copyFile(assets + f, out + '/' + f);
}
const page = (await read(assets + 'index.html'))
  .replace(/<meta name="session"[^>]*>/, '<script src="/browser.js" defer></script>')
  .replace('Local mode', 'In browser')
  .replace(
    'Could not load the local scanner. Restart PhishGuard and open the new address.',
    'The scanner could not load. Check your connection, enable WebAssembly in a modern browser and refresh.',
  )
  .replace(
    '<title>PhishGuard · Threat scanner</title>',
    '<title>PhishGuard · DSA threat scanner</title>',
  );
if (page.includes('__TOKEN__') || !page.includes('src="/browser.js"'))
  throw Error('Browser entry point missing');
await writeFile(out + '/index.html', page);
for (const file of ['worker.mjs', 'browser.js']) await copyFile('site/' + file, out + '/' + file);
for (const name of [
  'pyodide.mjs',
  'pyodide.asm.mjs',
  'pyodide.asm.wasm',
  'python_stdlib.zip',
  'pyodide-lock.json',
]) {
  await copyFile('node_modules/pyodide/' + name, out + '/runtime/' + name);
}
for (const file of await readdir('site/licenses'))
  await copyFile('site/licenses/' + file, out + '/licenses/' + file);
await copyFile(assets + 'dm-sans-OFL.txt', out + '/licenses/dm-sans-OFL.txt');
await copyFile('LICENSE', out + '/licenses/PhishGuard.txt');
console.log(
  'Built static dashboard in dist with ' +
    modules.length +
    ' Python modules and ' +
    rules.length +
    ' rule files.',
);
