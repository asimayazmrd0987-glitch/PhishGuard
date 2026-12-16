// Local preview of the built files with the same CSP and MIME types used by the site.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
const config = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
const types = {
  '.wasm': 'application/wasm',
  '.mjs': 'text/javascript',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json',
  '.woff': 'font/woff',
  '.svg': 'image/svg+xml',
  '.zip': 'application/zip',
  '.txt': 'text/plain',
};
const server = createServer(async (req, res) => {
  const path = req.url === '/' ? '/index.html' : req.url;
  if (
    req.method !== 'GET' ||
    !/^\/(?:runtime\/|licenses\/)?[a-zA-Z0-9_.-]+$/.test(path) ||
    !types[extname(path)]
  )
    return res.writeHead(404).end();
  try {
    const bytes = await readFile(new URL('../dist' + path, import.meta.url));
    for (const { key, value } of config.headers[0].headers) res.setHeader(key, value);
    res.setHeader('Content-Type', types[extname(path)]);
    res.end(bytes);
  } catch {
    res.writeHead(404).end();
  }
});
server.listen(Number(process.env.PORT ?? 4173), '127.0.0.1', () =>
  console.log('http://127.0.0.1:' + server.address().port + '/'),
);
