# Publish your PhishGuard DSA project

The web edition runs the custom Python scanner inside a browser worker using Pyodide. Vercel serves HTML, CSS, JavaScript, the engine and the Python runtime. Visitors do not install Python. No keys, database or persistent API server are needed. The first visit downloads about 13 MiB of runtime files before HTTP compression. Wait for the loading message to disappear.

## 1. Put the project on GitHub

Extract the ZIP. The folder containing `package.json`, `package-lock.json`, `vercel.json`, `phishguard/`, `site/`, `tools/` and `data/` is the project root.

### Use the existing multi-project repository

1. In your local Git clone of PhishGuard, run `git status` and set aside unrelated work. Back up customized rule lists before merging.
2. Copy the **contents** of the extracted folder directly into the existing **PhishGuard-Python** directory. Include hidden files. Keep the repository's .git directory, its C++ folder and unrelated projects intact. Check that you have `PhishGuard-Python/package.json` with no extra folder level.
3. Open a terminal at the Git repository root and run the following commands one at a time. Inspect the staged list before committing. Exclude any personal history, real messages and secrets. Git ignore rules cannot retroactively remove tracked files.

```bash
git status
git add -- PhishGuard-Python
git diff --cached --stat
git commit -m "Run PhishGuard in the browser and add an interactive DSA lab"
git push
```

Use the production branch selected in Vercel. If you pushed a separate branch, review and merge it into your production branch.

### Use a new GitHub repository

Create an empty repository on GitHub and clone it. Copy the extracted folder's **contents** directly into the clone. From there run the same steps above with `git add .` instead of the folder-specific add command. Review the files before committing. A private source repository can still host a public site. The browser receives the scanner implementation and the included reference lists in either case.

## 2. Import on Vercel

Go to [New Project](https://vercel.com/new). Choose your GitHub repository and click **Import**. Use these settings.

| Setting | Value |
|---|---|
| Root Directory, existing multi-project repository | `PhishGuard-Python` |
| Root Directory, new repository with package.json at the top | `./` |
| Framework Preset | Other |
| Install Command | Provided by vercel.json using npm ci |
| Build Command | `npm run build` |
| Output Directory | `dist` |
| Environment variables | None |

Choose the root that actually contains vercel.json. Leave matching configuration defaults in place. Remove any conflicting settings from an older deployment. Select **Deploy**. If a project already points to this exact directory, update its settings and redeploy the production branch instead of importing another copy.

## 3. Check public access

Open the production domain under the project's Domains settings. Share the stable production domain with classmates. Standard Protection excludes production domains from Vercel login. All Deployments protection also protects production. Check the applicable project policy under Settings → Deployment Protection. Test the production URL in a private browser window while signed out.

## 4. Run a quick acceptance test

- Wait for the Python loading line to disappear. Click **Bank alert**, then **DSA Lab**.
- Step twice with BFS, reset, switch to DFS and step twice. The queue and stack give different third vertices.
- Scan your own harmless test. Import examples/billing.eml and run the mixed batch. Open the report and check the result.
- Optional privacy check in your browser's Network panel — after initial loading, analyzing input should produce no request to /scan or /config.

## Troubleshooting

- **Build cannot find package.json.** Correct Root Directory. Check that the ZIP was extracted and added as individual files.
- **Build cannot find files.** Commit the lockfile, rule files, tools, web assets and site folder. Recheck case-sensitive names on GitHub.
- **Missing web app or an empty page.** Use Other and publish dist. Opening phishguard/web/index.html directly skips the build.
- **Stuck at loading.** Use an updated browser with WebAssembly and module workers enabled. Check that runtime/pyodide.asm.wasm returns a successful response with application/wasm. Keep the supplied content policy. The local Python dashboard is available for computers without a network connection.
- **Dashboard and terminal history differ.** The hosted interface uses tab memory. The local terminal has a separate history file.

## Optional local test

Use Node.js 22 or 24 and npm. These tools are needed on your computer only if you want to build locally.

```bash
npm ci --ignore-scripts
npm run build
npm run preview
```

Visit the local address printed by the preview script. The build writes generated files to dist, which Git ignores. For Python development or local offline scanning, see START-HERE.md.

## DSA presentation

The same Python code powers both editions. `ds.py` contains the hash table, custom set, trie, graph and max-heap. `algorithms.py` supplies string matching, sorting and edit distance. `lab.py` turns at most nine high-weight indicators into a small tree for BFS and DFS. The dashboard displays the visit order calculated by Python. Traversal explains evidence and does not change the score. Batch ordering uses the custom max-heap and preserves the input order of tied scores.

The packaged GitHub workflow runs when this directory is the root of its own repository. In a multi-project repository GitHub discovers workflows at the top level. Vercel's Git integration operates separately.

## References

- [Vercel Git integration](https://vercel.com/docs/git)
- [Vercel build and root settings](https://vercel.com/docs/builds/configure-a-build)
- [Vercel access settings](https://vercel.com/docs/deployment-protection)
- [Pyodide hosting](https://pyodide.org/en/stable/usage/downloading-and-deploying.html)
- [Python in a web worker](https://pyodide.org/en/stable/usage/webworker.html)
