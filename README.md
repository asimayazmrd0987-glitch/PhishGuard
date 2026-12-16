# PhishGuard 3.1 · Data structures and algorithms for phishing screening

**Asim Ayaz · Python 3.10+ · Standard library desktop runtime · MIT**

Scan links, messages and email locally. The dashboard shows a score, the reasons behind it and ways to verify a request. Use the project to study data structures, compare sensitivity policies and discuss false alarms.

[Start here](START-HERE.md) · [Class demonstration](docs/PRESENTATION.md) · [Viva questions](docs/VIVA.md) · [CLI](docs/CLI.md) · [Privacy](docs/SECURITY.md)

## Host the browser edition on Vercel

Follow [DEPLOY-VERCEL.md](DEPLOY-VERCEL.md). Import the folder that contains package.json and vercel.json. Select **Other**. Vercel runs the npm build and publishes **dist**. A browser worker runs the same Python code locally using Pyodide. The server sends visitors the application, including the scanner source and configured rule files. Never put secrets into this project.

Open **DSA Lab** from a scan report to see its scored indicators as a graph. Compare a queue in BFS with a stack in DFS, step through the visit order and explore the complexity notes. Batch ranking now uses the custom max-heap. The terminal also retains its separate multi-scan relationship graph.

To test the browser build locally, use Node.js 22 or 24 and run `npm ci --ignore-scripts`, `npm run build`, then `npm run preview`. The website downloads its Python runtime on first use. The desktop edition below runs without this download.

## Start the desktop dashboard

On Windows, extract the project and double-click **run_dashboard.bat**. Or run the following in this folder.

```bash
python main.py gui
```

Keep the console window open. The program binds only to 127.0.0.1 on an automatically selected port. Use the address printed in that window if your browser does not open. Stop with Ctrl+C. Use `python main.py gui --no-browser --port 8765` for a fixed local port.

There are no accounts, API keys, CDN scripts or runtime packages. Do not expose this single-user application through a public server or tunnel. The scanner only inspects text. It never follows links or runs submitted content.

## Try it

- Select **Bank alert** and open **View full report**. Matched rules and point contributions explain the score. Select **Campus update** to compare.
- In **All examples**, choose **Family message**, then toggle Standard and High. The example earns an additional warning under High. The dashboard defaults to High. Terminal scans default to Standard for continuity.
- Choose **Email** or import **examples/billing.eml**. PhishGuard checks selected headers, display names, reported authentication failures, HTML anchor destinations, password fields and attachment names. It cannot authenticate a sender, scan file contents or inspect images.
- Choose **Batch** before importing **examples/inbox.txt**. Each non-comment line is a separate entry. Up to 100 items are ranked. The browser file limit is 256 KB of UTF-8 text. Messages default to 10,000 characters, with up to 12 unique links. The parser marks URLs longer than 2,048 characters as malformed. The separate email envelope limit is 256,000 characters with up to 40 MIME parts. Partial coverage is flagged.
- Try **examples/urdu.txt** for a few Urdu and Roman Urdu patterns. General language understanding, OCR and QR image decoding are outside the scope.
- Open **Rulebook** to search the 103 shipped entries, including 33 keywords and 12 High-only checks. Change values in **data/risk_config.txt**, validate with `python main.py data validate --strict` and restart to reload.

## Interpreting a result

The engine adds distinct indicator weights, caps keyword contributions at 25 and clamps the total to 100. The default bands are Low (0–20), Medium (21–40), High (41–70) and Critical (71–100). Both profiles share those thresholds. High enables extra context checks. Keyword matches, suspicious patterns and personal-safety indicators can all affect this overall score.

A score is a rule-based estimate. A low score cannot certify safety. The local watchlist contains four synthetic examples. Domain references, suffix lists and multilingual patterns are limited. A reported authentication failure is only text supplied by the sender or mail system. Verify sensitive requests through a previously known channel.

The dashboard retains up to 100 session reports in tab memory. Refresh to clear them. Dashboard JSON omits the original input and domains. Printing a current report includes the displayed domains. A report may still reveal private context. Terminal history is separate and uses best-effort masking. Use synthetic samples in class. Avoid private data, credentials and real codes.

## Reproduce the checks

```bash
python -m unittest discover -s tests -v
python main.py demo --strict
python main.py data validate --strict
python evaluate.py
python tools/build_preview.py
```

The synthetic comparison contains 24 review cases and 24 routine messages. At Medium or higher, Standard flagged 16 review cases with 1 false alarm. High flagged 22 with 2 false alarms. See [the presentation notes](docs/PRESENTATION.md) for the misses and the limitations of this exercise. The preview generator produces a self-contained HTML replay of ten worked examples and their scores in both profiles.

Optional developer browser test — install Playwright and its Chromium development browser, then run `python tools/check_ui.py`. Set `CHROME_BIN` if using an existing Chromium executable.

## Terminal and package

```bash
python main.py
python main.py scan --sensitivity high --file examples/billing.eml --type email --no-history
python main.py batch examples/inbox.txt --sensitivity high --json --redact --no-history
python main.py --bench --quick
```

On Windows, **run_phishguard.bat** retains the interactive terminal menu. The project automatically detects the local data directory. Use `--data DIR` for a customized copy and `--history FILE` for a separate CLI history.

## Install as a command

The package can be installed with `pip` and then used as `phishguard`:

```bash
python -m pip install .
phishguard --version
phishguard scan "https://paypa1.com/signin"
```

An editable development install with the optional quality tools:

```bash
python -m pip install -e ".[dev]"
```

Wheels install the editable data files under `share/phishguard/data`. The application also honours `PHISHGUARD_DATA`, so a custom data folder can be selected without flags:

```bash
export PHISHGUARD_DATA=/path/to/data
```

Other environment variables: `PHISHGUARD_HISTORY` (history file) and `PHISHGUARD_LOG_LEVEL` (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`).

## Command-line interface

Existing flags and subcommands remain available. Choose a sensitivity with `--sensitivity standard` or `--sensitivity high` for scans and batches.

```bash
# One-shot scans
phishguard scan "https://paypa1.com/signin"
phishguard scan --file message.txt --type message
cat message.txt | phishguard scan --stdin --json

# Batch: one input per line, ranked by risk
phishguard batch samples.txt
phishguard batch samples.txt --json --limit 100 --fail-on high

# History: list, stats, export, clear
phishguard history list --sort score-high --min-level high
phishguard history stats --json
phishguard history export --output history.json
phishguard history clear --yes

# Data and demos
phishguard data validate
phishguard data validate --strict --json
phishguard demo --strict
phishguard bench --quick
```

Useful flags: `--json`, `--redact`, `--no-history`, `--fail-on low|medium|high|critical`, `-v/--verbose`, `-q/--quiet`, `--debug`.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Completed; no `--fail-on` threshold was reached |
| `1` | Completed, but the result reached the `--fail-on` level (or `demo --strict` found a mismatch) |
| `2` | Usage, validation, configuration or data error |
| `3` | Unexpected internal failure |
| `130` | Interrupted with Ctrl+C |

JSON output is stable and contains the input, score, level, recommendation, indicators and extracted findings. Add `--redact` when JSON may be logged or shared; URL portals/queries and sensitive values are hidden.

See [docs/CLI.md](docs/CLI.md) for the complete reference.

## Interactive menu

1. Scan a URL/link
2. Scan a message (SMS, WhatsApp or social message)
3. Scan email text (finish multi-line input with `END` on its own line)
4. View, sort, filter, inspect, remove or clear scan history
5. View/add/update/remove/search local synthetic threat entries
6. View/add/remove trusted domains
7. View statistics and highest-risk history entries
8. Exit
9. Batch scan a text file (one message or link per line)
10. Explore links between scans using breadth-first/depth-first graph traversal
11. Search suspicious keywords by prefix
12. Run 14 demonstration scenarios
13. Run DSA benchmarks
14. Validate the data files and configuration

## Library use

```python
from phishguard import DetectionData, ScanService

data = DetectionData.load_from_directory('data')
service = ScanService(data)

result = service.scan_url('https://paypa1.com/signin')
print(result.score, result.level.name)
for indicator in result.indicators:
    print(indicator.weight, indicator.description)
```

`scan_message`, `scan_email` and `scan_auto` are also available. Importing `phishguard` is quiet: it installs a `NullHandler` and never configures the root logger.

## Project structure

```text
PhishGuard-Python/
├── main.py                       # Backward-compatible CLI entry point
├── phishguard/
│   ├── dashboard.py              # Loopback-only server and report model
│   ├── web/                      # Local fonts, illustrations and browser interface
│   ├── mail.py                   # Static email inspection
│   ├── signals.py                # Extra rules, normalization and message context
│   ├── cli.py                    # argparse CLI, subcommands, JSON and exit codes
│   ├── batch.py                  # Shared batch scanning and ranking
│   ├── reporting.py              # Shared text/JSON rendering
│   ├── files.py                  # Atomic writes and BOM-tolerant reads
│   ├── errors.py                 # Typed exception hierarchy
│   ├── logging_setup.py          # Opt-in logging configuration
│   ├── constants.py              # Data-file and environment-variable names
│   ├── version.py                # Single source of truth for the version
│   ├── algorithms.py             # Levenshtein, KMP, Rabin–Karp, merge/quick sort, binary search
│   ├── ds.py                     # Chained hash table, custom set, max-heap, trie, graph
│   ├── text_utils.py             # Text helpers, data-file reader, privacy redaction
│   ├── types.py                  # Enums and result dataclasses
│   ├── detection_data.py         # Config validation, threat/trusted stores, data loading
│   ├── url_parser.py             # Strict URL parser, IPv4/IPv6 checks, link extraction
│   ├── analyzers.py              # Domain, URL and message checks
│   ├── engine.py                 # Indicator de-duplication, weighted scoring and facade
│   ├── storage.py                # Redacted atomic history, queries and statistics
│   ├── graph_builder.py          # Connect scan results to links/domains/keywords
│   ├── ui.py                     # Interactive terminal menu
│   ├── demos.py                  # 14 deterministic demo scenarios
│   └── benchmark.py              # Lightweight algorithm/data-structure comparisons
├── data/                         # Editable reference lists and scoring configuration
├── tests/                        # unittest suite (CLI, hardening, algorithms, integration)
└── docs/                         # Architecture, DSA, CLI, security, limitations, notes
```

## Risk scoring overview

Each detector emits an `Indicator` with a stable ID, plain-language description, category and point weight. The risk engine de-duplicates by ID, sorts strongest indicators first using the project's stable merge sort, applies a configurable total cap to keyword points, adds the retained weights, clamps the score to 100 and maps it to LOW/MEDIUM/HIGH/CRITICAL using `data/risk_config.txt`.

Default score bands: LOW ≤ 20; MEDIUM ≤ 40; HIGH ≤ 70; CRITICAL > 70. All weights and thresholds are judgement-based and editable; they are not statistically trained.

Configuration and data files are validated on load. Negative weights/caps, non-positive limits, out-of-order thresholds, malformed records and missing required files fail with a clear error. Editable data and history files are written atomically (temporary file + `os.replace`), and history is created with owner-only permissions where the platform supports it.

## Message-scan safety checks

Scam detection is not the only kind of harmful text. Message and email scans therefore include four high-confidence safety categories:

| Category | Examples of matched language | Default weight | Default level |
|---|---|---:|---|
| `threat` | direct threats of violence or harm | 60 | HIGH |
| `self_harm` | self-harm or suicide statements, or telling someone to self-harm | 65 | HIGH |
| `extortion` | blackmail, sextortion, or demands backed by threats | 50 | HIGH |
| `harassment` | targeted insults and degrading language | 25 | MEDIUM |

Safety phrases are matched as **whole words**, not raw substrings, so `kill you` does not fire on `kill your process`, and `kill yourself` is not treated as the same phrase as `kill you`. A message such as `I will kill you` now produces a HIGH result with a `phrase_threat` indicator, instead of a misleading LOW result. The recommendation changes to advice about saving evidence, not meeting the sender, blocking/reporting, and contacting emergency services when there is immediate danger.

The phrases live in `data/suspicious_phrases.txt` and the weights live in `data/risk_config.txt`, so both are editable. This remains pattern matching: it cannot understand context, sarcasm, quoted speech or every language. Do not rely on it as a substitute for emergency services or professional support.

## Privacy and safety

- No link is opened or fetched. All checks are performed on the supplied text.
- History redacts URL query strings, URL user-info, sensitive password/PIN/OTP/CVV/token values, and long digit runs before writing records to disk.
- History and exported files are written atomically and, on POSIX systems, with mode `0600`.
- The sample threat list is synthetic. A trusted-domain list also is only as accurate as the entries maintained by the user.
- A LOW result is not a guarantee that a link is safe. A high result is not proof that a site is malicious.
- See [docs/SECURITY.md](docs/SECURITY.md) for the threat model, data-handling notes and reporting guidance.

## Development

```bash
python -m unittest discover -s tests -v
python -m compileall -q .
python -m pip install -e ".[dev]"
ruff check .
mypy phishguard
coverage run -m unittest discover -s tests && coverage report
python -m build
```

The included workflow is designed to run the test suite on Python 3.10–3.14, lint for syntax/undefined names, build a wheel and smoke-test the installed `phishguard` entry point. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Porting note

The Python code preserves the architecture and intended behavior of the C++ edition (URL parsing, explainable indicators, local lists, DSA demonstrations, history, graph exploration, batch mode, demos and benchmarks). The Python implementation is not claimed to be bit-for-bit identical in every platform-dependent behavior or benchmark time.


## Credits and background

This release extends the PhishGuard Python 2.0 source from [Asim Ayaz’s repository](https://github.com/asimayazmrd0987-glitch/PhishGuard/tree/fa48c1db73ead4513ef5bcb12746a84807073a28/PhishGuard-Python). The project retains the original MIT license. The hosted build bundles an unmodified Pyodide runtime and Python under their respective licenses in site/licenses. Bundled DM Sans fonts use the SIL Open Font License included in phishguard/web.

For background on consumer warning signs and independent verification, see the [FTC phishing guide](https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams). Microsoft describes [fake verification prompts](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Behavior%3AWin32%2FClickFix). Neither source supplies or validates the weights, which are classroom design choices.
