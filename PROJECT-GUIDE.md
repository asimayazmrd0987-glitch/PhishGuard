PhishGuard: a simple project guide

What it does: PhishGuard screens a URL, message or email for phishing indicators. It uses local rules and data instead of fetching the submitted link. It explains a weighted risk score and a recommendation; it cannot guarantee that a link is safe.

Scan flow: The CLI, terminal menu or dashboard receives input. ScanService in engine.py coordinates the analyzers. They extract indicators from domains, URLs and text; the engine deduplicates and weights them, limits the score to 100, and returns a risk level and recommendation. detection_data.py loads the local rules and lists.

Data structures: ds.py implements a chained hash table and set for local lookups, a trie for suspicious keyword matching, a max heap for priority/history work, and an adjacency-list graph. graph_builder.py links scan findings; BFS and DFS traverse graphs. algorithms.py implements KMP, Rabin-Karp, edit distance, merge sort, quicksort and binary search. Merge sort mutates the input but uses auxiliary space.

Main Python files: analyzers.py checks domains, URLs and messages; engine.py scores results; detection_data.py validates and loads rules; ds.py and algorithms.py contain the DSA implementations. url_parser.py parses links; mail.py handles email input; types.py defines result/input types; signals.py defines indicators. graph_builder.py builds a graph from findings.

Interfaces and helpers: main.py and __main__.py start the app; cli.py handles commands; ui.py is the terminal menu; dashboard.py serves the local browser UI; scanner_api.py defines shared interface contracts. batch.py handles batches, storage.py stores redacted history, reporting.py formats results, and lab.py, demos.py and benchmark.py support demonstrations and measurements.

Other support: constants.py, errors.py, files.py, logging_setup.py and text_utils.py provide shared constants, errors, file operations, logging and text helpers. version.py and __init__.py identify the package; py.typed marks it as typed. The web folder contains index.html, app.js, app.css, samples, icons and fonts for the interface.

Data and documentation: data/ holds trusted domains, known and suspicious TLDs, suffixes, shorteners, keywords, phrases, risk weights and synthetic sample threats. docs/ contains architecture, CLI, complexity, demos, development, presentation, report, roadmap, security and viva notes. tests/ holds tests; examples/ holds examples; tools/ holds supporting tools. README and START-HERE are entry guides.

Review note: The merge_sort docstring was corrected: it mutates the original list but uses O(n) extra space. HashTable's default hash now mixes Python's hash with FNV-1a so equal hashable keys hash alike. Default keys must now be hashable; custom hash functions must respect equality. A regression test was added but not run. No deployment was made.

Upgrade ideas (future work): Expand regression tests for malformed URLs, Unicode/IDN handling and the generic HashTable equality contract. Evaluate detection on a labeled set of benign and phishing examples, reporting false positives and false negatives rather than claiming perfect accuracy. Version and periodically review local threat lists and risk weights. Improve explanations by showing which indicators contributed to a score and why. If adding external threat feeds later, make network use optional and document privacy, freshness and provenance.

Viva example: A hash table or set checks whether a domain or TLD is in a local list. The trie finds suspicious keywords in text. KMP and Rabin-Karp find brand patterns; edit distance counts changes between names for impersonation checks. Merge sort orders weighted indicators. A graph links a scan to URLs, domains, IPs and keywords, while BFS and DFS visit connected nodes. The heap supports priority work such as history handling.