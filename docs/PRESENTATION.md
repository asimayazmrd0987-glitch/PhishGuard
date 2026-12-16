# PhishGuard 3.1 · Five-minute demonstration

**Hosted DSA demo.** Open your production domain, choose Bank alert, then DSA Lab. Advance twice in BFS to visit nodes 0, 1 and 3. Choose DFS and advance twice to visit 0, 1 and 2. The graph is identical. The order changes because a queue processes older entries first while a stack gives new children priority. This graph is an explanation of the score. It never changes the score. The instructions below also work with the local edition.

**Asim Ayaz · Data structures and algorithms**

## Prepare

Extract the project, open `run_dashboard.bat` on Windows and leave the terminal running. On Linux or macOS, use `python3 main.py gui`. Start with High selected. The ten practice cases use synthetic inputs. Use the separate classroom HTML for a presentation when Python is unavailable. The HTML replays precomputed reports only.

## 0:00–0:40 · Problem

“A message can look urgent even when it is genuine. I wanted to show why a message deserves a second look. My program reads the text on this computer without following the links. It explains each warning using data structures we studied this semester.”

## 0:40–1:40 · How a score is built

Select **Bank alert**, then **View full report**. The local hash table recognizes a synthetic domain. The trie matches complete words. Multiple occurrences of the same indicator count once. A stable merge sort orders them by weight, and the engine limits all keyword points to 25. The combined score stops at 100.

Choose **Campus update** as a contrast. Say that a low score means few checks matched. It does not verify the sender.

## 1:40–2:35 · Why sensitivity matters

Open **All examples**, select **Family message**, then switch to **Standard**. With the distributed rules Standard scores 0. Select **High** to see the 23-point new-number warning. Explain why a family member might really have lost a phone. The suggested action is to confirm through a familiar contact.

Show **Rulebook**, search for “number” and point to the High-only rule. Both profiles use the same four score bands.

## 2:35–3:30 · Email and batch scans

In the full app, import `examples/billing.eml`. A payment change, different reply address and mismatched HTML link are visible in the report. The sender was never authenticated. The tool inspects text and filenames only.

For either edition, try **All examples → Mixed inbox**. The batch is ranked by score, with original line numbers. Click a line to inspect its evidence. Open **History** and filter by level. Export a synthetic report to JSON if requested.

## 3:30–4:20 · DSA connection

Explain one algorithm in detail. Levenshtein distance computes the smallest number of edits between a candidate name and a known name. A table cell considers insertion, deletion and substitution. Time is O(mn) per pair. Even a small distance is only a clue.

In the separate terminal menu, scan two examples sharing a domain. Use option 10 to explore connected scans with BFS or DFS. Option 11 searches the trie by prefix. Option 7 uses a max-heap to list high-risk records. The terminal history is separate from the dashboard.

## 4:20–5:00 · Honest evaluation

Run `python evaluate.py`. The 48 synthetic examples have labels chosen for this exercise. A warning means Medium or above.

| Setting | Flagged of 24 marked for review | Missed | False alarms among 24 routine items |
|---|---:|---:|---:|
| Standard | 16 | 8 | 1 |
| High | 22 | 2 | 2 |

High missed two indirect requests. It flagged a legitimate newsletter reply address and an urgent course upload. The examples overlap with development cases. These counts illustrate a tradeoff. They cannot predict performance on an unseen real inbox.

## Likely examiner questions

**What is new in version 3?** A local dashboard, two sensitivity settings, email structure checks, context rules, limited Urdu and Roman Urdu support and a reproducible comparison.

**Is this machine learning?** It uses deterministic rules and hand-chosen weights. Each contribution can be inspected.

**How would you validate it next?** Gather a consented, anonymized, independently labeled dataset. Separate related messages by campaign. Freeze the rule set before testing. Report precision, recall and false alarms by language and channel.

**What did you reuse?** The earlier PhishGuard Python project supplied the DSA structures, CLI, history, experiments and core scoring. The upgraded version builds on those components. Explain the code you understand and follow your course policy for acknowledging assistance.
