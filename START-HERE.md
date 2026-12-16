# Start PhishGuard 3.1

For the hosted website, follow [DEPLOY-VERCEL.md](DEPLOY-VERCEL.md). The instructions below run the separate local desktop edition.

## Windows

1. Extract the entire ZIP. Open the **PhishGuard-Python** folder.
2. Double-click **run_dashboard.bat**. The full scanner needs Python 3.10 or later. No package installation is required.
3. Keep the console open. If the browser does not start, copy the exact 127.0.0.1 address printed there into your browser on the same computer.
4. Click **Bank alert** or paste a sanitized example into **Auto-detect**, then select **Scan now**. Open **View full report** for the score breakdown.
5. To stop, press Ctrl+C in the console. Close the browser tab to discard the visible report.

In PowerShell or Command Prompt you can also run `py -3 main.py gui`. If Python is missing, install it from [python.org](https://www.python.org/downloads/) with the launcher or PATH option enabled, then reopen the terminal.

## Linux and macOS

Open a terminal in the extracted project folder. Run `python3 main.py gui`. Use Ctrl+C to stop.

## Which program should I open?

| File or command | Purpose |
|---|---|
| `run_dashboard.bat` or `python main.py gui` | Full dashboard for custom scans |
| `run_phishguard.bat` or `python main.py` | Original terminal menu with DSA tools |
| `python evaluate.py` | Compare sensitivity on the 48-item teaching set |
| `docs/PRESENTATION.md` | Five-minute classroom walkthrough |
| `docs/VIVA.md` | Oral exam questions |
| `examples/billing.eml` | Synthetic email for the import button |
| `examples/inbox.txt` | Choose Batch before importing |
| `examples/urdu.txt` | Choose Batch for Urdu and Roman Urdu examples |

The companion classroom HTML is optional. It replays examples without Python and does not accept private input. Rebuild it using `python tools/build_preview.py`.

## Privacy

The scanner never visits the links you submit. It has no real-time reputation feed. High sensitivity can produce false alarms. Avoid entering real codes, passwords, payment details and private communications. The dashboard uses in-memory session reports, while the terminal writes a separate history file by default. Single and batch CLI commands accept `--no-history`. Never add your history or personal reports to a repository.

## Update your repository

Keep a copy of your original folder and any customized data. Use a separate branch. Copy the contents into the existing **PhishGuard-Python** directory only. Leave your C++ project and unrelated files intact. Review the diff, especially the rules and reference lists. Run the tests in the README before committing. If an old history file was already tracked by Git, ignore rules alone cannot remove it from previous commits.
