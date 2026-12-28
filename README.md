# Yahoo Email

Connect to Yahoo Mail over IMAP (`imap.mail.yahoo.com:993`, SSL).

## App (PyQt6)

`app.py` is a `uv` script (dependencies are declared in its header: PyQt6, pandas, persistent-cache). It scans mail **read-only**, categorises each message with deterministic sender/subject/folder rules, shows the proposed action per row (editable), and only moves mail after you confirm. Delete means move to Trash.

```bash
./app.py                 # GUI: pick days + folders, Scan, review, Apply
./app.py --no-gui --days 7    # headless scan: print category/action counts
./app.py -v                   # verbose logging (-vv for debug)
```

Categories: Spam and Bulk (Delete) · Bulk allowlist (Move to Inbox) · Security/codes, Action/personal and Personal (Keep) · Receipts/records (Archive) · Marketing/newsletters and Automated alerts (Delete) · Unclassified (Keep, safe default).

Categorisation rules live in `rules.toml` next to `app.py` — your personal sender/domain/phrase lists, gitignored. Get started with `cp rules.example.toml rules.toml` and edit that; if `rules.toml` is absent the app falls back to the example file. Results are cached with persistent-cache under `.cache/`, keyed on a fingerprint of the loaded rules file, so edits take effect on the next scan — or use the **Edit rules…** button in the app to change the lists in a dialog that writes `rules.toml` for you, and “Reload rules.toml” to pick up hand edits without restarting. Right-click any row in the list (or use the “Sender rules…” button) to add that sender or its domain to the kept, marketing, spam, receipts, or Bulk-allowlist lists — or to remove it from all lists — without opening the editor. Use the **Filter by action** dropdown to show only Keep/Archive/Delete/Move to Inbox rows; Apply and CSV export act on visible rows only, so you can stage e.g. Archive first, then Delete.

Defaults on scan are Inbox + Bulk. Trash is left alone unless you tick it. Double-click a row (or “Peek selected”) to read a body snippet without marking mail read; “Unsubscribe selected” sends the RFC 8058 one-click unsubscribe when the sender offers it.

## Tests

The staged-cleanup regression tests use real Qt widgets in offscreen mode and synthetic records; no Yahoo credentials or network mail access are required.

```bash
QT_QPA_PLATFORM=offscreen uv run --with PyQt6 --with pandas --with 'persistent-cache@git+https://github.com/namuan/persistent-cache' python -m unittest discover -s tests -v
```

## Credentials

Yahoo does not accept your normal password for IMAP. Create an App Password:

1. Go to Yahoo Account > Account Security
2. Generate an app password (name it e.g. `imap-cli`)
3. Copy `env.example` to `.env` and fill it in (never commit `.env`):

```bash
cp env.example .env
# .env:
# YAHOO_EMAIL=you@yahoo.com
# YAHOO_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx
```
