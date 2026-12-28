#!/usr/bin/env -S uv run --quiet --script
# /// script
# dependencies = [
#   "PyQt6",
#   "pandas",
#   "persistent-cache@git+https://github.com/namuan/persistent-cache"
# ]
# ///
"""
Yahoo Mail Organiser: scan recent mail read-only, categorise deterministically,
preview the plan, then archive / delete / move on confirmation.

Usage:
./app.py

./app.py -v
./app.py -vv

./app.py --no-gui --days 7
"""
import copy
import email
import email.policy
import hashlib
import imaplib
import json
import logging
import os
import re
import ssl
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from argparse import ArgumentParser, RawDescriptionHelpFormatter
from dataclasses import dataclass
from datetime import date, timedelta
from email.utils import parseaddr
from pathlib import Path

from persistent_cache.core import PersistentCache

HOST = "imap.mail.yahoo.com"
PORT = 993
SCRIPT_DIR = Path(__file__).resolve().parent


def load_rules():
    for base in [SCRIPT_DIR, Path.cwd()]:
        for name in ["rules.toml", "rules.example.toml"]:
            candidate = base / name
            if candidate.is_file():
                raw = candidate.read_bytes()
                return tomllib.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()[:12]
    raise FileNotFoundError("Neither rules.toml nor rules.example.toml found next to app.py - copy rules.example.toml to rules.toml and edit it")


try:
    RULES, RULES_FINGERPRINT = load_rules()
except Exception:
    RULES, RULES_FINGERPRINT = {}, "missing"

cache = PersistentCache(cache_dir=str(SCRIPT_DIR / ".cache"))


def reload_rules():
    global RULES, RULES_FINGERPRINT
    RULES, RULES_FINGERPRINT = load_rules()
    return RULES_FINGERPRINT


RULE_FIELDS = [
    ("spam", "addresses", "Spam addresses"),
    ("spam", "domains", "Spam domains"),
    ("bulk", "allowlist_domains", "Bulk allowlist domains"),
    ("security", "phrases", "Security phrases"),
    ("action", "phrases", "Action phrases"),
    ("receipts", "phrases", "Receipt phrases"),
    ("receipts", "senders", "Receipt senders"),
    ("kept", "senders", "Kept senders"),
    ("marketing", "senders", "Marketing senders"),
    ("marketing", "phrases", "Marketing phrases"),
    ("automated", "tokens", "Automated sender tokens"),
]


def serialize_rules(rules):
    sections = []
    for section, _key, _label in RULE_FIELDS:
        if section not in sections:
            sections.append(section)
    lines = []
    for section in sections:
        lines.append(f"[{section}]")
        for sec, key, _label in RULE_FIELDS:
            if sec != section:
                continue
            values = rules.get(section, {}).get(key, [])
            lines.append(f"{key} = [")
            for value in values:
                lines.append(f"  {json.dumps(str(value), ensure_ascii=False)},")
            lines.append("]")
        lines.append("")
    return "\n".join(lines)


def write_rules(rules, path=None):
    target = Path(path) if path else SCRIPT_DIR / "rules.toml"
    text = serialize_rules(rules)
    tomllib.loads(text)
    target.write_text(text, encoding="utf-8")
    return target


def sender_domain(addr):
    addr = (addr or "").strip().lower()
    return addr.split("@")[-1] if "@" in addr else ""


def add_to_rules(rules, section, key, entry):
    entry = (entry or "").strip().lower()
    if not entry:
        return False
    values = rules.setdefault(section, {}).setdefault(key, [])
    if entry in [str(v).strip().lower() for v in values]:
        return False
    values.append(entry)
    return True


def remove_from_rules(rules, entries):
    wanted = {str(e).strip().lower() for e in entries if str(e).strip()}
    removed = 0
    for section, key, _label in RULE_FIELDS:
        values = rules.get(section, {}).get(key, [])
        kept_values = [v for v in values if str(v).strip().lower() not in wanted]
        removed += len(values) - len(kept_values)
        rules.setdefault(section, {})[key] = kept_values
    return removed


def setup_logging(verbosity):
    logging_level = logging.WARNING
    if verbosity == 1:
        logging_level = logging.INFO
    elif verbosity >= 2:
        logging_level = logging.DEBUG
    logging.basicConfig(
        handlers=[logging.StreamHandler()],
        format="%(asctime)s - %(filename)s:%(lineno)d - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        level=logging_level,
    )
    logging.captureWarnings(capture=True)


def parse_args():
    parser = ArgumentParser(description=__doc__, formatter_class=RawDescriptionHelpFormatter)
    parser.add_argument("-v", "--verbose", action="count", default=0, dest="verbose", help="Increase verbosity of logging output")
    parser.add_argument("--no-gui", action="store_true", help="Scan via CLI and print category counts, without opening the window")
    parser.add_argument("--days", type=int, default=30, help="Days to look back when using --no-gui (default 30)")
    return parser.parse_args()


def load_env():
    values = {}
    for candidate in [SCRIPT_DIR / ".env", Path.cwd() / ".env"]:
        if candidate.is_file():
            for line in candidate.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip().strip('"').strip("'")
            break
    user = values.get("YAHOO_EMAIL") or os.environ.get("YAHOO_EMAIL", "")
    password = values.get("YAHOO_APP_PASSWORD") or os.environ.get("YAHOO_APP_PASSWORD", "")
    return user.strip(), password.strip()


def masked_email(addr):
    if "@" not in addr:
        return addr
    local, domain = addr.split("@", 1)
    shown = local[:2] + "***" if len(local) > 2 else local
    return f"{shown}@{domain}"


def connect():
    user, password = load_env()
    if not user or not password:
        raise RuntimeError("Missing YAHOO_EMAIL / YAHOO_APP_PASSWORD. Put them in .env next to app.py")
    mail = imaplib.IMAP4_SSL(HOST, PORT, ssl_context=ssl.create_default_context())
    mail.login(user, password)
    return mail





@cache
def categorize_cached(fingerprint, folder, from_addr, subject):
    addr = from_addr.lower()
    subj = subject.lower()
    haystack = f"{addr} {subj}"
    rules = RULES
    if addr in rules.get("spam", {}).get("addresses", []) or any(d in addr for d in rules.get("spam", {}).get("domains", [])):
        return "Spam", "Delete"
    if folder == "Bulk" and any(d in addr for d in rules.get("bulk", {}).get("allowlist_domains", [])):
        return "Bulk (legit)", "Move to Inbox"
    if folder == "Bulk":
        return "Bulk / Spam", "Delete"
    if any(p in haystack for p in rules.get("security", {}).get("phrases", [])):
        return "Security / codes", "Keep"
    if any(p in haystack for p in rules.get("action", {}).get("phrases", [])):
        return "Action / personal", "Keep"
    if "dependabot alerts" in subj:
        return "Automated alerts", "Delete"
    if any(p in subj for p in rules.get("receipts", {}).get("phrases", [])) or any(s in addr for s in rules.get("receipts", {}).get("senders", [])):
        return "Receipts / records", "Archive"
    if any(s in addr for s in rules.get("kept", {}).get("senders", [])):
        return "Newsletter (kept)", "Keep"
    if any(s in addr for s in rules.get("marketing", {}).get("senders", [])) or any(p in subj for p in rules.get("marketing", {}).get("phrases", [])):
        return "Marketing / newsletters", "Delete"
    local = addr.split("@", 1)[0]
    if not any(t in local for t in rules.get("automated", {}).get("tokens", [])):
        return "Personal", "Keep"
    return "Unclassified", "Keep"


def categorize(folder, from_name, from_addr, subject):
    return categorize_cached(RULES_FINGERPRINT, folder, from_addr, subject)


@dataclass
class EmailRecord:
    folder: str
    uid: str
    date: str
    from_name: str
    from_addr: str
    subject: str
    category: str
    action: str

    @property
    def sender(self):
        return self.from_name or self.from_addr


def parse_from(raw_from):
    name, addr = parseaddr(raw_from or "")
    return name.strip(), addr.strip()


def fetch_headers(mail, folder, since_str, progress=None):
    mail.select(f'"{folder}"', readonly=True)
    typ, data = mail.uid("SEARCH", None, "SINCE", since_str)
    uids = data[0].split() if data and data[0] else []
    records = []
    for index, uid in enumerate(uids):
        typ2, fetched = mail.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (FROM DATE SUBJECT)])")
        if typ2 != "OK" or not fetched or not fetched[0]:
            continue
        msg = email.message_from_bytes(fetched[0][1], policy=email.policy.default)
        name, addr = parse_from(str(msg.get("From", "")))
        subject = str(msg.get("Subject", "")).strip()
        category, action = categorize(folder, name, addr, subject)
        records.append(
            EmailRecord(
                folder=folder,
                uid=uid.decode(),
                date=str(msg.get("Date", ""))[:25].strip(),
                from_name=name,
                from_addr=addr,
                subject=subject,
                category=category,
                action=action,
            )
        )
        if progress:
            progress(folder, index + 1, len(uids))
    return records


def scan_mailbox(days, folders, progress=None):
    if RULES_FINGERPRINT == "missing":
        raise RuntimeError("Neither rules.toml nor rules.example.toml found next to app.py")
    since_str = (date.today() - timedelta(days=days)).strftime("%d-%b-%Y")
    mail = connect()
    records = []
    try:
        for folder in folders:
            records.extend(fetch_headers(mail, folder, since_str, progress))
    finally:
        try:
            mail.logout()
        except Exception:
            pass
    return records


def fetch_body_snippet(folder, uid, limit=2500):
    mail = connect()
    try:
        mail.select(f'"{folder}"', readonly=True)
        typ, data = mail.uid("FETCH", uid, "(BODY.PEEK[])")
        if typ != "OK" or not data or not data[0]:
            return "Message not found."
        msg = email.message_from_bytes(data[0][1], policy=email.policy.default)
        text = extract_text(msg)
        return text[:limit] if text else "(No readable text body; this message may be attachment-only.)"
    finally:
        try:
            mail.logout()
        except Exception:
            pass


def extract_text(msg):
    for part in msg.walk():
        if part.get_content_type() == "text/plain":
            payload = part.get_payload(decode=True)
            if payload:
                return payload.decode(part.get_content_charset() or "utf-8", "replace")
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            payload = part.get_payload(decode=True)
            if payload:
                html = payload.decode(part.get_content_charset() or "utf-8", "replace")
                html = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S)
                return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()
    return ""


def unsubscribe(folder, uid):
    mail = connect()
    try:
        mail.select(f'"{folder}"', readonly=True)
        typ, data = mail.uid("FETCH", uid, "(BODY.PEEK[])")
        if typ != "OK" or not data or not data[0]:
            return False, "Message not found."
        msg = email.message_from_bytes(data[0][1], policy=email.policy.default)
    finally:
        try:
            mail.logout()
        except Exception:
            pass
    header = str(msg.get("List-Unsubscribe", ""))
    url = header.split(",")[0].strip().strip("<>")
    post = str(msg.get("List-Unsubscribe-Post", ""))
    if url.startswith("https://") and "one-click" in post.lower():
        request = urllib.request.Request(url, data=b"List-Unsubscribe=One-Click", headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return True, f"One-click unsubscribe POST returned HTTP {response.status}."
        except urllib.error.HTTPError as error:
            return False, f"Unsubscribe POST failed: HTTP {error.code}."
        except Exception as error:
            return False, f"Unsubscribe POST failed: {error}"
    if url.startswith("mailto:"):
        return False, f"Mailto unsubscribe only ({url.split('@')[-1]}). Open the message footer link instead."
    if url.startswith("http"):
        return False, f"Sender offers web unsubscribe at {urllib.parse.urlparse(url).hostname} (no one-click header)."
    return False, "No List-Unsubscribe header on this message."


def summarize(records):
    import pandas as pd

    if not records:
        return "No mail found in the selected window/folders."
    frame = pd.DataFrame([vars(r) for r in records])
    by_category = frame.groupby(["category", "action"]).size().reset_index(name="count")
    by_folder = frame.groupby("folder").size()
    lines = [f"Folders: " + ", ".join(f"{name}={count}" for name, count in by_folder.items())]
    lines.append("")
    for _, row in by_category.sort_values("count", ascending=False).iterrows():
        lines.append(f"{row['count']:4d}  {row['category']}  ->  {row['action']}")
    return "\n".join(lines)


def run_no_gui(days):
    user, _password = load_env()
    print(f"Account: {masked_email(user) if user else '(missing credentials)'}")
    print(f"Scanning Inbox + Bulk, last {days} days (read-only)...")
    records = scan_mailbox(days, ["Inbox", "Bulk"])
    print()
    print(summarize(records))
    print()
    print(f"Total: {len(records)}")
    return 0


def main(args):
    logging.debug(f"verbose={args.verbose}")
    if args.no_gui:
        return run_no_gui(args.days)
    from PyQt6.QtWidgets import QApplication

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()


try:
    from PyQt6.QtCore import QThread, Qt, pyqtSignal
    from PyQt6.QtWidgets import (
        QCheckBox,
        QComboBox,
        QDialog,
        QFileDialog,
        QFormLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QMainWindow,
        QMenu,
        QMessageBox,
        QProgressBar,
        QPlainTextEdit,
        QPushButton,
        QScrollArea,
        QSpinBox,
        QTableWidget,
        QTableWidgetItem,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )

    HAS_QT = True
except Exception:
    HAS_QT = False


if HAS_QT:

    class ScanWorker(QThread):
        progress = pyqtSignal(int, int, str)
        finished_ok = pyqtSignal(list)
        failed = pyqtSignal(str)

        def __init__(self, days, folders):
            super().__init__()
            self.days = days
            self.folders = folders

        def run(self):
            try:
                def report(folder, done, total):
                    self.progress.emit(done, max(total, 1), f"{folder}: {done}/{total}")

                records = scan_mailbox(self.days, self.folders, report)
                self.finished_ok.emit(records)
            except Exception as error:
                logging.exception("Scan failed")
                self.failed.emit(str(error))

    class ApplyWorker(QThread):
        progress = pyqtSignal(int, int, str)
        finished_ok = pyqtSignal(list)
        failed = pyqtSignal(str)

        def __init__(self, jobs):
            super().__init__()
            self.jobs = jobs

        def run(self):
            try:
                results = []
                mail = connect()
                try:
                    by_source = {}
                    for folder, uid, dest in self.jobs:
                        by_source.setdefault(folder, []).append((uid, dest))
                    total = len(self.jobs)
                    done = 0
                    for folder, items in by_source.items():
                        mail.select(f'"{folder}"', readonly=False)
                        for uid, dest in items:
                            typ, _ = mail.uid("MOVE", uid, dest)
                            results.append((folder, uid, dest, typ == "OK"))
                            done += 1
                            self.progress.emit(done, total, f"{folder} UID {uid} -> {dest}")
                finally:
                    try:
                        mail.logout()
                    except Exception:
                        pass
                self.finished_ok.emit(results)
            except Exception as error:
                logging.exception("Apply failed")
                self.failed.emit(str(error))

    class PeekWorker(QThread):
        finished_ok = pyqtSignal(str)
        failed = pyqtSignal(str)

        def __init__(self, folder, uid):
            super().__init__()
            self.folder = folder
            self.uid = uid

        def run(self):
            try:
                self.finished_ok.emit(fetch_body_snippet(self.folder, self.uid))
            except Exception as error:
                self.failed.emit(str(error))

    class UnsubscribeWorker(QThread):
        finished_ok = pyqtSignal(bool, str)

        def __init__(self, folder, uid):
            super().__init__()
            self.folder = folder
            self.uid = uid

        def run(self):
            try:
                ok, message = unsubscribe(self.folder, self.uid)
            except Exception as error:
                ok, message = False, str(error)
            self.finished_ok.emit(ok, message)

    class RulesEditorDialog(QDialog):
        def __init__(self, rules, parent=None):
            super().__init__(parent)
            self.setWindowTitle("Edit rules (rules.toml)")
            self.resize(720, 640)
            layout = QVBoxLayout(self)
            layout.addWidget(QLabel("One entry per line. Saving writes rules.toml next to app.py; rescan afterwards to apply the new rules."))
            form = QFormLayout()
            self.fields = {}
            for section, key, label in RULE_FIELDS:
                editor = QPlainTextEdit("\n".join(str(v) for v in rules.get(section, {}).get(key, [])))
                editor.setFixedHeight(72)
                self.fields[(section, key)] = editor
                form.addRow(label, editor)
            scroll = QScrollArea()
            holder = QWidget()
            holder.setLayout(form)
            scroll.setWidget(holder)
            scroll.setWidgetResizable(True)
            layout.addWidget(scroll)
            button_row = QHBoxLayout()
            save_button = QPushButton("Save rules")
            save_button.clicked.connect(self.accept)
            cancel_button = QPushButton("Cancel")
            cancel_button.clicked.connect(self.reject)
            button_row.addWidget(save_button)
            button_row.addWidget(cancel_button)
            button_row.addStretch(1)
            layout.addLayout(button_row)

        def collect_rules(self):
            rules = {}
            for (section, key), editor in self.fields.items():
                values = [line.strip() for line in editor.toPlainText().splitlines()]
                rules.setdefault(section, {})[key] = [v for v in values if v]
            return rules

    class MainWindow(QMainWindow):
        DESTINATIONS = {"Archive": "Archive", "Delete": "Trash", "Move to Inbox": "Inbox"}
        ACTIONS = ["Keep", "Archive", "Delete", "Move to Inbox"]
        CATEGORY_COLORS = {
            "Spam": "#f8d7da",
            "Bulk / Spam": "#f8d7da",
            "Bulk (legit)": "#d4edda",
            "Marketing / newsletters": "#fff3cd",
            "Automated alerts": "#fff3cd",
            "Receipts / records": "#d1ecf1",
            "Security / codes": "#e2d9f3",
            "Action / personal": "#ffe0b2",
            "Personal": "#ffe0b2",
        }

        def __init__(self):
            super().__init__()
            self.records = []
            self.scan_worker = None
            self.apply_worker = None
            self.peek_worker = None
            self.unsubscribe_worker = None
            self.setWindowTitle("Yahoo Mail Organiser")
            self.resize(1240, 780)
            self._build_ui()
            self._refresh_summary()

        def _build_ui(self):
            from PyQt6.QtGui import QColor

            self._qcolor = QColor
            central = QWidget()
            layout = QVBoxLayout(central)
            self.setCentralWidget(central)

            account_row = QHBoxLayout()
            user, _password = load_env()
            self.account_label = QLabel(f"Account: {masked_email(user) if user else 'not set in .env'}")
            self.connect_button = QPushButton("Test connection")
            self.connect_button.clicked.connect(self.test_connection)
            self.reload_rules_button = QPushButton("Reload rules.toml")
            self.reload_rules_button.clicked.connect(self.reload_rules_clicked)
            self.edit_rules_button = QPushButton("Edit rules…")
            self.edit_rules_button.clicked.connect(self.edit_rules_clicked)
            account_row.addWidget(self.account_label)
            account_row.addWidget(self.connect_button)
            account_row.addWidget(self.reload_rules_button)
            account_row.addWidget(self.edit_rules_button)
            account_row.addStretch(1)
            layout.addLayout(account_row)

            scan_row = QHBoxLayout()
            scan_row.addWidget(QLabel("Look back (days):"))
            self.days_spin = QSpinBox()
            self.days_spin.setRange(1, 365)
            self.days_spin.setValue(30)
            scan_row.addWidget(self.days_spin)
            self.folder_checks = {}
            for name, checked in [("Inbox", True), ("Bulk", True), ("Trash", False), ("Archive", False), ("Sent", False)]:
                box = QCheckBox(name)
                box.setChecked(checked)
                self.folder_checks[name] = box
                scan_row.addWidget(box)
            self.scan_button = QPushButton("Scan (read-only)")
            self.scan_button.clicked.connect(self.start_scan)
            scan_row.addWidget(self.scan_button)
            layout.addLayout(scan_row)

            self.progress = QProgressBar()
            self.status_label = QLabel("Not scanned yet. Scan is read-only (BODY.PEEK); nothing is marked read or moved.")
            layout.addWidget(self.progress)
            layout.addWidget(self.status_label)

            self.summary = QTextEdit()
            self.summary.setReadOnly(True)
            self.summary.setMaximumHeight(150)
            layout.addWidget(self.summary)

            filter_row = QHBoxLayout()
            filter_row.addWidget(QLabel("Filter by action:"))
            self.action_filter = QComboBox()
            self.action_filter.addItems(["All actions"] + self.ACTIONS)
            self.action_filter.currentTextChanged.connect(lambda _text: self._on_action_changed())
            filter_row.addWidget(self.action_filter)
            filter_row.addWidget(QLabel("Apply and CSV export only act on visible rows."))
            filter_row.addStretch(1)
            layout.addLayout(filter_row)

            self.table = QTableWidget(0, 6)
            self.table.setHorizontalHeaderLabels(["Date", "Folder", "From", "Subject", "Category", "Action"])
            self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.table.doubleClicked.connect(lambda _index: self.peek_selected())
            self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            self.table.customContextMenuRequested.connect(self._show_table_context_menu)
            layout.addWidget(self.table)

            button_row = QHBoxLayout()
            self.peek_button = QPushButton("Peek selected")
            self.peek_button.clicked.connect(self.peek_selected)
            self.unsubscribe_button = QPushButton("Unsubscribe selected")
            self.unsubscribe_button.clicked.connect(self.unsubscribe_selected)
            self.sender_rules_button = QPushButton("Sender rules…")
            self.sender_rules_button.clicked.connect(self.sender_rules_clicked)
            self.export_button = QPushButton("Export plan CSV")
            self.export_button.clicked.connect(self.export_csv)
            self.apply_button = QPushButton("Apply actions…")
            self.apply_button.clicked.connect(self.apply_actions)
            self.apply_button.setEnabled(False)
            for widget in [self.peek_button, self.unsubscribe_button, self.sender_rules_button, self.export_button, self.apply_button]:
                button_row.addWidget(widget)
            button_row.addStretch(1)
            layout.addLayout(button_row)
            layout.addWidget(QLabel("Defaults are deterministic: Keep unless a rule says Archive/Delete. Edit any row's Action before applying. Delete = move to Trash."))

        def test_connection(self):
            self.status_label.setText("Connecting…")
            try:
                mail = connect()
                typ, folders = mail.list()
                mail.logout()
                count = len(folders or []) if typ == "OK" else 0
                self.status_label.setText(f"Connected OK ({count} folders).")
            except Exception as error:
                self.status_label.setText(f"Connection failed: {error}")

        def selected_folders(self):
            return [name for name, box in self.folder_checks.items() if box.isChecked()]

        def start_scan(self):
            if self.scan_worker and self.scan_worker.isRunning():
                return
            folders = self.selected_folders()
            if not folders:
                QMessageBox.warning(self, "No folders", "Select at least one folder to scan.")
                return
            self.scan_button.setEnabled(False)
            self.progress.setValue(0)
            self.status_label.setText("Scanning read-only…")
            self.scan_worker = ScanWorker(self.days_spin.value(), folders)
            self.scan_worker.progress.connect(self._on_scan_progress)
            self.scan_worker.finished_ok.connect(self._on_scan_finished)
            self.scan_worker.failed.connect(self._on_worker_failed)
            self.scan_worker.start()

        def _on_scan_progress(self, done, total, text):
            self.progress.setMaximum(max(total, 1))
            self.progress.setValue(done)
            self.status_label.setText(text)

        def _on_worker_failed(self, message):
            self.scan_button.setEnabled(True)
            self.status_label.setText(f"Failed: {message}")
            QMessageBox.critical(self, "Error", message)

        def _on_scan_finished(self, records):
            self.records = list(records)
            self._fill_table()
            self._refresh_summary()
            self.scan_button.setEnabled(True)
            self.apply_button.setEnabled(bool(self.records))
            self.progress.setValue(self.progress.maximum())
            self.status_label.setText(f"Scan complete: {len(self.records)} messages. Review actions, then Apply.")

        def _fill_table(self, reviewed_actions=None):
            reviewed_actions = reviewed_actions or {}
            self.table.setRowCount(0)
            for row, record in enumerate(self.records):
                self.table.insertRow(row)
                values = [record.date, record.folder, record.sender, record.subject, record.category]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(value)
                    color = self.CATEGORY_COLORS.get(record.category)
                    if color:
                        item.setBackground(self._qcolor(color))
                    self.table.setItem(row, column, item)
                combo = QComboBox()
                combo.addItems(self.ACTIONS)
                combo.setCurrentText(reviewed_actions.get((record.folder, record.uid), record.action))
                combo.currentTextChanged.connect(lambda _text: self._on_action_changed())
                self.table.setCellWidget(row, 5, combo)
            self._apply_filter()

        def _row_record_and_action(self, row):
            record = self.records[row]
            combo = self.table.cellWidget(row, 5)
            action = combo.currentText() if combo else record.action
            return record, action

        def _apply_filter(self):
            wanted = self.action_filter.currentText() if hasattr(self, "action_filter") else "All actions"
            for row in range(len(self.records)):
                _record, action = self._row_record_and_action(row)
                self.table.setRowHidden(row, wanted != "All actions" and action != wanted)

        def _on_action_changed(self):
            self._apply_filter()
            self._refresh_summary()

        def reload_rules_clicked(self):
            try:
                fingerprint = reload_rules()
                self.status_label.setText(f"Rules reloaded from rules.toml (fingerprint {fingerprint}). Rescan to apply them.")
            except Exception as error:
                QMessageBox.critical(self, "Rules reload failed", str(error))

        def edit_rules_clicked(self):
            dialog = RulesEditorDialog(RULES, self)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            try:
                path = write_rules(dialog.collect_rules())
                fingerprint = reload_rules()
                self.status_label.setText(f"Saved {path.name} (fingerprint {fingerprint}). Rescan to apply the new rules.")
            except Exception as error:
                QMessageBox.critical(self, "Saving rules failed", str(error))

        def _sender_rules_menu(self, record):
            addr = (record.from_addr or "").strip().lower()
            domain = sender_domain(addr)
            menu = QMenu(self)
            sender_name = record.sender or addr
            menu.addAction(f"Always keep sender ({sender_name})", lambda _checked=False: self._add_sender_rule(record, "kept", "senders", addr))
            menu.addAction(f"Sender is marketing ({sender_name})", lambda _checked=False: self._add_sender_rule(record, "marketing", "senders", addr))
            menu.addAction(f"Sender is spam ({sender_name})", lambda _checked=False: self._add_sender_rule(record, "spam", "addresses", addr))
            if domain:
                menu.addAction(f"Sender domain is spam ({domain})", lambda _checked=False: self._add_sender_rule(record, "spam", "domains", domain))
                menu.addAction(f"Sender domain is Bulk-allowlisted ({domain})", lambda _checked=False: self._add_sender_rule(record, "bulk", "allowlist_domains", domain))
            menu.addAction(f"Sender is receipts ({sender_name})", lambda _checked=False: self._add_sender_rule(record, "receipts", "senders", addr))
            menu.addSeparator()
            menu.addAction("Remove sender/domain from all rule lists", lambda _checked=False: self._remove_sender_rules(record))
            return menu

        def _add_sender_rule(self, record, section, key, entry):
            updated = copy.deepcopy(RULES)
            if not add_to_rules(updated, section, key, entry):
                self.status_label.setText(f"Already in rules: {entry} is in {section}.{key}.")
                return
            try:
                path = write_rules(updated)
                fingerprint = reload_rules()
                self.status_label.setText(f"Added {entry} to {section}.{key} in {path.name} (fingerprint {fingerprint}). Rescan to apply.")
            except Exception as error:
                QMessageBox.critical(self, "Saving rules failed", str(error))

        def _remove_sender_rules(self, record):
            updated = copy.deepcopy(RULES)
            removed = remove_from_rules(updated, [(record.from_addr or "").strip().lower(), sender_domain(record.from_addr)])
            if not removed:
                self.status_label.setText(f"No rules entries found for {record.sender or record.from_addr}.")
                return
            try:
                path = write_rules(updated)
                fingerprint = reload_rules()
                self.status_label.setText(f"Removed {removed} rule entr{'y' if removed == 1 else 'ies'} for {record.sender or record.from_addr} from {path.name} (fingerprint {fingerprint}). Rescan to apply.")
            except Exception as error:
                QMessageBox.critical(self, "Saving rules failed", str(error))

        def _show_table_context_menu(self, pos):
            row = self.table.rowAt(pos.y())
            if row < 0 or row >= len(self.records):
                return
            self.table.selectRow(row)
            menu = self._sender_rules_menu(self.records[row])
            menu.exec(self.table.viewport().mapToGlobal(pos))

        def sender_rules_clicked(self):
            record = self.selected_record()
            if record is None:
                return
            menu = self._sender_rules_menu(record)
            menu.exec(self.sender_rules_button.mapToGlobal(self.sender_rules_button.rect().bottomLeft()))

        def _planned_jobs(self):
            jobs = []
            for row in range(len(self.records)):
                if self.table.isRowHidden(row):
                    continue
                record, action = self._row_record_and_action(row)
                if action in self.DESTINATIONS:
                    jobs.append((record.folder, record.uid, self.DESTINATIONS[action], row))
            return jobs

        def _refresh_summary(self):
            if not self.records:
                self.summary.setPlainText("No mail scanned yet.")
                return
            planned = self._planned_jobs()
            from collections import Counter

            counts = Counter(dest for _folder, _uid, dest, _row in [(j[0], j[1], j[2], j[3]) for j in planned])
            lines = [summarize(self.records), ""]
            lines.append("Planned moves (visible rows): " + (", ".join(f"{dest}={count}" for dest, count in sorted(counts.items())) if counts else "none (all Keep)"))
            self.summary.setPlainText("\n".join(lines))

        def selected_record(self):
            rows = self.table.selectionModel().selectedRows()
            if not rows:
                QMessageBox.information(self, "Nothing selected", "Select a row first.")
                return None
            return self.records[rows[0].row()]

        def peek_selected(self):
            record = self.selected_record()
            if record is None:
                return
            self.peek_worker = PeekWorker(record.folder, record.uid)
            self.peek_worker.finished_ok.connect(lambda text: self._show_peek(record, text))
            self.peek_worker.failed.connect(lambda message: QMessageBox.critical(self, "Peek failed", message))
            self.peek_worker.start()

        def _show_peek(self, record, text):
            dialog = QDialog(self)
            dialog.setWindowTitle(f"{record.sender} — {record.subject}")
            dialog.resize(760, 480)
            layout = QVBoxLayout(dialog)
            box = QTextEdit()
            box.setReadOnly(True)
            box.setPlainText(text)
            layout.addWidget(box)
            dialog.exec()

        def unsubscribe_selected(self):
            record = self.selected_record()
            if record is None:
                return
            self.unsubscribe_worker = UnsubscribeWorker(record.folder, record.uid)
            self.unsubscribe_worker.finished_ok.connect(lambda ok, message: QMessageBox.information(self, "Unsubscribe", message))
            self.unsubscribe_worker.start()

        def export_csv(self):
            if not self.records:
                QMessageBox.information(self, "Nothing to export", "Scan first.")
                return
            path, _filter = QFileDialog.getSaveFileName(self, "Export plan CSV", "mail_plan.csv", "CSV (*.csv)")
            if not path:
                return
            import pandas as pd

            rows = []
            for row in range(len(self.records)):
                if self.table.isRowHidden(row):
                    continue
                record, action = self._row_record_and_action(row)
                rows.append({**vars(record), "planned_action": action})
            pd.DataFrame(rows).to_csv(path, index=False)
            self.status_label.setText(f"Exported plan to {path}")

        def apply_actions(self):
            planned = self._planned_jobs()
            if not planned:
                QMessageBox.information(self, "Nothing to apply", "All rows are set to Keep.")
                return
            from collections import Counter

            counts = Counter(dest for _folder, _uid, dest, _row in planned)
            detail = "\n".join(f"  {dest}: {count}" for dest, count in sorted(counts.items()))
            answer = QMessageBox.question(
                self,
                "Apply actions?",
                f"Move {len(planned)} messages?\n{detail}\n\nDelete means move to Trash. This cannot be undone from here (you can move items back from Trash/Archive manually).",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            jobs = [(folder, uid, dest) for folder, uid, dest, _row in planned]
            self.apply_button.setEnabled(False)
            self.scan_button.setEnabled(False)
            self.progress.setValue(0)
            self.apply_worker = ApplyWorker(jobs)
            self.apply_worker.progress.connect(self._on_scan_progress)
            self.apply_worker.finished_ok.connect(self._on_apply_finished)
            self.apply_worker.failed.connect(self._on_worker_failed)
            self.apply_worker.start()

        def _on_apply_finished(self, results):
            succeeded = {(folder, uid) for folder, uid, _dest, ok in results if ok}
            failed = [(folder, uid, dest) for folder, uid, dest, ok in results if not ok]
            # Snapshot every reviewed action, including hidden rows and failed moves,
            # before rebuilding the widgets. Keep the original rule suggestions intact.
            reviewed_actions = {}
            for row in range(len(self.records)):
                record, action = self._row_record_and_action(row)
                key = (record.folder, record.uid)
                if key not in succeeded:
                    reviewed_actions[key] = action
            self.records = [record for record in self.records if (record.folder, record.uid) not in succeeded]
            self._fill_table(reviewed_actions)
            self._refresh_summary()
            self.scan_button.setEnabled(True)
            self.apply_button.setEnabled(bool(self.records))
            message = f"Applied: {len(succeeded)} moved."
            if failed:
                message += f" Failed: {len(failed)} (see log with -v)."
                for folder, uid, dest in failed:
                    logging.error(f"Failed move {folder} UID {uid} -> {dest}")
            self.status_label.setText(message)


if __name__ == "__main__":
    args = parse_args()
    setup_logging(args.verbose)
    if not HAS_QT and not args.no_gui:
        print("PyQt6 is not available in this interpreter. Use `uv run app.py` so dependencies are installed.")
        sys.exit(1)
    sys.exit(main(args))
