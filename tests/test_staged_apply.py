"""Exercise the staged cleanup UI with real Qt widgets and synthetic mail."""

import csv
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication, QMessageBox

import app


def record(folder, uid, action):
    return app.EmailRecord(
        folder=folder,
        uid=uid,
        date="2026-12-01",
        from_name="Synthetic sender",
        from_addr="sender@example.invalid",
        subject=f"Fixture {folder} {uid}",
        category="Personal",
        action=action,
    )


class StagedApplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        # Never read real credentials or connect to IMAP.
        connection_patch = patch.object(app, "connect", side_effect=AssertionError("IMAP is forbidden in this test"))
        self.connection = connection_patch.start()
        self.addCleanup(connection_patch.stop)
        with patch.object(app, "load_env", return_value=("", "")):
            self.window = app.MainWindow()
        self.addCleanup(self.window.close)

    def test_keep_override_survives_archive_then_delete(self):
        w = self.window
        w._on_scan_finished([record("Inbox", "1", "Archive"), record("Inbox", "2", "Delete")])
        w.table.cellWidget(1, 5).setCurrentText("Keep")
        w.action_filter.setCurrentText("Archive")
        with patch.object(app.QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes), patch.object(app, "ApplyWorker") as worker:
            w.apply_actions()
            worker.assert_called_once_with([("Inbox", "1", "Archive")])
            worker.return_value.start.assert_called_once()
        w._on_apply_finished([("Inbox", "1", "Archive", True)])

        self.assertEqual(w.table.rowCount(), 1)
        self.assertEqual(w.action_filter.currentText(), "Archive")
        self.assertTrue(w.table.isRowHidden(0))
        self.assertEqual(w._planned_jobs(), [])
        self.assertEqual(w.table.cellWidget(0, 5).currentText(), "Keep")
        w.action_filter.setCurrentText("Delete")
        self.assertEqual(w._planned_jobs(), [])
        w.action_filter.setCurrentText("Keep")
        self.assertFalse(w.table.isRowHidden(0))
        self.assertEqual(w._planned_jobs(), [])
        self.connection.assert_not_called()

    def test_failed_move_and_hidden_edit_survive_rebuild_by_folder_and_uid(self):
        w = self.window
        w._on_scan_finished([
            record("Inbox", "7", "Archive"),
            record("Bulk", "7", "Delete"),
            record("Inbox", "8", "Delete"),
        ])
        w.table.cellWidget(1, 5).setCurrentText("Archive")
        w.table.cellWidget(2, 5).setCurrentText("Move to Inbox")
        w.action_filter.setCurrentText("Archive")
        self.assertEqual(w._planned_jobs(), [("Inbox", "7", "Archive", 0), ("Bulk", "7", "Archive", 1)])

        with self.assertLogs(level="ERROR"):
            w._on_apply_finished([("Inbox", "7", "Archive", True), ("Bulk", "7", "Archive", False)])

        self.assertEqual([(r.folder, r.uid) for r in w.records], [("Bulk", "7"), ("Inbox", "8")])
        self.assertEqual(w._planned_jobs(), [("Bulk", "7", "Archive", 0)])
        self.assertTrue(w.table.isRowHidden(1))
        # Export is scoped to the active filter and retains the original rule suggestion.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.csv"
            with patch.object(app.QFileDialog, "getSaveFileName", return_value=(str(path), "CSV (*.csv)")):
                w.export_csv()
            with path.open(newline="") as file:
                rows = list(csv.DictReader(file))
        self.assertEqual([(r["folder"], r["uid"], r["action"], r["planned_action"]) for r in rows], [
            ("Bulk", "7", "Delete", "Archive"),
        ])
        w.action_filter.setCurrentText("Move to Inbox")
        self.assertEqual(w._planned_jobs(), [("Inbox", "8", "Inbox", 1)])

    def test_rescan_uses_new_rule_defaults_and_reapplies_filter(self):
        w = self.window
        w._on_scan_finished([record("Inbox", "1", "Delete")])
        w.table.cellWidget(0, 5).setCurrentText("Keep")
        w.action_filter.setCurrentText("Keep")

        w._on_scan_finished([record("Inbox", "1", "Archive"), record("Bulk", "2", "Keep")])

        self.assertEqual(w.table.cellWidget(0, 5).currentText(), "Archive")
        self.assertTrue(w.table.isRowHidden(0))
        self.assertFalse(w.table.isRowHidden(1))
        self.assertEqual(w._planned_jobs(), [])


if __name__ == "__main__":
    unittest.main()
