"""Regression tests for App Manager table UI (0.1.2).

User's real-PC screenshot showed Uninstall buttons as blank blue bars,
truncated headers/badges, and "0 days ago" / "1 days ago" grammar.
"""
import unittest

try:
    from pccleaner.gui import STYLE, last_used_label, table_button
    HAVE_QT = True
except Exception:  # PySide6 absent in plain system python
    HAVE_QT = False


@unittest.skipUnless(HAVE_QT, "PySide6 not installed")
class LastUsedLabelTest(unittest.TestCase):
    def test_today_yesterday_grammar(self):
        self.assertEqual(last_used_label(0), "Today")
        self.assertEqual(last_used_label(1), "Yesterday")
        self.assertEqual(last_used_label(2), "2 days ago")
        self.assertEqual(last_used_label(90), "90 days ago")
        self.assertEqual(last_used_label(None), "Unknown")


@unittest.skipUnless(HAVE_QT, "PySide6 not installed")
class TableButtonTest(unittest.TestCase):
    def test_table_button_style_is_readable(self):
        # Solid dark background + white text + small padding, so the
        # label cannot be clipped/invisible inside a 42px table row.
        self.assertIn("QPushButton.tablebtn", STYLE)
        block = STYLE.split("QPushButton.tablebtn", 1)[1].split("}", 1)[0]
        self.assertIn("background: #0b5fe0", block)
        self.assertIn("color: #ffffff", block)
        self.assertIn("padding: 4px 10px", block)

    def test_table_button_fixed_size_and_label(self):
        from PySide6.QtWidgets import QApplication
        app = QApplication.instance() or QApplication([])
        btn = table_button("🗑 Uninstall", 145)
        self.assertEqual(btn.text(), "🗑 Uninstall")
        self.assertEqual(btn.width(), 145)
        self.assertEqual(btn.height(), 34)
        self.assertEqual(btn.property("class"), "tablebtn")
        btn.deleteLater()
        app.processEvents()


if __name__ == "__main__":
    unittest.main()
