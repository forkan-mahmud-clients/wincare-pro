"""WinCare Pro Windows GUI (PySide6).

Dark navy/blue/green design matching the supplied screens: left sidebar,
top bar with Free badge, bottom status strip. All numbers are measured;
health score uses the documented formula in health.py. WinCare Pro is
free — no license, activation or feature locks anywhere.
"""
from __future__ import annotations

import os
import sys
import webbrowser
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox,
    QHeaderView, QProgressBar, QPushButton, QScrollArea, QSpinBox,
    QStackedWidget,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from . import __version__
from .about import (
    ABOUT_ME, BANGLADESH_PANEL, LOCATION_LINE, MY_ROOTS, NAME_LINE, SELLER,
    SUBTITLE, TITLE_LINE, WHAT_I_DO, photo_bytes,
)
from .apps import unused_apps
from .cleaner import (
    CleanItem, collect_items, purge_expired, quarantine_entries,
    quarantine_items, restore_entry, target_roots,
)
from .core import default_windows_targets, find_duplicates, is_blocked_path, scan_target
from .health import health_score
from . import file_transfer as ft
from .remote_server import RemoteServer, lan_ip
from .processes import (
    PROCESS_BADGES, annotate_processes, classify_process,
    unnecessary_processes,
)
from .startup import BADGES, ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN, safe_to_disable
from .storage import load_settings, log_activity, recent_activity, save_settings
from .windows_api import (
    IS_WINDOWS, close_process, drives, installed_apps, launch_uninstall,
    refresh_memory, set_startup_enabled, startup_items, system_info,
    top_processes,
)

NAVY = "#071633"
CARD = "#0d2148"
CARD2 = "#10295c"
BLUE = "#1a6bff"
GREEN = "#22c55e"
TEXT = "#e8eefc"
MUTED = "#93a7d4"

STYLE = f"""
QMainWindow, QWidget {{ background: {NAVY}; color: {TEXT};
  font-family: 'Segoe UI', sans-serif; font-size: 14px; }}
QFrame.card {{ background: {CARD}; border: 1px solid #1d3a75;
  border-radius: 14px; }}
QPushButton {{ background: {BLUE}; color: white; border: none;
  border-radius: 10px; padding: 10px 18px; font-weight: 700; }}
QPushButton:hover {{ background: #2f7dff; }}
QPushButton.green {{ background: {GREEN}; color: #052e12; }}
QPushButton.green:hover {{ background: #34d399; }}
QPushButton.ghost {{ background: {CARD2}; color: {TEXT}; }}
QPushButton.nav {{ background: transparent; color: {MUTED};
  text-align: left; padding: 9px 16px; border-radius: 10px; }}
QPushButton.nav:hover {{ background: {CARD2}; color: {TEXT}; }}
QPushButton.nav[active="true"] {{ background: {BLUE}; color: white; }}
QLabel {{ background: transparent; }}
QLabel.h1 {{ font-size: 30px; font-weight: 800; }}
QLabel.h2 {{ font-size: 19px; font-weight: 800; }}
QLabel.muted {{ color: {MUTED}; }}
QLabel.big {{ font-size: 34px; font-weight: 800; }}
QTableWidget {{ background: {CARD}; border: 1px solid #1d3a75;
  border-radius: 10px; gridline-color: #1d3a75; }}
QHeaderView::section {{ background: {CARD2}; color: {TEXT}; border: none;
  padding: 8px; font-weight: 700; }}
QLineEdit, QComboBox, QSpinBox {{ background: {CARD2}; border: 1px solid #1d3a75;
  border-radius: 8px; padding: 8px; color: {TEXT}; }}
QProgressBar {{ background: {CARD2}; border-radius: 7px; height: 14px;
  text-align: center; color: white; }}
QProgressBar::chunk {{ background: {GREEN}; border-radius: 7px; }}
QScrollArea {{ border: none; }}
QCheckBox {{ spacing: 8px; }}
"""


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"


def card(layout=None) -> QFrame:
    frame = QFrame()
    frame.setProperty("class", "card")
    frame.setLayout(layout or QVBoxLayout())
    return frame


def label(text: str, cls: str = "") -> QLabel:
    lab = QLabel(text)
    if cls:
        lab.setProperty("class", cls)
    lab.setWordWrap(True)
    return lab


class Worker(QThread):
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn):
        super().__init__()
        self._fn = fn

    def run(self):
        try:
            self.done.emit(self._fn())
        except Exception as exc:  # surfaced in UI, never swallowed silently
            self.failed.emit(str(exc))


class RingWidget(QWidget):
    """Health score ring."""

    def __init__(self):
        super().__init__()
        self.score = 0
        self.setFixedSize(170, 170)

    def set_score(self, score: int):
        self.score = score
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(14, 14, -14, -14)
        painter.setPen(QColor("#1d3a75"))
        painter.setBrush(Qt.NoBrush)
        pen = painter.pen()
        pen.setWidth(14)
        painter.setPen(pen)
        painter.drawArc(rect, 0, 360 * 16)
        pen.setColor(QColor(GREEN))
        pen.setCapStyle(Qt.RoundCap)
        painter.setPen(pen)
        painter.drawArc(rect, 90 * 16, -int(360 * 16 * self.score / 100))
        painter.setPen(QColor(TEXT))
        painter.setFont(QFont("Segoe UI", 30, QFont.Bold))
        painter.drawText(rect, Qt.AlignCenter, f"{self.score}%")


PAGES = ["Dashboard", "PC Cleaner", "RAM Booster", "App Manager",
         "Startup", "Drive Cleaner", "PC Health", "Mobile Control",
         "Settings", "About"]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = load_settings()
        self.server = RemoteServer(port=int(self.settings.get("remote_port", 8765)))
        self.scan_results: list[dict] = []
        self.junk_bytes = 0
        self._workers: list[Worker] = []
        self.setWindowTitle(f"WinCare Pro {__version__}")
        self.resize(1280, 800)
        self.setMinimumSize(1024, 720)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.addWidget(self._sidebar())
        right = QVBoxLayout()
        right.addWidget(self._topbar())
        self.stack = QStackedWidget()
        self.page_builders = [
            self._page_dashboard, self._page_cleaner, self._page_ram,
            self._page_apps, self._page_startup, self._page_drive,
            self._page_health,
            self._page_mobile, self._page_settings, self._page_about,
        ]
        for build in self.page_builders:
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setWidget(build())
            self.stack.addWidget(scroll)
        right.addWidget(self.stack, 1)
        right.addWidget(self._status_strip())
        root.addLayout(right, 1)
        self.setCentralWidget(central)
        self.show_page(0)
        self.refresh_dashboard()

    # ------------------------------------------------------------ chrome
    def _sidebar(self) -> QWidget:
        box = QWidget()
        box.setFixedWidth(230)
        box.setStyleSheet(f"background:#050f26;")
        lay = QVBoxLayout(box)
        lay.addWidget(label("🛡 WinCare Pro", "h2"))
        lay.addWidget(label("Clean • Optimize • Control", "muted"))
        lay.addSpacing(14)
        self.nav_buttons = []
        icons = ["🏠", "🧹", "⚡", "🧩", "🚀", "💽", "💓", "📱", "⚙", "ℹ"]
        for i, name in enumerate(PAGES):
            btn = QPushButton(f"{icons[i]}  {name}")
            btn.setProperty("class", "nav")
            btn.clicked.connect(lambda _=False, i=i: self.show_page(i))
            self.nav_buttons.append(btn)
            lay.addWidget(btn)
        lay.addStretch(1)
        promo = card()
        promo.setMinimumHeight(160)
        promo.layout().addWidget(label("🚀 Keep Your PC in Top Shape!"))
        promo.layout().addWidget(label("WinCare Pro is free for everyone.", "muted"))
        free = QPushButton("Free — all features unlocked")
        free.setProperty("class", "green")
        free.clicked.connect(lambda: self.show_page(9))
        promo.layout().addWidget(free)
        lay.addWidget(promo)
        return box

    def _topbar(self) -> QWidget:
        bar = QWidget()
        lay = QHBoxLayout(bar)
        self.page_title = label("Dashboard", "h1")
        lay.addWidget(self.page_title)
        lay.addStretch(1)
        badge = QPushButton("✓ Free Version")
        badge.setProperty("class", "green")
        badge.clicked.connect(lambda: self.show_page(9))
        lay.addWidget(badge)
        settings_btn = QPushButton("⚙ Settings")
        settings_btn.setProperty("class", "ghost")
        settings_btn.clicked.connect(lambda: self.show_page(8))
        lay.addWidget(settings_btn)
        help_btn = QPushButton("? Help")
        help_btn.setProperty("class", "ghost")
        help_btn.clicked.connect(lambda: self.show_page(9))
        lay.addWidget(help_btn)
        return bar

    def _status_strip(self) -> QWidget:
        strip = QFrame()
        strip.setStyleSheet("background:#0a2e1a;border-radius:10px;")
        lay = QHBoxLayout(strip)
        self.status_label = label("🛡 Your PC is protected — cleaning always previews first and quarantines, never permanently deletes.")
        lay.addWidget(self.status_label)
        lay.addStretch(1)
        self.status_right = label("", "muted")
        lay.addWidget(self.status_right)
        return strip

    def show_page(self, index: int):
        self.stack.setCurrentIndex(index)
        self.page_title.setText(PAGES[index])
        for i, btn in enumerate(self.nav_buttons):
            btn.setProperty("active", "true" if i == index else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        refresh = {0: self.refresh_dashboard, 2: self.refresh_ram,
                   3: self.refresh_apps, 4: self.refresh_startup,
                   5: self.refresh_drive, 6: self.refresh_health,
                   7: self.refresh_mobile}
        if index in refresh:
            refresh[index]()

    def run_async(self, fn, on_done):
        worker = Worker(fn)
        worker.done.connect(on_done)
        worker.failed.connect(lambda msg: QMessageBox.warning(self, "WinCare Pro", msg))
        worker.finished.connect(lambda: self._workers.remove(worker) if worker in self._workers else None)
        self._workers.append(worker)
        worker.start()

    # ------------------------------------------------------------ dashboard
    def _page_dashboard(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        top = QHBoxLayout()
        health_card = card()
        hl = QHBoxLayout()
        self.ring = RingWidget()
        hl.addWidget(self.ring)
        texts = QVBoxLayout()
        self.dash_health_title = label("PC Health", "h2")
        self.dash_health_sub = label("Run a scan to measure junk, disk and RAM.", "muted")
        optimize = QPushButton("⚡ One-Click Optimize")
        optimize.setProperty("class", "green")
        optimize.clicked.connect(lambda: (self.show_page(1), self.start_scan()))
        texts.addWidget(self.dash_health_title)
        texts.addWidget(self.dash_health_sub)
        texts.addWidget(optimize)
        hl.addLayout(texts)
        health_card.layout().addLayout(hl)
        top.addWidget(health_card, 2)
        stats = card()
        self.dash_stats = label("Loading…")
        stats.layout().addWidget(label("Live usage", "h2"))
        stats.layout().addWidget(self.dash_stats)
        top.addWidget(stats, 1)
        lay.addLayout(top)

        lay.addWidget(label("Quick Tools", "h2"))
        tools = QHBoxLayout()
        for name, desc, page_i in (
            ("🧹 PC Cleaner", "Remove junk & temporary files", 1),
            ("⚡ RAM Booster", "See what uses your RAM", 2),
            ("🧩 App Manager", "Uninstall & manage apps", 3),
            ("🚀 Startup", "What starts with Windows", 4),
            ("💽 Drive Cleaner", "Clean all drives + duplicates", 5),
            ("💓 PC Health", "Monitor your system", 6),
        ):
            tool = card()
            tool.layout().addWidget(label(name, "h2"))
            tool.layout().addWidget(label(desc, "muted"))
            btn = QPushButton("Open →")
            btn.clicked.connect(lambda _=False, i=page_i: self.show_page(i))
            tool.layout().addWidget(btn)
            tools.addWidget(tool)
        lay.addLayout(tools)

        bottom = QHBoxLayout()
        junk = card()
        junk.layout().addWidget(label("Junk Files Found", "h2"))
        self.dash_junk = label("Not scanned yet", "big")
        junk.layout().addWidget(self.dash_junk)
        clean_btn = QPushButton("🧹 Scan & Clean")
        clean_btn.clicked.connect(lambda: (self.show_page(1), self.start_scan()))
        junk.layout().addWidget(clean_btn)
        bottom.addWidget(junk)
        mobile = card()
        mobile.layout().addWidget(label("📱 Mobile Remote Control", "h2"))
        self.dash_mobile = label("Control this PC from your Android phone.", "muted")
        mobile.layout().addWidget(self.dash_mobile)
        mob_btn = QPushButton("Open Mobile Control")
        mob_btn.clicked.connect(lambda: self.show_page(7))
        mobile.layout().addWidget(mob_btn)
        bottom.addWidget(mobile)
        activity = card()
        activity.layout().addWidget(label("Recent Activity", "h2"))
        self.dash_activity = label("No activity yet.", "muted")
        activity.layout().addWidget(self.dash_activity)
        bottom.addWidget(activity)
        lay.addLayout(bottom)
        lay.addStretch(1)
        return page

    def refresh_dashboard(self):
        info = system_info()
        drive_list = drives()
        free_pct = drive_list[0]["free_percent"] if drive_list else 100
        score = health_score(self.junk_bytes, free_pct,
                             info.get("ram_used_percent") or 0)
        self.ring.set_score(score["score"])
        self.dash_health_title.setText(f"Your PC Health: {score['label']}")
        self.dash_health_sub.setText(
            "No deductions — looking great." if not score["deductions"]
            else " • ".join(f"{d['label']} (-{d['points']})" for d in score["deductions"]))
        self.dash_stats.setText(
            f"CPU usage: {info.get('cpu_percent', '—')}%\n"
            f"RAM usage: {info.get('ram_used_percent', '—')}%\n"
            f"Disk free: {free_pct}%\n"
            f"OS: {info.get('os', '')}")
        self.dash_junk.setText(fmt_bytes(self.junk_bytes) if self.scan_results else "Not scanned yet")
        self.dash_mobile.setText(
            f"● Connected server running on {lan_ip()}:{self.server.port}"
            if self.server.running else
            "Control this PC from your Android phone. Server is off.")
        recent = recent_activity(5)
        self.dash_activity.setText("\n".join(recent) if recent else "No activity yet.")
        self.status_right.setText(f"Free space: {free_pct}%")

    # ------------------------------------------------------------ cleaner
    def _page_cleaner(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label("Remove junk files, cache and unnecessary data to free up space. "
                           "Files move to quarantine first — restore anytime.", "muted"))
        row = QHBoxLayout()
        self.scan_btn = QPushButton("🔍 Scan Now")
        self.scan_btn.setProperty("class", "green")
        self.scan_btn.clicked.connect(self.start_scan)
        row.addWidget(self.scan_btn)
        self.clean_btn = QPushButton("🧹 Clean Selected")
        self.clean_btn.clicked.connect(self.clean_selected)
        row.addWidget(self.clean_btn)
        restore_btn = QPushButton("↩ Quarantine / Restore")
        restore_btn.setProperty("class", "ghost")
        restore_btn.clicked.connect(self.show_quarantine)
        row.addWidget(restore_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.scan_progress = QProgressBar()
        self.scan_progress.setVisible(False)
        lay.addWidget(self.scan_progress)
        self.scan_summary = label("Press Scan Now to find junk files.")
        lay.addWidget(self.scan_summary)
        self.clean_table = QTableWidget(0, 5)
        self.clean_table.setHorizontalHeaderLabels(
            ["Clean", "Category", "Files", "Size", "Safety"])
        self.clean_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.clean_table)
        lay.addWidget(label("Safety: preview before cleaning • quarantine with restore • "
                            "personal folders and system files are never touched • "
                            "browser passwords/history are never scanned.", "muted"))
        return page

    def start_scan(self):
        self.scan_btn.setEnabled(False)
        self.scan_progress.setVisible(True)
        self.scan_progress.setRange(0, 0)
        self.scan_summary.setText("Scanning your PC…")

        def work():
            results = []
            for target in default_windows_targets():
                if is_blocked_path(target.path):
                    continue
                result = scan_target(target)
                results.append((target, result))
            return results

        def done(results):
            self.scan_btn.setEnabled(True)
            self.scan_progress.setVisible(False)
            self._scan_pairs = results
            self.scan_results = [r.to_dict() for _t, r in results]
            self.junk_bytes = sum(r.total_bytes for _t, r in results)
            self.clean_table.setRowCount(len(results))
            for i, (target, result) in enumerate(results):
                check = QCheckBox()
                check.setChecked(result.total_bytes > 0 and target.category == "safe")
                self.clean_table.setCellWidget(i, 0, check)
                self.clean_table.setItem(i, 1, QTableWidgetItem(target.label))
                self.clean_table.setItem(i, 2, QTableWidgetItem(str(result.file_count)))
                self.clean_table.setItem(i, 3, QTableWidgetItem(fmt_bytes(result.total_bytes)))
                self.clean_table.setItem(i, 4, QTableWidgetItem(
                    "✓ Safe" if target.category == "safe" else "⚠ Check first"))
            total_files = sum(r.file_count for _t, r in results)
            self.scan_summary.setText(
                f"Junk found: {fmt_bytes(self.junk_bytes)} in {total_files} files. "
                "Tick categories, then Clean Selected.")
            self.settings["last_scan_at"] = int(__import__("time").time())
            save_settings(self.settings)
            log_activity(f"Scan found {fmt_bytes(self.junk_bytes)} junk")
            self.refresh_dashboard()

        self.run_async(work, done)

    def clean_selected(self):
        pairs = getattr(self, "_scan_pairs", [])
        if not pairs:
            QMessageBox.information(self, "WinCare Pro", "Run a scan first.")
            return
        chosen = []
        for i, (target, result) in enumerate(pairs):
            widget = self.clean_table.cellWidget(i, 0)
            if isinstance(widget, QCheckBox) and widget.isChecked() and result.total_bytes > 0:
                chosen.append(target)
        if not chosen:
            QMessageBox.information(self, "WinCare Pro", "Tick at least one category.")
            return
        min_age = int(self.settings.get("temp_min_age_days", 1))

        def collect():
            items, roots = [], []
            for target in chosen:
                age = min_age if target.key in ("user_temp", "windows_temp") else 0
                items.extend(collect_items(target, min_age_days=age))
                roots.extend(target_roots(target))
            return items, roots

        def preview(collected):
            items, roots = collected
            total = sum(i.size for i in items)
            names = "\n".join(f"• {t.label}" for t in chosen)
            answer = QMessageBox.question(
                self, "Confirm clean",
                f"Move {len(items)} files ({fmt_bytes(total)}) to quarantine?\n\n{names}\n\n"
                "Nothing is permanently deleted. You can restore from "
                "Quarantine / Restore for "
                f"{self.settings.get('quarantine_retention_days', 30)} days.")
            if answer != QMessageBox.Yes:
                return

            def do_clean():
                return quarantine_items(items, allowed_roots=roots)

            def cleaned(result):
                self.settings["total_freed_bytes"] = (
                    int(self.settings.get("total_freed_bytes", 0)) + result["freed_bytes"])
                self.settings["last_clean_at"] = int(__import__("time").time())
                save_settings(self.settings)
                QMessageBox.information(
                    self, "WinCare Pro",
                    f"Cleaned {result['moved']} files, freed {fmt_bytes(result['freed_bytes'])}.\n"
                    f"Skipped {result['skipped']} locked/protected files.")
                self.start_scan()

            self.run_async(do_clean, cleaned)

        self.run_async(collect, preview)

    def show_quarantine(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Quarantine / Restore")
        dialog.resize(720, 440)
        lay = QVBoxLayout(dialog)
        entries = quarantine_entries()
        table = QTableWidget(len(entries), 4)
        table.setHorizontalHeaderLabels(["Original file", "Size", "Category", ""])
        table.horizontalHeader().setStretchLastSection(True)
        for i, entry in enumerate(entries):
            table.setItem(i, 0, QTableWidgetItem(entry["original"]))
            table.setItem(i, 1, QTableWidgetItem(fmt_bytes(entry.get("size", 0))))
            table.setItem(i, 2, QTableWidgetItem(entry.get("target_label", "")))
            btn = QPushButton("Restore")
            btn.clicked.connect(lambda _=False, eid=entry["id"]: (
                restore_entry(eid), dialog.accept(),
                QMessageBox.information(self, "WinCare Pro", "File restored.")))
            table.setCellWidget(i, 3, btn)
        lay.addWidget(table if entries else label("Quarantine is empty."))
        purge = QPushButton("Purge expired entries now")
        purge.setProperty("class", "ghost")
        purge.clicked.connect(lambda: (
            purge_expired(int(self.settings.get("quarantine_retention_days", 30))),
            dialog.accept()))
        lay.addWidget(purge)
        dialog.exec()

    # ------------------------------------------------------------ RAM
    def _page_ram(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label(
            "See exactly what uses your RAM. 🔴 Essential = do not close.  "
            "🟡 Keep if using = closing may lose unsaved work.  "
            "🟢 Unnecessary = safe to close, no problem.  "
            "⚪ Unknown = check first. Closing an app only frees RAM — it "
            "does NOT delete or uninstall it (uninstall is in App Manager). "
            "“RAM boosters” that force-free memory only make Windows "
            "reload it from disk.", "muted"))
        self.ram_summary = label("Loading…", "h2")
        lay.addWidget(self.ram_summary)
        cards = QHBoxLayout()
        self.ram_cards = {}
        for key, title in (("safe", "🟢 Unnecessary — safe to close"),
                           ("essential", "🔴 Essential — do not close"),
                           ("keep", "🟡 Keep if using")):
            c = card()
            c.layout().addWidget(label(title, "muted"))
            value = label("—", "big")
            c.layout().addWidget(value)
            self.ram_cards[key] = value
            cards.addWidget(c)
        lay.addLayout(cards)
        row = QHBoxLayout()
        self.ram_filter = QComboBox()
        self.ram_filter.addItems(
            ["All", "🟢 Unnecessary", "🟡 Keep if using",
             "🔴 Essential", "⚪ Unknown"])
        self.ram_filter.currentTextChanged.connect(self._render_ram)
        row.addWidget(self.ram_filter)
        refresh = QPushButton("↻ Refresh list")
        refresh.clicked.connect(self.refresh_ram)
        row.addWidget(refresh)
        self.ram_close_btn = QPushButton("Close selected app")
        self.ram_close_btn.clicked.connect(self.close_selected_process)
        row.addWidget(self.ram_close_btn)
        self.ram_safe_btn = QPushButton("🟢 Close all unnecessary apps")
        self.ram_safe_btn.setProperty("class", "green")
        self.ram_safe_btn.clicked.connect(self._close_unnecessary)
        row.addWidget(self.ram_safe_btn)
        trim = QPushButton("Refresh memory (advanced)")
        trim.setProperty("class", "ghost")
        trim.clicked.connect(self.trim_memory)
        row.addWidget(trim)
        row.addStretch(1)
        lay.addLayout(row)
        self.process_table = QTableWidget(0, 5)
        self.process_table.setHorizontalHeaderLabels(
            ["App", "Recommendation", "Why", "Processes", "RAM"])
        header = self.process_table.horizontalHeader()
        for col, width in ((0, 200), (1, 250), (3, 90), (4, 95)):
            header.setSectionResizeMode(col, QHeaderView.Fixed)
            self.process_table.setColumnWidth(col, width)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        self.process_table.setSelectionBehavior(QTableWidget.SelectRows)
        lay.addWidget(self.process_table)
        self._processes = []
        return page

    def refresh_ram(self):
        info = system_info()
        self.ram_summary.setText(
            f"RAM used {info.get('ram_used_percent', '—')}%  •  "
            f"Available {info.get('ram_available_gb', '—')} GB of "
            f"{info.get('ram_total_gb', '—')} GB")
        self._processes = annotate_processes(top_processes(40))
        self._render_ram()

    def _render_ram(self):
        rows = list(getattr(self, "_processes", []))
        counts = {level: sum(1 for r in rows
                              if r["recommendation"] == level)
                  for level in (ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN)}
        safe = unnecessary_processes(rows)
        safe_mb = sum(r["mb"] for r in safe)
        self.ram_cards["safe"].setText(
            f"{len(safe)} apps • {fmt_bytes(safe_mb * 2**20)}")
        self.ram_cards["essential"].setText(str(counts[ESSENTIAL]))
        self.ram_cards["keep"].setText(str(counts[RECOMMENDED]))
        self.ram_safe_btn.setEnabled(bool(safe))
        mode = self.ram_filter.currentText()
        level_of = {"🟢 Unnecessary": SAFE, "🟡 Keep if using": RECOMMENDED,
                    "🔴 Essential": ESSENTIAL, "⚪ Unknown": UNKNOWN}
        shown = [r for r in rows
                 if mode == "All" or r["recommendation"] == level_of.get(mode)]
        # Unnecessary first (the actionable ones), then by RAM use.
        order = {SAFE: 0, RECOMMENDED: 1, UNKNOWN: 2, ESSENTIAL: 3}
        shown.sort(key=lambda r: (order.get(r["recommendation"], 2), -r["mb"]))
        badge_colors = {ESSENTIAL: "#7f1d1d", RECOMMENDED: "#713f12",
                        SAFE: "#14532d", UNKNOWN: "#334155"}
        self.process_table.clearContents()  # drop stale badge widgets
        self.process_table.setRowCount(len(shown))
        for i, row in enumerate(shown):
            name_item = QTableWidgetItem(
                row["name"] + ("  🔒" if row["protected"] else ""))
            name_item.setData(Qt.UserRole, row["name"])
            if row["protected"]:
                name_item.setToolTip("Protected — WinCare will not close it")
            self.process_table.setItem(i, 0, name_item)
            badge = QLabel(PROCESS_BADGES[row["recommendation"]])
            badge.setStyleSheet(
                f"background:{badge_colors[row['recommendation']]};color:white;"
                "border-radius:8px;padding:4px 8px;font-weight:700;")
            self.process_table.setCellWidget(i, 1, badge)
            why_item = QTableWidgetItem(row["reason"])
            why_item.setToolTip(row["reason"])
            self.process_table.setItem(i, 2, why_item)
            self.process_table.setItem(i, 3, QTableWidgetItem(str(row["count"])))
            self.process_table.setItem(
                i, 4, QTableWidgetItem(fmt_bytes(row["mb"] * 2**20)))

    def close_selected_process(self):
        row = self.process_table.currentRow()
        if row < 0 or self.process_table.item(row, 0) is None:
            return
        name = self.process_table.item(row, 0).data(Qt.UserRole)
        advice = classify_process(name)
        if advice.level == ESSENTIAL or advice.protected:
            QMessageBox.warning(
                self, "WinCare Pro",
                f"🔒 {name} is essential — WinCare will not close it.\n\n"
                f"{advice.reason}")
            return
        warn = ("Unsaved work or open tabs may be lost."
                if advice.level == RECOMMENDED else
                "It can be reopened anytime; nothing is deleted.")
        if QMessageBox.question(
                self, "Close app",
                f"Close all {name} processes?\n\n{advice.badge}\n"
                f"{advice.reason}\n{warn}") != QMessageBox.Yes:
            return
        if close_process(name):
            log_activity(f"Closed {name}")
        else:
            QMessageBox.warning(self, "WinCare Pro",
                                f"{name} is protected or could not be closed.")
        self.refresh_ram()

    def _close_unnecessary(self):
        targets = unnecessary_processes(getattr(self, "_processes", []))
        if not targets:
            QMessageBox.information(
                self, "WinCare Pro",
                "No 🟢 Unnecessary apps are running. Nothing to close — "
                "your RAM is already lean.")
            return
        total_mb = sum(r["mb"] for r in targets)
        names = "\n".join(
            f"• {r['name']} ({fmt_bytes(r['mb'] * 2**20)})"
            for r in targets[:15])
        more = f"\n… and {len(targets) - 15} more" if len(targets) > 15 else ""
        if QMessageBox.question(
                self, "Close unnecessary apps",
                f"Close these {len(targets)} 🟢 Unnecessary apps and free "
                f"about {fmt_bytes(total_mb * 2**20)} RAM?\n\n"
                f"{names}{more}\n\n"
                "🔴 Essential, 🟡 Keep-if-using and ⚪ Unknown apps are "
                "not touched. Closing does not delete or uninstall "
                "anything — every app can be reopened anytime."
        ) != QMessageBox.Yes:
            return
        done = [r["name"] for r in targets if close_process(r["name"])]
        log_activity(f"Closed {len(done)} unnecessary apps "
                     f"(~{fmt_bytes(total_mb * 2**20)} RAM)")
        QMessageBox.information(
            self, "WinCare Pro",
            f"Closed {len(done)} of {len(targets)} unnecessary apps. "
            "RAM is freed; nothing was deleted.")
        self.refresh_ram()

    def trim_memory(self):
        if QMessageBox.question(
                self, "Refresh memory",
                "Trim every app's working set? Free RAM rises briefly, then apps "
                "reload from disk and the PC may feel slower for a minute.") != QMessageBox.Yes:
            return
        result = refresh_memory()
        QMessageBox.information(self, "WinCare Pro",
                                result.get("message") or
                                f"Trimmed {result['trimmed']} processes. Available RAM "
                                f"{result['available_before_gb']} GB → {result['available_after_gb']} GB.")
        self.refresh_ram()

    # ------------------------------------------------------------ apps
    def _page_apps(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        row = QHBoxLayout()
        self.app_search = QLineEdit()
        self.app_search.setPlaceholderText("Search apps…")
        self.app_search.textChanged.connect(self._render_apps)
        row.addWidget(self.app_search)
        self.app_filter = QComboBox()
        self.app_filter.addItems(["All Apps", "Unused (90+ days)", "Large Apps"])
        self.app_filter.currentTextChanged.connect(self._render_apps)
        row.addWidget(self.app_filter)
        refresh = QPushButton("↻ Refresh")
        refresh.clicked.connect(self.refresh_apps)
        row.addWidget(refresh)
        lay.addLayout(row)
        self.app_summary = label("Loading installed apps…", "muted")
        lay.addWidget(self.app_summary)
        self.app_table = QTableWidget(0, 5)
        self.app_table.setHorizontalHeaderLabels(
            ["App Name", "Publisher", "Size", "Last Used (est.)", "Action"])
        self.app_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.app_table)
        lay.addWidget(label("Last used is an estimate from file access time and can be "
                            "wrong. Uninstall always runs the app's own uninstaller.", "muted"))
        startup_btn = QPushButton("🚀 Manage Startup →")
        startup_btn.clicked.connect(lambda: self.show_page(4))
        lay.addWidget(startup_btn)
        self._apps = []
        return page

    def refresh_apps(self):
        def done(apps):
            self._apps = apps
            if not IS_WINDOWS:
                self.app_summary.setText("Installed-app list is read from the "
                                         "Windows registry — available on Windows.")
            self._render_apps()

        self.run_async(installed_apps, done)

    def _render_apps(self):
        apps = list(getattr(self, "_apps", []))
        query = self.app_search.text().lower() if hasattr(self, "app_search") else ""
        if query:
            apps = [a for a in apps if query in a.name.lower()]
        mode = self.app_filter.currentText() if hasattr(self, "app_filter") else "All Apps"
        if mode.startswith("Unused"):
            apps = unused_apps(apps, 90)
        elif mode.startswith("Large"):
            apps = sorted(apps, key=lambda a: -(a.size_mb or 0))
        total_mb = sum(a.size_mb or 0 for a in self._apps)
        self.app_summary.setText(
            f"{len(self._apps)} installed apps • {fmt_bytes(total_mb * 2**20)} total • "
            f"{len(unused_apps(self._apps, 90))} unused 90+ days (estimated)")
        self.app_table.setRowCount(len(apps))
        for i, app in enumerate(apps):
            self.app_table.setItem(i, 0, QTableWidgetItem(app.name))
            self.app_table.setItem(i, 1, QTableWidgetItem(app.publisher))
            self.app_table.setItem(i, 2, QTableWidgetItem(
                fmt_bytes(app.size_mb * 2**20) if app.size_mb else "—"))
            self.app_table.setItem(i, 3, QTableWidgetItem(
                f"{app.days_unused_estimate} days ago" if app.days_unused_estimate is not None
                else "Unknown"))
            btn = QPushButton("Uninstall")
            btn.setEnabled(bool(app.uninstall_command))
            btn.clicked.connect(lambda _=False, a=app: self._uninstall(a))
            self.app_table.setCellWidget(i, 4, btn)

    def _uninstall(self, app):
        if QMessageBox.question(self, "Uninstall",
                                f"Run the uninstaller for {app.name}?") != QMessageBox.Yes:
            return
        if launch_uninstall(app):
            log_activity(f"Started uninstaller: {app.name}")
            QMessageBox.information(self, "WinCare Pro",
                                    "Uninstaller started. Refresh the list when it finishes.")
        else:
            QMessageBox.warning(self, "WinCare Pro", "Could not start the uninstaller.")


    # ------------------------------------------------------------ startup
    def _page_startup(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label(
            "Programs that start automatically when Windows starts. "
            "🔴 Essential = keep ON.  🟡 Recommended = keep ON if you use it.  "
            "🟢 Safe to OFF = turning off causes no problem.  "
            "⚪ Unknown = check before turning off. "
            "Switching OFF is reversible and deletes nothing.", "muted"))
        cards = QHBoxLayout()
        self.startup_cards = {}
        for key, title in (("essential", "🔴 Essential — keep ON"),
                           ("safe", "🟢 Safe to turn OFF"),
                           ("on", "Currently ON")):
            c = card()
            c.layout().addWidget(label(title, "muted"))
            value = label("—", "big")
            c.layout().addWidget(value)
            self.startup_cards[key] = value
            cards.addWidget(c)
        lay.addLayout(cards)
        row = QHBoxLayout()
        self.startup_filter = QComboBox()
        self.startup_filter.addItems(
            ["All", "🔴 Essential", "🟡 Recommended", "🟢 Safe to OFF",
             "⚪ Unknown"])
        self.startup_filter.currentTextChanged.connect(self._render_startup)
        row.addWidget(self.startup_filter)
        refresh = QPushButton("↻ Refresh")
        refresh.clicked.connect(self.refresh_startup)
        row.addWidget(refresh)
        self.startup_safe_btn = QPushButton("🟢 Turn OFF all safe ones")
        self.startup_safe_btn.setProperty("class", "green")
        self.startup_safe_btn.clicked.connect(self._turn_off_safe_startup)
        row.addWidget(self.startup_safe_btn)
        lay.addLayout(row)
        self.startup_summary = label("Loading startup programs…", "muted")
        lay.addWidget(self.startup_summary)
        self.startup_table = QTableWidget(0, 6)
        self.startup_table.setHorizontalHeaderLabels(
            ["On", "Name", "Recommendation", "Why", "Type", "RAM now"])
        header = self.startup_table.horizontalHeader()
        for col, width in ((0, 46), (1, 210), (2, 205), (4, 80), (5, 95)):
            header.setSectionResizeMode(col, QHeaderView.Fixed)
            self.startup_table.setColumnWidth(col, width)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        lay.addWidget(self.startup_table)
        self._startups = []
        self._startup_ram = {}
        return page

    def refresh_startup(self):
        def work():
            ram = {}
            for proc in top_processes(200):
                ram[proc["name"].lower()] = proc["mb"]
            return startup_items(), ram

        def done(result):
            self._startups, self._startup_ram = result
            if not IS_WINDOWS:
                self.startup_summary.setText(
                    "Startup list is read from the Windows registry — "
                    "available on Windows.")
            self._render_startup()

        self.run_async(work, done)

    def _render_startup(self):
        items = list(getattr(self, "_startups", []))
        counts = {level: sum(1 for i in items if i.recommendation == level)
                  for level in (ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN)}
        self.startup_cards["essential"].setText(str(counts[ESSENTIAL]))
        self.startup_cards["safe"].setText(
            str(len(safe_to_disable(items))) + " still ON")
        self.startup_cards["on"].setText(
            f"{sum(1 for i in items if i.enabled)} of {len(items)}")
        if IS_WINDOWS:
            self.startup_summary.setText(
                f"{len(items)} startup programs • 🔴 {counts[ESSENTIAL]} essential • "
                f"🟡 {counts[RECOMMENDED]} recommended • 🟢 {counts[SAFE]} safe to OFF • "
                f"⚪ {counts[UNKNOWN]} unknown")
        mode = self.startup_filter.currentText()
        level_of = {"🔴 Essential": ESSENTIAL, "🟡 Recommended": RECOMMENDED,
                    "🟢 Safe to OFF": SAFE, "⚪ Unknown": UNKNOWN}
        shown = [i for i in items
                 if mode == "All" or i.recommendation == level_of.get(mode)]
        order = {ESSENTIAL: 0, SAFE: 1, RECOMMENDED: 2, UNKNOWN: 3}
        shown.sort(key=lambda i: (order.get(i.recommendation, 3),
                                  not i.enabled, i.name.lower()))
        badge_colors = {ESSENTIAL: "#7f1d1d", RECOMMENDED: "#713f12",
                        SAFE: "#14532d", UNKNOWN: "#334155"}
        self.startup_table.setRowCount(len(shown))
        for r, item in enumerate(shown):
            check = QCheckBox()
            check.setChecked(item.enabled)
            check.setEnabled(not item.protected)
            check.setToolTip("Protected — cannot be turned OFF"
                             if item.protected else "Turn this startup program ON/OFF")
            check.toggled.connect(
                lambda on, it=item: self._toggle_startup(it, on))
            self.startup_table.setCellWidget(r, 0, check)
            name_item = QTableWidgetItem(
                item.name + ("  🔒" if item.protected else ""))
            name_item.setToolTip(item.exe or item.command)
            self.startup_table.setItem(r, 1, name_item)
            badge = QLabel(BADGES[item.recommendation])
            badge.setStyleSheet(
                f"background:{badge_colors[item.recommendation]};color:white;"
                "border-radius:8px;padding:4px 8px;font-weight:700;")
            self.startup_table.setCellWidget(r, 2, badge)
            why_item = QTableWidgetItem(item.reason)
            why_item.setToolTip(item.reason)
            self.startup_table.setItem(r, 3, why_item)
            self.startup_table.setItem(r, 4, QTableWidgetItem(item.kind))
            exe_name = item.exe.replace("\\", "/").rsplit("/", 1)[-1].lower() if item.exe else ""
            mb = self._startup_ram.get(exe_name)
            self.startup_table.setItem(
                r, 5, QTableWidgetItem(fmt_bytes(mb * 2**20) if mb else "—"))

    def _toggle_startup(self, item, on: bool):
        if item.protected:
            return
        if set_startup_enabled(item, on):
            log_activity(f"Startup {'ON' if on else 'OFF'}: {item.name}")
            self._render_startup()
        else:
            QMessageBox.warning(
                self, "WinCare Pro",
                f"Could not change {item.name}. It may need administrator rights.")
            self.refresh_startup()

    def _turn_off_safe_startup(self):
        targets = safe_to_disable(getattr(self, "_startups", []))
        if not targets:
            QMessageBox.information(
                self, "WinCare Pro",
                "No 🟢 Safe-to-OFF startup programs are currently ON. "
                "Nothing to do — your PC is already lean.")
            return
        names = "\n".join(f"• {i.name}" for i in targets[:15])
        more = f"\n… and {len(targets) - 15} more" if len(targets) > 15 else ""
        if QMessageBox.question(
                self, "Turn OFF safe startup programs",
                f"Turn OFF these {len(targets)} 🟢 Safe-to-OFF programs?\n\n"
                f"{names}{more}\n\n"
                "🔴 Essential, 🟡 Recommended and ⚪ Unknown programs are "
                "not touched. You can turn any of them back ON here anytime."
        ) != QMessageBox.Yes:
            return
        done = sum(1 for i in targets if set_startup_enabled(i, False))
        log_activity(f"Turned OFF {done} safe startup programs")
        QMessageBox.information(
            self, "WinCare Pro",
            f"Turned OFF {done} of {len(targets)} safe startup programs. "
            "Windows will start faster next time.")
        self.refresh_startup()

    # ------------------------------------------------------------ drive
    def _page_drive(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label("Drive Overview", "h2"))
        self.drive_table = QTableWidget(0, 4)
        self.drive_table.setHorizontalHeaderLabels(["Drive", "Total", "Used", "Free"])
        self.drive_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.drive_table)
        lay.addWidget(label("Duplicate Finder", "h2"))
        lay.addWidget(label("Finds identical files by content hash. One copy is always "
                            "kept; chosen copies move to quarantine, never permanent delete.", "muted"))
        row = QHBoxLayout()
        self.dup_folder = QLineEdit(str(Path.home() / "Downloads"))
        row.addWidget(self.dup_folder)
        browse = QPushButton("Browse…")
        browse.setProperty("class", "ghost")
        browse.clicked.connect(self._browse_dup_folder)
        row.addWidget(browse)
        self.dup_min_mb = QSpinBox()
        self.dup_min_mb.setRange(1, 10240)
        self.dup_min_mb.setValue(10)
        self.dup_min_mb.setSuffix(" MB min")
        row.addWidget(self.dup_min_mb)
        find_btn = QPushButton("🔍 Find Duplicates")
        find_btn.setProperty("class", "green")
        find_btn.clicked.connect(self.find_dups)
        row.addWidget(find_btn)
        lay.addLayout(row)
        self.dup_summary = label("")
        lay.addWidget(self.dup_summary)
        self.dup_table = QTableWidget(0, 3)
        self.dup_table.setHorizontalHeaderLabels(["Quarantine copy", "File", "Size"])
        self.dup_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.dup_table)
        clean_dup = QPushButton("🧹 Quarantine Selected Copies")
        clean_dup.clicked.connect(self.clean_dups)
        lay.addWidget(clean_dup)
        self._dup_rows: list[tuple[str, int]] = []
        return page

    def refresh_drive(self):
        rows = drives()
        self.drive_table.setRowCount(len(rows))
        for i, d in enumerate(rows):
            self.drive_table.setItem(i, 0, QTableWidgetItem(d["root"]))
            self.drive_table.setItem(i, 1, QTableWidgetItem(fmt_bytes(d["total_bytes"])))
            self.drive_table.setItem(i, 2, QTableWidgetItem(fmt_bytes(d["used_bytes"])))
            self.drive_table.setItem(i, 3, QTableWidgetItem(
                f"{fmt_bytes(d['free_bytes'])} ({d['free_percent']}%)"))

    def _browse_dup_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose folder to scan")
        if folder:
            self.dup_folder.setText(folder)

    def find_dups(self):
        folder = self.dup_folder.text().strip()
        min_size = self.dup_min_mb.value() * 1024 * 1024
        self.dup_summary.setText("Scanning for duplicates…")

        def done(groups):
            self._dup_rows = []
            for group in groups:
                for path in group.removable:
                    self._dup_rows.append((path, group.size))
            self.dup_table.setRowCount(len(self._dup_rows))
            for i, (path, size) in enumerate(self._dup_rows):
                check = QCheckBox()
                check.setChecked(True)
                self.dup_table.setCellWidget(i, 0, check)
                self.dup_table.setItem(i, 1, QTableWidgetItem(path))
                self.dup_table.setItem(i, 2, QTableWidgetItem(fmt_bytes(size)))
            reclaim = sum(g.reclaimable_bytes for g in groups)
            self.dup_summary.setText(
                f"{len(groups)} duplicate groups, {len(self._dup_rows)} extra copies, "
                f"{fmt_bytes(reclaim)} reclaimable. One copy of each file is always kept.")

        self.run_async(lambda: find_duplicates([folder], min_size=min_size), done)

    def clean_dups(self):
        items = []
        for i, (path, size) in enumerate(self._dup_rows):
            widget = self.dup_table.cellWidget(i, 0)
            if isinstance(widget, QCheckBox) and widget.isChecked():
                items.append(CleanItem(path, size, "duplicates", "Duplicate copies"))
        if not items:
            QMessageBox.information(self, "WinCare Pro", "Select at least one copy.")
            return
        total = sum(i.size for i in items)
        if QMessageBox.question(
                self, "Confirm",
                f"Move {len(items)} duplicate copies ({fmt_bytes(total)}) to quarantine?\n"
                "One copy of every file stays. Restore anytime from PC Cleaner → "
                "Quarantine / Restore.") != QMessageBox.Yes:
            return
        result = quarantine_items(items, allowed_roots=None)
        QMessageBox.information(self, "WinCare Pro",
                                f"Quarantined {result['moved']} copies, "
                                f"freed {fmt_bytes(result['freed_bytes'])}.")
        self.find_dups()

    # ------------------------------------------------------------ health
    def _page_health(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        row = QHBoxLayout()
        self.health_ring = RingWidget()
        row.addWidget(self.health_ring)
        texts = QVBoxLayout()
        self.health_title = label("PC Health", "h2")
        self.health_detail = label("", "muted")
        texts.addWidget(self.health_title)
        texts.addWidget(self.health_detail)
        run_btn = QPushButton("🔍 Run Health Check")
        run_btn.setProperty("class", "green")
        run_btn.clicked.connect(lambda: (self.show_page(1), self.start_scan()))
        texts.addWidget(run_btn)
        row.addLayout(texts)
        lay.addLayout(row)
        self.health_checks = label("")
        checks_card = card()
        checks_card.layout().addWidget(label("Detailed Check Results", "h2"))
        checks_card.layout().addWidget(self.health_checks)
        lay.addWidget(checks_card)
        self.system_label = label("", "muted")
        sys_card = card()
        sys_card.layout().addWidget(label("System Information", "h2"))
        sys_card.layout().addWidget(self.system_label)
        lay.addWidget(sys_card)
        lay.addStretch(1)
        return page

    def refresh_health(self):
        info = system_info()
        drive_list = drives()
        free_pct = drive_list[0]["free_percent"] if drive_list else 100
        startups = startup_items() if IS_WINDOWS else []
        apps = installed_apps() if IS_WINDOWS else []
        score = health_score(
            junk_bytes=self.junk_bytes,
            disk_free_percent=free_pct,
            ram_used_percent=info.get("ram_used_percent") or 0,
            startup_enabled=sum(1 for s in startups if s.enabled),
            unused_apps=len(unused_apps(apps, 90)),
        )
        self.health_ring.set_score(score["score"])
        self.health_title.setText(f"Overall Health: {score['score']}% — {score['label']}")
        self.health_detail.setText(
            "Score formula: junk size, disk free %, RAM pressure, startup load, "
            "unused apps. " + (
                "No deductions." if not score["deductions"] else
                "Deductions: " + " • ".join(
                    f"{d['label']} (-{d['points']})" for d in score["deductions"])))
        self.health_checks.setText(
            f"✓ Junk files: {fmt_bytes(self.junk_bytes) if self.scan_results else 'not scanned yet'}\n"
            f"✓ Disk free: {free_pct}%\n"
            f"✓ RAM used: {info.get('ram_used_percent', '—')}%\n"
            f"✓ CPU used: {info.get('cpu_percent', '—')}%\n"
            f"✓ Startup programs enabled: {sum(1 for s in startups if s.enabled) if IS_WINDOWS else 'Windows only'}\n"
            f"✓ Unused apps (90+ days, est.): {len(unused_apps(apps, 90)) if IS_WINDOWS else 'Windows only'}")
        self.system_label.setText(
            f"OS: {info.get('os')} ({info.get('machine')})\n"
            f"Processor: {info.get('processor')}\n"
            f"Installed memory: {info.get('ram_total_gb', '—')} GB\n"
            f"Battery: {info.get('battery_percent', '—')}%"
            f"{' (plugged in)' if info.get('plugged') else ''}")

    # ------------------------------------------------------------ mobile
    def _page_mobile(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label("Control this Windows PC from your Android phone — mouse, "
                            "keyboard, scroll and live screen, on your home Wi-Fi.", "muted"))
        status_card = card()
        self.mobile_status = label("Server is off.", "h2")
        status_card.layout().addWidget(self.mobile_status)
        row = QHBoxLayout()
        self.server_btn = QPushButton("▶ Turn On Mobile Control")
        self.server_btn.setProperty("class", "green")
        self.server_btn.clicked.connect(self.toggle_server)
        row.addWidget(self.server_btn)
        self.pair_btn = QPushButton("🔢 Show Pairing Code")
        self.pair_btn.clicked.connect(self.show_pairing_code)
        row.addWidget(self.pair_btn)
        row.addStretch(1)
        status_card.layout().addLayout(row)
        self.pair_label = label(
            "Pairing: turn the server on, tap Show Pairing Code, then enter the "
            "6-digit code in the WinCare Pro Android app within 5 minutes. "
            "Each phone gets its own revocable token — no password, no internet link.",
            "muted")
        status_card.layout().addWidget(self.pair_label)
        lay.addWidget(status_card)
        lay.addWidget(label("Paired Devices", "h2"))
        self.device_table = QTableWidget(0, 3)
        self.device_table.setHorizontalHeaderLabels(["Device", "Paired", ""])
        self.device_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.device_table)
        lay.addWidget(label("Safety: the server only runs while turned on here, accepts "
                            "paired devices only, and every device can be revoked. "
                            "Keep it on your home Wi-Fi.", "muted"))
        # ---- two-way file transfer ----
        ft_card = card()
        ft_card.layout().addWidget(label("📤 Send Files (phone ⇄ PC)", "h2"))
        ft_card.layout().addWidget(label(
            "Send any file from this PC to your phone, or from the phone "
            "(Send Files icon in the app) to this PC. Direct on your home "
            "Wi-Fi — no cloud. Files from the phone land in "
            f"{ft.received_dir()}; files to the phone land in Downloads/WinCare.",
            "muted"))
        send_row = QHBoxLayout()
        self.send_device_combo = QComboBox()
        send_row.addWidget(self.send_device_combo, 1)
        self.send_files_btn = QPushButton("📤 Send file to phone")
        self.send_files_btn.setProperty("class", "green")
        self.send_files_btn.clicked.connect(self.send_files_to_phone)
        send_row.addWidget(self.send_files_btn)
        open_folder_btn = QPushButton("📂 Open received folder")
        open_folder_btn.setProperty("class", "ghost")
        open_folder_btn.clicked.connect(self.open_received_folder)
        send_row.addWidget(open_folder_btn)
        ft_card.layout().addLayout(send_row)
        self.transfer_status = label("No transfers yet.", "muted")
        ft_card.layout().addWidget(self.transfer_status)
        self.transfer_bar = QProgressBar()
        self.transfer_bar.setRange(0, 100)
        self.transfer_bar.setValue(0)
        ft_card.layout().addWidget(self.transfer_bar)
        ft_card.layout().addWidget(label("Received from phone", "h2"))
        self.received_list = QListWidget()
        self.received_list.setMaximumHeight(150)
        ft_card.layout().addWidget(self.received_list)
        lay.addWidget(ft_card)
        lay.addStretch(1)
        # Live transfer progress (polled; transfer itself is never slowed).
        self._transfer_timer = QTimer(self)
        self._transfer_timer.setInterval(500)
        self._transfer_timer.timeout.connect(self.refresh_transfers)
        self._transfer_timer.start()
        return page

    def send_files_to_phone(self):
        devices = self.server.pairing.devices()
        if not devices:
            QMessageBox.information(
                self, "WinCare Pro",
                "Pair your phone first (Show Pairing Code), then send files.")
            return
        idx = max(0, self.send_device_combo.currentIndex())
        device = devices[min(idx, len(devices) - 1)]
        paths, _ = QFileDialog.getOpenFileNames(self, "Choose files to send to phone")
        if not paths:
            return
        if not self.server.running:
            self.toggle_server()
            if not self.server.running:
                return
        queued, errors = 0, []
        for path in paths:
            try:
                self.server.outgoing.queue(path, device["device_id"], device["name"])
                queued += 1
            except (ValueError, OSError) as exc:
                errors.append(str(exc))
        if queued:
            self.transfer_status.setText(
                f"Queued {queued} file(s) for {device['name']} — "
                "keep the WinCare Pro app open on the phone; download starts automatically.")
        if errors:
            QMessageBox.warning(self, "WinCare Pro", "\n".join(errors))
        self.refresh_transfers()

    def open_received_folder(self):
        folder = ft.ensure_received_dir()
        if IS_WINDOWS:
            os.startfile(str(folder))  # noqa: S606 - user's own folder
        else:
            webbrowser.open(folder.as_uri())

    def refresh_transfers(self):
        snap = self.server.tracker.snapshot()
        if snap["active"]:
            r = snap["active"][0]
            pct = int(100 * r["done"] / r["size"]) if r["size"] else 100
            speed = r["speed_bps"] / 1024**2
            eta = f" · ETA {int(r['eta_s'])}s" if r.get("eta_s") else ""
            arrow = "Receiving from" if r["direction"] == "to_pc" else "Sending to"
            self.transfer_status.setText(
                f"{arrow} {r['device']}: {r['name']} — {pct}% · "
                f"{fmt_bytes(r['done'])} / {fmt_bytes(r['size'])} · "
                f"{speed:.1f} MB/s{eta}")
            self.transfer_bar.setValue(pct)
        else:
            pending = self.server.outgoing.all_pending()
            if pending:
                names = ", ".join(p["name"] for p in pending[:3])
                self.transfer_status.setText(
                    f"Waiting for phone to download {len(pending)} file(s): {names}")
                self.transfer_bar.setValue(0)
            elif snap["recent"]:
                r = snap["recent"][0]
                secs = max(0.1, r.get("ended", r["started"]) - r["started"])
                speed = r["done"] / secs / 1024**2
                self.transfer_status.setText(
                    f"Last transfer {r['status']}: {r['name']} "
                    f"({fmt_bytes(r['done'])}, avg {speed:.1f} MB/s)")
                self.transfer_bar.setValue(100 if r["status"] == "done" else 0)
        self.received_list.clear()
        for row in ft.recent_received(8):
            self.received_list.addItem(f"{row['name']}  ·  {fmt_bytes(row['size'])}")

    def toggle_server(self):
        if self.server.running:
            self.server.stop()
            log_activity("Mobile Control server stopped")
        else:
            try:
                self.server.start()
            except OSError as exc:
                QMessageBox.warning(self, "WinCare Pro",
                                    f"Could not start server on port {self.server.port}: {exc}")
                return
            log_activity(f"Mobile Control server started on {lan_ip()}:{self.server.port}")
        self.refresh_mobile()
        self.refresh_dashboard()

    def show_pairing_code(self):
        if not self.server.running:
            self.toggle_server()
            if not self.server.running:
                return
        code = self.server.pairing.new_code()
        self.pair_label.setText(
            f"Pairing code:  {code}   (valid 5 minutes, one use)\n"
            f"In the Android app enter PC address {lan_ip()}  •  port {self.server.port}  •  code {code}")
        self.pair_label.setStyleSheet("font-size:17px;font-weight:800;")

    def refresh_mobile(self):
        self.mobile_status.setText(
            f"● Connected-ready: {lan_ip()}:{self.server.port}"
            if self.server.running else "Server is off.")
        self.server_btn.setText(
            "⏹ Turn Off Mobile Control" if self.server.running
            else "▶ Turn On Mobile Control")
        devices = self.server.pairing.devices()
        if hasattr(self, "send_device_combo"):
            current = self.send_device_combo.currentText()
            self.send_device_combo.clear()
            self.send_device_combo.addItems(
                [d["name"] or "Android phone" for d in devices] or ["(no paired phone)"])
            if current:
                i = self.send_device_combo.findText(current)
                if i >= 0:
                    self.send_device_combo.setCurrentIndex(i)
        self.device_table.setRowCount(len(devices))
        import datetime

        for i, device in enumerate(devices):
            self.device_table.setItem(i, 0, QTableWidgetItem(device["name"] or "Android phone"))
            paired = datetime.datetime.fromtimestamp(device["paired_at"]).strftime("%Y-%m-%d %H:%M")
            self.device_table.setItem(i, 1, QTableWidgetItem(paired))
            btn = QPushButton("Revoke")
            btn.clicked.connect(lambda _=False, did=device["device_id"]: (
                self.server.pairing.revoke(did), self.refresh_mobile()))
            self.device_table.setCellWidget(i, 2, btn)

    # ------------------------------------------------------------ settings
    def _page_settings(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label("Settings are stored outside the install folder, so updates "
                            "never lose them.", "muted"))
        form = card()
        fl = form.layout()
        fl.addWidget(label("Quarantine retention (days)", "h2"))
        self.set_retention = QSpinBox()
        self.set_retention.setRange(1, 365)
        self.set_retention.setValue(int(self.settings.get("quarantine_retention_days", 30)))
        fl.addWidget(self.set_retention)
        fl.addWidget(label("Only clean temp files older than (days)", "h2"))
        self.set_temp_age = QSpinBox()
        self.set_temp_age.setRange(0, 90)
        self.set_temp_age.setValue(int(self.settings.get("temp_min_age_days", 1)))
        fl.addWidget(self.set_temp_age)
        fl.addWidget(label("Mobile Control port", "h2"))
        self.set_port = QSpinBox()
        self.set_port.setRange(1024, 65535)
        self.set_port.setValue(int(self.settings.get("remote_port", 8765)))
        fl.addWidget(self.set_port)
        self.set_autostart = QCheckBox("Turn Mobile Control on when WinCare Pro starts")
        self.set_autostart.setChecked(bool(self.settings.get("remote_autostart")))
        fl.addWidget(self.set_autostart)
        self.set_scheduler = QCheckBox("Weekly scan reminder")
        self.set_scheduler.setChecked(bool(self.settings.get("scheduler_enabled")))
        fl.addWidget(self.set_scheduler)
        self.set_scheduler_day = QComboBox()
        self.set_scheduler_day.addItems(
            ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"])
        self.set_scheduler_day.setCurrentText(str(self.settings.get("scheduler_day", "Sunday")))
        fl.addWidget(self.set_scheduler_day)
        save = QPushButton("💾 Save Settings")
        save.setProperty("class", "green")
        save.clicked.connect(self.save_settings_ui)
        fl.addWidget(save)
        lay.addWidget(form)
        lay.addStretch(1)
        return page

    def save_settings_ui(self):
        self.settings.update({
            "quarantine_retention_days": self.set_retention.value(),
            "temp_min_age_days": self.set_temp_age.value(),
            "remote_port": self.set_port.value(),
            "remote_autostart": self.set_autostart.isChecked(),
            "scheduler_enabled": self.set_scheduler.isChecked(),
            "scheduler_day": self.set_scheduler_day.currentText(),
        })
        save_settings(self.settings)
        if self.set_port.value() != self.server.port and not self.server.running:
            self.server = RemoteServer(port=self.set_port.value())
        QMessageBox.information(self, "WinCare Pro", "Settings saved.")

    # ------------------------------------------------------------ about
    def _page_about(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.addWidget(label("About", "h1"))
        lay.addWidget(label(SUBTITLE, "muted"))
        columns = QHBoxLayout()
        left = QVBoxLayout()
        profile = card()
        photo = QLabel()
        raw = photo_bytes()
        if raw:
            pix = QPixmap()
            if pix.loadFromData(raw):
                photo.setPixmap(pix.scaled(
                    180, 180, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                photo.setAlignment(Qt.AlignCenter)
        profile.layout().addWidget(photo)
        profile.layout().addWidget(label(NAME_LINE, "h2"))
        profile.layout().addWidget(label(TITLE_LINE))
        profile.layout().addWidget(label(LOCATION_LINE, "muted"))
        socials = QHBoxLayout()
        for text, url, color in (
            ("f", SELLER["facebook"], "#1877f2"),
            ("ig", SELLER["instagram"], "#e1306c"),
            ("in", SELLER["linkedin"], "#0a66c2"),
            ("@", f"mailto:{SELLER['email']}", "#ea4335"),
            ("wa", SELLER["whatsapp"], "#25d366"),
        ):
            btn = QPushButton(text)
            btn.setStyleSheet(f"background:{color};border-radius:18px;padding:8px 12px;")
            btn.clicked.connect(lambda _=False, u=url: webbrowser.open(u))
            socials.addWidget(btn)
        profile.layout().addLayout(socials)
        left.addWidget(profile)
        bd = QFrame()
        bd.setStyleSheet("background:#047857;border-radius:14px;")
        bd_lay = QVBoxLayout(bd)
        bd_lay.addWidget(label("🇧🇩 Bangladesh", "h2"))
        bd_lay.addWidget(label(BANGLADESH_PANEL))
        left.addWidget(bd)
        left.addStretch(1)
        columns.addLayout(left, 1)

        right = QVBoxLayout()
        about_card = card()
        about_card.layout().addWidget(label("About Me", "h2"))
        for paragraph in ABOUT_ME:
            about_card.layout().addWidget(label(paragraph))
        right.addWidget(about_card)
        do_card = card()
        do_card.layout().addWidget(label("What I Do", "h2"))
        three = QHBoxLayout()
        for title, desc in WHAT_I_DO:
            sub = card()
            sub.layout().addWidget(label(title))
            sub.layout().addWidget(label(desc, "muted"))
            three.addWidget(sub)
        do_card.layout().addLayout(three)
        right.addWidget(do_card)
        roots = card()
        roots.layout().addWidget(label("My Roots", "h2"))
        roots.layout().addWidget(label(MY_ROOTS))
        right.addWidget(roots)
        touch = card()
        touch.layout().addWidget(label("Get in Touch", "h2"))
        for key, text, url in (
            ("Email", SELLER["email"], f"mailto:{SELLER['email']}"),
            ("WhatsApp", SELLER["phone"], SELLER["whatsapp"]),
            ("Location", SELLER["location"], SELLER["gbp"]),
            ("Website", SELLER["website"], SELLER["website"]),
        ):
            btn = QPushButton(f"{key}:  {text}")
            btn.setProperty("class", "ghost")
            btn.clicked.connect(lambda _=False, u=url: webbrowser.open(u))
            touch.layout().addWidget(btn)
        right.addWidget(touch)
        columns.addLayout(right, 2)
        lay.addLayout(columns)
        lay.addWidget(label(f"WinCare Pro {__version__} — free for everyone. "
                            "No license, no activation, all features unlocked.", "muted"))
        return page

    def closeEvent(self, event):
        if self.server.running:
            self.server.stop()
        super().closeEvent(event)


def main(argv: list[str] | None = None) -> int:
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("WinCare Pro")
    app.setStyleSheet(STYLE)
    window = MainWindow()
    if window.settings.get("remote_autostart"):
        try:
            window.server.start()
            window.refresh_mobile()
        except OSError:
            pass
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
