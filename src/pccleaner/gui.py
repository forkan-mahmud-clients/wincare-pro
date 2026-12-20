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
    CleanItem, collect_items, collect_items_with_stats, purge_expired,
    quarantine_entries, quarantine_items, restore_entry, target_roots,
)
from .core import (
    ScanResult, default_windows_targets, find_duplicates, is_blocked_path,
    scan_target,
)
from .health import health_score
from . import file_transfer as ft
from .remote_server import lan_ip
from .server_process import RemoteController
from .processes import (
    PROCESS_BADGES, annotate_processes, classify_process,
    unnecessary_processes,
)
from .startup import BADGES, ESSENTIAL, RECOMMENDED, SAFE, UNKNOWN, safe_to_disable
from .storage import load_settings, log_activity, recent_activity, save_settings
from .windows_api import (
    IS_WINDOWS, close_process, drives, installed_apps, is_admin,
    execute_force_uninstall, launch_uninstall, refresh_memory,
    restart_as_admin, running_pieces, set_startup_enabled,
    startup_items, startup_registry_entries, stop_running_pieces,
    system_info,
    top_processes,
)

# Plain-words explanation per cleaner category: what happens if cleaned.
# Everything moves to quarantine first and can be restored either way.
CLEAN_EXPLANATIONS = {
    "user_temp": "Temporary files apps left behind. Safe to clean; "
                 "anything still needed is recreated.",
    "windows_temp": "Windows temporary files. Safe to clean; "
                    "recreated automatically when needed.",
    "update_cache": "Downloaded Windows Update files. Windows may "
                    "re-download them; only clean if you are not "
                    "mid-update.",
    "crash_dumps": "Crash report files. Safe to clean; only useful "
                   "for diagnosing past crashes.",
    "thumb_cache": "Thumbnail pictures for Explorer. They rebuild "
                   "themselves automatically.",
    "crash_reports": "App crash report files. Safe to clean.",
    "delivery_opt": "Windows Update sharing cache. It rebuilds itself; "
                    "this folder needs Administrator permission.",
    "recent_docs_cache": "Clears the Recent items shortcut list only. "
                         "Your documents themselves are never touched.",
    "wer_user": "Windows error report files. Safe to clean.",
    "inet_cache": "Internet Explorer / system web cache. "
                  "Rebuilds itself automatically.",
    "npm_cache": "npm package download cache. Packages re-download "
                 "when a project needs them.",
    "electron_cache": "Electron download cache. Re-downloads when "
                      "an app needs it.",
    "electron_builder_cache": "electron-builder cache. Re-downloads "
                              "when building an app.",
    "playwright_cache": "Playwright test browsers. They re-download "
                        "when a script needs them (large download).",
    "chrome_cache": "Chrome cache only — passwords, history and "
                    "logins are never touched. Cache rebuilds itself.",
    "edge_cache": "Edge cache only — passwords, history and logins "
                  "are never touched. Cache rebuilds itself.",
    "brave_cache": "Brave cache only — passwords, history and logins "
                   "are never touched. Cache rebuilds itself.",
}


# Recommendation per category: (delete_recommended, one-line plain reason).
# The app decides so the user never has to. "Keep" = cleaning it would
# slow his next build/work more than the space is worth.
CLEAN_RECOMMENDATIONS = {
    "user_temp": (True, "Temporary junk — safe to delete"),
    "windows_temp": (True, "Temporary junk — safe to delete"),
    "update_cache": (True, "Old update downloads — re-downloads if needed"),
    "crash_dumps": (True, "Old crash reports — not needed"),
    "thumb_cache": (True, "Thumbnails rebuild themselves"),
    "crash_reports": (True, "Old crash reports — not needed"),
    "delivery_opt": (True, "Rebuilds itself"),
    "recent_docs_cache": (True, "Only clears Recent list — documents untouched"),
    "wer_user": (True, "Old error reports — not needed"),
    "inet_cache": (True, "System web cache — rebuilds itself"),
    "npm_cache": (False, "Keep — re-download slows your next build"),
    "electron_cache": (False, "Keep — re-download slows your next build"),
    "electron_builder_cache": (False, "Keep — re-download slows your next build"),
    "playwright_cache": (True, "Big test browsers — re-download only if needed"),
    "chrome_cache": (True, "Cache only — passwords/logins untouched"),
    "edge_cache": (True, "Cache only — passwords/logins untouched"),
    "brave_cache": (True, "Cache only — passwords/logins untouched"),
}


def recommendation(target, result=None) -> tuple[bool, str]:
    """(delete_recommended, reason). Needs-admin overrides to Keep."""
    if result is not None and getattr(result, "needs_admin", False):
        return False, "Needs Administrator — use the admin button above"
    return CLEAN_RECOMMENDATIONS.get(
        target.key,
        (target.category == "safe",
         "Safe to delete" if target.category == "safe"
         else "Keep for now"))


def recommended_pairs(pairs):
    """Scan pairs the app recommends cleaning (has junk, delete=yes)."""
    return [(t, r) for t, r in pairs
            if r.total_bytes > 0 and recommendation(t, r)[0]]


def zero_unnecessary_message(rows) -> str:
    """Feedback when there is nothing unnecessary to close."""
    msg = ("No unnecessary apps running — nothing to close. "
           "Your RAM is already lean.")
    if rows:
        top = max(rows, key=lambda r: r.get("mb", 0))
        if top.get("mb", 0) > 0:
            msg += (f"\n\n{top['name']} is using "
                    f"{fmt_bytes(top['mb'] * 2**20)} — "
                    + ("close unused tabs to free RAM."
                       if top["name"].lower().replace(".exe", "")
                       in ("chrome", "msedge", "brave", "firefox")
                       else "closing it yourself would free the most, "
                            "if you are not using it."))
    return msg


def safety_label(target, result=None) -> str:
    delete, reason = recommendation(target, result)
    if result is not None and getattr(result, "needs_admin", False):
        return f"🔒 Keep for now — {reason}"
    return (f"✅ Delete — recommended · {reason}" if delete
            else f"⏸ Keep for now · {reason}")


# Palette matched to Forkan Mahmud's supplied design screens:
# bright deep-navy gradient, royal-blue cards with glowing borders,
# green primary actions, white headings, high-contrast secondary text.
NAVY = "#04122e"
NAVY2 = "#0a2a63"
CARD = "#0b2f66"
CARD2 = "#123a7a"
BORDER = "#2f6fd0"
BLUE = "#1479ff"
GREEN = "#12c95c"
TEXT = "#ffffff"
MUTED = "#c3d7ff"

STYLE = f"""
QMainWindow, QWidget#central {{ background: qlineargradient(x1:0, y1:0,
  x2:1, y2:1, stop:0 #03102b, stop:0.55 #07255c, stop:1 #0a3d8f); }}
QWidget {{ background: transparent; color: {TEXT};
  font-family: 'Segoe UI', sans-serif; font-size: 15px; }}
QFrame.card {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
  stop:0 #0e3776, stop:1 #082653);
  border: 1px solid {BORDER}; border-radius: 16px; }}
QPushButton {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
  stop:0 #1479ff, stop:1 #084fc4); color: white; border: none;
  border-radius: 12px; padding: 12px 20px; font-size: 15px;
  font-weight: 700; }}
QPushButton:hover {{ background: #3d9bff; }}
QPushButton:disabled {{ background: #33507e; color: #9db8e8; }}
QPushButton.green {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
  stop:0 #22e06c, stop:1 #09a844); color: white; }}
QPushButton.green:hover {{ background: #2bee7d; }}
QPushButton.ghost {{ background: #143a7d; color: {TEXT};
  border: 1px solid {BORDER}; }}
QPushButton.ghost:hover {{ background: #1b4b9e; }}
QPushButton.tablebtn {{ background: #0b5fe0; color: #ffffff;
  border: 1px solid #7db8ff; border-radius: 9px; padding: 4px 10px;
  font-size: 14px; font-weight: 800; }}
QPushButton.tablebtn:hover {{ background: #1479ff; color: #ffffff; }}
QPushButton.tablebtn:disabled {{ background: #33507e; color: #c3d7ff;
  border-color: #4a6ea8; }}
QPushButton.nav {{ background: transparent; color: #e6efff;
  text-align: left; padding: 12px 16px; border-radius: 12px;
  font-size: 16px; font-weight: 600; }}
QPushButton.nav:hover {{ background: #123a7a; color: white; }}
QPushButton.nav[active="true"] {{
  background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
  stop:0 #1e90ff, stop:1 #0b5fe0); color: white; font-weight: 800; }}
QLabel {{ background: transparent; color: {TEXT}; }}
QLabel.h1 {{ font-size: 34px; font-weight: 800; color: white; }}
QLabel.h2 {{ font-size: 20px; font-weight: 800; color: white; }}
QLabel.muted {{ color: {MUTED}; font-size: 14px; }}
QLabel.big {{ font-size: 38px; font-weight: 800; color: white; }}
QTableWidget {{ background: #082653; alternate-background-color: #0d3370;
  border: 1px solid {BORDER}; border-radius: 12px;
  gridline-color: #1e4a8a; color: {TEXT}; font-size: 15px;
  selection-background-color: #1479ff; selection-color: white; }}
QTableWidget::item {{ padding: 6px 8px; }}
QHeaderView::section {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
  stop:0 #1555b8, stop:1 #0b3a85); color: white; border: none;
  padding: 10px 8px; font-size: 15px; font-weight: 800; }}
QLineEdit, QComboBox, QSpinBox {{ background: #0d3370;
  border: 1px solid {BORDER}; border-radius: 10px; padding: 10px;
  color: {TEXT}; font-size: 15px; }}
QProgressBar {{ background: #0d3370; border: 1px solid {BORDER};
  border-radius: 8px; height: 18px; text-align: center; color: white;
  font-weight: 700; }}
QProgressBar::chunk {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
  stop:0 #12c95c, stop:1 #2b8cff); border-radius: 8px; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollBar:vertical {{ background: #07255c; width: 12px; border-radius: 6px; }}
QScrollBar::handle:vertical {{ background: #2f6fd0; border-radius: 6px; }}
QCheckBox {{ spacing: 8px; font-size: 15px; color: {TEXT}; }}
QCheckBox::indicator {{ width: 22px; height: 22px; border-radius: 6px;
  border: 2px solid {BORDER}; background: #0d3370; }}
QCheckBox::indicator:checked {{ background: {BLUE}; border-color: {BLUE}; }}
QDialog {{ background: #07255c; }}
QToolTip {{ background: #0b2f66; color: white; border: 1px solid {BORDER};
  padding: 8px; font-size: 14px; }}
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
    lay = layout or QVBoxLayout()
    lay.setContentsMargins(18, 16, 18, 16)
    lay.setSpacing(10)
    frame.setLayout(lay)
    return frame


def label(text: str, cls: str = "") -> QLabel:
    lab = QLabel(text)
    if cls:
        lab.setProperty("class", cls)
    lab.setWordWrap(True)
    return lab


def last_used_label(days) -> str:
    """Human last-used estimate: Today / Yesterday / N days ago."""
    if days is None:
        return "Unknown"
    if days <= 0:
        return "Today"
    if days == 1:
        return "Yesterday"
    return f"{days} days ago"


def table_button(text: str, width: int = 140) -> QPushButton:
    """Button sized for a table cell: solid dark background, white bold
    text, small padding so the label is never clipped by the row height
    (the global button padding made cell buttons render as blank bars)."""
    btn = QPushButton(text)
    btn.setProperty("class", "tablebtn")
    btn.setFixedSize(width, 34)
    return btn


def centered(widget: QWidget) -> QWidget:
    """Wrap a cell widget so it keeps its fixed size, centered."""
    box = QWidget()
    lay = QHBoxLayout(box)
    lay.setContentsMargins(4, 2, 4, 2)
    lay.addStretch(1)
    lay.addWidget(widget)
    lay.addStretch(1)
    return box


def tick_button(checked: bool = True) -> QPushButton:
    """Visible ✓ toggle for table cells (checkbox indicators rendered
    as blank blue bars on the user's PC)."""
    btn = table_button("✓" if checked else "", 46)
    btn.setCheckable(True)
    btn.setChecked(checked)
    def _style(on):
        btn.setText("✓" if on else "")
        btn.setStyleSheet(
            "background:#09a844;color:white;border:1px solid #2bee7d;"
            "font-size:17px;font-weight:800;" if on else
            "background:#33507e;color:#c3d7ff;border:1px solid #4a6ea8;"
            "font-size:17px;font-weight:800;")
    _style(checked)
    btn.toggled.connect(_style)
    return btn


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
        # soft glow under the ring, like the design screens
        glow = painter.pen()
        glow.setWidth(26)
        glow.setColor(QColor(18, 201, 92, 60))
        painter.setPen(glow)
        painter.setBrush(Qt.NoBrush)
        painter.drawArc(rect, 90 * 16, -int(360 * 16 * self.score / 100))
        painter.setPen(QColor("#1e4a8a"))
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
        painter.setFont(QFont("Segoe UI", 32, QFont.Bold))
        painter.drawText(rect.adjusted(0, -14, 0, 0), Qt.AlignCenter,
                         f"{self.score}%")
        painter.setFont(QFont("Segoe UI", 11, QFont.Bold))
        painter.setPen(QColor(MUTED))
        painter.drawText(rect.adjusted(0, 34, 0, 0), Qt.AlignCenter,
                         "PC Health")


PAGES = ["Dashboard", "PC Cleaner", "RAM Booster", "App Manager",
         "Startup", "Drive Cleaner", "PC Health", "Mobile Control",
         "Settings", "About"]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.settings = load_settings()
        self.server = RemoteController(port=int(self.settings.get("remote_port", 8765)))
        self.scan_results: list[dict] = []
        self.junk_bytes = 0
        self._workers: list[Worker] = []
        self.setWindowTitle(f"WinCare Pro {__version__}")
        self.resize(1280, 800)
        self.setMinimumSize(1024, 720)

        central = QWidget()
        central.setObjectName("central")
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
        for table in self.findChildren(QTableWidget):
            table.setTextElideMode(Qt.ElideNone)
            table.setWordWrap(True)
            table.setAlternatingRowColors(True)
            table.verticalHeader().setVisible(False)
            table.verticalHeader().setDefaultSectionSize(38)
        right.addWidget(self.stack, 1)
        right.addWidget(self._status_strip())
        root.addLayout(right, 1)
        self.setCentralWidget(central)
        self.show_page(0)
        self.refresh_dashboard()

    # ------------------------------------------------------------ chrome
    def _sidebar(self) -> QWidget:
        box = QWidget()
        box.setFixedWidth(248)
        box.setStyleSheet(
            "background: qlineargradient(x1:0, y1:0, x2:0, y2:1,"
            " stop:0 #041a42, stop:1 #020c22);"
            " border-right: 1px solid #1e4a8a;")
        lay = QVBoxLayout(box)
        lay.setContentsMargins(14, 18, 14, 14)
        lay.setSpacing(6)
        logo = QLabel('🛡 <span style="color:white;">WinCare</span> '
                      '<span style="color:#22e06c;">Pro</span>')
        logo.setStyleSheet("font-size:27px; font-weight:800;")
        lay.addWidget(logo)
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
        free = QPushButton("✓ Free")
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
        strip.setStyleSheet(
            "background: qlineargradient(x1:0, y1:0, x2:1, y2:0,"
            " stop:0 #063d24, stop:1 #0a5c36);"
            " border: 1px solid #12c95c; border-radius: 12px;"
            " padding: 4px 10px;")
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
            if i == index:
                btn.setStyleSheet(
                    "background: qlineargradient(x1:0, y1:0, x2:1, y2:0,"
                    " stop:0 #1e90ff, stop:1 #0b5fe0); color: white;"
                    " text-align: left; padding: 12px 16px;"
                    " border-radius: 12px; font-size: 16px;"
                    " font-weight: 800;")
            else:
                btn.setStyleSheet("")
        refresh = {0: self.refresh_dashboard, 2: self.refresh_ram,
                   3: self.refresh_apps, 4: self.refresh_startup,
                   5: self.refresh_drive, 6: self.refresh_health,
                   7: self.refresh_mobile}
        if index in refresh:
            refresh[index]()

    def run_async(self, fn, on_done, on_failed=None):
        worker = Worker(fn)
        worker.done.connect(on_done)
        if on_failed is not None:
            worker.failed.connect(on_failed)
        else:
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
        for name, desc, page_i, c1, c2 in (
            ("🧹 PC Cleaner", "Remove junk & temporary files", 1,
             "#1e90ff", "#0b5fe0"),
            ("⚡ RAM Booster", "Free up RAM for better speed", 2,
             "#16c95c", "#07873a"),
            ("🧩 App Manager", "Uninstall & manage apps", 3,
             "#9b3dff", "#6d1fd1"),
            ("🚀 Startup", "What starts with Windows", 4,
             "#ff8a1e", "#e05e00"),
            ("💽 Drive Cleaner", "Clean all drives + duplicates", 5,
             "#ffb01e", "#e07f00"),
            ("💓 PC Health", "Monitor your system", 6,
             "#0fc4a8", "#078a78"),
        ):
            tool = card()
            tool.setStyleSheet(
                "QFrame.card { background: qlineargradient(x1:0, y1:0,"
                f" x2:1, y2:1, stop:0 {c1}, stop:1 {c2});"
                " border: none; border-radius: 16px; }")
            tool.layout().addWidget(label(name, "h2"))
            tool.layout().addWidget(label(desc))
            btn = QPushButton("Open →")
            btn.setStyleSheet(
                "background: rgba(255,255,255,0.25); color: white;"
                " border: 1px solid rgba(255,255,255,0.6);")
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
        self.clean_btn.setProperty("class", "ghost")
        self.clean_btn.setToolTip("Advanced: clean exactly the ticked rows")
        self.clean_btn.clicked.connect(self.clean_selected)
        row.addWidget(self.clean_btn)
        self.clean_rec_btn = QPushButton("🧹 Clean Recommended")
        self.clean_rec_btn.setProperty("class", "green")
        self.clean_rec_btn.setStyleSheet(
            "font-size:17px; padding:14px 26px;")
        self.clean_rec_btn.setToolTip(
            "One click: cleans everything marked ✅ Delete — recommended")
        self.clean_rec_btn.clicked.connect(self.clean_recommended)
        row.addWidget(self.clean_rec_btn)
        restore_btn = QPushButton("↩ Quarantine / Restore")
        restore_btn.setProperty("class", "ghost")
        restore_btn.clicked.connect(self.show_quarantine)
        row.addWidget(restore_btn)
        self.admin_btn = QPushButton("🛡 Restart as Administrator")
        self.admin_btn.setProperty("class", "ghost")
        self.admin_btn.setToolTip(
            "Some Windows cache folders (e.g. Delivery Optimization) "
            "can only be read with Administrator permission.")
        self.admin_btn.clicked.connect(self._restart_as_admin)
        self.admin_btn.setVisible(False)
        row.addWidget(self.admin_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.scan_progress = QProgressBar()
        self.scan_progress.setVisible(False)
        lay.addWidget(self.scan_progress)
        self.scan_summary = label("Press Scan Now to find junk files.")
        lay.addWidget(self.scan_summary)
        self.clean_table = QTableWidget(0, 5)
        self.clean_table.setHorizontalHeaderLabels(
            ["Clean", "Category", "Files", "Size", "Recommendation"])
        self.clean_table.setWordWrap(True)
        self.clean_table.verticalHeader().setVisible(False)
        header = self.clean_table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.clean_table.setColumnWidth(0, 56)
        self.clean_table.setColumnWidth(1, 300)
        self.clean_table.setColumnWidth(2, 70)
        self.clean_table.setColumnWidth(3, 100)
        lay.addWidget(self.clean_table)
        lay.addWidget(label(
            "You don't need to decide: ✅ Delete — recommended rows are "
            "pre-ticked and the green Clean Recommended button cleans "
            "exactly those. ⏸ Keep for now rows stay untouched. Ticking "
            "rows yourself is optional (advanced). Everything moves to "
            "quarantine first and can be restored.", "muted"))
        lay.addWidget(label("Safety: preview before cleaning • quarantine with restore • "
                            "personal folders and system files are never touched • "
                            "browser passwords/history are never scanned.", "muted"))
        return page

    def _restart_as_admin(self):
        if restart_as_admin():
            QApplication.quit()
        else:
            QMessageBox.information(
                self, "WinCare Pro",
                "Could not restart as Administrator. Right-click the "
                "WinCare Pro icon and choose 'Run as administrator'.")

    def start_scan(self):
        self.scan_btn.setEnabled(False)
        self.scan_progress.setVisible(True)
        self.scan_progress.setRange(0, 0)
        self.scan_summary.setText("Scanning your PC…")

        def work():
            # A scan must NEVER abort or popup because one category is
            # inaccessible (WinError 5 on ServiceProfiles etc.): skip
            # that category, count it, keep scanning the rest.
            results = []
            for target in default_windows_targets():
                if is_blocked_path(target.path):
                    continue
                try:
                    result = scan_target(target)
                except Exception as exc:  # belt and braces
                    result = ScanResult(
                        key=target.key, label=target.label,
                        path=target.path, category=target.category,
                        exists=True, errors=1, skipped=1,
                        needs_admin=isinstance(exc, PermissionError),
                        note=target.note)
                results.append((target, result))
            return results

        def done(results):
            self.scan_btn.setEnabled(True)
            self.scan_progress.setVisible(False)
            self._scan_pairs = results
            self.scan_results = [r.to_dict() for _t, r in results]
            self.junk_bytes = sum(r.total_bytes for _t, r in results)
            self.clean_table.clearContents()
            self.clean_table.setRowCount(len(results))
            for i, (target, result) in enumerate(results):
                check = tick_button(
                    result.total_bytes > 0
                    and recommendation(target, result)[0])
                if result.needs_admin and result.total_bytes == 0:
                    check.setEnabled(False)
                explain = CLEAN_EXPLANATIONS.get(target.key, target.note or "")
                tip = f"{target.label}\n{result.path}"
                if explain:
                    tip += f"\n\n{explain}"
                if result.needs_admin:
                    tip += ("\n\nWindows blocked part of this folder "
                            "(no permission). Restart as Administrator "
                            "to scan/clean it fully.")
                check.setToolTip(tip)
                self.clean_table.setCellWidget(i, 0, centered(check))
                for col, text in (
                    (1, target.label),
                    (2, str(result.file_count)),
                    (3, fmt_bytes(result.total_bytes)),
                    (4, safety_label(target, result)),
                ):
                    item = QTableWidgetItem(text)
                    item.setToolTip(tip)
                    if col == 4:
                        from PySide6.QtGui import QBrush
                        colour = ("#ffb01e" if result.needs_admin else
                                  "#2bee7d" if recommendation(target, result)[0]
                                  else "#ffd166")
                        item.setForeground(QBrush(QColor(colour)))
                        f = item.font()
                        f.setBold(True)
                        item.setFont(f)
                    if col == 1:
                        f = item.font()
                        f.setBold(True)
                        item.setFont(f)
                    self.clean_table.setItem(i, col, item)
                self.clean_table.setRowHeight(i, 46)
            total_files = sum(r.file_count for _t, r in results)
            skipped = sum(r.skipped for _t, r in results)
            admin_cats = [t.label for t, r in results if r.needs_admin]
            rec = recommended_pairs(results)
            rec_bytes = sum(r.total_bytes for _t, r in rec)
            self.clean_rec_btn.setText(
                f"🧹 Clean Recommended ({fmt_bytes(rec_bytes)})")
            self.clean_rec_btn.setEnabled(rec_bytes > 0)
            summary = (f"Junk found: {fmt_bytes(self.junk_bytes)} in "
                       f"{total_files} files. Recommended to clean: "
                       f"{fmt_bytes(rec_bytes)} — just press the green "
                       "button.")
            if skipped:
                summary += f" {skipped} items skipped (no permission)."
            if admin_cats:
                summary += (" Needs Administrator: "
                            + ", ".join(admin_cats) + ".")
            self.scan_summary.setText(summary)
            self.admin_btn.setVisible(bool(admin_cats) and not is_admin())
            self.settings["last_scan_at"] = int(__import__("time").time())
            save_settings(self.settings)
            log_activity(f"Scan found {fmt_bytes(self.junk_bytes)} junk"
                         + (f", {skipped} skipped" if skipped else ""))
            self.refresh_dashboard()

        def failed(msg):
            # Never a modal popup for a scan failure; reset the page.
            self.scan_btn.setEnabled(True)
            self.scan_progress.setVisible(False)
            self.scan_summary.setText(
                "Scan could not finish. Press Scan Now to try again.")

        self.run_async(work, done, on_failed=failed)

    def clean_recommended(self):
        pairs = getattr(self, "_scan_pairs", [])
        if not pairs:
            QMessageBox.information(self, "WinCare Pro", "Run a scan first.")
            return
        chosen = [t for t, _r in recommended_pairs(pairs)]
        if not chosen:
            QMessageBox.information(
                self, "WinCare Pro",
                "Nothing recommended to clean right now. Your PC is tidy!")
            return
        self._clean_categories(chosen)

    def clean_selected(self):
        pairs = getattr(self, "_scan_pairs", [])
        if not pairs:
            QMessageBox.information(self, "WinCare Pro", "Run a scan first.")
            return
        chosen = []
        for i, (target, result) in enumerate(pairs):
            widget = self.clean_table.cellWidget(i, 0)
            btn = widget.findChild(QPushButton) if widget else None
            if btn is not None and btn.isChecked() and result.total_bytes > 0:
                chosen.append(target)
        if not chosen:
            QMessageBox.information(self, "WinCare Pro", "Tick at least one category.")
            return
        self._clean_categories(chosen)

    def _clean_categories(self, chosen):
        min_age = int(self.settings.get("temp_min_age_days", 1))

        def collect():
            items, roots = [], []
            skipped, needs_admin = 0, False
            for target in chosen:
                age = min_age if target.key in ("user_temp", "windows_temp") else 0
                try:
                    found, stats = collect_items_with_stats(
                        target, min_age_days=age)
                except Exception:
                    found, stats = [], {"skipped": 1, "needs_admin": False}
                items.extend(found)
                skipped += stats.get("skipped", 0)
                needs_admin = needs_admin or stats.get("needs_admin", False)
                roots.extend(target_roots(target))
            return items, roots, skipped, needs_admin

        def preview(collected):
            items, roots, skipped, needs_admin = collected
            total = sum(i.size for i in items)
            names = "\n".join(f"• {t.label}" for t in chosen)
            answer = QMessageBox.question(
                self, "Confirm clean",
                f"Move {len(items)} files ({fmt_bytes(total)}) to quarantine?\n\n{names}\n\n"
                "Nothing is permanently deleted. You can restore from "
                "Quarantine / Restore for "
                f"{self.settings.get('quarantine_retention_days', 30)} days."
                + (f"\n\n{skipped} items will be skipped (no permission"
                   + (", needs Administrator" if needs_admin else "")
                   + ")." if skipped else ""))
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
                    f"Skipped {result['skipped']} locked/protected files."
                    + ("\nSome files need Administrator permission."
                       if result.get("needs_admin") else ""))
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
        table.setHorizontalHeaderLabels(
            ["Original file", "Size", "Category", "Action"])
        qheader = table.horizontalHeader()
        qheader.setStretchLastSection(False)
        qheader.setSectionResizeMode(0, QHeaderView.Stretch)
        for col, width in ((1, 95), (2, 150), (3, 140)):
            qheader.setSectionResizeMode(col, QHeaderView.Fixed)
            table.setColumnWidth(col, width)
        for i, entry in enumerate(entries):
            table.setItem(i, 0, QTableWidgetItem(entry["original"]))
            table.setItem(i, 1, QTableWidgetItem(fmt_bytes(entry.get("size", 0))))
            table.setItem(i, 2, QTableWidgetItem(entry.get("target_label", "")))
            btn = table_button("↩ Restore", 120)
            btn.clicked.connect(lambda _=False, eid=entry["id"]: (
                restore_entry(eid), dialog.accept(),
                QMessageBox.information(self, "WinCare Pro", "File restored.")))
            table.setCellWidget(i, 3, centered(btn))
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
            "⏸ Leave it = not sure, untouched. Closing an app only frees RAM — it "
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
            value.setStyleSheet("font-size:30px; font-weight:800;")
            c.layout().addWidget(value)
            self.ram_cards[key] = value
            cards.addWidget(c)
        lay.addLayout(cards)
        row = QHBoxLayout()
        self.ram_filter = QComboBox()
        self.ram_filter.addItems(
            ["All", "🟢 Unnecessary", "🟡 Keep if using",
             "🔴 Essential", "⏸ Leave it — not sure"])
        self.ram_filter.currentTextChanged.connect(self._render_ram)
        row.addWidget(self.ram_filter)
        refresh = QPushButton("↻ Refresh list")
        refresh.clicked.connect(self.refresh_ram)
        row.addWidget(refresh)
        self.ram_close_btn = QPushButton("Close selected")
        self.ram_close_btn.clicked.connect(self.close_selected_process)
        row.addWidget(self.ram_close_btn)
        self.ram_safe_btn = QPushButton("🟢 Close unnecessary")
        self.ram_safe_btn.setProperty("class", "green")
        self.ram_safe_btn.clicked.connect(self._close_unnecessary)
        row.addWidget(self.ram_safe_btn)
        trim = QPushButton("Refresh memory")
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
        self.process_table.setWordWrap(True)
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
        self.ram_safe_btn.setEnabled(True)
        self.ram_safe_btn.setText(
            f"🟢 Close unnecessary ({len(safe)})")
        mode = self.ram_filter.currentText()
        level_of = {"🟢 Unnecessary": SAFE, "🟡 Keep if using": RECOMMENDED,
                    "🔴 Essential": ESSENTIAL,
                    "⏸ Leave it — not sure": UNKNOWN}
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
            short_badge = {ESSENTIAL: "🔴 Essential",
                           RECOMMENDED: "🟡 Keep if using",
                           SAFE: "🟢 Unnecessary",
                           UNKNOWN: "⏸ Leave it"}[row["recommendation"]]
            badge = QLabel(short_badge)
            badge.setToolTip(PROCESS_BADGES[row["recommendation"]])
            badge.setStyleSheet(
                f"background:{badge_colors[row['recommendation']]};color:white;"
                "border-radius:8px;padding:4px 8px;font-weight:700;")
            badge.setWordWrap(True)
            self.process_table.setCellWidget(i, 1, badge)
            why_item = QTableWidgetItem(row["reason"])
            why_item.setToolTip(row["reason"])
            self.process_table.setItem(i, 2, why_item)
            self.process_table.setItem(i, 3, QTableWidgetItem(str(row["count"])))
            self.process_table.setItem(
                i, 4, QTableWidgetItem(fmt_bytes(row["mb"] * 2**20)))
            self.process_table.setRowHeight(i, 44)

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
                zero_unnecessary_message(
                    getattr(self, "_processes", [])))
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
                "🔴 Essential, 🟡 Keep-if-using and ⏸ Leave-it apps are "
                "not touched. Closing does not delete or uninstall "
                "anything — every app can be reopened anytime."
        ) != QMessageBox.Yes:
            return
        done = [r["name"] for r in targets if close_process(r["name"])]
        log_activity(f"Closed {len(done)} unnecessary apps "
                     f"(~{fmt_bytes(total_mb * 2**20)} RAM)")
        freed_mb = sum(r["mb"] for r in targets if r["name"] in done)
        QMessageBox.information(
            self, "WinCare Pro",
            f"Closed {len(done)} of {len(targets)} unnecessary apps, "
            f"freed ~{fmt_bytes(freed_mb * 2**20)} RAM. "
            "Nothing was deleted — every app can be reopened anytime.")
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
        self.app_filter.addItems(["All Apps", "✅ Recommended to uninstall (unused 90+ days)", "Large Apps"])
        self.app_filter.currentTextChanged.connect(self._render_apps)
        row.addWidget(self.app_filter)
        refresh = QPushButton("↻ Refresh")
        refresh.clicked.connect(self.refresh_apps)
        row.addWidget(refresh)
        lay.addLayout(row)
        self.app_summary = label("Loading installed apps…", "muted")
        lay.addWidget(self.app_summary)
        self.app_table = QTableWidget(0, 6)
        self.app_table.setHorizontalHeaderLabels(
            ["App Name", "Publisher", "Size", "Last Used",
             "Recommendation", "Action"])
        self.app_table.setWordWrap(True)
        aheader = self.app_table.horizontalHeader()
        aheader.setStretchLastSection(False)
        aheader.setTextElideMode(Qt.ElideNone)
        aheader.setSectionResizeMode(0, QHeaderView.Stretch)
        for col, width in ((1, 190), (2, 95), (3, 110), (4, 165),
                           (5, 150)):
            aheader.setSectionResizeMode(col, QHeaderView.Fixed)
            self.app_table.setColumnWidth(col, width)
        for col, tip in ((3, "Estimated from file access time"),
                         (4, "The app decides: safe to uninstall, or keep")):
            self.app_table.horizontalHeaderItem(col).setToolTip(tip)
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
        if "Recommended to uninstall" in mode:
            apps = unused_apps(apps, 90)
        elif mode.startswith("Large"):
            apps = sorted(apps, key=lambda a: -(a.size_mb or 0))
        total_mb = sum(a.size_mb or 0 for a in self._apps)
        self.app_summary.setText(
            f"{len(self._apps)} installed apps • {fmt_bytes(total_mb * 2**20)} total • "
            f"✅ {len(unused_apps(self._apps, 90))} recommended to "
            "uninstall (unused 90+ days, estimated)")
        self.app_table.clearContents()
        self.app_table.setRowCount(len(apps))
        for i, app in enumerate(apps):
            name_item = QTableWidgetItem(app.name)
            name_item.setToolTip(app.name)
            name_font = name_item.font()
            name_font.setBold(True)
            name_item.setFont(name_font)
            self.app_table.setItem(i, 0, name_item)
            pub_item = QTableWidgetItem(app.publisher)
            pub_item.setToolTip(app.publisher)
            self.app_table.setItem(i, 1, pub_item)
            self.app_table.setItem(i, 2, QTableWidgetItem(
                fmt_bytes(app.size_mb * 2**20) if app.size_mb else "—"))
            last_item = QTableWidgetItem(
                last_used_label(app.days_unused_estimate))
            last_item.setToolTip(
                "Estimate from file access time — can be wrong")
            self.app_table.setItem(i, 3, last_item)
            unused = (app.days_unused_estimate is not None
                      and app.days_unused_estimate >= 90)
            rec = QTableWidgetItem(
                "✅ Safe to uninstall" if unused else "⏸ Keep")
            rec.setToolTip(
                "Unused 90+ days (estimated) — safe to uninstall"
                if unused else
                "Used recently or unknown — keep it")
            from PySide6.QtGui import QBrush
            rec.setForeground(QBrush(QColor("#2bee7d" if unused else "#ffd166")))
            rec_font = rec.font()
            rec_font.setBold(True)
            rec.setFont(rec_font)
            self.app_table.setItem(i, 4, rec)
            btn = table_button("🗑 Uninstall", 145)
            btn.setEnabled(bool(app.uninstall_command))
            btn.setToolTip(
                f"Uninstall {app.name} with its own uninstaller"
                if app.uninstall_command else
                "No uninstaller registered for this app")
            btn.clicked.connect(lambda _=False, a=app: self._uninstall(a))
            self.app_table.setCellWidget(i, 5, centered(btn))
            self.app_table.setRowHeight(i, 42)

    # ---- uninstall (0.2.6): real reason, close-app retry, admin retry,
    # broken-uninstaller leftover cleanup. Ads in a failure popup come
    # from the app's own uninstaller; WinCare itself has no ads, and the
    # silent command forms below usually skip those screens entirely.
    def _uninstall(self, app, prefer_silent=True, elevated=False):
        if QMessageBox.question(
                self, "Uninstall",
                f"{app.name} uninstall করবেন?\n"
                "App-এর নিজের uninstaller চলবে; WinCare-এ কোনো ad নেই।"
                ) != QMessageBox.Yes:
            return
        self._uninstall_check_running(app, prefer_silent, elevated)

    def _uninstall_check_running(self, app, prefer_silent, elevated):
        def done(pieces):
            if pieces:
                names = "\n".join(
                    f"• {x.name}" + (" (service)" if x.kind == "service" else "")
                    for x in pieces[:10])
                box = QMessageBox(self)
                box.setWindowTitle("WinCare Pro")
                box.setText(
                    f"⚠ {app.name} এখনো চলছে:\n{names}\n\n"
                    "চলমান থাকলে uninstall আটকে যায় (Windows Settings-এও)। "
                    "বন্ধ করে uninstall করব? খোলা কাজ save করে নিন।")
                close_btn = box.addButton("বন্ধ করে uninstall করুন",
                                          QMessageBox.AcceptRole)
                anyway_btn = box.addButton("এমনিতেই চেষ্টা করুন",
                                           QMessageBox.ActionRole)
                box.addButton("বাতিল", QMessageBox.RejectRole)
                box.exec()
                if box.clickedButton() is close_btn:
                    self.run_async(lambda: stop_running_pieces(pieces),
                                   lambda _r: self._uninstall_run(
                                       app, prefer_silent, elevated))
                    return
                if box.clickedButton() is not anyway_btn:
                    return
            self._uninstall_run(app, prefer_silent, elevated)
        self.run_async(lambda: running_pieces(app), done)

    def _uninstall_run(self, app, prefer_silent, elevated):
        from .uninstall import run_uninstall
        self.app_summary.setText(f"⏳ {app.name} uninstall হচ্ছে… অপেক্ষা করুন")
        def done(result):
            log_activity(result.log_line)
            self.refresh_apps()
            if result.ok:
                QMessageBox.information(self, "WinCare Pro", result.reason_bn)
                return
            self._uninstall_failed(app, result, prefer_silent, elevated)
        self.run_async(lambda: run_uninstall(app, prefer_silent, elevated), done)

    def _uninstall_failed(self, app, result, prefer_silent, elevated):
        from .uninstall import leftover_paths
        box = QMessageBox(self)
        box.setWindowTitle("WinCare Pro")
        box.setText(result.reason_bn +
                    f"\n\n({app.name} · exit code: {result.exit_code})")
        buttons = {}
        if result.category in ("in_use", "failed", "timeout"):
            buttons["close"] = box.addButton(
                "App বন্ধ করে আবার চেষ্টা", QMessageBox.ActionRole)
        if not elevated and not is_admin():
            buttons["admin"] = box.addButton(
                "🔐 Administrator হিসেবে আবার চেষ্টা", QMessageBox.ActionRole)
        if prefer_silent and result.category not in (
                "missing_uninstaller", "not_found", "cancelled"):
            buttons["normal"] = box.addButton(
                "সাধারণ uninstaller দিয়ে চেষ্টা", QMessageBox.ActionRole)
        leftovers = leftover_paths(app) if result.category in (
            "missing_uninstaller", "not_found", "failed") else []
        if leftovers:
            buttons["leftover"] = box.addButton(
                "🧹 Leftover পরিষ্কার (quarantine)", QMessageBox.ActionRole)
        if result.category != "cancelled":
            buttons["force"] = box.addButton(
                "🧨 Force Uninstall (শেষ উপায়)", QMessageBox.ActionRole)
        box.addButton("বন্ধ করুন", QMessageBox.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked is buttons.get("close"):
            self._uninstall_check_running(app, prefer_silent, elevated)
        elif clicked is buttons.get("admin"):
            self._uninstall_run(app, prefer_silent, True)
        elif clicked is buttons.get("normal"):
            self._uninstall_run(app, False, elevated)
        elif clicked is buttons.get("leftover"):
            self._uninstall_leftover(app, leftovers)
        elif clicked is buttons.get("force"):
            self._force_uninstall(app)

    def _uninstall_leftover(self, app, leftovers):
        total_files = []
        for root in leftovers:
            for path in Path(root).rglob("*"):
                try:
                    if path.is_file() and not path.is_symlink():
                        total_files.append(path)
                except OSError:
                    continue
        if QMessageBox.question(
                self, "Leftover পরিষ্কার",
                f"{app.name}-এর folder:\n" + "\n".join(leftovers) +
                f"\n\n{len(total_files)}টা file quarantine-এ যাবে "
                "(permanent delete নয়, পরে restore করা যাবে)। করবেন?"
                ) != QMessageBox.Yes:
            return
        def work():
            items = [CleanItem(str(f), f.stat().st_size if f.exists() else 0,
                               "app_leftover", f"Leftover: {app.name}")
                     for f in total_files]
            return quarantine_items(items, explicit_app_leftover=True)
        def done(res):
            log_activity(f"Leftover quarantine {app.name!r}: moved={res['moved']} "
                         f"skipped={res['skipped']} needs_admin={res['needs_admin']}")
            msg = (f"✅ {res['moved']}টা file quarantine-এ গেছে। "
                   "PC Cleaner page থেকে restore করা যাবে।")
            if res["skipped"]:
                msg += (f"\n⚠ {res['skipped']}টা যায়নি"
                        + (" — Administrator permission লাগবে। WinCare "
                           "Administrator হিসেবে খুলে আবার করুন।"
                           if res["needs_admin"] else "।"))
            QMessageBox.information(self, "WinCare Pro", msg)
            self.refresh_apps()
        self.run_async(work, done)

    def _force_uninstall(self, app):
        from .uninstall import build_force_plan
        def prepare():
            return build_force_plan(app, running_pieces(app),
                                    startup_registry_entries())
        def done(plan):
            if not plan.allowed:
                QMessageBox.warning(self, "WinCare Pro", plan.block_reason_bn)
                return
            box = QMessageBox(self)
            box.setWindowTitle("🧨 Force Uninstall")
            box.setText(plan.confirm_text_bn())
            yes = box.addButton("হ্যাঁ, Force Uninstall করুন",
                                QMessageBox.AcceptRole)
            box.addButton("বাতিল", QMessageBox.RejectRole)
            box.exec()
            if box.clickedButton() is not yes:
                return
            self.app_summary.setText(f"⏳ Force Uninstall: {app.name}…")
            def quarantine_fn(folders):
                items = []
                for root in folders:
                    for path in Path(root).rglob("*"):
                        try:
                            if path.is_file() and not path.is_symlink():
                                items.append(CleanItem(
                                    str(path), path.stat().st_size,
                                    "force_uninstall",
                                    f"Force uninstall: {app.name}"))
                        except OSError:
                            continue
                return quarantine_items(items, explicit_app_leftover=True)
            def backup_fn(plan_):
                import json, time as _t
                from .storage import data_dir, ensure_data_dir
                ensure_data_dir()
                dest = data_dir() / (
                    "force-uninstall-backup-"
                    + _t.strftime("%Y%m%d-%H%M%S") + ".json")
                dest.write_text(json.dumps({
                    "app": app.name, "registry_keys": plan_.registry_keys,
                    "startup_entries": plan_.startup_entries,
                    "quarantine_folders": plan_.quarantine_folders,
                    "uninstall_command": app.uninstall_command,
                }, indent=1), encoding="utf-8")
                return str(dest)
            def finished(res):
                log_activity(f"Force uninstall {app.name!r}: {res}")
                self.refresh_apps()
                msg = (f"🧨 Force Uninstall শেষ: {app.name}\n"
                       f"• বন্ধ: {len(res['stopped'])}টা\n"
                       f"• Quarantine: {res['quarantined']}টা file "
                       "(restore করা যাবে)\n"
                       f"• Registry মুছেছে: {len(res['registry_deleted'])}টা, "
                       f"startup: {len(res['startup_deleted'])}টা")
                if res["registry_failed"] or res.get("needs_admin"):
                    msg += ("\n⚠ কিছু অংশে Administrator permission লাগবে — "
                            "WinCare Administrator হিসেবে খুলে আবার Force "
                            "Uninstall করুন।")
                if res["backup"]:
                    msg += f"\n• Registry backup: {res['backup']}"
                QMessageBox.information(self, "WinCare Pro", msg)
            self.run_async(
                lambda: execute_force_uninstall(app, plan, quarantine_fn,
                                                backup_fn), finished)
        self.run_async(prepare, done)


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
        for col, width in ((0, 88), (1, 235), (2, 210), (4, 80), (5, 95)):
            header.setSectionResizeMode(col, QHeaderView.Fixed)
            self.startup_table.setColumnWidth(col, width)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        self.startup_table.setWordWrap(True)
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
        self.startup_table.clearContents()
        self.startup_table.setRowCount(len(shown))
        for r, item in enumerate(shown):
            toggle = table_button(
                "🔒 ON" if item.protected else ("ON" if item.enabled else "OFF"),
                68)
            toggle.setStyleSheet(
                "background:#09a844;color:white;border:1px solid #2bee7d;"
                if item.enabled else
                "background:#33507e;color:#c3d7ff;border:1px solid #4a6ea8;")
            toggle.setEnabled(not item.protected)
            toggle.setToolTip("Protected — cannot be turned OFF"
                              if item.protected else
                              "Click to turn this startup program "
                              + ("OFF" if item.enabled else "ON"))
            toggle.clicked.connect(
                lambda _=False, it=item: self._toggle_startup(it, not it.enabled))
            self.startup_table.setCellWidget(r, 0, centered(toggle))
            name_item = QTableWidgetItem(
                item.name + ("  🔒" if item.protected else ""))
            name_item.setToolTip(item.exe or item.command)
            self.startup_table.setItem(r, 1, name_item)
            short_badge = {ESSENTIAL: "🔴 Essential",
                           RECOMMENDED: "🟡 Recommended",
                           SAFE: "🟢 Safe to OFF",
                           UNKNOWN: "⏸ Leave it"}[item.recommendation]
            badge = QLabel(short_badge)
            badge.setToolTip(BADGES[item.recommendation])
            badge.setStyleSheet(
                f"background:{badge_colors[item.recommendation]};color:white;"
                "border-radius:8px;padding:4px 8px;font-weight:700;")
            badge.setWordWrap(True)
            self.startup_table.setCellWidget(r, 2, badge)
            why_item = QTableWidgetItem(item.reason)
            why_item.setToolTip(item.reason)
            self.startup_table.setItem(r, 3, why_item)
            self.startup_table.setItem(r, 4, QTableWidgetItem(item.kind))
            exe_name = item.exe.replace("\\", "/").rsplit("/", 1)[-1].lower() if item.exe else ""
            mb = self._startup_ram.get(exe_name)
            self.startup_table.setItem(
                r, 5, QTableWidgetItem(fmt_bytes(mb * 2**20) if mb else "—"))
            self.startup_table.setRowHeight(r, 44)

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
        dheader = self.drive_table.horizontalHeader()
        dheader.setStretchLastSection(False)
        dheader.setSectionResizeMode(0, QHeaderView.Stretch)
        for col, width in ((1, 150), (2, 150), (3, 200)):
            dheader.setSectionResizeMode(col, QHeaderView.Fixed)
            self.drive_table.setColumnWidth(col, width)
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
        self.dup_table.setHorizontalHeaderLabels(["Quarantine", "File", "Size"])
        dupheader = self.dup_table.horizontalHeader()
        dupheader.setStretchLastSection(False)
        dupheader.setSectionResizeMode(1, QHeaderView.Stretch)
        for col, width in ((0, 130), (2, 110)):
            dupheader.setSectionResizeMode(col, QHeaderView.Fixed)
            self.dup_table.setColumnWidth(col, width)
        lay.addWidget(self.dup_table)
        clean_dup = QPushButton("🧹 Quarantine Selected Copies")
        clean_dup.clicked.connect(self.clean_dups)
        lay.addWidget(clean_dup)
        self._dup_rows: list[tuple[str, int]] = []
        return page

    def refresh_drive(self):
        rows = drives()
        self.drive_table.clearContents()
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
            self.dup_table.clearContents()
            self.dup_table.setRowCount(len(self._dup_rows))
            for i, (path, size) in enumerate(self._dup_rows):
                check = tick_button(True)
                self.dup_table.setCellWidget(i, 0, centered(check))
                path_item = QTableWidgetItem(path)
                path_item.setToolTip(path)
                self.dup_table.setItem(i, 1, path_item)
                self.dup_table.setItem(i, 2, QTableWidgetItem(fmt_bytes(size)))
                self.dup_table.setRowHeight(i, 44)
            reclaim = sum(g.reclaimable_bytes for g in groups)
            self.dup_summary.setText(
                f"✅ Recommended: quarantine {len(self._dup_rows)} extra "
                f"copies ({fmt_bytes(reclaim)}) from {len(groups)} duplicate "
                "groups. One copy of each file is always kept — you don't "
                "need to decide which.")

        self.run_async(
            lambda: find_duplicates([folder], min_size=min_size), done,
            on_failed=lambda msg: self.dup_summary.setText(
                "Duplicate scan could not finish for that folder. "
                "Try another folder."))

    def clean_dups(self):
        items = []
        for i, (path, size) in enumerate(self._dup_rows):
            widget = self.dup_table.cellWidget(i, 0)
            btn = widget.findChild(QPushButton) if widget else None
            if btn is not None and btn.isChecked():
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
                                f"freed {fmt_bytes(result['freed_bytes'])}."
                                + (f" Skipped {result['skipped']}."
                                   if result["skipped"] else ""))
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
        # Administrator mode (0.2.1): elevated background service so
        # phone touch works inside installer windows too. One
        # Windows prompt at first enable, never per use.
        self.admin_mode_label = label(
            "🛡 Service mode (UAC screen on phone): —", "muted")
        status_card.layout().addWidget(self.admin_mode_label)
        self.admin_mode_btn = QPushButton(
            "🛡 Enable Service mode now (one Windows prompt)")
        self.admin_mode_btn.setProperty("class", "green")
        self.admin_mode_btn.clicked.connect(self.enable_admin_mode)
        status_card.layout().addWidget(self.admin_mode_btn)
        # Firewall status (0.2.2): PC can look "Connected-ready"
        # while Windows Firewall silently blocks the phone (stale
        # exe path, Private-only rule on Public home Wi-Fi).
        self.firewall_label = label("🧱 Firewall: —", "muted")
        status_card.layout().addWidget(self.firewall_label)
        self.firewall_btn = QPushButton(
            "🧱 Fix firewall for phone (one Windows prompt)")
        self.firewall_btn.setProperty("class", "ghost")
        self.firewall_btn.clicked.connect(self.fix_firewall)
        status_card.layout().addWidget(self.firewall_btn)
        self._firewall_cache = (0.0, None)
        # Address shown three ways, clearly labelled, each copyable:
        # IP only, Port only, and the combined IP:port the phone app
        # also accepts pasted whole into its first box.
        self.addr_ip = label("—", "h2")
        self.addr_port = label("—", "h2")
        self.addr_combined = label("—", "h2")
        for caption, value in (
                ("PC IP address (phone app, first box)", self.addr_ip),
                ("Port (phone app, second box)", self.addr_port),
                ("Full address (paste whole into first box)", self.addr_combined)):
            addr_row = QHBoxLayout()
            addr_row.addWidget(label(caption, "muted"), 2)
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            addr_row.addWidget(value, 2)
            copy_btn = QPushButton("📋 Copy")
            copy_btn.setProperty("class", "ghost")
            copy_btn.clicked.connect(
                lambda _=False, v=value: self.copy_text(v.text()))
            addr_row.addWidget(copy_btn)
            status_card.layout().addLayout(addr_row)
        self.pair_code_label = label("", "h2")
        self.pair_code_label.setStyleSheet(
            "font-size:34px;font-weight:900;letter-spacing:6px;")
        status_card.layout().addWidget(self.pair_code_label)
        self.pair_label = label(
            "Pairing: turn the server on, tap Show Pairing Code, then enter the "
            "6-digit code in the WinCare Pro Android app within 5 minutes. "
            "Each phone gets its own revocable token — no password, no internet link.",
            "muted")
        status_card.layout().addWidget(self.pair_label)
        lay.addWidget(status_card)
        lay.addWidget(label("Paired Devices", "h2"))
        self.device_table = QTableWidget(0, 3)
        self.device_table.setHorizontalHeaderLabels(
            ["Device", "Paired", "Action"])
        devheader = self.device_table.horizontalHeader()
        devheader.setStretchLastSection(False)
        devheader.setSectionResizeMode(0, QHeaderView.Stretch)
        for col, width in ((1, 180), (2, 165)):
            devheader.setSectionResizeMode(col, QHeaderView.Fixed)
            self.device_table.setColumnWidth(col, width)
        lay.addWidget(self.device_table)
        lay.addWidget(label("Safety: Mobile Control runs as a separate background process — "
                            "closing this window does not disconnect the phone; only Turn Off stops it. It accepts "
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
        log_card = card()
        log_card.layout().addWidget(label("🧾 Connection log (why did it disconnect?)", "h2"))
        self.conn_log_list = QListWidget()
        self.conn_log_list.setMaximumHeight(170)
        self.conn_log_list.setSelectionMode(
            QListWidget.SelectionMode.ExtendedSelection)
        log_card.layout().addWidget(self.conn_log_list)
        # 0.3.0: status lives IN the log card (the old feedback went
        # to pair_label far up the page, so Copy looked dead), and
        # Copy is a big green button, not a faint ghost button.
        self.conn_log_status = label(
            "Log auto-loads here. Copy log puts the whole log on "
            "the clipboard — paste it anywhere to send.", "muted")
        log_card.layout().addWidget(self.conn_log_status)
        refresh_log_btn = QPushButton("↻ Refresh log")
        refresh_log_btn.setProperty("class", "ghost")
        refresh_log_btn.setMinimumHeight(44)
        refresh_log_btn.clicked.connect(self.refresh_conn_log)
        log_card.layout().addWidget(refresh_log_btn)
        copy_log_btn = QPushButton("📋 Copy log (send this if it disconnects)")
        copy_log_btn.setProperty("class", "green")
        copy_log_btn.setMinimumHeight(48)
        copy_log_btn.clicked.connect(self.copy_conn_log)
        log_card.layout().addWidget(copy_log_btn)
        lay.addWidget(log_card)
        lay.addStretch(1)
        # Live transfer progress (polled; transfer itself is never slowed).
        self._transfer_timer = QTimer(self)
        self._transfer_timer.setInterval(500)
        self._transfer_timer.timeout.connect(self.refresh_transfers)
        self._transfer_timer.start()
        return page

    def send_files_to_phone(self):
        if hasattr(self, "firewall_label"):
            import time as _time
            cached_at, cached = self._firewall_cache
            if cached is None or _time.monotonic() - cached_at > 30:
                try:
                    cached = self.server.firewall_status()
                except Exception:
                    cached = {"ok": False,
                              "problems": ["could not read firewall rules"]}
                self._firewall_cache = (_time.monotonic(), cached)
            if not IS_WINDOWS:
                self.firewall_label.setText("🧱 Firewall: Windows only")
                self.firewall_btn.setVisible(False)
            elif cached.get("ok"):
                self.firewall_label.setText(
                    "🧱 Firewall: OK — phone allowed on home Wi-Fi "
                    "(TCP+UDP, Private+Public, local network only)")
                self.firewall_btn.setVisible(False)
            else:
                self.firewall_label.setText(
                    "🧱 Firewall: ⚠ phone may be BLOCKED — " +
                    "; ".join(cached.get("problems") or []))
                self.firewall_btn.setVisible(True)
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
            # Remember the user's choice: if an installer/update
            # closes WinCare while Mobile Control is on, the next
            # launch turns it back on by itself and the phone
            # reconnects to the same pairing — no code, no tapping.
            self.settings["remote_was_on"] = False
            save_settings(self.settings)
            log_activity("Mobile Control server stopped")
        else:
            try:
                self.server.start()
            except OSError as exc:
                QMessageBox.warning(self, "WinCare Pro",
                                    f"Could not start server on port {self.server.port}: {exc}")
                return
            self.settings["remote_was_on"] = True
            save_settings(self.settings)
            log_activity(f"Mobile Control server started on {lan_ip()}:{self.server.port}")
            if IS_WINDOWS and not self.server.elevated:
                # Clear notice, not silent failure: touch still
                # cannot enter Administrator/installer windows.
                QMessageBox.information(
                    self, "WinCare Pro",
                    "Mobile Control is ON, but Administrator mode is "
                    "OFF — phone touch will not work inside installer "
                    "or Administrator windows.\n\nTap “Enable "
                    "Administrator mode” and accept the one Windows "
                    "prompt; after that it never asks again.")
        self.refresh_mobile()
        self.refresh_dashboard()

    def enable_admin_mode(self):
        """Explicit enable: may show the one-time UAC prompt."""
        try:
            self.server.start(prompt_elevated=True)
        except OSError as exc:
            QMessageBox.warning(self, "WinCare Pro",
                                f"Could not start server: {exc}")
            return
        self.settings["remote_was_on"] = True
        save_settings(self.settings)
        if self.server.system:
            QMessageBox.information(
                self, "WinCare Pro",
                "🛡 Service mode is ON — Windows permission (UAC) "
                "screen now comes on the phone too. Install apps "
                "fully from mobile, Yes/Next/Finish included. "
                "Windows will not ask again.")
        elif self.server.elevated:
            QMessageBox.information(
                self, "WinCare Pro",
                "🟡 Administrator mode is ON — installer touch "
                "works, but the UAC screen still needs a PC "
                "approve (service install declined/failed — see "
                "Connection log).")
        else:
            QMessageBox.information(
                self, "WinCare Pro",
                "Service/Administrator mode is still OFF (prompt "
                "declined or registration failed — see Connection "
                "log). Mobile Control still works for normal "
                "windows; touch cannot enter installer windows.")
        self.refresh_mobile()

    def fix_firewall(self):
        status = self.server.fix_firewall()
        self._firewall_cache = (0.0, None)
        if status.get("ok"):
            QMessageBox.information(
                self, "WinCare Pro",
                "🧱 Firewall fixed ✓ — rules now allow this WinCare "
                "exe on your home Wi-Fi (TCP+UDP, Private+Public, "
                "local network only).\n\nNow open the phone app: it "
                "should find this PC automatically (no IP needed), "
                "or tap Pair & Connect again.")
        else:
            QMessageBox.warning(
                self, "WinCare Pro",
                "Firewall still not right:\n- " +
                "\n- ".join(status.get("problems") or ["unknown"]) +
                "\n\nCheck: phone and PC on the same Wi-Fi; if "
                "Windows asks about network type, choose Private. "
                "See Connection log below.")
        self.refresh_mobile()

    def copy_text(self, text: str):
        QApplication.clipboard().setText(text)
        self.pair_label.setText(f"Copied: {text}")

    def show_pairing_code(self):
        if not self.server.running:
            self.toggle_server()
            if not self.server.running:
                return
        code = self.server.new_pairing_code()
        self.refresh_mobile()
        self.pair_code_label.setText(f"🔢 {code}")
        self.pair_label.setText(
            "Pairing code above (valid 5 minutes, one use). In the Android app "
            f"enter PC IP {lan_ip()}  •  Port {self.server.port}  •  code {code} — "
            f"or paste the full address {lan_ip()}:{self.server.port} "
            "into the first box.")

    def refresh_conn_log(self):
        if not hasattr(self, "conn_log_list"):
            return
        self.conn_log_list.clear()
        try:
            rows = self.server.connection_log(30)
        except Exception as exc:  # never a silently empty list
            self.conn_log_list.addItem(f"⚠ Could not read log: {exc}")
            if hasattr(self, "conn_log_status"):
                self.conn_log_status.setText(
                    f"⚠ Could not read the connection log: {exc}")
            return
        if not rows:
            self.conn_log_list.addItem(
                "Log is empty so far — events appear here when the "
                "phone connects/disconnects.")
        for row in rows:
            self.conn_log_list.addItem(
                f"{row.get('time','')}  {row.get('event','')}  {row.get('detail','')}")
        if hasattr(self, "conn_log_status"):
            self.conn_log_status.setText(
                f"{len(rows)} event(s) shown. Copy log copies the "
                "whole log — paste it anywhere to send.")

    def copy_conn_log(self):
        # One tap -> whole install-period log on the clipboard, so
        # the user can paste/send it instead of screenshotting.
        try:
            text = self.server.connection_log_text(100)
        except Exception:
            from .connlog import format_events_text, recent_events
            text = format_events_text(recent_events(100),
                                      "WinCare Pro connection log")
        if not text.strip():
            text = "WinCare Pro connection log\n(Log is empty.)"
        try:
            QApplication.clipboard().setText(text)
            msg = ("✅ Connection log copied — paste it anywhere "
                   "to send.")
        except Exception as exc:
            msg = f"⚠ Copy failed: {exc}"
        if hasattr(self, "conn_log_status"):
            self.conn_log_status.setText(msg)
        self.pair_label.setText(msg)

    def refresh_mobile(self):
        self.refresh_conn_log()
        # 0.2.2: ON / IP / address are shown ONLY when a listening
        # socket is verified locally. After the 0.2.1 update the
        # page could look ready while nothing was listening and
        # the phone said "PC unreachable".
        running = self.server.running
        if running:
            self.mobile_status.setText(
                f"● Server listening: {lan_ip()}:{self.server.port} "
                "(verified locally — if the phone still cannot "
                "reach it, check the Firewall line below; the phone "
                "can also find this PC automatically, no IP needed)")
        else:
            from .server_process import read_state
            if read_state().get("desired_on"):
                self.mobile_status.setText(
                    "⚠ Mobile Control was ON but the server is NOT "
                    "listening — tap Turn On to restart it "
                    "(see Connection log below).")
            else:
                self.mobile_status.setText("Server is off.")
        if hasattr(self, "addr_ip"):
            if running:
                self.addr_ip.setText(lan_ip())
                self.addr_port.setText(str(self.server.port))
                self.addr_combined.setText(
                    f"{lan_ip()}:{self.server.port}")
            else:
                self.addr_ip.setText("— (turn on first)")
                self.addr_port.setText("—")
                self.addr_combined.setText("—")
        self.server_btn.setText(
            "⏹ Turn Off Mobile Control" if self.server.running
            else "▶ Turn On Mobile Control")
        if hasattr(self, "admin_mode_label"):
            if not IS_WINDOWS:
                self.admin_mode_label.setText(
                    "🛡 Administrator mode: Windows only")
                self.admin_mode_btn.setVisible(False)
            elif self.server.running and self.server.system:
                # ON only ever from the live server report.
                self.admin_mode_label.setText(
                    "🛡 Service mode: ON ✓ (verified SYSTEM agent) — "
                    "Windows permission (UAC) screen also comes on "
                    "the phone; install apps fully from mobile")
                self.admin_mode_label.setStyleSheet(
                    "background:#14532d;color:#ffffff;font-weight:800;"
                    "padding:10px;border-radius:8px;")
                self.admin_mode_btn.setVisible(False)
            elif self.server.running and self.server.elevated:
                self.admin_mode_label.setText(
                    "🟡 Administrator mode: ON ✓ — installer touch "
                    "works, but the Windows permission (UAC) screen "
                    "still needs a PC approve. Enable Service mode "
                    "below to get it on the phone too.")
                self.admin_mode_label.setStyleSheet(
                    "background:#713f12;color:#ffffff;font-weight:800;"
                    "padding:10px;border-radius:8px;")
                self.admin_mode_btn.setText(
                    "🛡 Enable Service mode now "
                    "(one Windows prompt)")
                self.admin_mode_btn.setVisible(True)
            elif self.server.running:
                # Red, unmissable: connected but touch blocked in
                # installer windows (0.2.3 real test). One click
                # restarts via task/UAC until elevated.
                self.admin_mode_label.setText(
                    "🔴 Service/Administrator mode: OFF — phone "
                    "touch will NOT work inside installer windows. "
                    "Tap the green button below and accept the one "
                    "Windows prompt.")
                self.admin_mode_label.setStyleSheet(
                    "background:#7f1d1d;color:#ffffff;font-weight:900;"
                    "font-size:16px;padding:12px;border-radius:8px;")
                self.admin_mode_btn.setText(
                    "🛡 Enable Service mode now "
                    "(one Windows prompt)")
                self.admin_mode_btn.setVisible(True)
            else:
                self.admin_mode_label.setText(
                    "🛡 Service mode: turns on with Mobile Control "
                    "(one Windows prompt, first time only) — UAC "
                    "screen then comes on the phone too")
                self.admin_mode_label.setStyleSheet("")
                self.admin_mode_btn.setVisible(True)
        if hasattr(self, "firewall_label"):
            import time as _time
            cached_at, cached = self._firewall_cache
            if cached is None or _time.monotonic() - cached_at > 30:
                try:
                    cached = self.server.firewall_status()
                except Exception:
                    cached = {"ok": False,
                              "problems": ["could not read firewall rules"]}
                self._firewall_cache = (_time.monotonic(), cached)
            if not IS_WINDOWS:
                self.firewall_label.setText("🧱 Firewall: Windows only")
                self.firewall_btn.setVisible(False)
            elif cached.get("ok"):
                self.firewall_label.setText(
                    "🧱 Firewall: OK — phone allowed on home Wi-Fi "
                    "(TCP+UDP, Private+Public, local network only)")
                self.firewall_btn.setVisible(False)
            else:
                self.firewall_label.setText(
                    "🧱 Firewall: ⚠ phone may be BLOCKED — " +
                    "; ".join(cached.get("problems") or []))
                self.firewall_btn.setVisible(True)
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
        self.device_table.clearContents()
        self.device_table.setRowCount(len(devices))
        import datetime

        for i, device in enumerate(devices):
            self.device_table.setItem(i, 0, QTableWidgetItem(device["name"] or "Android phone"))
            paired = datetime.datetime.fromtimestamp(device["paired_at"]).strftime("%Y-%m-%d %H:%M")
            self.device_table.setItem(i, 1, QTableWidgetItem(paired))
            btn = table_button("⛔ Revoke", 145)
            btn.clicked.connect(lambda _=False, did=device["device_id"]: (
                self.server.pairing.revoke(did), self.refresh_mobile()))
            self.device_table.setCellWidget(i, 2, centered(btn))
            self.device_table.setRowHeight(i, 42)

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
            self.server = RemoteController(port=self.set_port.value())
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
        # 0.1.9: Mobile Control is a separate background process.
        # Closing this window must NOT drop the phone connection;
        # only the Turn Off button stops it.
        super().closeEvent(event)


def main(argv: list[str] | None = None) -> int:
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("WinCare Pro")
    app.setStyleSheet(STYLE)
    window = MainWindow()
    # Autostart when the user asked for it OR Mobile Control was on
    # when WinCare last closed (e.g. an update installer closed it):
    # the phone then reconnects by itself to the same pairing.
    if window.settings.get("remote_autostart") or window.settings.get("remote_was_on"):
        try:
            # Autostart never shows a UAC prompt unasked; the
            # registered task (if any) starts elevated silently.
            window.server.start(prompt_elevated=False)
            window.refresh_mobile()
        except OSError:
            pass
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
