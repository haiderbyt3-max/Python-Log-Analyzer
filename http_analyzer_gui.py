#!/usr/bin/env python3
"""Log Analyzer - SOC dashboard (http_analyzer_gui.py).

A single-file PySide6 desktop application for analysing system logs and
HTTP access logs (Apache / Nginx "common" and "combined" formats).

Layout of this module
---------------------
1. Analysis layer  - pure Python parsing / aggregation, no Qt imports used.
2. Theme / icons   - colour tokens, stylesheet, painter-drawn icons.
3. Widgets         - stat cards, chart cards, data tables, status indicator.
4. Worker          - QThread worker so the UI stays responsive.
5. Main window     - pages, navigation, file handling and CSV export.

Dependencies: PySide6, matplotlib   (pip install PySide6 matplotlib)
"""

from __future__ import annotations

import csv
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional, Sequence
from urllib.parse import unquote

from PySide6.QtCore import (
    QAbstractAnimation,
    QAbstractTableModel,
    QEasingCurve,
    QModelIndex,
    QObject,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSize,
    QSortFilterProxyModel,
    Qt,
    QThread,
    QVariantAnimation,
    Signal,
    Slot,
)
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QIcon,
    QKeySequence,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
    QShortcut,
)
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QTableView,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

import matplotlib

matplotlib.use("QtAgg")
import matplotlib.dates as mdates  # noqa: E402
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402

matplotlib.rcParams["font.family"] = "sans-serif"
matplotlib.rcParams["font.sans-serif"] = [
    "Segoe UI", "Inter", "Helvetica Neue", "Arial", "DejaVu Sans",
]

APP_NAME = "Log Analyzer"
APP_TAG = "SOC CONSOLE"
APP_VERSION = "2.0"


# =============================================================================
# 1. ANALYSIS LAYER
# =============================================================================

class AnalysisError(Exception):
    """Raised for problems the user should be told about (bad / empty file)."""


class AnalysisCancelled(Exception):
    """Raised when the user cancels a running analysis."""


HTTP_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)
ISO_RE = re.compile(
    r'^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?'
    r'(?:Z|[+-]\d{2}:?\d{2})?\]?\s*[-|]?\s*'
    r'(?:\[?(?P<sev>CRITICAL|FATAL|ERROR|ERR|WARNING|WARN|INFO|NOTICE|DEBUG|ALERT|EMERG)\]?)?'
    r'[\s:|-]*(?P<msg>.*)$',
    re.I,
)
SYSLOG_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+'
    r'(?P<src>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$'
)
SEVERITY_ANYWHERE_RE = re.compile(
    r'\b(CRITICAL|FATAL|ERROR|WARNING|WARN|INFO|NOTICE|DEBUG|ALERT|EMERG)\b', re.I
)
SOURCE_PREFIX_RE = re.compile(r'^([A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s+(.*)$')
IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
FROM_IP_RE = re.compile(r'\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b', re.I)
USER_RE = re.compile(
    r'(?:invalid user|for(?: invalid user)?|user[=\s:]+)\s*([A-Za-z0-9_.\-$]+)', re.I
)

FAILED_LOGIN_RE = re.compile(
    r'failed password|authentication failure|invalid user|failed login|'
    r'login failed|failed to authenticate|incorrect password|bad password|'
    r'unauthorized login|failed publickey',
    re.I,
)

SEVERITY_ORDER = ["CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"]
SEVERITY_ALIASES = {
    "FATAL": "CRITICAL", "ALERT": "CRITICAL", "EMERG": "CRITICAL",
    "CRITICAL": "CRITICAL", "ERR": "ERROR", "ERROR": "ERROR",
    "WARN": "WARNING", "WARNING": "WARNING", "NOTICE": "NOTICE",
    "INFO": "INFO", "DEBUG": "DEBUG",
}

HTTP_THREATS: list[tuple[str, re.Pattern]] = [
    ("Path traversal", re.compile(
        r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini", re.I)),
    ("SQL injection", re.compile(
        r"union(\s|\+)+select|(\s|\+)or(\s|\+)+1=1|sleep\(\d|information_schema|"
        r"xp_cmdshell|'\s*or\s*'", re.I)),
    ("Cross-site scripting", re.compile(
        r"<script|javascript:|onerror\s*=|onload\s*=", re.I)),
    ("Command injection", re.compile(
        r"(;|\||`|\$\()\s*(cat|ls|id|wget|curl|nc|bash|sh)\b|/bin/(ba)?sh|cmd\.exe", re.I)),
    ("Sensitive file probe", re.compile(
        r"/\.env|/\.git/|\.htaccess|\.htpasswd|wp-config|phpmyadmin|/server-status|"
        r"\.bak$|\.sql$", re.I)),
]
SCANNER_AGENT_RE = re.compile(
    r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|acunetix|nessus|zgrab|hydra",
    re.I,
)
SYSTEM_THREATS: list[tuple[str, re.Pattern]] = [
    ("Possible intrusion", re.compile(
        r"break-?in|brute|port ?scan|intrusion|exploit|malware|attack|injection|"
        r"ransomware", re.I)),
    ("Privilege escalation", re.compile(
        r"incorrect password attempts|not in sudoers|session opened for user root|"
        r"sudo:.*incorrect password", re.I)),
    ("Access denied", re.compile(
        r"permission denied|access denied|unauthori[sz]ed|forbidden|connection refused", re.I)),
    ("Service instability", re.compile(
        r"segfault|core dumped|kernel panic|out of memory|oom-killer", re.I)),
    ("Pre-auth disconnect", re.compile(r"\[preauth\]", re.I)),
]


@dataclass(slots=True)
class HttpEntry:
    line_no: int
    ip: str
    time: Optional[datetime]
    time_label: str
    method: str
    path: str
    protocol: str
    status: int
    size: int
    referrer: str
    agent: str
    threat: str


@dataclass(slots=True)
class LogEntry:
    line_no: int
    time_label: str
    host: str
    source: str
    severity: str
    message: str
    ip: str


@dataclass(slots=True)
class FailedEvent:
    line_no: int
    time_label: str
    source: str
    ip: str
    user: str
    detail: str


@dataclass(slots=True)
class SuspiciousEvent:
    line_no: int
    time_label: str
    source: str
    ip: str
    severity: str
    reason: str
    detail: str


@dataclass(slots=True)
class IpStat:
    ip: str
    requests: int = 0
    errors: int = 0
    server_errors: int = 0
    failed_logins: int = 0
    suspicious: int = 0
    bytes_sent: int = 0
    first_seen: str = ""
    last_seen: str = ""
    risk: str = "Low"


@dataclass
class AnalysisResult:
    path: str
    total_lines: int = 0
    blank_lines: int = 0
    unparsed_lines: int = 0
    duration: float = 0.0
    http: list[HttpEntry] = field(default_factory=list)
    logs: list[LogEntry] = field(default_factory=list)
    failed: list[FailedEvent] = field(default_factory=list)
    suspicious: list[SuspiciousEvent] = field(default_factory=list)

    @property
    def all_ips(self) -> set[str]:
        ips = {e.ip for e in self.http if e.ip}
        ips.update(e.ip for e in self.logs if e.ip)
        ips.update(e.ip for e in self.failed if e.ip)
        return ips


def _parse_http_time(raw: str) -> Optional[datetime]:
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=None)
        except ValueError:
            continue
    return None


def _detect_http_threat(path: str, agent: str) -> str:
    decoded = unquote(unquote(path))
    for reason, pattern in HTTP_THREATS:
        if pattern.search(decoded):
            return reason
    if agent and SCANNER_AGENT_RE.search(agent):
        return "Scanner user-agent"
    return ""


def _infer_severity(message: str) -> str:
    low = message.lower()
    if re.search(r"panic|fatal|critical|segfault|core dumped|out of memory", low):
        return "CRITICAL"
    if re.search(r"\berror\b|\berr\b|exception|failed to|cannot|unable to", low):
        return "ERROR"
    if re.search(r"warn|fail|invalid|denied|refused|unauthori|incorrect|timeout", low):
        return "WARNING"
    return "INFO"


def _extract_ip(message: str) -> str:
    match = FROM_IP_RE.search(message) or IPV4_RE.search(message)
    if not match:
        return ""
    return match.group(1) if match.re is FROM_IP_RE else match.group(0)


def _parse_system_line(line: str, line_no: int) -> Optional[LogEntry]:
    """Parse one non-HTTP line into a LogEntry, or None if unrecognised."""
    iso = ISO_RE.match(line)
    syslog = None if iso else SYSLOG_RE.match(line)
    host = source = time_label = ""
    explicit_sev = ""

    if iso:
        time_label = iso.group("ts").replace("T", " ")
        explicit_sev = iso.group("sev") or ""
        message = iso.group("msg").strip()
        prefix = SOURCE_PREFIX_RE.match(message)
        if prefix:
            source, message = prefix.group(1), prefix.group(2)
    elif syslog:
        time_label = syslog.group("ts")
        host = syslog.group("host")
        source = syslog.group("src")
        message = syslog.group("msg").strip()
    else:
        found = SEVERITY_ANYWHERE_RE.search(line)
        if not found:
            return None
        explicit_sev = found.group(1)
        message = line

    if not message:
        return None
    if explicit_sev:
        severity = SEVERITY_ALIASES.get(explicit_sev.upper(), "INFO")
    else:
        inline = SEVERITY_ANYWHERE_RE.search(message)
        severity = (SEVERITY_ALIASES.get(inline.group(1).upper(), "INFO")
                    if inline else _infer_severity(message))
    return LogEntry(line_no, time_label, host, source, severity, message,
                    _extract_ip(message))


def analyze_file(
    path: str,
    progress: Optional[Callable[[int], None]] = None,
    cancelled: Optional[Callable[[], bool]] = None,
) -> AnalysisResult:
    """Analyse *path* and return an AnalysisResult.

    Raises AnalysisError for unusable files and AnalysisCancelled on cancel.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise AnalysisError(f"The file '{file_path.name}' no longer exists.")
    if not file_path.is_file():
        raise AnalysisError("The selected path is not a regular file.")
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise AnalysisError(f"Cannot access the file: {exc.strerror or exc}") from exc
    if size == 0:
        raise AnalysisError("The selected file is empty - there is nothing to analyse.")

    result = AnalysisResult(path=str(file_path))
    started = time.perf_counter()
    last_pct = -1
    read_bytes = 0

    try:
        with file_path.open("rb") as handle:
            if b"\x00" in handle.read(8192):
                raise AnalysisError(
                    "This looks like a binary file, not a text log. "
                    "Please select a plain-text .log file.")
            handle.seek(0)
            for line_no, raw in enumerate(handle, 1):
                read_bytes += len(raw)
                if line_no % 500 == 0:
                    if cancelled and cancelled():
                        raise AnalysisCancelled()
                    pct = int(read_bytes * 100 / size)
                    if progress and pct != last_pct:
                        progress(min(pct, 99))
                        last_pct = pct
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    result.blank_lines += 1
                    continue
                result.total_lines += 1
                _ingest_line(result, line, line_no)
    except PermissionError as exc:
        raise AnalysisError("Permission denied while reading the file.") from exc
    except OSError as exc:
        raise AnalysisError(f"Could not read the file: {exc.strerror or exc}") from exc

    if not result.http and not result.logs:
        raise AnalysisError(
            "No recognisable log entries were found.\n\n"
            "Supported formats: Apache/Nginx access logs, syslog-style lines "
            "and lines starting with an ISO timestamp or a severity level.")
    result.duration = time.perf_counter() - started
    if progress:
        progress(100)
    return result


def _ingest_line(result: AnalysisResult, line: str, line_no: int) -> None:
    match = HTTP_RE.match(line)
    if match:
        _ingest_http(result, match, line_no)
        return
    entry = _parse_system_line(line, line_no)
    if entry is None:
        result.unparsed_lines += 1
        return
    result.logs.append(entry)
    label = entry.time_label
    ident = entry.ip or entry.host or "-"
    if FAILED_LOGIN_RE.search(entry.message):
        user = USER_RE.search(entry.message)
        name = user.group(1) if user and user.group(1).lower() != "from" else "-"
        result.failed.append(FailedEvent(
            line_no, label, "System", entry.ip, name, entry.message[:240]))
    reason = next((r for r, p in SYSTEM_THREATS if p.search(entry.message)), "")
    if not reason and entry.severity == "CRITICAL":
        reason = "High-severity event"
    if reason:
        result.suspicious.append(SuspiciousEvent(
            line_no, label, "System", entry.ip or ident, entry.severity,
            reason, entry.message[:240]))


def _ingest_http(result: AnalysisResult, match: re.Match, line_no: int) -> None:
    parts = match.group("req").split()
    method = parts[0] if parts else "-"
    path = parts[1] if len(parts) > 1 else "-"
    protocol = parts[2] if len(parts) > 2 else "-"
    raw_size = match.group("size")
    size = int(raw_size) if raw_size.isdigit() else 0
    status = int(match.group("status"))
    when = _parse_http_time(match.group("ts"))
    label = when.strftime("%Y-%m-%d %H:%M:%S") if when else match.group("ts")
    agent = match.group("agent") or ""
    threat = _detect_http_threat(path, agent)
    entry = HttpEntry(line_no, match.group("ip"), when, label, method, path,
                      protocol, status, size, match.group("ref") or "", agent, threat)
    result.http.append(entry)
    if status == 401:
        result.failed.append(FailedEvent(
            line_no, label, "HTTP", entry.ip, "-", f"{method} {path} -> 401 Unauthorized"))
    if threat:
        result.suspicious.append(SuspiciousEvent(
            line_no, label, "HTTP", entry.ip, str(status), threat,
            f"{method} {path}"[:240]))


def build_ip_stats(result: AnalysisResult, brute_threshold: int) -> list[IpStat]:
    """Aggregate per-IP statistics and assign a transparent risk label.

    High   : failed logins >= threshold, or >= 5 suspicious events
    Medium : failed logins >= max(2, threshold // 2), any suspicious event,
             or >= 10 HTTP error responses
    Low    : everything else
    """
    stats: dict[str, IpStat] = {}

    def get(ip: str) -> IpStat:
        if ip not in stats:
            stats[ip] = IpStat(ip)
        return stats[ip]

    def touch(stat: IpStat, label: str) -> None:
        if label:
            stat.first_seen = stat.first_seen or label
            stat.last_seen = label

    for e in result.http:
        if not e.ip:
            continue
        s = get(e.ip)
        s.requests += 1
        s.bytes_sent += e.size
        if e.status >= 400:
            s.errors += 1
        if e.status >= 500:
            s.server_errors += 1
        touch(s, e.time_label)
    for e in result.logs:
        if e.ip:
            touch(get(e.ip), e.time_label)
    for e in result.failed:
        if e.ip:
            get(e.ip).failed_logins += 1
    for e in result.suspicious:
        if e.ip and IPV4_RE.fullmatch(e.ip):
            get(e.ip).suspicious += 1

    for s in stats.values():
        if s.failed_logins >= brute_threshold or s.suspicious >= 5:
            s.risk = "High"
        elif (s.failed_logins >= max(2, brute_threshold // 2)
              or s.suspicious >= 1 or s.errors >= 10):
            s.risk = "Medium"
    return sorted(stats.values(), key=lambda s: (-s.requests, -s.failed_logins, s.ip))


_CSV_DANGEROUS = re.compile(r"^[=+@]|^-[A-Za-z(]")


def _csv_safe(value: object) -> object:
    """Neutralise spreadsheet formula injection from untrusted log content."""
    if isinstance(value, str) and _CSV_DANGEROUS.match(value):
        return "'" + value
    return value


def write_csv(path: str, headers: Sequence[str], rows: Sequence[Sequence]) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        for row in rows:
            writer.writerow([_csv_safe(cell) for cell in row])


# =============================================================================
# 2. THEME AND ICONS
# =============================================================================

COLORS = {
    "bg": "#060b16", "sidebar": "#0a1222", "panel": "#0d1628",
    "card": "#101c33", "card_hover": "#14233f", "border": "#1b2c4b",
    "border_hover": "#2b4a7d", "accent": "#2f8cff", "accent_hover": "#4b9dff",
    "cyan": "#22d3ee", "text": "#e6edf7", "muted": "#8294b1", "dim": "#51617c",
    "danger": "#ff5d73", "warn": "#f5b942", "ok": "#34d399", "violet": "#8b7cf6",
}

STYLESHEET = """
* { font-family: "Segoe UI", "Inter", "SF Pro Text", "Helvetica Neue", "Arial";
    font-size: 13px; color: @text; }
QMainWindow, QWidget#Root { background: @bg; }
QWidget#Page, QScrollArea, QScrollArea > QWidget > QWidget { background: transparent; }
QScrollArea { border: none; }
QToolTip { background: @card; color: @text; border: 1px solid @border_hover;
           padding: 6px 8px; border-radius: 6px; }

QFrame#Sidebar { background: @sidebar; border-right: 1px solid @border; }
QFrame#TopBar { background: @sidebar; border-bottom: 1px solid @border; }
QLabel#AppName { font-size: 16px; font-weight: 700; }
QLabel#AppTag { color: @cyan; font-size: 10px; font-weight: 600; }
QLabel#NavSection { color: @dim; font-size: 10px; font-weight: 600; padding: 4px 14px; }
QLabel#Version { color: @dim; font-size: 11px; padding: 10px 14px; }
QLabel#PageTitle { font-size: 20px; font-weight: 700; }
QLabel#PageSub { color: @muted; }
QLabel#Muted { color: @muted; }
QLabel#CardTitle { font-size: 13px; font-weight: 600; }
QLabel#CardSub { color: @muted; font-size: 11px; }
QLabel#StatTitle { color: @muted; font-size: 11px; font-weight: 600; }
QLabel#StatValue { font-size: 28px; font-weight: 700; }
QLabel#StatSub { color: @muted; font-size: 11px; }
QLabel#RowCount { color: @muted; font-size: 11px; }

QPushButton#NavButton { text-align: left; padding: 10px 14px; margin: 2px 10px;
    border: none; border-left: 3px solid transparent; border-radius: 8px;
    color: @muted; font-weight: 500; background: transparent; }
QPushButton#NavButton:hover { background: @card; color: @text; }
QPushButton#NavButton:checked { background: @card_hover; color: @text;
    border-left: 3px solid @cyan; font-weight: 600; }

QFrame#FileChip { background: @card; border: 1px solid @border; border-radius: 8px; }
QFrame#Card { background: @card; border: 1px solid @border; border-radius: 12px; }
QFrame#Card:hover { border: 1px solid @border_hover; }
QFrame#StatCard { background: @card; border: 1px solid @border; border-radius: 12px; }
QFrame#StatCard:hover { background: @card_hover; border: 1px solid @accent; }

QPushButton { border-radius: 8px; padding: 8px 16px; font-weight: 600; }
QPushButton#Primary { background: @accent; border: 1px solid @accent; color: white; }
QPushButton#Primary:hover { background: @accent_hover; border-color: @accent_hover; }
QPushButton#Primary:pressed { background: #2273d8; }
QPushButton#Secondary { background: transparent; border: 1px solid @border_hover; }
QPushButton#Secondary:hover { background: @card_hover; border-color: @accent; }
QPushButton#Secondary:pressed { background: @card; }
QPushButton#Danger { background: transparent; border: 1px solid #5a2a38; color: @danger; }
QPushButton#Danger:hover { background: #2a1520; border-color: @danger; }
QPushButton:disabled { background: #0f1a2e; border: 1px solid @border; color: @dim; }
QPushButton::menu-indicator { image: none; width: 0px; }

QLineEdit#Search, QComboBox, QSpinBox { background: @panel; border: 1px solid @border;
    border-radius: 8px; padding: 6px 10px; selection-background-color: @accent; }
QLineEdit#Search:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid @accent; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView { background: @card; border: 1px solid @border_hover;
    selection-background-color: @card_hover; outline: none; }
QSpinBox::up-button, QSpinBox::down-button { width: 0px; }

QTableView { background: @card; alternate-background-color: #0e192e; border: none;
    border-radius: 8px; gridline-color: transparent; outline: none;
    selection-background-color: rgba(47, 140, 255, 60); selection-color: @text; }
QTableView::item { padding: 2px 8px; border: none; }
QTableView::item:hover { background: rgba(34, 211, 238, 22); }
QHeaderView::section { background: @panel; color: @muted; border: none;
    border-bottom: 1px solid @border; padding: 8px 10px; font-weight: 600; font-size: 11px; }
QTableCornerButton::section { background: @panel; border: none; }

QTabWidget::pane { border: none; top: 8px; }
QTabBar { background: transparent; }
QTabBar::tab { background: transparent; color: @muted; padding: 7px 16px; margin-right: 6px;
    border: 1px solid @border; border-radius: 8px; font-weight: 600; }
QTabBar::tab:hover { color: @text; border-color: @border_hover; }
QTabBar::tab:selected { background: @card_hover; color: @text; border-color: @cyan; }

QProgressBar { background: @panel; border: none; min-height: 3px; max-height: 3px; }
QProgressBar::chunk { background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
    stop:0 @accent, stop:1 @cyan); }

QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: @border_hover; border-radius: 4px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: @accent; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: @border_hover; border-radius: 4px; min-width: 30px; }
QScrollBar::handle:horizontal:hover { background: @accent; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

QMenu { background: @card; border: 1px solid @border_hover; border-radius: 8px; padding: 6px; }
QMenu::item { padding: 8px 22px; border-radius: 6px; }
QMenu::item:selected { background: @card_hover; }
QMenu::separator { height: 1px; background: @border; margin: 4px 8px; }
QTextBrowser { background: transparent; border: none; }
QStatusBar { background: @sidebar; border-top: 1px solid @border; color: @muted; }
QStatusBar QLabel { color: @muted; font-size: 11px; padding: 2px 10px; }
QStatusBar::item { border: none; }
QMessageBox { background: @card; }
"""


def build_stylesheet() -> str:
    return re.sub(r"@(\w+)", lambda m: COLORS[m.group(1)], STYLESHEET)


def make_icon(kind: str, color: str, size: int = 20, gradient: bool = False) -> QIcon:
    """Draw a crisp line icon with QPainter (no external image assets)."""
    scale = 3
    pixmap = QPixmap(size * scale, size * scale)
    pixmap.fill(Qt.transparent)
    pixmap.setDevicePixelRatio(scale)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.Antialiasing)
    pen = QPen(QColor(color))
    pen.setWidthF(1.6 if size <= 24 else 2.0)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    s = float(size)

    def pt(x: float, y: float) -> QPointF:
        return QPointF(x * s, y * s)

    def line(x1, y1, x2, y2) -> None:
        p.drawLine(pt(x1, y1), pt(x2, y2))

    if kind == "dashboard":
        g, w = 0.14, 0.32
        for cx in (g, g * 2 + w):
            for cy in (g, g * 2 + w):
                p.drawRoundedRect(QRectF(cx * s, cy * s, w * s, w * s), 2, 2)
    elif kind in ("logs", "report"):
        p.drawRoundedRect(QRectF(0.2 * s, 0.1 * s, 0.6 * s, 0.8 * s), 2, 2)
        if kind == "logs":
            for y in (0.34, 0.5, 0.66):
                line(0.32, y, 0.68, y)
        else:
            for x, top in ((0.35, 0.6), (0.5, 0.42), (0.65, 0.52)):
                line(x, 0.78, x, top)
    elif kind == "http":
        p.drawEllipse(pt(0.5, 0.5), 0.38 * s, 0.38 * s)
        p.drawEllipse(pt(0.5, 0.5), 0.16 * s, 0.38 * s)
        line(0.12, 0.5, 0.88, 0.5)
    elif kind == "ip":
        a, b, c = (0.25, 0.3), (0.75, 0.3), (0.5, 0.78)
        for u, v in ((a, b), (b, c), (c, a)):
            line(u[0], u[1], v[0], v[1])
        p.setBrush(QColor(color))
        for node in (a, b, c):
            p.drawEllipse(pt(*node), 0.09 * s, 0.09 * s)
    elif kind == "settings":
        for y, x in ((0.28, 0.65), (0.5, 0.35), (0.72, 0.7)):
            line(0.15, y, 0.85, y)
            p.setBrush(QColor(COLORS["sidebar"]))
            p.drawEllipse(pt(x, y), 0.09 * s, 0.09 * s)
    elif kind in ("upload", "export"):
        up = kind == "upload"
        line(0.5, 0.66 if up else 0.18, 0.5, 0.2 if up else 0.66)
        tip = 0.2 if up else 0.66
        d = 0.14 if up else -0.14
        line(0.5, tip, 0.5 - 0.16, tip + d)
        line(0.5, tip, 0.5 + 0.16, tip + d)
        line(0.2, 0.84, 0.8, 0.84)
    elif kind == "play":
        p.setBrush(QColor(color))
        p.drawPolygon(QPolygonF([pt(0.3, 0.2), pt(0.3, 0.8), pt(0.8, 0.5)]))
    elif kind == "trash":
        line(0.2, 0.26, 0.8, 0.26)
        line(0.4, 0.26, 0.4, 0.16)
        line(0.4, 0.16, 0.6, 0.16)
        line(0.6, 0.16, 0.6, 0.26)
        p.drawRoundedRect(QRectF(0.28 * s, 0.26 * s, 0.44 * s, 0.6 * s), 2, 2)
    elif kind == "warning":
        p.drawPolygon(QPolygonF([pt(0.5, 0.12), pt(0.9, 0.84), pt(0.1, 0.84)]))
        line(0.5, 0.4, 0.5, 0.6)
        p.drawPoint(pt(0.5, 0.72))
    elif kind == "server":
        for y in (0.16, 0.54):
            p.drawRoundedRect(QRectF(0.14 * s, y * s, 0.72 * s, 0.3 * s), 3, 3)
            p.drawPoint(pt(0.28, y + 0.15))
    elif kind == "lock":
        p.drawRoundedRect(QRectF(0.22 * s, 0.46 * s, 0.56 * s, 0.4 * s), 3, 3)
        path = QPainterPath()
        path.moveTo(0.34 * s, 0.46 * s)
        path.lineTo(0.34 * s, 0.34 * s)
        path.arcTo(QRectF(0.34 * s, 0.14 * s, 0.32 * s, 0.4 * s), 180, -180)
        path.lineTo(0.66 * s, 0.46 * s)
        p.drawPath(path)
    elif kind == "file":
        p.drawRoundedRect(QRectF(0.22 * s, 0.1 * s, 0.56 * s, 0.8 * s), 2, 2)
        line(0.34, 0.5, 0.66, 0.5)
        line(0.34, 0.66, 0.58, 0.66)
    elif kind == "shield":
        path = QPainterPath()
        path.moveTo(0.5 * s, 0.05 * s)
        path.lineTo(0.87 * s, 0.2 * s)
        path.lineTo(0.87 * s, 0.5 * s)
        path.cubicTo(0.87 * s, 0.74 * s, 0.7 * s, 0.88 * s, 0.5 * s, 0.96 * s)
        path.cubicTo(0.3 * s, 0.88 * s, 0.13 * s, 0.74 * s, 0.13 * s, 0.5 * s)
        path.lineTo(0.13 * s, 0.2 * s)
        path.closeSubpath()
        if gradient:
            grad = QLinearGradient(0, 0, s, s)
            grad.setColorAt(0, QColor(COLORS["accent"]))
            grad.setColorAt(1, QColor(COLORS["cyan"]))
            p.setPen(Qt.NoPen)
            p.setBrush(QBrush(grad))
            p.drawPath(path)
            inner = QPen(QColor(COLORS["bg"]))
            inner.setWidthF(2.2)
            inner.setCapStyle(Qt.RoundCap)
            inner.setJoinStyle(Qt.RoundJoin)
            p.setPen(inner)
            p.drawPolyline(QPolygonF([pt(0.28, 0.5), pt(0.4, 0.5), pt(0.46, 0.32),
                                      pt(0.56, 0.68), pt(0.62, 0.5), pt(0.72, 0.5)]))
        else:
            p.drawPath(path)
    p.end()
    return QIcon(pixmap)


# =============================================================================
# 3. WIDGETS
# =============================================================================

class StatusDot(QWidget):
    """Small glowing status dot; pulses while analysing."""

    def __init__(self) -> None:
        super().__init__()
        self.setFixedSize(18, 18)
        self._color = QColor(COLORS["dim"])
        self._pulse = 0.0
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setDuration(1100)
        self._anim.setLoopCount(-1)
        self._anim.valueChanged.connect(self._on_pulse)

    def _on_pulse(self, value) -> None:
        self._pulse = float(value)
        self.update()

    def set_state(self, color: str, pulsing: bool) -> None:
        self._color = QColor(color)
        if pulsing and self._anim.state() != QAbstractAnimation.Running:
            self._anim.start()
        elif not pulsing:
            self._anim.stop()
            self._pulse = 0.0
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        center = QPointF(self.width() / 2, self.height() / 2)
        if self._anim.state() == QAbstractAnimation.Running:
            halo = QColor(self._color)
            halo.setAlpha(int(110 * (1 - self._pulse)))
            p.setPen(Qt.NoPen)
            p.setBrush(halo)
            radius = 4 + 5 * self._pulse
            p.drawEllipse(center, radius, radius)
        p.setBrush(self._color)
        p.drawEllipse(center, 4, 4)


class StatusIndicator(QFrame):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("FileChip")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 14, 6)
        layout.setSpacing(6)
        self.dot = StatusDot()
        self.label = QLabel("Idle")
        self.label.setMinimumWidth(78)
        layout.addWidget(self.dot)
        layout.addWidget(self.label)
        self.set_state("idle")

    def set_state(self, state: str, text: str = "") -> None:
        table = {
            "idle": ("Idle", COLORS["dim"], False),
            "ready": ("Ready", COLORS["accent"], False),
            "running": ("Analyzing", COLORS["cyan"], True),
            "done": ("Complete", COLORS["ok"], False),
            "error": ("Error", COLORS["danger"], False),
        }
        default, color, pulsing = table[state]
        self.label.setText(text or default)
        self.dot.set_state(color, pulsing)


class StatCard(QFrame):
    def __init__(self, title: str, icon: str, accent: str) -> None:
        super().__init__()
        self.setObjectName("StatCard")
        self.setMinimumHeight(118)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(4)
        top = QHBoxLayout()
        self.title = QLabel(title.upper())
        self.title.setObjectName("StatTitle")
        badge = QLabel()
        badge.setPixmap(make_icon(icon, accent, 20).pixmap(QSize(20, 20)))
        top.addWidget(self.title)
        top.addStretch()
        top.addWidget(badge)
        self.value = QLabel("-")
        self.value.setObjectName("StatValue")
        self.sub = QLabel("Awaiting analysis")
        self.sub.setObjectName("StatSub")
        self.sub.setWordWrap(True)
        layout.addLayout(top)
        layout.addStretch()
        layout.addWidget(self.value)
        layout.addWidget(self.sub)
        self._anim: Optional[QVariantAnimation] = None

    def set_value(self, value: Optional[int], sub: str) -> None:
        self.sub.setText(sub)
        if self._anim is not None:
            self._anim.stop()
        if value is None:
            self.value.setText("-")
            return
        if value == 0:
            self.value.setText("0")
            return
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0)
        self._anim.setEndValue(int(value))
        self._anim.setDuration(550)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.valueChanged.connect(lambda v: self.value.setText(f"{int(v):,}"))
        self._anim.start()


def style_axes(ax) -> None:
    ax.set_facecolor(COLORS["card"])
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(COLORS["border"])
    ax.tick_params(colors=COLORS["muted"], labelsize=8.5, length=3)
    ax.set_axisbelow(True)


def _empty(ax, message: str) -> None:
    ax.set_axis_off()
    ax.text(0.5, 0.5, message, ha="center", va="center", color=COLORS["dim"],
            fontsize=10, transform=ax.transAxes)


class ChartCanvas(FigureCanvasQTAgg):
    """Matplotlib canvas with a stable size hint.

    The stock canvas derives its size hint from figure size x DPI, which can
    feed back into the layout on some displays and make charts balloon.
    """

    def __init__(self, figure: Figure, min_height: int) -> None:
        super().__init__(figure)
        self._min_height = min_height

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(360, self._min_height)

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return QSize(200, self._min_height)

    def resizeEvent(self, event) -> None:  # noqa: N802
        wanted = 100.0 * (self.devicePixelRatioF() or 1.0)
        if abs(self.figure.dpi - wanted) > 0.5:
            self.figure.set_dpi(wanted)
        super().resizeEvent(event)


class ChartCard(QFrame):
    """Card holding a Matplotlib canvas that is redrawn from analysed data."""

    EMPTY_TEXT = "Run an analysis to populate this chart"

    def __init__(self, title: str, subtitle: str, min_height: int = 270) -> None:
        super().__init__()
        self.setObjectName("Card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(2)
        head = QLabel(title)
        head.setObjectName("CardTitle")
        sub = QLabel(subtitle)
        sub.setObjectName("CardSub")
        layout.addWidget(head)
        layout.addWidget(sub)
        self.figure = Figure(facecolor=COLORS["card"], layout="constrained")
        self.canvas = ChartCanvas(self.figure, min_height)
        self.canvas.setStyleSheet(f"background: {COLORS['card']};")
        self.canvas.setMinimumHeight(min_height)
        self.canvas.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        layout.addWidget(self.canvas, 1)
        self.show_empty()

    def show_empty(self, message: str = EMPTY_TEXT) -> None:
        self.figure.clear()
        _empty(self.figure.add_subplot(111), message)
        self.canvas.draw_idle()

    def render(self, painter: Callable, *args) -> None:
        self.figure.clear()
        ax = self.figure.add_subplot(111)
        style_axes(ax)
        try:
            painter(ax, *args)
        except Exception as exc:  # never let a chart crash the dashboard
            self.figure.clear()
            _empty(self.figure.add_subplot(111), f"Chart unavailable: {exc}")
        self.canvas.draw_idle()


def draw_requests_over_time(ax, entries: list[HttpEntry], bucket_mode: str) -> None:
    times = [e.time for e in entries if e.time]
    if not times:
        _empty(ax, "No timestamped HTTP requests found")
        return
    span = max(times) - min(times)
    mode = bucket_mode.lower()
    if mode == "auto":
        mode = ("minute" if span <= timedelta(hours=2)
                else "hour" if span <= timedelta(days=3) else "day")
    step = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1),
            "day": timedelta(days=1)}[mode]

    def floor(t: datetime) -> datetime:
        if mode == "minute":
            return t.replace(second=0, microsecond=0)
        if mode == "hour":
            return t.replace(minute=0, second=0, microsecond=0)
        return t.replace(hour=0, minute=0, second=0, microsecond=0)

    counts = Counter(floor(t) for t in times)
    start, end = min(counts), max(counts)
    xs, current = [], start
    while current <= end and len(xs) < 5000:
        xs.append(current)
        current += step
    ys = [counts.get(x, 0) for x in xs]
    ax.plot(xs, ys, color=COLORS["cyan"], linewidth=2,
            marker="o" if len(xs) <= 60 else None, markersize=4)
    ax.fill_between(xs, ys, color=COLORS["cyan"], alpha=0.12)
    ax.set_ylim(bottom=0)
    ax.grid(axis="y", color=COLORS["border"], linewidth=0.6, alpha=0.8)
    locator = mdates.AutoDateLocator()
    ax.xaxis.set_major_locator(locator)
    ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator))
    ax.set_ylabel(f"Requests / {mode}", color=COLORS["muted"], fontsize=8.5)


def _status_color(code: int) -> str:
    if code >= 500:
        return COLORS["danger"]
    if code >= 400:
        return COLORS["warn"]
    if code >= 300:
        return COLORS["violet"]
    return COLORS["accent"]


def draw_status_distribution(ax, entries: list[HttpEntry]) -> None:
    counts = Counter(e.status for e in entries)
    if not counts:
        _empty(ax, "No HTTP requests found")
        return
    codes = sorted(counts)[:14]
    bars = ax.bar([str(c) for c in codes], [counts[c] for c in codes],
                  color=[_status_color(c) for c in codes], width=0.62)
    ax.bar_label(bars, color=COLORS["text"], fontsize=8, padding=2)
    ax.grid(axis="y", color=COLORS["border"], linewidth=0.6, alpha=0.8)
    ax.set_ylim(top=max(counts[c] for c in codes) * 1.15)
    ax.set_ylabel("Responses", color=COLORS["muted"], fontsize=8.5)


def draw_requests_per_ip(ax, stats: list[IpStat], top_n: int) -> None:
    ranked = [s for s in stats if s.requests > 0][:top_n]
    if not ranked:
        _empty(ax, "No HTTP requests found")
        return
    ranked = ranked[::-1]
    colors = [COLORS["danger"] if s.risk == "High"
              else COLORS["warn"] if s.risk == "Medium" else COLORS["accent"]
              for s in ranked]
    bars = ax.barh([s.ip for s in ranked], [s.requests for s in ranked],
                   color=colors, height=0.62)
    ax.bar_label(bars, color=COLORS["text"], fontsize=8, padding=3)
    ax.grid(axis="x", color=COLORS["border"], linewidth=0.6, alpha=0.8)
    ax.set_xlim(right=max(s.requests for s in ranked) * 1.15)
    ax.tick_params(axis="y", labelsize=8)


def draw_severity(ax, logs: list[LogEntry]) -> None:
    counts = Counter(e.severity for e in logs)
    if not counts:
        _empty(ax, "No system log entries found")
        return
    palette = {"CRITICAL": COLORS["danger"], "ERROR": "#ff8a5c", "WARNING": COLORS["warn"],
               "NOTICE": COLORS["violet"], "INFO": COLORS["accent"], "DEBUG": COLORS["dim"]}
    keys = [k for k in SEVERITY_ORDER if counts.get(k)]
    values = [counts[k] for k in keys]
    wedges, _ = ax.pie(values, colors=[palette[k] for k in keys], startangle=90,
                       counterclock=False,
                       wedgeprops=dict(width=0.38, edgecolor=COLORS["card"], linewidth=2))
    ax.text(0, 0, f"{sum(values):,}\nentries", ha="center", va="center",
            color=COLORS["text"], fontsize=11, fontweight="bold")
    ax.legend(wedges, [f"{k.title()}   {counts[k]:,}" for k in keys],
              loc="center left", bbox_to_anchor=(1.0, 0.5), frameon=False,
              labelcolor=COLORS["text"], fontsize=9)


class RowsModel(QAbstractTableModel):
    def __init__(self, headers: Sequence[str],
                 color_fn: Optional[Callable[[Sequence, int], Optional[str]]] = None,
                 plain_cols: Sequence[int] = ()) -> None:
        super().__init__()
        self.headers = list(headers)
        self.rows: list[Sequence] = []
        self.color_fn = color_fn
        self.plain_cols = set(plain_cols)

    def set_rows(self, rows: list[Sequence]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.headers)

    def headerData(self, section, orientation, role=Qt.DisplayRole):  # noqa: N802
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self.headers[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row, col = self.rows[index.row()], index.column()
        value = row[col]
        if role == Qt.DisplayRole:
            if isinstance(value, int) and col not in self.plain_cols:
                return f"{value:,}"
            return str(value)
        if role == Qt.UserRole:
            return value
        if role == Qt.ToolTipRole:
            return str(value)
        if role == Qt.TextAlignmentRole and isinstance(value, int):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.ForegroundRole and self.color_fn:
            color = self.color_fn(row, col)
            if color:
                return QBrush(QColor(color))
        return None


class DataTable(QFrame):
    """Card with title, live search box, row counter and a sortable table."""

    def __init__(self, title: str, headers: Sequence[str], widths: Sequence[int],
                 color_fn=None, plain_cols: Sequence[int] = (), framed: bool = True) -> None:
        super().__init__()
        self.setObjectName("Card" if framed else "Plain")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 12)
        layout.setSpacing(10)
        head = QHBoxLayout()
        self.title = QLabel(title)
        self.title.setObjectName("CardTitle")
        self.count = QLabel("0 rows")
        self.count.setObjectName("RowCount")
        self.search = QLineEdit()
        self.search.setObjectName("Search")
        self.search.setPlaceholderText("Filter rows...")
        self.search.setClearButtonEnabled(True)
        self.search.setFixedWidth(230)
        head.addWidget(self.title)
        head.addSpacing(8)
        head.addWidget(self.count)
        head.addStretch()
        head.addWidget(self.search)
        layout.addLayout(head)

        self.model = RowsModel(headers, color_fn, plain_cols)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.UserRole)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(-1, Qt.AscendingOrder)  # keep file order by default
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionBehavior(QTableView.SelectRows)
        self.view.setEditTriggers(QTableView.NoEditTriggers)
        self.view.setShowGrid(False)
        self.view.setWordWrap(False)
        self.view.setMouseTracking(True)
        self.view.setVerticalScrollMode(QTableView.ScrollPerPixel)
        self.view.setHorizontalScrollMode(QTableView.ScrollPerPixel)
        self.view.verticalHeader().setVisible(False)
        self.view.verticalHeader().setDefaultSectionSize(30)
        header = self.view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.Interactive)
        for i, w in enumerate(widths):
            self.view.setColumnWidth(i, w)
        layout.addWidget(self.view, 1)
        self.search.textChanged.connect(self._on_filter)

    def _on_filter(self, text: str) -> None:
        self.proxy.setFilterFixedString(text)
        self._update_count()

    def _update_count(self) -> None:
        shown, total = self.proxy.rowCount(), len(self.model.rows)
        self.count.setText(f"{total:,} rows" if shown == total
                           else f"{shown:,} of {total:,} rows")

    def set_rows(self, rows: list[Sequence]) -> None:
        self.model.set_rows(rows)
        self._update_count()


def _http_color(row: Sequence, col: int) -> Optional[str]:
    if col == 5:
        return _status_color(int(row[5]))
    if col == 8 and row[8]:
        return COLORS["danger"]
    return None


def _severity_color(severity: str) -> Optional[str]:
    return {"CRITICAL": COLORS["danger"], "ERROR": "#ff8a5c",
            "WARNING": COLORS["warn"], "DEBUG": COLORS["dim"]}.get(severity)


def _log_color(row: Sequence, col: int) -> Optional[str]:
    return _severity_color(row[4]) if col == 4 else None


def _suspicious_color(row: Sequence, col: int) -> Optional[str]:
    if col == 5:
        return COLORS["danger"]
    if col == 4:
        return _severity_color(str(row[4]))
    return None


def _ip_color(row: Sequence, col: int) -> Optional[str]:
    if col == 9:
        return {"High": COLORS["danger"], "Medium": COLORS["warn"]}.get(
            row[9], COLORS["ok"])
    return None


# =============================================================================
# 4. BACKGROUND WORKER
# =============================================================================

class AnalysisWorker(QObject):
    progress = Signal(int)
    done = Signal(object)
    failed = Signal(str)
    aborted = Signal()

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    @Slot()
    def run(self) -> None:
        try:
            result = analyze_file(self.path, self.progress.emit, lambda: self._cancel)
        except AnalysisCancelled:
            self.aborted.emit()
        except AnalysisError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # last-resort guard so the UI always recovers
            self.failed.emit(f"Unexpected error while analysing the file:\n{exc}")
        else:
            self.done.emit(result)


# =============================================================================
# 5. MAIN WINDOW
# =============================================================================

NAV_ITEMS = [
    ("Dashboard", "dashboard"),
    ("System Log Analysis", "logs"),
    ("HTTP Traffic Analysis", "http"),
    ("IP Analysis", "ip"),
    ("Reports", "report"),
    ("Settings", "settings"),
]

DATASETS = [
    ("http", "HTTP Request Details"),
    ("ips", "IP Address Statistics"),
    ("failed", "Failed Login Events"),
    ("suspicious", "Suspicious Log Events"),
    ("logs", "System Log Entries"),
]


def _scrollable(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.NoFrame)
    area.setWidget(widget)
    return area


def _page_header(title: str, subtitle: str) -> QVBoxLayout:
    box = QVBoxLayout()
    box.setSpacing(2)
    t = QLabel(title)
    t.setObjectName("PageTitle")
    s = QLabel(subtitle)
    s.setObjectName("PageSub")
    box.addWidget(t)
    box.addWidget(s)
    return box


class SocWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} - {APP_TAG.title()}")
        self.setMinimumSize(1180, 720)
        self.resize(1480, 900)
        self.setAcceptDrops(True)

        self.file_path: Optional[str] = None
        self.result: Optional[AnalysisResult] = None
        self.ip_stats: list[IpStat] = []
        self.datasets: dict[str, tuple[list[str], list[Sequence]]] = {}
        self._busy = False
        self._worker: Optional[AnalysisWorker] = None
        self._threads: set[QThread] = set()
        self._page_anim: Optional[QPropertyAnimation] = None

        root = QWidget()
        root.setObjectName("Root")
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._build_topbar())
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        outer.addWidget(self.progress_bar)
        body = QHBoxLayout()
        body.setSpacing(0)
        body.addWidget(self._build_sidebar())
        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)
        self.setCentralWidget(root)

        for page in (self._build_dashboard(), self._build_system_page(),
                     self._build_http_page(), self._build_ip_page(),
                     self._build_reports_page(), self._build_settings_page()):
            self.stack.addWidget(page)

        QShortcut(QKeySequence("Ctrl+O"), self, self.browse_file)
        QShortcut(QKeySequence("F5"), self, self.start_analysis)
        self._update_controls()
        self._reset_views()

    # ----------------------------------------------------------------- layout
    def _build_topbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        bar.setFixedHeight(66)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(18, 0, 18, 0)
        layout.setSpacing(12)

        logo = QLabel()
        logo.setPixmap(make_icon("shield", COLORS["accent"], 34, gradient=True)
                       .pixmap(QSize(34, 34)))
        names = QVBoxLayout()
        names.setSpacing(0)
        name = QLabel(APP_NAME)
        name.setObjectName("AppName")
        tag = QLabel(APP_TAG)
        tag.setObjectName("AppTag")
        names.addStretch()
        names.addWidget(name)
        names.addWidget(tag)
        names.addStretch()
        layout.addWidget(logo)
        layout.addLayout(names)
        layout.addSpacing(26)

        chip = QFrame()
        chip.setObjectName("FileChip")
        chip_l = QHBoxLayout(chip)
        chip_l.setContentsMargins(12, 6, 14, 6)
        chip_l.setSpacing(8)
        icon = QLabel()
        icon.setPixmap(make_icon("file", COLORS["muted"], 18).pixmap(QSize(18, 18)))
        self.file_label = QLabel("No file selected")
        self.file_label.setObjectName("Muted")
        self.file_label.setMinimumWidth(240)
        chip_l.addWidget(icon)
        chip_l.addWidget(self.file_label, 1)
        layout.addWidget(chip, 1)

        self.btn_open = QPushButton("  Open Log File")
        self.btn_open.setObjectName("Secondary")
        self.btn_open.setIcon(make_icon("upload", COLORS["text"], 18))
        self.btn_open.setCursor(Qt.PointingHandCursor)
        self.btn_open.clicked.connect(self.browse_file)

        self.btn_analyze = QPushButton("  Analyze")
        self.btn_analyze.setObjectName("Primary")
        self.btn_analyze.setIcon(make_icon("play", "#ffffff", 18))
        self.btn_analyze.setCursor(Qt.PointingHandCursor)
        self.btn_analyze.clicked.connect(self.start_analysis)

        self.btn_export = QPushButton("  Export CSV")
        self.btn_export.setObjectName("Secondary")
        self.btn_export.setIcon(make_icon("export", COLORS["text"], 18))
        self.btn_export.setCursor(Qt.PointingHandCursor)
        menu = QMenu(self)
        for key, label in DATASETS:
            menu.addAction(label, lambda k=key: self.export_dataset(k))
        menu.addSeparator()
        menu.addAction("Export all reports...", self.export_all)
        self.btn_export.setMenu(menu)

        self.btn_clear = QPushButton("  Clear")
        self.btn_clear.setObjectName("Danger")
        self.btn_clear.setIcon(make_icon("trash", COLORS["danger"], 18))
        self.btn_clear.setCursor(Qt.PointingHandCursor)
        self.btn_clear.clicked.connect(self.clear_analysis)

        self.status = StatusIndicator()
        for widget in (self.btn_open, self.btn_analyze, self.btn_export,
                       self.btn_clear, self.status):
            layout.addWidget(widget)
        return bar

    def _build_sidebar(self) -> QFrame:
        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(232)
        layout = QVBoxLayout(side)
        layout.setContentsMargins(0, 14, 0, 6)
        layout.setSpacing(0)
        section = QLabel("NAVIGATION")
        section.setObjectName("NavSection")
        layout.addWidget(section)
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self._nav_icons: dict[QPushButton, tuple[QIcon, QIcon]] = {}
        for index, (label, icon) in enumerate(NAV_ITEMS):
            btn = QPushButton(f"  {label}")
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setIconSize(QSize(20, 20))
            normal = make_icon(icon, COLORS["muted"])
            active = make_icon(icon, COLORS["cyan"])
            self._nav_icons[btn] = (normal, active)
            btn.setIcon(normal)
            btn.toggled.connect(lambda on, b=btn: b.setIcon(self._nav_icons[b][1 if on else 0]))
            self.nav_group.addButton(btn, index)
            layout.addWidget(btn)
        self.nav_group.idClicked.connect(self._switch_page)
        self.nav_group.button(0).setChecked(True)
        layout.addStretch()
        version = QLabel(f"{APP_NAME}  v{APP_VERSION}")
        version.setObjectName("Version")
        layout.addWidget(version)
        return side

    def _page_shell(self, title: str, subtitle: str) -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        page.setObjectName("Page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)
        layout.addLayout(_page_header(title, subtitle))
        return page, layout

    def _build_dashboard(self) -> QWidget:
        page, layout = self._page_shell(
            "Security Overview", "Real-time summary of the analysed log file")
        grid = QGridLayout()
        grid.setSpacing(14)
        specs = [
            ("requests", "Total Requests", "http", COLORS["accent"]),
            ("ips", "Unique IP Addresses", "ip", COLORS["cyan"]),
            ("errors", "HTTP Error Responses", "warning", COLORS["warn"]),
            ("server", "Server Errors", "server", COLORS["danger"]),
            ("logs", "Total Log Entries", "logs", COLORS["violet"]),
            ("failed", "Failed Login Attempts", "lock", COLORS["danger"]),
        ]
        self.cards: dict[str, StatCard] = {}
        for i, (key, title, icon, accent) in enumerate(specs):
            card = StatCard(title, icon, accent)
            self.cards[key] = card
            grid.addWidget(card, 0, i)
            grid.setColumnStretch(i, 1)
        layout.addLayout(grid)

        self.chart_time = ChartCard("HTTP Requests Over Time",
                                    "Request volume per time bucket")
        self.chart_status = ChartCard("HTTP Status Code Distribution",
                                      "Responses grouped by status code")
        self.chart_ip = ChartCard("Requests Per IP Address",
                                  "Top sources by request count (red = high risk)")
        self.chart_sev = ChartCard("Log Severity Distribution",
                                   "System log entries by severity level")
        charts = QGridLayout()
        charts.setSpacing(14)
        charts.addWidget(self.chart_time, 0, 0)
        charts.addWidget(self.chart_status, 0, 1)
        charts.addWidget(self.chart_ip, 1, 0)
        charts.addWidget(self.chart_sev, 1, 1)
        charts.setColumnStretch(0, 1)
        charts.setColumnStretch(1, 1)
        layout.addLayout(charts)
        layout.addStretch()
        return _scrollable(page)

    def _build_system_page(self) -> QWidget:
        page, layout = self._page_shell(
            "System Log Analysis", "Severity breakdown, failed logins and suspicious activity")
        top = QHBoxLayout()
        top.setSpacing(14)
        self.chart_sev2 = ChartCard("Log Severity Distribution",
                                    "System log entries by severity level", 230)
        top.addWidget(self.chart_sev2, 3)
        findings = QFrame()
        findings.setObjectName("Card")
        fl = QVBoxLayout(findings)
        fl.setContentsMargins(16, 14, 16, 12)
        ft = QLabel("Key Findings")
        ft.setObjectName("CardTitle")
        self.findings = QTextBrowser()
        fl.addWidget(ft)
        fl.addWidget(self.findings, 1)
        top.addWidget(findings, 2)
        layout.addLayout(top)

        self.tbl_logs = DataTable(
            "System Log Entries",
            ["Line", "Time", "Host", "Source", "Severity", "IP", "Message"],
            [70, 160, 120, 130, 100, 130, 600], _log_color, plain_cols=[0], framed=False)
        self.tbl_failed = DataTable(
            "Failed Login Events",
            ["Line", "Time", "Source", "IP Address", "User", "Detail"],
            [70, 160, 90, 140, 130, 600], plain_cols=[0], framed=False)
        self.tbl_susp = DataTable(
            "Suspicious Log Events",
            ["Line", "Time", "Source", "IP / Host", "Severity", "Reason", "Detail"],
            [70, 160, 90, 140, 100, 170, 560], _suspicious_color, plain_cols=[0],
            framed=False)
        self.sys_tabs = QTabWidget()
        self.sys_tabs.addTab(self.tbl_failed, "Failed Login Events")
        self.sys_tabs.addTab(self.tbl_susp, "Suspicious Log Events")
        self.sys_tabs.addTab(self.tbl_logs, "All Log Entries")
        self.sys_tabs.setMinimumHeight(380)
        layout.addWidget(self.sys_tabs, 1)
        return _scrollable(page)

    def _build_http_page(self) -> QWidget:
        page, layout = self._page_shell(
            "HTTP Traffic Analysis", "Request timeline, response codes and request details")
        row = QHBoxLayout()
        row.setSpacing(14)
        self.chart_time2 = ChartCard("HTTP Requests Over Time",
                                     "Request volume per time bucket", 230)
        self.chart_status2 = ChartCard("HTTP Status Code Distribution",
                                       "Responses grouped by status code", 230)
        row.addWidget(self.chart_time2)
        row.addWidget(self.chart_status2)
        layout.addLayout(row)
        self.tbl_http = DataTable(
            "HTTP Request Details",
            ["Line", "Time", "IP Address", "Method", "Request Path", "Status", "Bytes",
             "User Agent", "Flag"],
            [70, 160, 130, 80, 330, 70, 90, 320, 170], _http_color, plain_cols=[0, 5])
        self.tbl_http.setMinimumHeight(420)
        layout.addWidget(self.tbl_http, 1)
        return _scrollable(page)

    def _build_ip_page(self) -> QWidget:
        page, layout = self._page_shell(
            "IP Analysis", "Per-source activity, errors and risk classification")
        self.chart_ip2 = ChartCard("Requests Per IP Address",
                                   "Top sources by request count (red = high risk, "
                                   "amber = medium)", 300)
        layout.addWidget(self.chart_ip2)
        self.tbl_ip = DataTable(
            "IP Address Statistics",
            ["IP Address", "Requests", "Errors", "5xx", "Failed Logins", "Suspicious",
             "Bytes Sent", "First Seen", "Last Seen", "Risk"],
            [140, 95, 80, 65, 110, 100, 110, 160, 160, 80], _ip_color)
        self.tbl_ip.setMinimumHeight(360)
        layout.addWidget(self.tbl_ip, 1)
        return _scrollable(page)

    def _build_reports_page(self) -> QWidget:
        page, layout = self._page_shell(
            "Reports", "Review the analysis summary and export CSV reports")
        summary = QFrame()
        summary.setObjectName("Card")
        sl = QVBoxLayout(summary)
        sl.setContentsMargins(16, 14, 16, 12)
        st = QLabel("Analysis Summary")
        st.setObjectName("CardTitle")
        self.summary = QTextBrowser()
        self.summary.setMinimumHeight(340)
        sl.addWidget(st)
        sl.addWidget(self.summary)
        layout.addWidget(summary)

        export = QFrame()
        export.setObjectName("Card")
        el = QVBoxLayout(export)
        el.setContentsMargins(16, 14, 16, 16)
        et = QLabel("Export CSV Reports")
        et.setObjectName("CardTitle")
        es = QLabel("Each report is written as UTF-8 CSV that opens cleanly in Excel.")
        es.setObjectName("CardSub")
        el.addWidget(et)
        el.addWidget(es)
        buttons = QGridLayout()
        buttons.setSpacing(10)
        self.report_buttons: list[QPushButton] = []
        for i, (key, label) in enumerate(DATASETS):
            btn = QPushButton(f"  {label}")
            btn.setObjectName("Secondary")
            btn.setIcon(make_icon("export", COLORS["text"], 18))
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _=False, k=key: self.export_dataset(k))
            buttons.addWidget(btn, i // 3, i % 3)
            self.report_buttons.append(btn)
        all_btn = QPushButton("  Export All Reports")
        all_btn.setObjectName("Primary")
        all_btn.setIcon(make_icon("export", "#ffffff", 18))
        all_btn.setCursor(Qt.PointingHandCursor)
        all_btn.clicked.connect(self.export_all)
        self.report_buttons.append(all_btn)
        buttons.addWidget(all_btn, 1, 2)
        for c in range(3):
            buttons.setColumnStretch(c, 1)
        el.addLayout(buttons)
        layout.addWidget(export)
        layout.addStretch()
        return _scrollable(page)

    def _build_settings_page(self) -> QWidget:
        page, layout = self._page_shell(
            "Settings", "Tune how results are aggregated and displayed")
        card = QFrame()
        card.setObjectName("Card")
        grid = QGridLayout(card)
        grid.setContentsMargins(20, 18, 20, 18)
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(14)

        self.spin_topn = QSpinBox()
        self.spin_topn.setRange(5, 25)
        self.spin_topn.setValue(10)
        self.combo_bucket = QComboBox()
        self.combo_bucket.addItems(["Auto", "Minute", "Hour", "Day"])
        self.spin_brute = QSpinBox()
        self.spin_brute.setRange(2, 100)
        self.spin_brute.setValue(5)
        for widget in (self.spin_topn, self.spin_brute, self.combo_bucket):
            widget.setMinimumWidth(140)

        rows = [
            ("Top IPs shown in charts", self.spin_topn,
             "Number of source addresses in the Requests Per IP chart."),
            ("Time chart bucket", self.combo_bucket,
             "Auto picks minute, hour or day from the log's time span."),
            ("Brute-force threshold", self.spin_brute,
             "Failed logins from one IP that mark it as High risk."),
        ]
        for r, (label, widget, hint) in enumerate(rows):
            name = QLabel(label)
            name.setObjectName("CardTitle")
            note = QLabel(hint)
            note.setObjectName("CardSub")
            grid.addWidget(name, r, 0)
            grid.addWidget(widget, r, 1)
            grid.addWidget(note, r, 2)
        grid.setColumnStretch(2, 1)
        reset = QPushButton("Reset to defaults")
        reset.setObjectName("Secondary")
        reset.setCursor(Qt.PointingHandCursor)
        reset.clicked.connect(self._reset_settings)
        grid.addWidget(reset, len(rows), 0, 1, 2)
        layout.addWidget(card)

        about = QFrame()
        about.setObjectName("Card")
        al = QVBoxLayout(about)
        al.setContentsMargins(20, 16, 20, 16)
        title = QLabel("About")
        title.setObjectName("CardTitle")
        text = QLabel(
            f"{APP_NAME} v{APP_VERSION}. Supports Apache/Nginx access logs, syslog-style "
            "and ISO-timestamp system logs. Drag a .log file onto the window, press "
            "Ctrl+O to open and F5 to analyse.")
        text.setObjectName("Muted")
        text.setWordWrap(True)
        al.addWidget(title)
        al.addWidget(text)
        layout.addWidget(about)
        layout.addStretch()

        self.spin_topn.valueChanged.connect(self._refresh_derived)
        self.spin_brute.valueChanged.connect(self._refresh_derived)
        self.combo_bucket.currentIndexChanged.connect(self._refresh_derived)
        return _scrollable(page)

    def _reset_settings(self) -> None:
        self.spin_topn.setValue(10)
        self.spin_brute.setValue(5)
        self.combo_bucket.setCurrentIndex(0)

    # ------------------------------------------------------------- navigation
    def _switch_page(self, index: int) -> None:
        if index == self.stack.currentIndex():
            return
        self.stack.setCurrentIndex(index)
        page = self.stack.currentWidget()
        effect = QGraphicsOpacityEffect(page)
        page.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity", page)
        anim.setDuration(200)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.finished.connect(lambda: page.setGraphicsEffect(None))
        anim.start(QAbstractAnimation.DeleteWhenStopped)
        self._page_anim = anim

    # ----------------------------------------------------------- file actions
    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:  # noqa: N802
        urls = event.mimeData().urls()
        if urls and urls[0].isLocalFile() and not self._busy:
            self._select_file(urls[0].toLocalFile())

    def browse_file(self) -> None:
        if self._busy:
            return
        start = str(Path(self.file_path).parent) if self.file_path else str(Path.home())
        path, _ = QFileDialog.getOpenFileName(
            self, "Select a log file", start,
            "Log files (*.log *.txt);;All files (*)")
        if path:
            self._select_file(path)

    def _select_file(self, path: str) -> None:
        self.file_path = path
        self.file_label.setText(Path(path).name)
        self.file_label.setToolTip(path)
        self.file_label.setObjectName("")
        self.file_label.setStyleSheet(f"color: {COLORS['text']};")
        self.status.set_state("ready", "Ready to analyze")
        self._update_controls()

    def start_analysis(self) -> None:
        if self._busy:
            return
        if not self.file_path:
            QMessageBox.information(self, "No file selected",
                                    "Please open a log file first (Ctrl+O).")
            return
        self._busy = True
        self.progress_bar.setValue(0)
        self.status.set_state("running", "Analyzing...")
        self._update_controls()

        thread = QThread(self)
        worker = AnalysisWorker(self.file_path)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.progress.connect(self.progress_bar.setValue)
        worker.done.connect(self._on_done)
        worker.failed.connect(self._on_failed)
        worker.aborted.connect(self._on_aborted)
        for signal in (worker.done, worker.failed, worker.aborted):
            signal.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(lambda t=thread: self._threads.discard(t))
        thread.finished.connect(thread.deleteLater)
        self._threads.add(thread)
        self._worker = worker
        thread.start()

    def _finish_run(self) -> None:
        self._busy = False
        self._worker = None
        self.progress_bar.setValue(0)

    @Slot(object)
    def _on_done(self, result: AnalysisResult) -> None:
        self._finish_run()
        self.result = result
        self._populate()
        parts = [f"{result.total_lines:,} lines", f"{result.duration:.2f}s"]
        self.status.set_state("done", "Complete - " + ", ".join(parts))
        self._update_controls()
        if result.unparsed_lines:
            self.statusBar().showMessage(
                f"{result.unparsed_lines:,} line(s) did not match a known format "
                "and were skipped.", 8000)

    @Slot(str)
    def _on_failed(self, message: str) -> None:
        self._finish_run()
        self.status.set_state("error", "Analysis failed")
        self._update_controls()
        QMessageBox.warning(self, "Cannot analyze file", message)

    @Slot()
    def _on_aborted(self) -> None:
        self._finish_run()
        self.status.set_state("ready" if self.file_path else "idle", "Cancelled")
        self._update_controls()

    def clear_analysis(self) -> None:
        if self._busy and self._worker:
            self._worker.cancel()
        self.result = None
        self.ip_stats = []
        self.datasets = {}
        self._reset_views()
        if not self._busy:
            self.status.set_state("ready" if self.file_path else "idle",
                                  "Analysis cleared" if self.file_path else "")
        self._update_controls()

    def _update_controls(self) -> None:
        has_result = self.result is not None
        self.btn_open.setEnabled(not self._busy)
        self.btn_analyze.setEnabled(bool(self.file_path) and not self._busy)
        self.btn_export.setEnabled(has_result and not self._busy)
        self.btn_clear.setEnabled(has_result or self._busy)
        for btn in self.report_buttons:
            btn.setEnabled(has_result)

    # --------------------------------------------------------------- populate
    def _reset_views(self) -> None:
        subs = {"requests": "HTTP access log entries", "ips": "Distinct source addresses",
                "errors": "Responses with status 400+", "server": "Responses with status 500+",
                "logs": "Parsed system log lines", "failed": "System and HTTP 401 events"}
        for key, card in self.cards.items():
            card.set_value(None, "Awaiting analysis")
            card.sub.setToolTip(subs[key])
        for chart in (self.chart_time, self.chart_status, self.chart_ip, self.chart_sev,
                      self.chart_sev2, self.chart_time2, self.chart_status2, self.chart_ip2):
            chart.show_empty()
        for table in (self.tbl_logs, self.tbl_failed, self.tbl_susp, self.tbl_http,
                      self.tbl_ip):
            table.set_rows([])
        empty = ("<p style='color:#8294b1'>No analysis loaded. Open a log file and "
                 "press <b>Analyze</b>.</p>")
        self.findings.setHtml(empty)
        self.summary.setHtml(empty)

    def _populate(self) -> None:
        res = self.result
        if res is None:
            return
        http, logs = res.http, res.logs
        total = len(http)
        errors = sum(1 for e in http if e.status >= 400)
        server = sum(1 for e in http if e.status >= 500)

        def pct(n: int) -> str:
            return f"{n * 100 / total:.1f}% of requests" if total else "No HTTP requests"

        self.cards["requests"].set_value(total, f"{len({e.ip for e in http}):,} source IPs")
        self.cards["errors"].set_value(errors, pct(errors))
        self.cards["server"].set_value(server, pct(server))
        self.cards["logs"].set_value(
            len(logs), f"{res.unparsed_lines:,} lines skipped" if res.unparsed_lines
            else "All lines recognised")
        failed_ips = len({e.ip for e in res.failed if e.ip})
        self.cards["failed"].set_value(
            len(res.failed), f"From {failed_ips:,} distinct IPs" if res.failed
            else "None detected")

        self.tbl_http.set_rows([
            (e.line_no, e.time_label, e.ip, e.method, e.path, e.status, e.size,
             e.agent, e.threat) for e in http])
        self.tbl_logs.set_rows([
            (e.line_no, e.time_label, e.host or "-", e.source or "-", e.severity,
             e.ip or "-", e.message) for e in logs])
        self.tbl_failed.set_rows([
            (e.line_no, e.time_label, e.source, e.ip or "-", e.user, e.detail)
            for e in res.failed])
        self.tbl_susp.set_rows([
            (e.line_no, e.time_label, e.source, e.ip or "-", e.severity, e.reason,
             e.detail) for e in res.suspicious])
        self.chart_sev.render(draw_severity, logs)
        self.chart_sev2.render(draw_severity, logs)
        self.chart_status.render(draw_status_distribution, http)
        self.chart_status2.render(draw_status_distribution, http)
        self._refresh_derived()
        self._update_text_panels()

    def _refresh_derived(self, *_args) -> None:
        """Re-render everything that depends on the Settings page."""
        res = self.result
        if res is None:
            return
        self.ip_stats = build_ip_stats(res, self.spin_brute.value())
        top_n = self.spin_topn.value()
        bucket = self.combo_bucket.currentText()
        self.chart_time.render(draw_requests_over_time, res.http, bucket)
        self.chart_time2.render(draw_requests_over_time, res.http, bucket)
        self.chart_ip.render(draw_requests_per_ip, self.ip_stats, top_n)
        self.chart_ip2.render(draw_requests_per_ip, self.ip_stats, top_n)
        self.tbl_ip.set_rows([
            (s.ip, s.requests, s.errors, s.server_errors, s.failed_logins, s.suspicious,
             s.bytes_sent, s.first_seen or "-", s.last_seen or "-", s.risk)
            for s in self.ip_stats])
        high = sum(1 for s in self.ip_stats if s.risk == "High")
        self.cards["ips"].set_value(
            len(res.all_ips), f"{high:,} high-risk" if high else "No high-risk sources")
        self._build_datasets()
        self._update_text_panels()

    def _build_datasets(self) -> None:
        self.datasets = {
            "http": (["Line", "Time", "IP Address", "Method", "Request Path", "Status",
                      "Bytes", "User Agent", "Flag"], self.tbl_http.model.rows),
            "ips": (self.tbl_ip.model.headers, self.tbl_ip.model.rows),
            "failed": (self.tbl_failed.model.headers, self.tbl_failed.model.rows),
            "suspicious": (self.tbl_susp.model.headers, self.tbl_susp.model.rows),
            "logs": (self.tbl_logs.model.headers, self.tbl_logs.model.rows),
        }

    def _update_text_panels(self) -> None:
        res = self.result
        if res is None:
            return
        sev = Counter(e.severity for e in res.logs)
        high_sev = sev.get("CRITICAL", 0) + sev.get("ERROR", 0)
        reasons = Counter(e.reason for e in res.suspicious).most_common(3)
        top_ip = self.ip_stats[0] if self.ip_stats else None
        risky = [s for s in self.ip_stats if s.risk == "High"][:3]

        def li(text: str) -> str:
            return f"<li style='margin-bottom:6px'>{text}</li>"

        items = [
            li(f"<b>{len(res.failed):,}</b> failed login events recorded"),
            li(f"<b>{len(res.suspicious):,}</b> suspicious events flagged"),
            li(f"<b>{high_sev:,}</b> error or critical log entries"),
        ]
        if reasons:
            items.append(li("Top flags: " + ", ".join(f"{r} ({c})" for r, c in reasons)))
        if risky:
            items.append(li("High-risk IPs: " + ", ".join(s.ip for s in risky)))
        elif top_ip:
            items.append(li(f"Busiest source: <b>{top_ip.ip}</b> "
                            f"({top_ip.requests:,} requests)"))
        self.findings.setHtml(f"<ul style='margin-left:-18px'>{''.join(items)}</ul>")

        name = Path(res.path).name
        rows = [
            ("File", name),
            ("Lines analysed", f"{res.total_lines:,} (blank: {res.blank_lines:,}, "
                               f"skipped: {res.unparsed_lines:,})"),
            ("Analysis time", f"{res.duration:.2f} seconds"),
            ("HTTP requests", f"{len(res.http):,}"),
            ("System log entries", f"{len(res.logs):,}"),
            ("Unique IP addresses", f"{len(res.all_ips):,}"),
            ("HTTP error responses (4xx/5xx)", f"{sum(e.status >= 400 for e in res.http):,}"),
            ("Server errors (5xx)", f"{sum(e.status >= 500 for e in res.http):,}"),
            ("Failed login events", f"{len(res.failed):,}"),
            ("Suspicious events", f"{len(res.suspicious):,}"),
            ("High-risk IP addresses",
             f"{sum(s.risk == 'High' for s in self.ip_stats):,}"),
        ]
        body = "".join(
            f"<tr><td style='color:#8294b1;padding:5px 24px 5px 0'>{k}</td>"
            f"<td style='padding:5px 0'><b>{v}</b></td></tr>" for k, v in rows)
        self.summary.setHtml(f"<table>{body}</table>")

    # ----------------------------------------------------------------- export
    def _default_name(self, key: str) -> str:
        stem = Path(self.file_path).stem if self.file_path else "report"
        return f"{stem}_{key}.csv"

    def export_dataset(self, key: str) -> None:
        if not self.datasets:
            QMessageBox.information(self, "Nothing to export",
                                    "Analyze a log file first, then export a report.")
            return
        headers, rows = self.datasets[key]
        label = dict(DATASETS)[key]
        if not rows:
            QMessageBox.information(self, "Nothing to export",
                                    f"'{label}' contains no rows for this log file.")
            return
        start = str(Path(self.file_path).parent / self._default_name(key)) \
            if self.file_path else self._default_name(key)
        path, _ = QFileDialog.getSaveFileName(self, f"Export {label}", start,
                                              "CSV files (*.csv)")
        if not path:
            return
        if not path.lower().endswith(".csv"):
            path += ".csv"
        try:
            write_csv(path, headers, rows)
        except OSError as exc:
            QMessageBox.critical(self, "Export failed",
                                 f"Could not write the file:\n{exc.strerror or exc}")
            return
        self.statusBar().showMessage(f"Exported {len(rows):,} rows to {path}", 8000)

    def export_all(self) -> None:
        if not self.datasets:
            QMessageBox.information(self, "Nothing to export",
                                    "Analyze a log file first, then export reports.")
            return
        folder = QFileDialog.getExistingDirectory(
            self, "Choose a folder for the CSV reports",
            str(Path(self.file_path).parent) if self.file_path else str(Path.home()))
        if not folder:
            return
        written, skipped = [], []
        try:
            for key, label in DATASETS:
                headers, rows = self.datasets[key]
                if rows:
                    write_csv(str(Path(folder) / self._default_name(key)), headers, rows)
                    written.append(label)
                else:
                    skipped.append(label)
        except OSError as exc:
            QMessageBox.critical(self, "Export failed",
                                 f"Could not write to the folder:\n{exc.strerror or exc}")
            return
        message = f"Exported {len(written)} report(s) to:\n{folder}"
        if skipped:
            message += "\n\nSkipped (no rows): " + ", ".join(skipped)
        QMessageBox.information(self, "Export complete", message)

    # ------------------------------------------------------------------ close
    def closeEvent(self, event) -> None:  # noqa: N802
        if self._worker:
            self._worker.cancel()
        for thread in list(self._threads):
            thread.quit()
            thread.wait(3000)
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyleSheet(build_stylesheet())
    font = QFont()
    font.setPointSize(10)
    app.setFont(font)
    window = SocWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())