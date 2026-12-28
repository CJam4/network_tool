#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""network_tool_gui.py - PyQt5 图形界面（v1.1.0）。

两个一级标签页（顶部不再显示外层品牌栏与标签副标题/页内提示）：
  * Ping 探测：只做 ICMP 存活探测。
  * 端口探测：只做 TCP 端口探测。

每个标签页独立配置、独立结果和导出目录；同一个时间只运行一个一次性任务，
任务内部使用线程池并发执行。后端解析、探测、汇总与导出逻辑复用 network_tool.py。
目标 IP 支持三段简写（192.168.0 等效于 192.168.0.0/24）。
界面说明文字/数值标签可用鼠标选中后 Ctrl+C 或右键复制；表格支持单元格级选中复制。
“完成后自动导出 CSV”默认不勾选，完成后由导出栏按钮按需导出：只写当前功能的明细 CSV（ping_results.csv / port_results.csv），不写 summary.csv 与 JSON。
默认输出目录名带时间戳：Ping 页为 ping_result_<时间戳>，端口页为 firewall_check_result_<时间戳>。

依赖：Python 3.8.10+、PyQt5 5.15.x（pip install PyQt5==5.15.11）。
请仅探测你拥有或已获得明确授权的网络。
"""

import html
import math
import os
import platform
import queue
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
from pathlib import Path
from string import Template

try:
    from PyQt5.QtCore import QEvent, QLocale, QObject, QPointF, QRectF, Qt, QTimer, QUrl, pyqtSignal
    from PyQt5.QtGui import (
        QBrush,
        QColor,
        QDesktopServices,
        QFont,
        QFontDatabase,
        QKeySequence,
        QPainter,
        QPalette,
        QPen,
        QPolygonF,
        QTextDocument,
    )
    from PyQt5.QtWidgets import (
        QAbstractItemView,
        QApplication,
        QButtonGroup,
        QCheckBox,
        QComboBox,
        QDoubleSpinBox,
        QFileDialog,
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QMainWindow,
        QMenu,
        QMessageBox,
        QPlainTextEdit,
        QProgressBar,
        QPushButton,
        QScrollArea,
        QShortcut,
        QSizePolicy,
        QSpinBox,
        QStackedWidget,
        QStyle,
        QStyleOptionSpinBox,
        QTableWidget,
        QVBoxLayout,
        QWidget,
    )
except ImportError:
    sys.stderr.write("错误：未安装 PyQt5。请先执行：\n  python -m pip install PyQt5==5.15.11\n")
    raise SystemExit(1)

import network_tool as nt

VERSION = "1.1.0"
DEFAULT_PAGE_SIZE = 20
PAGE_SIZE_OPTIONS = (20, 50, 100, 200)
SAMPLE_IPS = "192.0.2.0/28, 198.51.100.10-12"
SAMPLE_PORTS = "22,80,443,3389,1000-1010,8000-8010"
SAMPLE_IPS_PLACEHOLDER = "192.0.2.0/28,\n198.51.100.10-12"
SAMPLE_PORTS_PLACEHOLDER = "22,80,443,3389,\n1000-1200,8000-8010"
IP_HINT = "支持 192.168.0 简写、CIDR、范围"
PORT_HINT = "支持单端口、区间(1000-2000)"

UI_FONT_FAMILY = "Microsoft YaHei UI"
MONO_FONT_FAMILY = "Consolas"

COLORS = {
    "bg": "#EEF2F5",
    "card": "#FFFFFF",
    "field": "#FFFFFF",
    "muted": "#F3F5F8",
    "muted2": "#E7ECF1",
    "text": "#1F2933",
    "muted_text": "#667483",
    "border": "#DCE2E8",
    "border_soft": "#EAEEF2",
    "primary": "#1F2937",
    "primary_hover": "#111827",
    "primary_active": "#0B1220",
    "primary_text": "#FFFFFF",
    "disabled_bg": "#AEB7C2",
    "disabled_text": "#A3ADB8",
    "focus": "#2563EB",
    "sel_bg": "#EAF2FF",
    "info": "#1D4ED8",
    "info_bg": "#EAF2FF",
    "success": "#15803D",
    "success_bg": "#E7F6EC",
    "warning": "#B45309",
    "warning_bg": "#FFF4DE",
    "danger": "#B42318",
    "danger_bg": "#FDECEA",
    "danger_border": "#F0C2BC",
    "chip_on_border": "#D2DAE2",
    "scroll_handle": "#C8D1DB",
}

APP_QSS_TEMPLATE = Template(
    """
QWidget { color: $text; font-family: "$ui"; font-size: 13px; }
QMainWindow, QWidget#root { background: $bg; }
QToolTip { color: $primary_text; background: $text; border: none; padding: 4px 7px; font-size: 12px; }
QFrame#tabStrip { background: $muted; border: none; border-bottom: 1px solid $border_soft; }
QFrame#tabCard { background: transparent; border: 1px solid transparent; border-radius: 10px; }
QFrame#tabCard[active="true"] { background: $card; border: 1px solid $border; }
QFrame#tabCard[active="false"]:hover { background: $muted2; }
QLabel#tabTitle { font-size: 14px; font-weight: bold; }
QFrame#pageCard { background: $card; border: 1px solid $border; border-radius: 12px; }
QFrame#vLine { background: $border_soft; border: none; }
QScrollArea#leftScroll { background: transparent; border: none; }
QScrollArea#leftScroll > QWidget > QWidget { background: transparent; }
QWidget#leftContent { background: transparent; }
QLabel#fieldLabel { font-size: 13px; font-weight: bold; color: $text; }
QLabel#sectionHint { font-size: 12px; color: $muted_text; }
QPlainTextEdit#specInput, QLineEdit#pathInput, QLineEdit#searchInput { background: $field; border: 1px solid $border; border-radius: 7px; padding: 5px 7px; color: $text; selection-background-color: $sel_bg; selection-color: $text; font-size: 13px; }
QPlainTextEdit#specInput { font-family: "$mono"; font-size: 13px; }
QPlainTextEdit#specInput:focus, QLineEdit#pathInput:focus, QLineEdit#searchInput:focus { border: 1px solid $focus; }
QLineEdit#pathInput { font-family: "$mono"; font-size: 12px; }
QLineEdit#searchInput { padding: 4px 7px; font-size: 12px; }
QPlainTextEdit#specInput:disabled, QLineEdit#pathInput:disabled { background: $muted; color: $muted_text; }
QLabel#parseLabel { font-size: 12px; color: $muted_text; }
QLabel#parseLabel[tone="success"] { color: $success; }
QLabel#parseLabel[tone="danger"] { color: $danger; }
QLabel#parseLabel[tone="warning"] { color: $warning; }
QFrame#softBox { background: $muted; border-radius: 8px; }
QLabel#softTitle { font-size: 12px; font-weight: bold; color: $text; }
QLabel#softText { font-size: 12px; color: $muted_text; }
QLabel#estimateValue { font-family: "$mono"; font-size: 13px; font-weight: bold; color: $text; }
QLabel#estimateValue[tone="danger"] { color: $danger; }
QLabel#estimateNote { font-size: 12px; color: $muted_text; }
QLabel#estimateNote[tone="danger"] { color: $danger; }
QFrame#paramTile { background: $muted; border-radius: 8px; }
QLabel#paramLabel { font-size: 11px; color: $muted_text; }
QSpinBox#paramSpin, QDoubleSpinBox#paramSpin { background: $field; border: 1px solid $border; border-radius: 5px; padding: 1px 4px; min-height: 22px; color: $text; font-family: "$mono"; font-size: 13px; font-weight: normal; selection-background-color: $sel_bg; selection-color: $text; }
QSpinBox#paramSpin:focus, QDoubleSpinBox#paramSpin:focus { border: 1px solid $focus; }
QSpinBox#paramSpin:disabled, QDoubleSpinBox#paramSpin:disabled { background: $muted; color: $muted_text; border-color: $border_soft; }
QSpinBox#paramSpin::up-button, QDoubleSpinBox#paramSpin::up-button { subcontrol-origin: border; subcontrol-position: top right; width: 22px; border: none; border-left: 1px solid $border; border-bottom: 1px solid $border; border-top-right-radius: 5px; background: $field; }
QSpinBox#paramSpin::down-button, QDoubleSpinBox#paramSpin::down-button { subcontrol-origin: border; subcontrol-position: bottom right; width: 22px; border: none; border-left: 1px solid $border; border-bottom-right-radius: 5px; background: $field; }
QSpinBox#paramSpin::up-button:hover, QDoubleSpinBox#paramSpin::up-button:hover, QSpinBox#paramSpin::down-button:hover, QDoubleSpinBox#paramSpin::down-button:hover { background: $muted; }
QSpinBox#paramSpin::up-button:pressed, QDoubleSpinBox#paramSpin::up-button:pressed, QSpinBox#paramSpin::down-button:pressed, QDoubleSpinBox#paramSpin::down-button:pressed { background: $muted2; }
QSpinBox#paramSpin::up-button:disabled, QDoubleSpinBox#paramSpin::up-button:disabled, QSpinBox#paramSpin::down-button:disabled, QDoubleSpinBox#paramSpin::down-button:disabled { background: $muted; border-left-color: $border_soft; border-bottom-color: $border_soft; }
QSpinBox#paramSpin::up-arrow, QDoubleSpinBox#paramSpin::up-arrow, QSpinBox#paramSpin::down-arrow, QDoubleSpinBox#paramSpin::down-arrow { image: none; width: 0px; height: 0px; }
QComboBox#pageSizeCombo { background: $field; border: 1px solid $border; border-radius: 5px; padding: 2px 6px; min-height: 22px; color: $text; font-size: 12px; }
QComboBox#pageSizeCombo:focus { border: 1px solid $focus; }
QComboBox#pageSizeCombo:disabled { background: $muted; color: $muted_text; border-color: $border_soft; }
QPushButton { font-size: 12px; }
QPushButton#primaryBtn { background: $primary; color: $primary_text; border: 1px solid $primary; border-radius: 8px; padding: 8px 12px; font-size: 13px; font-weight: bold; }
QPushButton#primaryBtn:hover { background: $primary_hover; }
QPushButton#primaryBtn:pressed { background: $primary_active; }
QPushButton#primaryBtn:disabled { background: $disabled_bg; border-color: $disabled_bg; color: $primary_text; }
QPushButton#secondaryBtn, QPushButton#smallBtn { background: $card; color: $text; border: 1px solid $border; border-radius: 7px; padding: 6px 10px; }
QPushButton#secondaryBtn { padding: 8px 12px; font-size: 13px; }
QPushButton#smallBtn { padding: 4px 9px; }
QPushButton#secondaryBtn:hover, QPushButton#smallBtn:hover { background: $muted; }
QPushButton#secondaryBtn:disabled, QPushButton#smallBtn:disabled { color: $disabled_text; background: $muted; border-color: $border_soft; }
QPushButton#linkBtn { background: transparent; color: $muted_text; border: none; padding: 1px 2px; font-size: 12px; }
QPushButton#linkBtn:hover { color: $info; }
QPushButton#dangerBtn { background: $card; color: $danger; border: 1px solid $danger_border; border-radius: 8px; padding: 8px 12px; font-size: 13px; font-weight: bold; }
QPushButton#dangerBtn:hover { background: $danger_bg; }
QPushButton#dangerBtn:disabled { color: $disabled_text; border-color: $border_soft; background: $muted; }
QFrame#chipsBar { background: $muted; border-radius: 8px; }
QPushButton#chip { background: transparent; color: $muted_text; border: 1px solid transparent; border-radius: 6px; padding: 3px 7px; font-size: 12px; }
QPushButton#chip:hover { color: $text; }
QPushButton#chip:checked { background: $card; color: $text; border: 1px solid $chip_on_border; font-weight: bold; }
QFrame#kpiCard { background: $muted; border-radius: 9px; }
QLabel#kpiTitle { font-size: 12px; color: $muted_text; }
QLabel#kpiValue { font-size: 23px; font-weight: bold; color: $text; }
QLabel#kpiValue[tone="success"] { color: $success; }
QLabel#kpiValue[tone="danger"] { color: $danger; }
QLabel#kpiSub { font-size: 11px; color: $muted_text; }
QLabel#pageTitle { font-size: 16px; font-weight: bold; color: $text; }
QLabel#pill { font-size: 12px; padding: 3px 9px; border-radius: 11px; }
QLabel#pill[tone="neutral"], QLabel#pill[tone="muted"] { background: $muted; color: $muted_text; }
QLabel#pill[tone="info"], QLabel#pill[tone="running"] { background: $info_bg; color: $info; }
QLabel#pill[tone="success"] { background: $success_bg; color: $success; }
QLabel#pill[tone="warning"] { background: $warning_bg; color: $warning; }
QLabel#pill[tone="danger"] { background: $danger_bg; color: $danger; }
QFrame#banner { border-radius: 8px; }
QFrame#banner[tone="success"] { background: $success_bg; }
QFrame#banner[tone="warning"] { background: $warning_bg; }
QFrame#banner[tone="danger"] { background: $danger_bg; }
QFrame#banner[tone="info"] { background: $info_bg; }
QFrame#banner[tone="neutral"] { background: $muted; }
QLabel#bannerText { font-size: 12px; }
QLabel#bannerText[tone="success"] { color: $success; }
QLabel#bannerText[tone="warning"] { color: $warning; }
QLabel#bannerText[tone="danger"] { color: $danger; }
QLabel#bannerText[tone="info"] { color: $info; }
QLabel#bannerText[tone="neutral"] { color: $text; }
QProgressBar#progress { background: $card; border: none; border-radius: 3px; max-height: 6px; min-height: 6px; text-align: center; color: transparent; }
QProgressBar#progress::chunk { background: $focus; border-radius: 3px; }
QTableWidget { background: $card; border: none; color: $text; font-size: 13px; selection-background-color: $sel_bg; selection-color: $text; outline: none; }
QTableWidget::item { border-bottom: 1px solid $border_soft; padding: 3px 6px; }
QLabel#cellLabel { background: transparent; border: none; border-bottom: 0.5px solid $border_soft; padding: 0 5px 0 0; font-family: "$ui"; font-size: 13px; color: $text; }
QLabel#cellLabel[mono="true"] { font-family: "$mono"; }
QLabel#cellLabel[size="small"] { font-size: 12px; }
QLabel#cellLabel[bold="true"] { font-weight: bold; }
QLabel#cellLabel[tone="muted"] { color: $muted_text; }
QLabel#cellLabel[tone="success"] { color: $success; }
QLabel#cellLabel[tone="danger"] { color: $danger; }
QLabel#cellLabel[tone="warning"] { color: $warning; }
QHeaderView::section { background: $card; color: $muted_text; border: none; border-bottom: 1px solid $border; padding: 5px 6px; font-size: 12px; font-weight: normal; }
QLabel#pageInfo { font-size: 12px; color: $muted_text; }
QFrame#exportBar { background: transparent; border: none; border-top: 1px solid $border_soft; }
QLabel#exportTitle { font-size: 13px; font-weight: bold; color: $text; }
QLabel#exportTitle[tone="success"] { color: $success; }
QLabel#exportTitle[tone="danger"] { color: $danger; }
QLabel#exportTitle[tone="warning"] { color: $warning; }
QLabel#exportFiles { font-size: 12px; color: $muted_text; }
QLabel#exportFiles[tone="danger"] { color: $danger; }
QCheckBox { font-size: 12px; color: $muted_text; spacing: 6px; }
QCheckBox:disabled { color: $disabled_text; }
QLabel#emptyTitle { font-size: 17px; font-weight: bold; color: $text; }
QLabel#emptyDesc { font-size: 13px; color: $muted_text; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 2px 0 2px 0; }
QScrollBar::handle:vertical { background: $scroll_handle; border-radius: 4px; min-height: 24px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; background: transparent; border: none; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QScrollBar:horizontal { background: transparent; height: 8px; margin: 0 2px 0 2px; }
QScrollBar::handle:horizontal { background: $scroll_handle; border-radius: 4px; min-width: 24px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; background: transparent; border: none; }
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: transparent; }
QMessageBox { background: $card; }
QMessageBox QLabel { color: $text; font-size: 13px; }
QMessageBox QPushButton { background: $card; color: $text; border: 1px solid $border; border-radius: 6px; padding: 5px 14px; min-width: 64px; font-size: 12px; }
QMessageBox QPushButton:hover { background: $muted; }
"""
)


# ---------------------------------------------------------------------------
# 通用辅助
# ---------------------------------------------------------------------------

def _pick_font(candidates, fallback):
    families = set(QFontDatabase().families())
    for name in candidates:
        if name in families:
            return name
    return fallback


def apply_style(app):
    """选择中文字体、应用 Fusion 风格与全局 QSS。"""
    global UI_FONT_FAMILY, MONO_FONT_FAMILY
    UI_FONT_FAMILY = _pick_font(
        [
            "Microsoft YaHei UI",
            "Microsoft YaHei",
            "PingFang SC",
            "Noto Sans CJK SC",
            "Source Han Sans SC",
            "WenQuanYi Micro Hei",
            "Segoe UI",
            "DejaVu Sans",
        ],
        "Sans Serif",
    )
    system_fixed = QFontDatabase.systemFont(QFontDatabase.FixedFont).family()
    MONO_FONT_FAMILY = _pick_font(
        ["Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Liberation Mono", "Courier New"],
        system_fixed or "Monospace",
    )
    font = QFont(UI_FONT_FAMILY)
    font.setPixelSize(13)
    app.setFont(font)
    palette = app.palette()
    palette.setColor(QPalette.Highlight, QColor(COLORS["focus"]))
    palette.setColor(QPalette.HighlightedText, QColor("#FFFFFF"))
    try:
        palette.setColor(QPalette.PlaceholderText, QColor(COLORS["muted_text"]))
    except AttributeError:
        pass
    app.setPalette(palette)
    values = dict(COLORS)
    values["ui"] = UI_FONT_FAMILY
    values["mono"] = MONO_FONT_FAMILY
    app.setStyleSheet(APP_QSS_TEMPLATE.substitute(values))


def repolish(widget):
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def set_tone(widget, tone):
    widget.setProperty("tone", tone)
    repolish(widget)


def make_field_label(text):
    label = QLabel(text)
    label.setObjectName("fieldLabel")
    return label


def make_parse_label(text=""):
    label = QLabel(text)
    label.setObjectName("parseLabel")
    label.setWordWrap(True)
    label.setProperty("tone", "neutral")
    return label


def set_parse_label(label, text, tone="neutral"):
    label.setText(text)
    set_tone(label, tone)


def make_button(text, object_name, cursor=True):
    button = QPushButton(text)
    button.setObjectName(object_name)
    if cursor:
        button.setCursor(Qt.PointingHandCursor)
    return button


def show_message(parent, title, text, icon=QMessageBox.Information, button_text="确定"):
    box = QMessageBox(parent)
    box.setIcon(icon)
    box.setWindowTitle(title)
    box.setText(text)
    box.addButton(button_text, QMessageBox.AcceptRole)
    enable_dialog_text_selection(box)
    box.exec_()


def ask_confirm(parent, title, text, confirm_text="继续", cancel_text="取消"):
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Question)
    box.setWindowTitle(title)
    box.setText(text)
    confirm_btn = box.addButton(confirm_text, QMessageBox.AcceptRole)
    cancel_btn = box.addButton(cancel_text, QMessageBox.RejectRole)
    box.setDefaultButton(cancel_btn)
    enable_dialog_text_selection(box)
    box.exec_()
    return box.clickedButton() is confirm_btn


def platform_info():
    return {
        "system": platform.system(),
        "release": platform.release(),
        "python": platform.python_version(),
    }


def label_plain_text(label):
    """获取 QLabel 的纯文本（富文本横幅转成可读纯文本）。"""
    raw = label.text()
    if Qt.mightBeRichText(raw):
        doc = QTextDocument()
        doc.setHtml(raw)
        return doc.toPlainText()
    return raw


def normalize_selected_text(text):
    return (text or "").replace("\u2029", "\n")


class TextSelectionFilter(QObject):
    """让 QLabel 文本可选中复制：支持 Ctrl+C 与右键“复制 / 复制全部文字”。"""

    def eventFilter(self, obj, event):
        if isinstance(obj, QLabel):
            if event.type() == QEvent.ContextMenu:
                self._show_label_menu(obj, event.globalPos())
                return True
            if event.type() == QEvent.KeyPress and event.matches(QKeySequence.Copy):
                selected = normalize_selected_text(obj.selectedText())
                if selected:
                    QApplication.clipboard().setText(selected)
                    return True
        return super().eventFilter(obj, event)

    def _show_label_menu(self, label, global_pos):
        menu = QMenu(label)
        selected = normalize_selected_text(label.selectedText())
        copy_selected = menu.addAction("复制")
        copy_selected.setEnabled(bool(selected))
        copy_all = menu.addAction("复制全部文字")
        provider = getattr(label, "_copy_menu_provider", None)
        if callable(provider):
            provider(menu, label)
        chosen = menu.exec_(global_pos)
        if chosen is copy_selected:
            if selected:
                QApplication.clipboard().setText(selected)
        elif chosen is copy_all:
            text = label_plain_text(label)
            if text:
                QApplication.clipboard().setText(text)


def _inside_tab_card(widget):
    parent = widget.parentWidget()
    while parent is not None:
        if isinstance(parent, TabCard):
            return True
        parent = parent.parentWidget()
    return False


def enable_widget_text_selection(root, text_filter):
    """把主窗口内所有说明文字/数值标签设为可用鼠标选中、Ctrl+C 或右键复制。"""
    for label in root.findChildren(QLabel):
        if _inside_tab_card(label):
            label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
            continue
        label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        label.setFocusPolicy(Qt.ClickFocus)
        label.setCursor(Qt.IBeamCursor)
        label.installEventFilter(text_filter)


def enable_dialog_text_selection(box):
    filter_obj = TextSelectionFilter(box)
    for label in box.findChildren(QLabel):
        label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        label.setFocusPolicy(Qt.ClickFocus)
        label.setCursor(Qt.IBeamCursor)
        label.installEventFilter(filter_obj)


# ---------------------------------------------------------------------------
# 自绘小部件
# ---------------------------------------------------------------------------

class TabIcon(QWidget):
    """用 QPainter 绘制的简洁图标，避免依赖图片或表情字符。"""

    def __init__(self, kind, size=22, color=None, parent=None):
        super().__init__(parent)
        self.kind = kind
        self._size = size
        self._color = QColor(color or COLORS["info"])
        self.setFixedSize(size, size)
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)

    def set_color(self, color):
        self._color = QColor(color)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        size = float(self._size)
        cx = cy = size / 2.0
        pen = QPen(self._color, max(1.2, size / 15.0))
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        if self.kind == "ping":
            radius = max(1.1, size * 0.085)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QBrush(self._color))
            painter.drawEllipse(QPointF(cx, cy), radius, radius)
            painter.setBrush(Qt.NoBrush)
            painter.setPen(pen)
            for ratio in (0.24, 0.37, 0.50):
                r = size * ratio
                if r + pen.widthF() / 2.0 > size / 2.0:
                    continue
                rect = QRectF(cx - r, cy - r, 2 * r, 2 * r)
                painter.drawArc(rect, -45 * 16, 90 * 16)
                painter.drawArc(rect, 135 * 16, 90 * 16)
        else:
            # 端口探测：心电脉冲波形（24px 设计稿折线按比例缩放）
            painter.setPen(pen)
            painter.setBrush(Qt.NoBrush)
            scale = size / 24.0
            points = [
                QPointF(2.5 * scale, 12.0 * scale),
                QPointF(6.5 * scale, 12.0 * scale),
                QPointF(8.5 * scale, 6.0 * scale),
                QPointF(11.7 * scale, 18.0 * scale),
                QPointF(14.0 * scale, 12.0 * scale),
                QPointF(21.5 * scale, 12.0 * scale),
            ]
            painter.drawPolyline(QPolygonF(points))
        painter.end()


class TabCard(QFrame):
    clicked = pyqtSignal()

    def __init__(self, kind, title, parent=None):
        super().__init__(parent)
        self.setObjectName("tabCard")
        self.setProperty("active", "false")
        self.setAttribute(Qt.WA_Hover, True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setFixedHeight(46)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(9)
        self.icon = TabIcon(kind, 24)
        layout.addWidget(self.icon)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("tabTitle")
        self.title_label.setStyleSheet("color: {};".format(COLORS["text"]))
        layout.addWidget(self.title_label)
        layout.addStretch(1)
        self.pill = QLabel("未运行")
        self.pill.setObjectName("pill")
        self.pill.setProperty("tone", "neutral")
        layout.addWidget(self.pill, 0, Qt.AlignVCenter)
        for child in (self.icon, self.title_label, self.pill):
            child.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self._active = False

    def set_active(self, active):
        self._active = bool(active)
        self.setProperty("active", "true" if active else "false")
        self.icon.set_color(COLORS["info"] if active else COLORS["muted_text"])
        repolish(self)

    def set_status(self, text, tone):
        self.pill.setText(text)
        set_tone(self.pill, tone)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and self.rect().contains(event.pos()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class KpiCard(QFrame):
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setObjectName("kpiCard")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 9, 12, 9)
        layout.setSpacing(1)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("kpiTitle")
        self.value_label = QLabel("0")
        self.value_label.setObjectName("kpiValue")
        self.value_label.setProperty("tone", "default")
        self.sub_label = QLabel("")
        self.sub_label.setObjectName("kpiSub")
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.sub_label)

    def set_value(self, value, sub="", tone="default"):
        self.value_label.setText(str(value))
        self.sub_label.setText(sub)
        set_tone(self.value_label, tone)


class ParamTile(QFrame):
    def __init__(self, label_text, editor, parent=None):
        super().__init__(parent)
        self.setObjectName("paramTile")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(9, 5, 9, 6)
        layout.setSpacing(2)
        label = QLabel(label_text)
        label.setObjectName("paramLabel")
        editor.setObjectName("paramSpin")
        editor.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout.addWidget(label)
        layout.addWidget(editor)
        self.editor = editor


def _paint_spin_triangles(spin):
    """在数值输入框的上下按钮中央绘制清晰的上/下三角。"""
    opt = QStyleOptionSpinBox()
    spin.initStyleOption(opt)
    style = spin.style()
    up_rect = style.subControlRect(QStyle.CC_SpinBox, opt, QStyle.SC_SpinBoxUp, spin)
    down_rect = style.subControlRect(QStyle.CC_SpinBox, opt, QStyle.SC_SpinBoxDown, spin)
    painter = QPainter(spin)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QBrush(QColor(COLORS["disabled_text"] if not spin.isEnabled() else COLORS["text"])))
    half_w = 4.0
    half_h = 2.5
    for rect, pointing_up in ((up_rect, True), (down_rect, False)):
        if rect.isNull() or rect.isEmpty():
            continue
        center = QRectF(rect).center()
        cx, cy = center.x(), center.y()
        if pointing_up:
            points = [
                QPointF(cx, cy - half_h),
                QPointF(cx + half_w, cy + half_h),
                QPointF(cx - half_w, cy + half_h),
            ]
        else:
            points = [
                QPointF(cx, cy + half_h),
                QPointF(cx + half_w, cy - half_h),
                QPointF(cx - half_w, cy - half_h),
            ]
        painter.drawPolygon(QPolygonF(points))
    painter.end()


class ParamSpinBox(QSpinBox):
    """整数参数输入框：保留原生步进行为，上下按钮用自绘三角形指示。"""

    def paintEvent(self, event):
        super().paintEvent(event)
        _paint_spin_triangles(self)


class ParamDoubleSpinBox(QDoubleSpinBox):
    """小数参数输入框：保留原生步进行为，上下按钮用自绘三角形指示。"""

    def paintEvent(self, event):
        super().paintEvent(event)
        _paint_spin_triangles(self)


class ResultTableWidget(QTableWidget):
    """结果表：单元格由可选中的 QLabel 承载，并提供整行 TSV 复制辅助。"""

    def cell_text(self, row, col):
        widget = self.cellWidget(row, col)
        if isinstance(widget, QLabel):
            return widget.text()
        item = self.item(row, col)
        return item.text() if item is not None else ""

    def row_values(self, row):
        if row < 0 or row >= self.rowCount():
            return []
        return [self.cell_text(row, col) for col in range(self.columnCount())]

    def header_texts(self):
        headers = []
        for col in range(self.columnCount()):
            item = self.horizontalHeaderItem(col)
            headers.append(item.text() if item is not None else "")
        return headers

    def row_as_tsv(self, row, include_header=False):
        values = self.row_values(row)
        if not values:
            return ""
        lines = []
        if include_header:
            lines.append("\t".join(self.header_texts()))
        lines.append("\t".join(values))
        return "\n".join(lines)

    def copy_row_to_clipboard(self, row, include_header=False):
        text = self.row_as_tsv(row, include_header=include_header)
        if text:
            QApplication.clipboard().setText(text)
        return text

    def add_row_copy_actions(self, menu, row):
        if row < 0 or row >= self.rowCount():
            return
        menu.addSeparator()
        copy_row = menu.addAction("复制整行")
        copy_row.triggered.connect(lambda *_: self.copy_row_to_clipboard(row, include_header=False))
        copy_head = menu.addAction("复制整行（含表头）")
        copy_head.triggered.connect(lambda *_: self.copy_row_to_clipboard(row, include_header=True))


# ---------------------------------------------------------------------------
# 一次性多线程任务
# ---------------------------------------------------------------------------

class TaskRunner:
    """在后台线程中用 ThreadPoolExecutor 执行一个一次性任务。

    事件通过 queue.Queue 交给界面线程：
      ("batch", [result, ...], completed, total)
      ("finished", cancelled, completed, total)
      ("failed", message, completed, total)
    """

    def __init__(self, kind, ips, ports, timeout, workers, ping_count, event_queue):
        self.kind = kind
        self.ips = list(ips)
        self.ports = list(ports)
        self.timeout = float(timeout)
        self.workers = max(1, int(workers))
        self.ping_count = max(1, int(ping_count))
        self.queue = event_queue
        self.cancel_event = threading.Event()
        self.thread = None
        if kind == "ping":
            self.total = len(self.ips)
        else:
            self.total = len(self.ips) * len(self.ports)

    def start(self):
        self.thread = threading.Thread(target=self._run, name="nettool-task", daemon=True)
        self.thread.start()

    def cancel(self):
        self.cancel_event.set()

    def _worker(self, task):
        if self.cancel_event.is_set():
            return None
        if self.kind == "ping":
            return nt.ping_host(task, self.timeout, self.ping_count)
        ip, port = task
        return nt.probe_port(ip, port, self.timeout)

    def _tasks(self):
        if self.kind == "ping":
            for ip in self.ips:
                yield ip
        else:
            for ip in self.ips:
                for port in self.ports:
                    yield (ip, port)

    def _run(self):
        event_queue = self.queue
        total = self.total
        completed = 0
        batch = []
        last_flush = time.monotonic()
        window = max(16, min(2048, self.workers * 4))
        executor = ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="nettool-gui")
        pending = set()
        task_iter = iter(self._tasks())
        exhausted = False
        try:
            while True:
                if self.cancel_event.is_set():
                    for future in list(pending):
                        future.cancel()
                while (
                    not self.cancel_event.is_set()
                    and not exhausted
                    and len(pending) < window
                ):
                    try:
                        task = next(task_iter)
                    except StopIteration:
                        exhausted = True
                        break
                    pending.add(executor.submit(self._worker, task))
                if not pending:
                    break
                done, pending = wait(pending, timeout=0.08, return_when=FIRST_COMPLETED)
                for future in done:
                    if future.cancelled():
                        continue
                    result = future.result()
                    if result is None:
                        continue
                    batch.append(result)
                    completed += 1
                now = time.monotonic()
                if batch and (len(batch) >= 500 or now - last_flush >= 0.1):
                    event_queue.put(("batch", batch, completed, total))
                    batch = []
                    last_flush = now
            if batch:
                event_queue.put(("batch", batch, completed, total))
                batch = []
            cancelled = bool(self.cancel_event.is_set() and completed < total)
            event_queue.put(("finished", cancelled, completed, total))
        except Exception as exc:  # 工作线程层异常：保留已完成结果并上报
            self.cancel_event.set()
            for future in list(pending):
                future.cancel()
            if batch:
                event_queue.put(("batch", batch, completed, total))
            event_queue.put(("failed", "{}: {}".format(type(exc).__name__, exc), completed, total))
        finally:
            executor.shutdown(wait=True)


# ---------------------------------------------------------------------------
# 标签页基类
# ---------------------------------------------------------------------------

class BaseScanPage(QWidget):
    start_requested = pyqtSignal(object)
    task_finished = pyqtSignal(object)
    status_changed = pyqtSignal(str, str)

    KIND = ""
    TAG = ""
    DEFAULT_FILTER = "all"
    DEFAULT_OUTPUT_PREFIX = "result"

    def __init__(self, parent=None):
        super().__init__(parent)
        self.external_busy = False
        self.running = False
        self._cancel_pending = False
        self.state = "idle"
        self.results = []
        self.counts = {}
        self.task = None
        self.event_queue = queue.Queue()
        self.parsed_ips = None
        self.parsed_ports = None
        self.is_valid = False
        self.has_results = False
        self.exported_kinds = set()
        self.last_export_files = {}
        self.last_export_dir = None
        self.payload = None
        self._last_export_auto = False
        self._out_auto = True
        self._current_config = None
        self._current_output_dir = None
        self._started_at = 0.0
        self._started_wall = None
        self._progress_completed = 0
        self._progress_total = 0
        self._open_ip_set = set()
        self._dirty = False
        self._last_view_refresh = 0.0
        self.elapsed = 0.0
        self.filter_key = self.DEFAULT_FILTER
        self.page_index = 0
        self.page_size = DEFAULT_PAGE_SIZE
        self.filtered_count = 0

        self._validate_timer = QTimer(self)
        self._validate_timer.setSingleShot(True)
        self._validate_timer.setInterval(220)
        self._validate_timer.timeout.connect(self._validate_inputs)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(100)
        self._poll_timer.timeout.connect(self._drain_queue)
        self._text_filter = TextSelectionFilter(self)

        self.config_widgets = []

    # ---------- 左侧公共片段 ----------

    def _build_left_scroll(self):
        scroll = QScrollArea()
        scroll.setObjectName("leftScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setFixedWidth(320)
        scroll.viewport().setAutoFillBackground(False)
        content = QWidget()
        content.setObjectName("leftContent")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)
        scroll.setWidget(content)
        return scroll, content, layout

    def _make_spec_edit(self, placeholder, height=56):
        edit = QPlainTextEdit()
        edit.setObjectName("specInput")
        edit.setPlaceholderText(placeholder)
        edit.setFixedHeight(height)
        edit.setTabChangesFocus(True)
        edit.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        edit.document().setDocumentMargin(1)
        return edit

    def _make_number_spin(self, minimum, maximum, value, suffix="", decimals=0, step=1, group=False):
        if decimals > 0:
            spin = ParamDoubleSpinBox()
            spin.setDecimals(decimals)
            spin.setLocale(QLocale(QLocale.English, QLocale.UnitedStates))
            spin.setSingleStep(step)
        else:
            spin = ParamSpinBox()
            spin.setSingleStep(step)
        spin.setRange(minimum, maximum)
        spin.setValue(value)
        if suffix:
            spin.setSuffix(suffix)
        if group and hasattr(spin, "setGroupSeparatorShown"):
            spin.setGroupSeparatorShown(True)
        spin.setKeyboardTracking(False)
        spin.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        return spin

    def _add_actions(self, layout):
        row = QHBoxLayout()
        row.setSpacing(6)
        self.start_btn = make_button("开始探测", "primaryBtn")
        self.cancel_btn = make_button("取消任务", "dangerBtn")
        self.reset_btn = make_button("重置", "secondaryBtn")
        self.cancel_btn.hide()
        row.addWidget(self.start_btn, 1)
        row.addWidget(self.cancel_btn, 1)
        row.addWidget(self.reset_btn)
        layout.addLayout(row)
        self.hint_label = QLabel("Ctrl + Enter 开始 · Esc 取消")
        self.hint_label.setObjectName("sectionHint")
        self.hint_label.setAlignment(Qt.AlignCenter)
        self.hint_label.setWordWrap(True)
        layout.addWidget(self.hint_label)
        self.start_btn.clicked.connect(self._on_start_clicked)
        self.cancel_btn.clicked.connect(self.cancel_task)
        self.reset_btn.clicked.connect(self._on_reset_clicked)

    def _add_output_section(self, layout):
        header = QHBoxLayout()
        header.setSpacing(6)
        header.addWidget(make_field_label("输出目录"))
        header.addStretch(1)
        self.browse_btn = make_button("浏览…", "linkBtn")
        header.addWidget(self.browse_btn)
        layout.addLayout(header)
        self.output_edit = QLineEdit()
        self.output_edit.setObjectName("pathInput")
        self.output_edit.setClearButtonEnabled(True)
        layout.addWidget(self.output_edit)
        self.auto_export_check = QCheckBox("完成后自动导出 CSV")
        self.auto_export_check.setChecked(False)
        layout.addWidget(self.auto_export_check)
        self.browse_btn.clicked.connect(self._browse_output)
        self.output_edit.textEdited.connect(self._on_output_edited)

    def _add_rules_note(self, layout, text):
        layout.addStretch(1)
        note = QLabel(text)
        note.setObjectName("sectionHint")
        note.setWordWrap(True)
        layout.addWidget(note)

    # ---------- 右侧公共片段 ----------

    def _new_cell_label(self):
        label = QLabel()
        label.setObjectName("cellLabel")
        label.setTextFormat(Qt.PlainText)
        label.setWordWrap(False)
        label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        label.setFocusPolicy(Qt.ClickFocus)
        label.setCursor(Qt.IBeamCursor)
        label.installEventFilter(self._text_filter)
        return label

    def _configure_cell_label(self, label, text, row_index, tone="text", align=Qt.AlignLeft | Qt.AlignVCenter, mono=False, bold=False, font_size=13):
        """更新可选中的单元格文本；样式由 QSS 属性控制，避免每次重建控件。"""
        text = str(text)
        align_value = int(align)
        if label.text() != text:
            label.setText(text)
        if int(label.alignment()) != align_value:
            label.setAlignment(align)
        props = {
            "mono": "true" if mono else "false",
            "bold": "true" if bold else "false",
            "size": "small" if int(font_size) <= 12 else "normal",
            "tone": tone,
        }
        changed = False
        for prop, value in props.items():
            if label.property(prop) != value:
                label.setProperty(prop, value)
                changed = True
        if changed:
            label.style().unpolish(label)
            label.style().polish(label)
            label.update()
        label.setToolTip(text if len(text) > 18 else "")
        table = self.table
        label._copy_menu_provider = lambda menu, _label, r=row_index: table.add_row_copy_actions(menu, r)

    def _apply_table_rows(self, row_specs):
        """用结果表当前控件原地更新：减少/新增行时不缓存被 Qt 销毁的旧控件。"""
        table = self.table
        cols = table.columnCount()
        old_count = table.rowCount()
        new_count = len(row_specs)
        table.setUpdatesEnabled(False)
        try:
            if new_count < old_count:
                # removeCellWidget 内部会调用 setIndexWidget(index, nullptr)，
                # Qt 对旧 cell widget 执行 deleteLater()。旧控件随后会被真正销毁，
                # 不能放进复用池，否则下一次刷新再访问就会触发
                # "wrapped C/C++ object ... has been deleted"。
                for row in range(new_count, old_count):
                    for col in range(cols):
                        if table.cellWidget(row, col) is not None:
                            table.removeCellWidget(row, col)
                table.setRowCount(new_count)
            elif new_count > old_count:
                table.setRowCount(new_count)
            for row in range(new_count):
                specs = row_specs[row]
                for col in range(cols):
                    label = table.cellWidget(row, col)
                    if not isinstance(label, QLabel):
                        label = self._new_cell_label()
                        table.setCellWidget(row, col, label)
                        label.show()
                    spec = specs[col]
                    self._configure_cell_label(label, spec.get("text", ""), row, **spec.get("style", {}))
        finally:
            table.setUpdatesEnabled(True)

    def _build_pager(self):
        pager = QHBoxLayout()
        pager.setSpacing(6)
        self.page_info = QLabel("第 0 / 0 页 · 共 0 条")
        self.page_info.setObjectName("pageInfo")
        pager.addWidget(self.page_info)
        pager.addStretch(1)
        self.page_size_label = QLabel("每页")
        self.page_size_label.setObjectName("pageInfo")
        self.page_size_label.setToolTip("每页显示条数")
        pager.addWidget(self.page_size_label)
        self.page_size_combo = QComboBox()
        self.page_size_combo.setObjectName("pageSizeCombo")
        self.page_size_combo.setToolTip("选择每页显示条数（默认 20 条）")
        for value in PAGE_SIZE_OPTIONS:
            self.page_size_combo.addItem("{} 条".format(value), value)
        default_index = self.page_size_combo.findData(DEFAULT_PAGE_SIZE)
        self.page_size_combo.setCurrentIndex(default_index if default_index >= 0 else 0)
        self.page_size_combo.setFixedWidth(80)
        self.page_size_combo.setFocusPolicy(Qt.StrongFocus)
        pager.addWidget(self.page_size_combo)
        self.prev_btn = make_button("‹", "smallBtn")
        self.page_label = QLabel("0 / 0")
        self.page_label.setObjectName("pageInfo")
        self.next_btn = make_button("›", "smallBtn")
        for btn in (self.prev_btn, self.next_btn):
            btn.setFixedWidth(30)
            btn.setFocusPolicy(Qt.NoFocus)
        pager.addWidget(self.prev_btn)
        pager.addWidget(self.page_label)
        pager.addWidget(self.next_btn)
        self.prev_btn.clicked.connect(self._on_prev_page)
        self.next_btn.clicked.connect(self._on_next_page)
        self.page_size_combo.currentIndexChanged.connect(self._on_page_size_changed)
        return pager

    def _add_header_row(self, layout, title):
        row = QHBoxLayout()
        row.setSpacing(8)
        title_label = QLabel(title)
        title_label.setObjectName("pageTitle")
        row.addWidget(title_label)
        row.addStretch(1)
        self.header_pill = QLabel("未运行")
        self.header_pill.setObjectName("pill")
        self.header_pill.setProperty("tone", "neutral")
        row.addWidget(self.header_pill)
        layout.addLayout(row)

    def _add_banner(self, layout):
        self.banner = QFrame()
        self.banner.setObjectName("banner")
        self.banner.setProperty("tone", "info")
        box = QVBoxLayout(self.banner)
        box.setContentsMargins(10, 8, 10, 8)
        box.setSpacing(5)
        self.banner_label = QLabel("")
        self.banner_label.setObjectName("bannerText")
        self.banner_label.setWordWrap(True)
        self.banner_label.setTextFormat(Qt.RichText)
        self.banner_label.setProperty("tone", "info")
        box.addWidget(self.banner_label)
        self.progress = QProgressBar()
        self.progress.setObjectName("progress")
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(6)
        self.progress.hide()
        box.addWidget(self.progress)
        layout.addWidget(self.banner)
        self.banner.hide()

    def _make_empty_state(self, icon_kind, title, desc, steps):
        page = QWidget()
        page.setObjectName("emptyState")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(28, 24, 28, 24)
        outer.setSpacing(10)
        outer.addStretch(1)
        icon = TabIcon(icon_kind, 58, COLORS["info"])
        outer.addWidget(icon, 0, Qt.AlignHCenter)
        title_label = QLabel(title)
        title_label.setObjectName("emptyTitle")
        title_label.setAlignment(Qt.AlignCenter)
        outer.addWidget(title_label)
        desc_label = QLabel(desc)
        desc_label.setObjectName("emptyDesc")
        desc_label.setAlignment(Qt.AlignCenter)
        desc_label.setWordWrap(False)
        outer.addWidget(desc_label, 0, Qt.AlignHCenter)
        box = QFrame()
        box.setObjectName("softBox")
        box_layout = QVBoxLayout(box)
        box_layout.setContentsMargins(18, 13, 18, 13)
        box_layout.setSpacing(4)
        steps_label = QLabel(steps)
        steps_label.setObjectName("softText")
        steps_label.setWordWrap(False)
        box_layout.addWidget(steps_label)
        outer.addSpacing(2)
        outer.addWidget(box, 0, Qt.AlignHCenter)
        example_btn = make_button("填入示例", "secondaryBtn")
        example_btn.clicked.connect(self._fill_example)
        outer.addWidget(example_btn, 0, Qt.AlignHCenter)
        note = QLabel("示例使用 RFC 5737 文档专用地址，不会指向真实主机。")
        note.setObjectName("sectionHint")
        note.setAlignment(Qt.AlignCenter)
        note.setWordWrap(True)
        outer.addWidget(note)
        outer.addStretch(1)
        return page

    def _configure_table(self, table, headers, widths):
        table.setColumnCount(len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setRowCount(0)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(31)
        table.horizontalHeader().setFixedHeight(31)
        table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        table.horizontalHeader().setHighlightSections(False)
        table.setShowGrid(False)
        table.setAlternatingRowColors(False)
        table.setSelectionBehavior(QAbstractItemView.SelectItems)
        table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        table.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        table.setFocusPolicy(Qt.StrongFocus)
        header = table.horizontalHeader()
        last = len(headers) - 1
        for index, width in enumerate(widths):
            if width is None:
                header.setSectionResizeMode(index, QHeaderView.Stretch)
            else:
                header.setSectionResizeMode(index, QHeaderView.Interactive)
                table.setColumnWidth(index, width)
        if widths and widths[-1] is None:
            header.setSectionResizeMode(last, QHeaderView.Stretch)
        table.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        table.setMinimumHeight(170)

    def _add_export_bar(self, layout):
        bar = QFrame()
        bar.setObjectName("exportBar")
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 10, 0, 0)
        row.setSpacing(8)
        self.export_title = QLabel("尚未导出")
        self.export_title.setObjectName("exportTitle")
        self.export_title.setProperty("tone", "neutral")
        self.export_title.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Preferred)
        self.export_files = QLabel("完成探测后可导出 CSV")
        self.export_files.setObjectName("exportFiles")
        self.export_files.setProperty("tone", "neutral")
        self.export_files.setWordWrap(False)
        self.export_files.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        row.addWidget(self.export_title, 0, Qt.AlignVCenter)
        row.addWidget(self.export_files, 1, Qt.AlignVCenter)
        self.open_dir_btn = make_button("打开输出目录", "smallBtn")
        self.export_csv_btn = make_button("导出 CSV", "smallBtn")
        row.addWidget(self.open_dir_btn, 0, Qt.AlignVCenter)
        row.addWidget(self.export_csv_btn, 0, Qt.AlignVCenter)
        layout.addWidget(bar)
        self.open_dir_btn.clicked.connect(self._on_open_dir)
        self.export_csv_btn.clicked.connect(self._on_export_csv)
        self._update_export_info()

    def _make_chip(self, group, key, text):
        chip = QPushButton(text)
        chip.setObjectName("chip")
        chip.setCheckable(True)
        chip.setCursor(Qt.PointingHandCursor)
        chip.setFocusPolicy(Qt.NoFocus)
        group.addButton(chip)
        self._chip_by_key[key] = chip
        return chip

    def _select_filter(self, key):
        button = self._chip_by_key.get(key)
        if button is not None:
            button.setChecked(True)
            self.filter_key = key
        self.page_index = 0

    # ---------- 校验与输入事件 ----------

    def _schedule_validation(self):
        if not self.running:
            self._validate_timer.start()

    def _on_param_changed(self, *args):
        if not self.running:
            self._validate_inputs()

    def _on_search_changed(self, text):
        self.page_index = 0
        self._refresh_table()

    def _on_filter_clicked(self, button):
        for key, chip in self._chip_by_key.items():
            if chip is button:
                self.filter_key = key
                break
        self.page_index = 0
        self._refresh_table()

    def _on_prev_page(self):
        if self.page_index > 0:
            self.page_index -= 1
            self._refresh_table(keep_scroll=False)
            self.table.scrollToTop()

    def _on_next_page(self):
        total_pages = max(1, int(math.ceil(self.filtered_count / float(max(1, self.page_size)))))
        if self.page_index + 1 < total_pages:
            self.page_index += 1
            self._refresh_table(keep_scroll=False)
            self.table.scrollToTop()

    def _on_page_size_changed(self, index=-1):
        combo = getattr(self, "page_size_combo", None)
        if combo is None:
            return
        if index < 0:
            index = combo.currentIndex()
        if index < 0:
            return
        try:
            size = int(combo.itemData(index))
        except (TypeError, ValueError):
            return
        if size <= 0 or size == self.page_size:
            return
        self.page_size = size
        self.page_index = 0
        self._refresh_table(keep_scroll=False)
        self.table.scrollToTop()

    def _sync_page_size_combo(self):
        combo = getattr(self, "page_size_combo", None)
        if combo is None:
            return
        idx = combo.findData(int(self.page_size))
        if idx >= 0 and combo.currentIndex() != idx:
            combo.blockSignals(True)
            combo.setCurrentIndex(idx)
            combo.blockSignals(False)

    def _reset_pager(self):
        self.page_index = 0
        self.page_size = DEFAULT_PAGE_SIZE
        self.filtered_count = 0
        if not hasattr(self, "page_size_combo"):
            return
        self._sync_page_size_combo()
        self.page_info.setText("第 0 / 0 页 · 共 0 条")
        self.page_label.setText("0 / 0")
        self.prev_btn.setEnabled(False)
        self.next_btn.setEnabled(False)

    def _apply_pager_state(self, filtered):
        total = len(filtered)
        self.filtered_count = total
        size = max(1, int(self.page_size))
        if total:
            total_pages = max(1, int(math.ceil(total / float(size))))
            self.page_index = max(0, min(self.page_index, total_pages - 1))
            start = self.page_index * size
            rows = filtered[start : start + size]
            self.page_info.setText(
                "第 {} / {} 页 · 共 {:,} 条".format(self.page_index + 1, total_pages, total)
            )
            self.page_label.setText("{} / {}".format(self.page_index + 1, total_pages))
            self.prev_btn.setEnabled(self.page_index > 0)
            self.next_btn.setEnabled(self.page_index + 1 < total_pages)
        else:
            rows = []
            self.page_index = 0
            self.page_info.setText("第 0 / 0 页 · 共 0 条")
            self.page_label.setText("0 / 0")
            self.prev_btn.setEnabled(False)
            self.next_btn.setEnabled(False)
        self._sync_page_size_combo()
        return rows

    def _on_output_edited(self, text):
        self._out_auto = False

    def _browse_output(self):
        start_dir = self.output_edit.text().strip() or "nettool_results"
        if not os.path.isdir(start_dir):
            start_dir = os.path.dirname(start_dir) or "."
        chosen = QFileDialog.getExistingDirectory(self, "选择输出目录", start_dir)
        if chosen:
            self._out_auto = False
            self.output_edit.setText(str(Path(chosen)))
            self.output_edit.setCursorPosition(0)

    def _reset_output_default(self):
        self._out_auto = True
        self.output_edit.blockSignals(True)
        self.output_edit.setText(self._default_output_text())
        self.output_edit.blockSignals(False)

    def _default_output_text(self):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return str(Path("nettool_results") / "{}_{}".format(self.DEFAULT_OUTPUT_PREFIX, stamp))

    def _prepare_output_dir(self):
        if self._out_auto:
            self._reset_output_default()
        text = self.output_edit.text().strip()
        if not text:
            show_message(self, "输出目录", "请先填写输出目录，或点击“浏览…”选择目录。", QMessageBox.Warning)
            return None
        return str(Path(text).expanduser())

    # ---------- 动作区与任务生命周期 ----------

    def set_external_busy(self, busy):
        self.external_busy = bool(busy)
        self._update_actions()

    def _update_actions(self):
        if self.running:
            self.start_btn.setEnabled(False)
            self.start_btn.setText("探测中…")
            self.cancel_btn.setVisible(True)
            self.cancel_btn.setEnabled(not self._cancel_pending)
            self.cancel_btn.setText("正在取消…" if self._cancel_pending else "取消任务")
            self.reset_btn.setEnabled(False)
            self.hint_label.setText("任务运行中 · Esc 取消")
        elif self.external_busy:
            self.start_btn.setEnabled(False)
            self.start_btn.setText("重新探测" if self.has_results else "开始探测")
            self.cancel_btn.setVisible(False)
            self.cancel_btn.setText("取消任务")
            self.reset_btn.setEnabled(True)
            self.hint_label.setText("另一标签页的任务正在运行，完成后可开始")
        else:
            self.start_btn.setEnabled(bool(self.is_valid))
            self.start_btn.setText("重新探测" if self.has_results else "开始探测")
            self.cancel_btn.setVisible(False)
            self.cancel_btn.setText("取消任务")
            self.reset_btn.setEnabled(True)
            self.hint_label.setText("Ctrl + Enter 开始 · Esc 取消")

    def trigger_start(self):
        if self.start_btn.isEnabled():
            self._on_start_clicked()

    def _on_start_clicked(self):
        if self.running or self.external_busy:
            return
        self._validate_inputs()
        if not self.is_valid:
            self._focus_invalid()
            return
        if self.has_results or self.state != "idle":
            if not ask_confirm(
                self,
                "重新探测",
                "开始新任务将清空当前标签页的已有结果和导出状态，是否继续？",
                "开始探测",
                "取消",
            ):
                return
        self.start_requested.emit(self)

    def _on_reset_clicked(self):
        if self.running:
            return
        if self.state != "idle" or self.has_results:
            if not ask_confirm(
                self,
                "重置",
                "重置将清空当前标签页的输入、已有结果和导出状态，是否继续？",
                "重置",
                "取消",
            ):
                return
        self.reset_page()

    def start_task(self):
        if self.running:
            return False
        self._validate_inputs()
        if not self.is_valid:
            self._focus_invalid()
            return False
        out_dir = self._prepare_output_dir()
        if out_dir is None:
            return False
        config = self._build_config()
        if config is None:
            return False
        config["output_dir"] = out_dir

        self._current_config = config
        self._current_output_dir = out_dir
        self._started_at = time.monotonic()
        self._started_wall = datetime.now().astimezone()
        self.running = True
        self._cancel_pending = False
        self.state = "running"
        self.elapsed = 0.0
        self.results = []
        self._open_ip_set = set()
        self.has_results = False
        self.payload = None
        self.exported_kinds = set()
        self.last_export_files = {}
        self.last_export_dir = None
        self._last_export_auto = False
        self._dirty = False
        self._last_view_refresh = 0.0
        self._progress_completed = 0
        self._progress_total = config["total"]
        self.page_index = 0
        self.filter_key = self.DEFAULT_FILTER
        self.event_queue = queue.Queue()
        self.task = TaskRunner(
            kind=self.KIND,
            ips=config["ips"],
            ports=config.get("ports") or [],
            timeout=config["timeout"],
            workers=config["workers"],
            ping_count=config.get("ping_count", 1),
            event_queue=self.event_queue,
        )
        self._reset_counts()
        self._on_task_started_ui(config)
        self._set_inputs_enabled(False)
        self._update_actions()
        self._set_tab_badge("准备中…", "info")
        self._set_header_pill("探测中 · 0.0 s", "info")
        self._update_export_info()
        self._poll_timer.start()
        self.task.start()
        return True

    def cancel_task(self):
        if not self.running or self._cancel_pending or self.task is None:
            return
        self._cancel_pending = True
        self.task.cancel()
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.setText("正在取消…")
        elapsed = time.monotonic() - self._started_at
        self._set_tab_badge("取消中…", "warning")
        self._set_header_pill("正在取消 · {:.1f} s".format(elapsed), "warning")
        permille = int(self._progress_completed * 1000 / self._progress_total) if self._progress_total else 0
        self._set_banner(
            "正在取消：停止派发新探测，等待在途任务结束（最多约一个超时周期）…",
            "warning",
            permille=permille,
            show_progress=True,
        )

    def _drain_queue(self):
        processed = 0
        finished_event = None
        while processed < 6000:
            try:
                event = self.event_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            if event[0] == "batch":
                _, batch, completed, total = event
                self.results.extend(batch)
                self.has_results = bool(self.results)
                self._progress_completed = completed
                self._progress_total = total
                self._consume_batch(batch, completed, total)
                self._dirty = True
            else:
                finished_event = event
                break
        if finished_event is not None:
            self._handle_finished_event(finished_event)
            return
        if self.running:
            elapsed = time.monotonic() - self._started_at
            if self._cancel_pending:
                self._set_header_pill("正在取消 · {:.1f} s".format(elapsed), "warning")
            else:
                self._set_header_pill("探测中 · {:.1f} s".format(elapsed), "info")
            if self._dirty and self.isVisible():
                now = time.monotonic()
                if now - self._last_view_refresh >= 0.25:
                    self._maybe_refresh_view()

    def _handle_finished_event(self, event):
        self.running = False
        self.task = None
        self._cancel_pending = False
        self._poll_timer.stop()
        if event[0] == "finished":
            _, cancelled, completed, total = event
            failed_msg = None
            state = "cancelled" if cancelled else "completed"
        else:
            _, failed_msg, completed, total = event
            cancelled = False
            state = "failed"
        self._progress_completed = completed
        self._progress_total = max(total, self._progress_total or total)
        self.state = state
        self.elapsed = max(0.0, time.monotonic() - self._started_at)
        self.has_results = bool(self.results)
        self._sort_results()
        self._finalize_ui(state, cancelled, failed_msg, self.elapsed, completed, self._progress_total)
        self._dirty = True
        self._maybe_refresh_view(force=True)
        self._set_inputs_enabled(True)
        self._update_actions()
        if state in ("completed", "cancelled") and self.results:
            if self.auto_export_check.isChecked():
                self._do_export(auto=True)
            else:
                self._update_export_info()
        else:
            self._update_export_info()
        self.task_finished.emit(self)

    def _sort_results(self):
        """任务结束后按输入顺序（端口页再按端口升序）整理结果，保证表格与导出顺序稳定。"""
        cfg = self._current_config or {}
        order = {ip: index for index, ip in enumerate(cfg.get("ips") or [])}
        if self.KIND == "ping":
            self.results.sort(key=lambda item: order.get(item.ip, len(order)))
        else:
            self.results.sort(key=lambda item: (order.get(item.ip, len(order)), item.port))

    def _maybe_refresh_view(self, force=False):
        if not force:
            if not self.isVisible():
                return
            now = time.monotonic()
            if now - self._last_view_refresh < 0.25:
                return
        if not self.isVisible():
            self._dirty = True
            return
        self._last_view_refresh = time.monotonic()
        self._dirty = False
        self._update_chips()
        self._refresh_table()

    def on_shown(self):
        if self._dirty:
            self._maybe_refresh_view(force=True)

    def reset_page(self):
        self.state = "idle"
        self.results = []
        self.has_results = False
        self.payload = None
        self.exported_kinds = set()
        self.last_export_files = {}
        self.last_export_dir = None
        self._last_export_auto = False
        self._current_config = None
        self._current_output_dir = None
        self._progress_completed = 0
        self._progress_total = 0
        self._open_ip_set = set()
        self._dirty = False
        self.elapsed = 0.0
        self.filter_key = self.DEFAULT_FILTER
        self.page_index = 0
        self._clear_inputs()
        self._reset_results_ui()
        self._set_tab_badge("未运行", "neutral")
        self._validate_inputs()
        self._update_actions()

    # ---------- 展示辅助 ----------

    def _set_tab_badge(self, text, tone):
        self.status_changed.emit(text, tone)

    def _set_header_pill(self, text, tone):
        self.header_pill.setText(text)
        set_tone(self.header_pill, tone)

    def _set_banner(self, text, tone, permille=None, show_progress=False):
        self.banner.setProperty("tone", tone)
        repolish(self.banner)
        self.banner_label.setProperty("tone", tone)
        repolish(self.banner_label)
        self.banner_label.setText(text)
        if show_progress:
            self.progress.setValue(max(0, min(1000, int(permille or 0))))
            self.progress.show()
        else:
            self.progress.hide()
        self.banner.show()

    def _hide_banner(self):
        self.banner.hide()
        self.progress.hide()

    def _common_config_payload(self, cancelled, failed_msg, elapsed, completed):
        cfg = self._current_config or {}
        return {
            "targets_input": cfg.get("targets_input", ""),
            "ips": list(cfg.get("ips") or []),
            "ip_count": len(cfg.get("ips") or []),
            "completed_probes": int(completed),
            "cancelled": bool(cancelled),
            "partial": bool(cancelled or failed_msg),
            "failed": bool(failed_msg),
            "failure": failed_msg,
            "elapsed_seconds": round(elapsed, 2),
            "output_dir": cfg.get("output_dir"),
        }

    # ---------- 导出 ----------

    def _update_export_info(self, error=None):
        can_export = bool(self.results) and not self.running
        self.export_csv_btn.setEnabled(can_export)
        self.open_dir_btn.setEnabled(bool(self.last_export_dir) and os.path.isdir(self.last_export_dir))
        title_tone = "neutral"
        file_tone = "neutral"
        if not self.results:
            title = "尚未导出"
            if self.running:
                if self.auto_export_check.isChecked():
                    files = "任务完成后将自动导出 CSV"
                else:
                    files = "任务完成后可手动导出 CSV"
            elif self.state == "cancelled":
                title = "没有可导出的结果"
                files = "任务在产生结果前已取消"
            elif self.state == "failed":
                files = "任务失败，没有已完成的结果"
            else:
                files = "完成探测后可导出 CSV"
        elif error:
            title = "导出失败"
            files = error
            title_tone = "danger"
            file_tone = "danger"
        elif not self.exported_kinds:
            if self.state == "failed":
                title = "任务失败，已保留部分结果"
                files = "可点击右侧按钮导出已完成的结果"
                title_tone = "warning"
            else:
                title = "尚未导出"
                files = "点击右侧按钮导出到当前输出目录"
        else:
            names = []
            if "csv" in self.exported_kinds:
                names.extend(self._expected_csv_names())
            prefix = "已自动导出" if self._last_export_auto else "已导出"
            title = "{} {} 个文件".format(prefix, len(names))
            files = " · ".join(names)
            title_tone = "success"
        self.export_title.setText(title)
        self.export_files.setText(files)
        self.export_files.setToolTip(files if files else "")
        set_tone(self.export_title, title_tone)
        set_tone(self.export_files, file_tone)

    def _expected_csv_names(self):
        return []

    def _manual_output_dir(self):
        text = self.output_edit.text().strip()
        if not text:
            show_message(self, "输出目录", "请先填写输出目录，或点击“浏览…”选择目录。", QMessageBox.Warning)
            return None
        return str(Path(text).expanduser())

    def _do_export(self, auto=False):
        if not self.results or self.payload is None or self.running:
            return False
        if auto:
            out_dir = self._current_output_dir
            if not out_dir:
                return False
        else:
            out_dir = self._manual_output_dir()
            if out_dir is None:
                return False
        try:
            target_resolved = str(Path(out_dir).expanduser().resolve())
        except OSError:
            target_resolved = str(Path(out_dir).expanduser())
        if not auto and self.last_export_dir and self.last_export_dir != target_resolved:
            self.exported_kinds = set()
            self.last_export_files = {}
            self._last_export_auto = False
        try:
            self.payload["config"]["output_dir"] = str(out_dir)
            files = nt.export_results(
                Path(out_dir),
                self.payload,
                include_csv=True,
                include_json=False,
                include_summary=False,
            )
        except OSError as exc:
            self._last_export_auto = auto
            self._update_export_info(error="导出失败：{}".format(exc))
            show_message(
                self,
                "导出失败",
                "无法写入输出目录：\n{}\n\n{}".format(out_dir, exc),
                QMessageBox.Warning,
            )
            return False
        self.last_export_files.update(files)
        self.last_export_dir = target_resolved
        self.exported_kinds.add("csv")
        self._last_export_auto = bool(auto)
        self._update_export_info()
        return True

    def _on_export_csv(self):
        self._do_export(auto=False)

    def _on_open_dir(self):
        if self.last_export_dir and os.path.isdir(self.last_export_dir):
            QDesktopServices.openUrl(QUrl.fromLocalFile(self.last_export_dir))

    # ---------- 子类需实现 ----------

    def _validate_inputs(self):
        raise NotImplementedError

    def _focus_invalid(self):
        pass

    def _reset_counts(self):
        raise NotImplementedError

    def _build_config(self):
        raise NotImplementedError

    def _on_task_started_ui(self, config):
        raise NotImplementedError

    def _consume_batch(self, batch, completed, total):
        raise NotImplementedError

    def _finalize_ui(self, state, cancelled, failed_msg, elapsed, completed, total):
        raise NotImplementedError

    def _set_inputs_enabled(self, enabled):
        raise NotImplementedError

    def _clear_inputs(self):
        raise NotImplementedError

    def _reset_results_ui(self):
        raise NotImplementedError

    def _refresh_table(self, keep_scroll=True):
        raise NotImplementedError

    def _update_chips(self):
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Ping 探测页
# ---------------------------------------------------------------------------

class PingPage(BaseScanPage):
    KIND = "ping"
    TAG = "ping"
    DEFAULT_FILTER = "all"
    DEFAULT_OUTPUT_PREFIX = "ping_result"

    def __init__(self, parent=None):
        super().__init__(parent)
        self.counts = {"up": 0, "down": 0, "error": 0}
        self._chip_by_key = {}
        self._build_ui()
        self._connect_signals()
        self._reset_output_default()
        self._reset_results_ui()
        self._validate_inputs()
        self._set_tab_badge("未运行", "neutral")

    def _build_ui(self):
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        left_scroll, _, left = self._build_left_scroll()

        left.addWidget(make_field_label("目标 IP"))
        self.spec_edit = self._make_spec_edit(SAMPLE_IPS_PLACEHOLDER)
        left.addWidget(self.spec_edit)
        button_row = QHBoxLayout()
        button_row.setSpacing(6)
        self.example_btn = make_button("填入示例", "smallBtn")
        button_row.addWidget(self.example_btn)
        button_row.addStretch(1)
        left.addLayout(button_row)
        self.ip_parse_label = make_parse_label(IP_HINT)
        self.ip_parse_label.setToolTip(
            "支持单 IP、IP 列表、CIDR（如 192.168.1.0/24）、范围（如 192.168.1.10-20）、"
            "三段简写（192.168.0 等效于 192.168.0.0/24）"
        )
        left.addWidget(self.ip_parse_label)

        left.addWidget(make_field_label("Ping 参数"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(8)
        self.timeout_spin = self._make_number_spin(0.1, 60.0, nt.DEFAULT_PING_TIMEOUT, " s", 1, 0.1)
        self.count_spin = self._make_number_spin(1, 100, 1, "", 0, 1)
        self.workers_spin = self._make_number_spin(1, 512, nt.DEFAULT_PING_WORKERS, "", 0, 8)
        self.max_ips_spin = self._make_number_spin(1, 10000000, nt.DEFAULT_MAX_IPS, "", 0, 256, True)
        self.timeout_spin.setToolTip("单次 Ping 超时（秒）；Linux 下会向上取整到整秒")
        self.count_spin.setToolTip("每个 IP 发送的 Ping 次数（1–100）")
        self.workers_spin.setToolTip("Ping 并发线程数（1–512）")
        self.max_ips_spin.setToolTip("允许展开的最大 IP 数，防止误输入超大网段")
        grid.addWidget(ParamTile("超时", self.timeout_spin), 0, 0)
        grid.addWidget(ParamTile("每个 IP 次数", self.count_spin), 0, 1)
        grid.addWidget(ParamTile("并发线程", self.workers_spin), 1, 0)
        grid.addWidget(ParamTile("最大 IP 数", self.max_ips_spin), 1, 1)
        left.addLayout(grid)

        self._add_output_section(left)
        self._add_actions(left)
        self._add_rules_note(left, "判定：通 = 收到带 TTL 的回复；不通 = 超时/不可达；错误 = ping 命令或权限异常。")
        root.addWidget(left_scroll)
        line = QFrame()
        line.setObjectName("vLine")
        line.setFixedWidth(1)
        root.addWidget(line)

        right_host = QWidget()
        right_host.setObjectName("rightHost")
        right_layout = QVBoxLayout(right_host)
        right_layout.setContentsMargins(0, 0, 0, 0)
        self.right_stack = QStackedWidget()
        right_layout.addWidget(self.right_stack)
        root.addWidget(right_host, 1)

        self.empty_page = self._make_empty_state(
            "ping",
            "Ping 探测",
            "填写左侧目标 IP 后开始探测。",
            "1  填写目标 IP（支持列表、CIDR、范围）\n"
            "2  调整超时、每个 IP 次数、并发与最大 IP 数\n"
            "3  点击「开始探测」或按 Ctrl + Enter",
        )
        self.right_stack.addWidget(self.empty_page)
        self.right_stack.addWidget(self._build_results_widget())
        self.right_stack.setCurrentIndex(0)

        self.config_widgets = [
            self.spec_edit,
            self.example_btn,
            self.timeout_spin,
            self.count_spin,
            self.workers_spin,
            self.max_ips_spin,
            self.output_edit,
            self.browse_btn,
            self.auto_export_check,
        ]

    def _build_results_widget(self):
        page = QWidget()
        right = QVBoxLayout(page)
        right.setContentsMargins(18, 14, 18, 14)
        right.setSpacing(10)
        self._add_header_row(right, "Ping 探测结果")

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.kpi_total = KpiCard("目标 IP")
        self.kpi_up = KpiCard("能 Ping 通")
        self.kpi_down = KpiCard("不通")
        self.kpi_error = KpiCard("探测错误")
        for card in (self.kpi_total, self.kpi_up, self.kpi_down, self.kpi_error):
            kpi_row.addWidget(card, 1)
        right.addLayout(kpi_row)

        self._add_banner(right)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        self.chips_bar = QFrame()
        self.chips_bar.setObjectName("chipsBar")
        chips_layout = QHBoxLayout(self.chips_bar)
        chips_layout.setContentsMargins(3, 3, 3, 3)
        chips_layout.setSpacing(2)
        self.filter_group = QButtonGroup(self)
        self.filter_group.setExclusive(True)
        for key, text in (("all", "全部"), ("up", "通"), ("down", "不通"), ("error", "错误")):
            chips_layout.addWidget(self._make_chip(self.filter_group, key, text))
        filter_row.addWidget(self.chips_bar)
        filter_row.addStretch(1)
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("searchInput")
        self.search_edit.setPlaceholderText("搜索 IP")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setFixedWidth(132)
        filter_row.addWidget(self.search_edit)
        right.addLayout(filter_row)

        self.table = ResultTableWidget()
        self._configure_table(self.table, ["IP", "状态", "延迟 ms", "说明"], [160, 78, 88, None])
        right.addWidget(self.table, 1)

        right.addLayout(self._build_pager())

        self._add_export_bar(right)
        return page

    def _connect_signals(self):
        self.spec_edit.textChanged.connect(self._schedule_validation)
        self.example_btn.clicked.connect(self._fill_example)
        for spin in (self.timeout_spin, self.count_spin, self.workers_spin, self.max_ips_spin):
            spin.valueChanged.connect(self._on_param_changed)
        self.filter_group.buttonClicked.connect(self._on_filter_clicked)
        self.search_edit.textChanged.connect(self._on_search_changed)

    def _fill_example(self):
        if self.running:
            return
        self.spec_edit.setPlainText(SAMPLE_IPS)
        self._validate_inputs()

    def _focus_invalid(self):
        self.spec_edit.setFocus()

    def _validate_inputs(self):
        if self.running:
            return
        text = self.spec_edit.toPlainText().strip()
        if not text:
            self.parsed_ips = None
            self.is_valid = False
            set_parse_label(self.ip_parse_label, IP_HINT, "neutral")
            self._update_actions()
            return
        try:
            ips = nt.parse_ips(text, max_ips=int(self.max_ips_spin.value()))
        except nt.InputError as exc:
            self.parsed_ips = None
            self.is_valid = False
            set_parse_label(self.ip_parse_label, "输入有误：{}".format(exc), "danger")
        else:
            self.parsed_ips = ips
            self.is_valid = True
            set_parse_label(self.ip_parse_label, IP_HINT, "neutral")
        self._update_actions()

    def _reset_counts(self):
        self.counts = {"up": 0, "down": 0, "error": 0}

    def _build_config(self):
        if not self.parsed_ips:
            return None
        return {
            "ips": list(self.parsed_ips),
            "ports": [],
            "timeout": float(self.timeout_spin.value()),
            "workers": int(self.workers_spin.value()),
            "ping_count": int(self.count_spin.value()),
            "total": len(self.parsed_ips),
            "targets_input": self.spec_edit.toPlainText().strip(),
        }

    def _set_inputs_enabled(self, enabled):
        for widget in self.config_widgets:
            widget.setEnabled(enabled)

    def _clear_inputs(self):
        self.spec_edit.blockSignals(True)
        self.spec_edit.clear()
        self.spec_edit.blockSignals(False)
        for spin, value in (
            (self.timeout_spin, nt.DEFAULT_PING_TIMEOUT),
            (self.count_spin, 1),
            (self.workers_spin, nt.DEFAULT_PING_WORKERS),
            (self.max_ips_spin, nt.DEFAULT_MAX_IPS),
        ):
            spin.blockSignals(True)
            spin.setValue(value)
            spin.blockSignals(False)
        self.auto_export_check.setChecked(False)
        self._reset_output_default()

    def _set_kpi_live(self):
        planned = len(self.parsed_ips or [])
        up = self.counts.get("up", 0)
        down = self.counts.get("down", 0)
        error = self.counts.get("error", 0)

        def pct(value):
            return "{:.1f}%".format(value * 100.0 / planned) if planned else "0.0%"

        self.kpi_total.set_value("{:,}".format(planned), "去重后")
        self.kpi_up.set_value("{:,}".format(up), "占比 {}".format(pct(up)), "success" if up else "default")
        self.kpi_down.set_value("{:,}".format(down), "占比 {}".format(pct(down)))
        self.kpi_error.set_value(
            "{:,}".format(error), "工具层失败", "danger" if error else "default"
        )

    def _update_chips(self):
        total = self.counts.get("up", 0) + self.counts.get("down", 0) + self.counts.get("error", 0)
        labels = {"all": "全部", "up": "通", "down": "不通", "error": "错误"}
        values = {
            "all": total,
            "up": self.counts.get("up", 0),
            "down": self.counts.get("down", 0),
            "error": self.counts.get("error", 0),
        }
        for key, chip in self._chip_by_key.items():
            chip.setText("{} {:,}".format(labels[key], values[key]))

    def _on_task_started_ui(self, config):
        self.right_stack.setCurrentIndex(1)
        self._set_header_pill("探测中 · 0.0 s", "info")
        self._set_kpi_live()
        self._set_banner(
            "正在 Ping 探测：0 / {:,} 个 IP".format(config["total"]),
            "info",
            permille=0,
            show_progress=True,
        )
        self._select_filter(self.DEFAULT_FILTER)
        self.search_edit.blockSignals(True)
        self.search_edit.clear()
        self.search_edit.blockSignals(False)
        self.table.setRowCount(0)
        self.page_index = 0
        self.filtered_count = 0
        self._update_chips()
        self._refresh_table()

    def _consume_batch(self, batch, completed, total):
        for result in batch:
            self.counts[result.status] = self.counts.get(result.status, 0) + 1
        self._set_kpi_live()
        self._update_chips()
        permille = int(completed * 1000 / total) if total else 0
        if self._cancel_pending:
            text = "正在取消：已完成 {:,} / {:,} 个 IP，等待在途任务结束…".format(completed, total)
            tone = "warning"
        else:
            text = "正在 Ping 探测：{:,} / {:,} 个 IP · 已通 {:,} · 不通 {:,}".format(
                completed, total, self.counts.get("up", 0), self.counts.get("down", 0)
            )
            tone = "info"
            percent = int(completed * 100 / total) if total else 0
            self._set_tab_badge("运行中 {}%".format(percent), "info")
        self._set_banner(text, tone, permille=permille, show_progress=True)

    def _build_payload(self, state, cancelled, failed_msg, elapsed, completed):
        cfg = self._current_config
        partial = state != "completed"
        summaries = nt.build_summaries(
            cfg["ips"], self.results, [], True, [], False, partial=partial
        )
        stats = nt.compute_stats(len(cfg["ips"]), self.results, [], summaries)
        common = self._common_config_payload(cancelled, failed_msg, elapsed, completed)
        config_payload = dict(common)
        config_payload.update(
            {
                "ports_input": None,
                "ports": [],
                "port_count": 0,
                "total_probes": 0,
                "ping_performed": True,
                "port_scan_performed": False,
                "ping_timeout_seconds": cfg["timeout"],
                "ping_count": cfg["ping_count"],
                "ping_workers": cfg["workers"],
                "port_timeout_seconds": None,
                "port_workers": None,
            }
        )
        return {
            "tool": "network_tool_gui",
            "version": VERSION,
            "generated_at": self._started_wall.isoformat(timespec="seconds"),
            "duration_seconds": round(elapsed, 2),
            "platform": platform_info(),
            "config": config_payload,
            "stats": stats,
            "summary": summaries,
            "ping_results": [nt.ping_to_dict(item) for item in self.results],
            "port_results": [],
        }

    def _finalize_ui(self, state, cancelled, failed_msg, elapsed, completed, total):
        self._set_kpi_live()
        self._update_chips()
        self.payload = self._build_payload(state, cancelled, failed_msg, elapsed, completed)
        if state == "completed":
            up = self.counts.get("up", 0)
            down = self.counts.get("down", 0)
            error = self.counts.get("error", 0)
            self._set_header_pill("已完成 · {:.1f} s".format(elapsed), "success")
            self._set_tab_badge("{:,} 通".format(up), "success")
            tone = "success" if error == 0 else "warning"
            text = "<b>探测完成：</b>{:,} 个 IP 可 Ping 通，{:,} 个不通，{:,} 个探测错误。".format(up, down, error)
            self._set_banner(text, tone)
        elif state == "cancelled":
            self._set_header_pill("已取消 · {:.1f} s".format(elapsed), "warning")
            self._set_tab_badge("已取消", "warning")
            if self.results:
                text = "<b>已取消 · 部分结果：</b>已完成 {:,} / {:,} 个 IP；可继续筛选或导出已完成的部分。".format(
                    completed, total
                )
            else:
                text = "<b>已取消：</b>未完成任何探测，没有可导出的结果。"
            self._set_banner(text, "warning")
        else:
            self._set_header_pill("失败", "danger")
            self._set_tab_badge("失败", "danger")
            detail = html.escape(failed_msg or "未知错误")
            if self.results:
                text = "<b>探测失败：</b>{}；已保留 {:,} 条已完成结果，可筛选或导出。".format(detail, len(self.results))
            else:
                text = "<b>探测失败：</b>{}".format(detail)
            self._set_banner(text, "danger")

    def _reset_results_ui(self):
        self.right_stack.setCurrentIndex(0)
        self._hide_banner()
        self.counts = {"up": 0, "down": 0, "error": 0}
        self.kpi_total.set_value("—", "去重后")
        self.kpi_up.set_value("—", "")
        self.kpi_down.set_value("—", "")
        self.kpi_error.set_value("—", "")
        if hasattr(self, "header_pill"):
            self._set_header_pill("未运行", "neutral")
        if hasattr(self, "_chip_by_key"):
            self._update_chips()
            self._select_filter(self.DEFAULT_FILTER)
            self.search_edit.blockSignals(True)
            self.search_edit.clear()
            self.search_edit.blockSignals(False)
            self.table.setRowCount(0)
            self._reset_pager()
        self._update_export_info()

    def _filtered_results(self):
        key = self.filter_key
        query = self.search_edit.text().strip().lower()
        source = self.results if key == "all" else [item for item in self.results if item.status == key]
        if query:
            return [item for item in source if query in item.ip.lower()]
        return source

    def _refresh_table(self, keep_scroll=True):
        filtered = self._filtered_results()
        rows = self._apply_pager_state(filtered)

        status_text = {"up": "通", "down": "不通", "error": "错误"}
        status_tone = {"up": "success", "down": "danger", "error": "danger"}
        right = Qt.AlignRight | Qt.AlignVCenter
        row_specs = []
        for item in rows:
            latency = "—" if item.rtt_ms is None else "{:.2f}".format(item.rtt_ms)
            detail = item.detail or "—"
            row_specs.append(
                [
                    {"text": item.ip, "style": {"mono": True}},
                    {
                        "text": status_text.get(item.status, item.status),
                        "style": {"tone": status_tone.get(item.status, "text"), "bold": True},
                    },
                    {
                        "text": latency,
                        "style": {
                            "mono": True,
                            "align": right,
                            "tone": "muted" if item.rtt_ms is None else "text",
                        },
                    },
                    {"text": detail, "style": {"tone": "muted" if detail == "—" else "text"}},
                ]
            )
        self.table.blockSignals(True)
        self._apply_table_rows(row_specs)
        self.table.blockSignals(False)
        if not keep_scroll:
            self.table.scrollToTop()

    def _expected_csv_names(self):
        return ["ping_results.csv"]


# ---------------------------------------------------------------------------
# 端口探测页
# ---------------------------------------------------------------------------

class PortPage(BaseScanPage):
    KIND = "port"
    TAG = "port"
    DEFAULT_FILTER = "open"
    DEFAULT_OUTPUT_PREFIX = "firewall_check_result"
    STATUS_KEYS = ("open", "closed", "filtered", "error")

    def __init__(self, parent=None):
        super().__init__(parent)
        self.counts = {key: 0 for key in self.STATUS_KEYS}
        self._chip_by_key = {}
        self._build_ui()
        self._connect_signals()
        self._reset_output_default()
        self._reset_results_ui()
        self._validate_inputs()
        self._set_tab_badge("未运行", "neutral")

    def _build_ui(self):
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        left_scroll, _, left = self._build_left_scroll()
        self._port_rules_text = (
            "判定规则：开放 = TCP 连接成功；关闭 = 收到 RST 拒绝；"
            "超时/过滤 = 超时、主机或网络不可达；错误 = 本机执行异常（权限、资源等）。"
        )

        left.addWidget(make_field_label("目标 IP"))
        self.spec_edit = self._make_spec_edit(SAMPLE_IPS_PLACEHOLDER)
        left.addWidget(self.spec_edit)
        button_row = QHBoxLayout()
        button_row.setSpacing(6)
        self.example_btn = make_button("填入示例", "smallBtn")
        button_row.addWidget(self.example_btn)
        button_row.addStretch(1)
        left.addLayout(button_row)
        self.ip_parse_label = make_parse_label(IP_HINT)
        self.ip_parse_label.setToolTip(
            "支持单 IP、IP 列表、CIDR（如 192.168.1.0/24）、范围（如 192.168.1.10-20）、"
            "三段简写（192.168.0 等效于 192.168.0.0/24）"
        )
        left.addWidget(self.ip_parse_label)

        port_header = QHBoxLayout()
        port_header.setSpacing(6)
        port_header.addWidget(make_field_label("端口"))
        port_header.addStretch(1)
        port_limit = QLabel("1–65535")
        port_limit.setObjectName("sectionHint")
        port_header.addWidget(port_limit)
        left.addLayout(port_header)
        self.ports_edit = self._make_spec_edit(SAMPLE_PORTS_PLACEHOLDER, height=56)
        self.ports_edit.setToolTip(self._port_rules_text)
        left.addWidget(self.ports_edit)
        self.port_parse_label = make_parse_label(PORT_HINT)
        self.port_parse_label.setToolTip("支持单个端口、端口列表、端口区间（如 1000-2000，起止都包含）")
        left.addWidget(self.port_parse_label)

        estimate = QFrame()
        estimate.setObjectName("softBox")
        est_layout = QVBoxLayout(estimate)
        est_layout.setContentsMargins(10, 7, 10, 8)
        est_layout.setSpacing(2)
        top = QHBoxLayout()
        top.setSpacing(6)
        label = QLabel("预估任务量")
        label.setObjectName("paramLabel")
        self.estimate_value = QLabel("—")
        self.estimate_value.setObjectName("estimateValue")
        self.estimate_value.setProperty("tone", "none")
        top.addWidget(label)
        top.addStretch(1)
        top.addWidget(self.estimate_value)
        est_layout.addLayout(top)
        self.estimate_note = QLabel("填写目标与端口后自动计算")
        self.estimate_note.setObjectName("estimateNote")
        self.estimate_note.setWordWrap(True)
        self.estimate_note.setProperty("tone", "none")
        est_layout.addWidget(self.estimate_note)
        left.addWidget(estimate)

        params_header = QHBoxLayout()
        params_header.setSpacing(6)
        params_header.addWidget(make_field_label("端口参数"))
        params_header.addStretch(1)
        self.advanced_btn = make_button("高级设置 ▾", "linkBtn")
        params_header.addWidget(self.advanced_btn)
        left.addLayout(params_header)
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(8)
        self.timeout_spin = self._make_number_spin(0.1, 30.0, nt.DEFAULT_PORT_TIMEOUT, " s", 1, 0.1)
        self.workers_spin = self._make_number_spin(1, 2048, nt.DEFAULT_PORT_WORKERS, "", 0, 16)
        self.timeout_spin.setToolTip("单次 TCP 连接超时（秒，0.1–30）")
        self.workers_spin.setToolTip("端口探测并发线程数（1–2048）")
        grid.addWidget(ParamTile("连接超时", self.timeout_spin), 0, 0)
        grid.addWidget(ParamTile("并发线程", self.workers_spin), 0, 1)
        left.addLayout(grid)

        self.advanced_frame = QFrame()
        self.advanced_frame.setObjectName("advancedFrame")
        adv_grid = QGridLayout(self.advanced_frame)
        adv_grid.setContentsMargins(0, 0, 0, 0)
        adv_grid.setHorizontalSpacing(8)
        adv_grid.setVerticalSpacing(8)
        self.max_ips_spin = self._make_number_spin(1, 10000000, nt.DEFAULT_MAX_IPS, "", 0, 256, True)
        self.max_probes_spin = self._make_number_spin(0, 100000000, nt.DEFAULT_MAX_PROBES, "", 0, 10000, True)
        self.max_probes_spin.setSpecialValueText("不限制")
        self.max_ips_spin.setToolTip("允许展开的最大 IP 数，防止误输入超大网段")
        self.max_probes_spin.setToolTip("IP×端口组合数上限；设为 0 表示不限制（慎用）")
        adv_grid.addWidget(ParamTile("最大 IP 数", self.max_ips_spin), 0, 0)
        adv_grid.addWidget(ParamTile("最大组合数", self.max_probes_spin), 0, 1)
        self.advanced_frame.setVisible(False)
        left.addWidget(self.advanced_frame)

        self._add_output_section(left)
        self._add_actions(left)
        left.addStretch(1)
        root.addWidget(left_scroll)
        line = QFrame()
        line.setObjectName("vLine")
        line.setFixedWidth(1)
        root.addWidget(line)

        right_host = QWidget()
        right_host.setObjectName("rightHost")
        right_layout = QVBoxLayout(right_host)
        right_layout.setContentsMargins(0, 0, 0, 0)
        self.right_stack = QStackedWidget()
        right_layout.addWidget(self.right_stack)
        root.addWidget(right_host, 1)

        self.empty_page = self._make_empty_state(
            "port",
            "端口探测",
            "填写左侧目标 IP 与端口后开始探测。",
            "1  填写目标 IP（支持列表、CIDR、范围）\n"
            "2  填写端口或区间（如 1000-1200）\n"
            "3  点击「开始探测」或按 Ctrl + Enter",
        )
        self.right_stack.addWidget(self.empty_page)
        self.right_stack.addWidget(self._build_results_widget())
        self.right_stack.setCurrentIndex(0)

        self.config_widgets = [
            self.spec_edit,
            self.ports_edit,
            self.example_btn,
            self.timeout_spin,
            self.workers_spin,
            self.max_ips_spin,
            self.max_probes_spin,
            self.advanced_btn,
            self.output_edit,
            self.browse_btn,
            self.auto_export_check,
        ]

    def _build_results_widget(self):
        page = QWidget()
        right = QVBoxLayout(page)
        right.setContentsMargins(18, 14, 18, 14)
        right.setSpacing(10)
        self._add_header_row(right, "端口探测结果")

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(8)
        self.kpi_ips = KpiCard("目标 IP")
        self.kpi_ports = KpiCard("探测端口")
        self.kpi_open = KpiCard("开放端口")
        self.kpi_total = KpiCard("总探测数")
        for card in (self.kpi_ips, self.kpi_ports, self.kpi_open, self.kpi_total):
            kpi_row.addWidget(card, 1)
        right.addLayout(kpi_row)

        self._add_banner(right)

        self.chips_bar = QFrame()
        self.chips_bar.setObjectName("chipsBar")
        chips_layout = QHBoxLayout(self.chips_bar)
        chips_layout.setContentsMargins(3, 3, 3, 3)
        chips_layout.setSpacing(2)
        self.filter_group = QButtonGroup(self)
        self.filter_group.setExclusive(True)
        for key, text in (
            ("all", "全部"),
            ("open", "仅开放"),
            ("closed", "关闭"),
            ("filtered", "超时/过滤"),
            ("error", "错误"),
        ):
            chips_layout.addWidget(self._make_chip(self.filter_group, key, text))
        chips_layout.addStretch(1)
        self.chips_bar.setToolTip(self._port_rules_text)
        right.addWidget(self.chips_bar)

        search_row = QHBoxLayout()
        search_row.setSpacing(6)
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("searchInput")
        self.search_edit.setPlaceholderText("搜索 IP 或端口")
        self.search_edit.setClearButtonEnabled(True)
        search_row.addWidget(self.search_edit, 1)
        right.addLayout(search_row)

        self.table = ResultTableWidget()
        self._configure_table(
            self.table,
            ["IP", "端口", "服务", "状态", "耗时 ms", "说明"],
            [152, 64, 136, 82, 80, None],
        )
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        right.addWidget(self.table, 1)

        right.addLayout(self._build_pager())
        self._add_export_bar(right)
        return page

    def _connect_signals(self):
        self.spec_edit.textChanged.connect(self._schedule_validation)
        self.ports_edit.textChanged.connect(self._schedule_validation)
        self.example_btn.clicked.connect(self._fill_example)
        self.advanced_btn.clicked.connect(self._toggle_advanced)
        for spin in (self.timeout_spin, self.workers_spin, self.max_ips_spin, self.max_probes_spin):
            spin.valueChanged.connect(self._on_param_changed)
        self.filter_group.buttonClicked.connect(self._on_filter_clicked)
        self.search_edit.textChanged.connect(self._on_search_changed)

    def _toggle_advanced(self):
        visible = not self.advanced_frame.isVisible()
        self.advanced_frame.setVisible(visible)
        self.advanced_btn.setText("收起高级设置 ▴" if visible else "高级设置 ▾")

    def _fill_example(self):
        if self.running:
            return
        self.spec_edit.setPlainText(SAMPLE_IPS)
        self.ports_edit.setPlainText(SAMPLE_PORTS)
        self._validate_inputs()

    def _focus_invalid(self):
        if not self.spec_edit.toPlainText().strip():
            self.spec_edit.setFocus()
        else:
            self.ports_edit.setFocus()

    def _validate_inputs(self):
        if self.running:
            return
        ip_text = self.spec_edit.toPlainText().strip()
        port_text = self.ports_edit.toPlainText().strip()
        ips = None
        ports = None
        if not ip_text:
            set_parse_label(self.ip_parse_label, IP_HINT, "neutral")
        else:
            try:
                ips = nt.parse_ips(ip_text, max_ips=int(self.max_ips_spin.value()))
            except nt.InputError as exc:
                set_parse_label(self.ip_parse_label, "输入有误：{}".format(exc), "danger")
            else:
                set_parse_label(self.ip_parse_label, IP_HINT, "neutral")
        if not port_text:
            set_parse_label(self.port_parse_label, PORT_HINT, "neutral")
        else:
            try:
                ports = nt.parse_ports(port_text)
            except nt.InputError as exc:
                set_parse_label(self.port_parse_label, "输入有误：{}".format(exc), "danger")
            else:
                set_parse_label(self.port_parse_label, PORT_HINT, "neutral")

        self.parsed_ips = ips
        self.parsed_ports = ports
        valid = ips is not None and ports is not None
        if valid:
            total = len(ips) * len(ports)
            limit = int(self.max_probes_spin.value())
            if limit > 0 and total > limit:
                valid = False
                set_tone(self.estimate_value, "danger")
                set_tone(self.estimate_note, "danger")
                self.estimate_value.setText("超出上限")
                self.estimate_note.setText(
                    "{:,} IP × {:,} 端口 = {:,} 次连接，超过上限 {:,}；请缩小范围或调整高级设置".format(
                        len(ips), len(ports), total, limit
                    )
                )
            else:
                set_tone(self.estimate_value, "none")
                set_tone(self.estimate_note, "none")
                self.estimate_value.setText("{:,} 次连接".format(total))
                self.estimate_note.setText(
                    "{:,} IP × {:,} 端口 · TCP connect".format(len(ips), len(ports))
                )
        else:
            set_tone(self.estimate_value, "none")
            set_tone(self.estimate_note, "none")
            if not ip_text and not port_text:
                self.estimate_value.setText("—")
                self.estimate_note.setText("填写目标与端口后自动计算")
            elif ips is None and not port_text:
                self.estimate_value.setText("—")
                self.estimate_note.setText("等待填写端口清单")
            elif ports is None and not ip_text:
                self.estimate_value.setText("—")
                self.estimate_note.setText("等待填写目标 IP")
            elif ips is not None and ports is None:
                self.estimate_value.setText("—")
                self.estimate_note.setText("端口清单有误，修正后自动计算")
            elif ports is not None and ips is None:
                self.estimate_value.setText("—")
                self.estimate_note.setText("目标 IP 有误，修正后自动计算")
            else:
                self.estimate_value.setText("—")
                self.estimate_note.setText("修正上方输入后自动计算")
        self.is_valid = valid
        self._update_actions()

    def _reset_counts(self):
        self.counts = {key: 0 for key in self.STATUS_KEYS}

    def _build_config(self):
        if not self.parsed_ips or not self.parsed_ports:
            return None
        total = len(self.parsed_ips) * len(self.parsed_ports)
        return {
            "ips": list(self.parsed_ips),
            "ports": list(self.parsed_ports),
            "timeout": float(self.timeout_spin.value()),
            "workers": int(self.workers_spin.value()),
            "ping_count": 1,
            "total": total,
            "targets_input": self.spec_edit.toPlainText().strip(),
            "ports_input": self.ports_edit.toPlainText().strip(),
        }

    def _set_inputs_enabled(self, enabled):
        for widget in self.config_widgets:
            widget.setEnabled(enabled)

    def _clear_inputs(self):
        for edit in (self.spec_edit, self.ports_edit):
            edit.blockSignals(True)
            edit.clear()
            edit.blockSignals(False)
        for spin, value in (
            (self.timeout_spin, nt.DEFAULT_PORT_TIMEOUT),
            (self.workers_spin, nt.DEFAULT_PORT_WORKERS),
            (self.max_ips_spin, nt.DEFAULT_MAX_IPS),
            (self.max_probes_spin, nt.DEFAULT_MAX_PROBES),
        ):
            spin.blockSignals(True)
            spin.setValue(value)
            spin.blockSignals(False)
        self.auto_export_check.setChecked(False)
        self.advanced_frame.setVisible(False)
        self.advanced_btn.setText("高级设置 ▾")
        self._reset_output_default()
        set_tone(self.estimate_value, "none")
        set_tone(self.estimate_note, "none")
        self.estimate_value.setText("—")
        self.estimate_note.setText("填写目标与端口后自动计算")

    def _set_kpi_live(self, config=None):
        if config is not None:
            self._planned_ips = len(config["ips"])
            self._planned_ports = len(config["ports"])
            self._planned_total = config["total"]
        planned_ips = getattr(self, "_planned_ips", 0)
        planned_ports = getattr(self, "_planned_ports", 0)
        planned_total = getattr(self, "_planned_total", 0)
        open_count = self.counts.get("open", 0)
        open_ips = len(self._open_ip_set)
        self.kpi_ips.set_value("{:,}".format(planned_ips), "去重后")
        self.kpi_ports.set_value("{:,}".format(planned_ports), "区间已展开")
        self.kpi_open.set_value(
            "{:,}".format(open_count),
            "来自 {:,} 个 IP".format(open_ips) if open_ips else "尚未发现",
            "success" if open_count else "default",
        )
        self.kpi_total.set_value("{:,}".format(planned_total), "TCP 连接")

    def _update_chips(self):
        labels = {"open": "仅开放", "all": "全部", "closed": "关闭", "filtered": "超时/过滤", "error": "错误"}
        total = sum(self.counts.get(key, 0) for key in self.STATUS_KEYS)
        values = {
            "open": self.counts.get("open", 0),
            "all": total,
            "closed": self.counts.get("closed", 0),
            "filtered": self.counts.get("filtered", 0),
            "error": self.counts.get("error", 0),
        }
        for key, chip in self._chip_by_key.items():
            chip.setText("{} {:,}".format(labels[key], values[key]))

    def _on_task_started_ui(self, config):
        self.right_stack.setCurrentIndex(1)
        self._set_header_pill("探测中 · 0.0 s", "info")
        self._set_kpi_live(config)
        self._set_banner(
            "正在探测端口：0 / {:,} 次连接 · 已发现 0 个开放端口".format(config["total"]),
            "info",
            permille=0,
            show_progress=True,
        )
        self._select_filter(self.DEFAULT_FILTER)
        self.search_edit.blockSignals(True)
        self.search_edit.clear()
        self.search_edit.blockSignals(False)
        self.table.setRowCount(0)
        self.page_index = 0
        self.filtered_count = 0
        self._update_chips()
        self._refresh_table()

    def _consume_batch(self, batch, completed, total):
        for result in batch:
            self.counts[result.status] = self.counts.get(result.status, 0) + 1
            if result.status == "open":
                self._open_ip_set.add(result.ip)
        self._set_kpi_live()
        self._update_chips()
        open_count = self.counts.get("open", 0)
        permille = int(completed * 1000 / total) if total else 0
        if self._cancel_pending:
            text = "正在取消：已完成 {:,} / {:,} 次连接，等待在途任务结束…".format(completed, total)
            tone = "warning"
        else:
            text = "正在探测端口：{:,} / {:,} 次连接 · 已发现 {:,} 个开放端口".format(
                completed, total, open_count
            )
            tone = "info"
            percent = int(completed * 100 / total) if total else 0
            self._set_tab_badge("运行中 {}%".format(percent), "info")
        self._set_banner(text, tone, permille=permille, show_progress=True)

    def _build_payload(self, state, cancelled, failed_msg, elapsed, completed):
        cfg = self._current_config
        partial = state != "completed"
        probed_by_ip = {}
        for result in self.results:
            probed_by_ip[result.ip] = probed_by_ip.get(result.ip, 0) + 1
        summaries = nt.build_summaries(
            cfg["ips"],
            [],
            self.results,
            False,
            cfg["ports"],
            True,
            partial=partial,
            ports_probed_by_ip=probed_by_ip,
        )
        stats = nt.compute_stats(len(cfg["ips"]), [], self.results, summaries)
        common = self._common_config_payload(cancelled, failed_msg, elapsed, completed)
        config_payload = dict(common)
        config_payload.update(
            {
                "ports_input": cfg["ports_input"],
                "ports": list(cfg["ports"]),
                "port_count": len(cfg["ports"]),
                "total_probes": cfg["total"],
                "ping_performed": False,
                "port_scan_performed": True,
                "ping_timeout_seconds": None,
                "ping_count": None,
                "ping_workers": None,
                "port_timeout_seconds": cfg["timeout"],
                "port_workers": cfg["workers"],
            }
        )
        return {
            "tool": "network_tool_gui",
            "version": VERSION,
            "generated_at": self._started_wall.isoformat(timespec="seconds"),
            "duration_seconds": round(elapsed, 2),
            "platform": platform_info(),
            "config": config_payload,
            "stats": stats,
            "summary": summaries,
            "ping_results": [],
            "port_results": [nt.port_to_dict(item) for item in self.results],
        }

    def _finalize_ui(self, state, cancelled, failed_msg, elapsed, completed, total):
        self._set_kpi_live()
        self._update_chips()
        self.payload = self._build_payload(state, cancelled, failed_msg, elapsed, completed)
        open_count = self.counts.get("open", 0)
        closed = self.counts.get("closed", 0)
        filtered = self.counts.get("filtered", 0)
        error = self.counts.get("error", 0)
        open_ips = len(self._open_ip_set)
        if state == "completed":
            self._set_header_pill("已完成 · {:.1f} s".format(elapsed), "success")
            self._set_tab_badge("{:,} 开放".format(open_count), "success" if open_count else "neutral")
            if open_count:
                tone = "success" if error == 0 else "warning"
                text = (
                    "<b>探测完成：发现 {:,} 个开放端口</b>，分布在 {:,} 个 IP；"
                    "关闭 {:,} 个，超时/过滤 {:,} 个，错误 {:,} 个。"
                ).format(open_count, open_ips, closed, filtered, error)
            else:
                tone = "info" if error == 0 else "warning"
                text = (
                    "<b>探测完成：未发现开放端口</b>；关闭 {:,} 个，超时/过滤 {:,} 个，错误 {:,} 个。"
                ).format(closed, filtered, error)
            self._set_banner(text, tone)
        elif state == "cancelled":
            self._set_header_pill("已取消 · {:.1f} s".format(elapsed), "warning")
            self._set_tab_badge("已取消", "warning")
            if self.results:
                text = (
                    "<b>已取消 · 部分结果：</b>已完成 {:,} / {:,} 次连接，发现 {:,} 个开放端口；"
                    "可继续筛选或导出已完成的部分。"
                ).format(completed, total, open_count)
            else:
                text = "<b>已取消：</b>未完成任何探测，没有可导出的结果。"
            self._set_banner(text, "warning")
        else:
            self._set_header_pill("失败", "danger")
            self._set_tab_badge("失败", "danger")
            detail = html.escape(failed_msg or "未知错误")
            if self.results:
                text = "<b>探测失败：</b>{}；已保留 {:,} 条已完成结果，可筛选或导出。".format(detail, len(self.results))
            else:
                text = "<b>探测失败：</b>{}".format(detail)
            self._set_banner(text, "danger")

    def _reset_results_ui(self):
        self.right_stack.setCurrentIndex(0)
        self._hide_banner()
        self.counts = {key: 0 for key in self.STATUS_KEYS}
        self._planned_ips = 0
        self._planned_ports = 0
        self._planned_total = 0
        self.kpi_ips.set_value("—", "去重后")
        self.kpi_ports.set_value("—", "区间已展开")
        self.kpi_open.set_value("—", "尚未发现")
        self.kpi_total.set_value("—", "TCP 连接")
        if hasattr(self, "header_pill"):
            self._set_header_pill("未运行", "neutral")
        if hasattr(self, "_chip_by_key"):
            self._update_chips()
            self._select_filter(self.DEFAULT_FILTER)
            self.search_edit.blockSignals(True)
            self.search_edit.clear()
            self.search_edit.blockSignals(False)
            self.table.setRowCount(0)
            self._reset_pager()
        self._update_export_info()

    def _filtered_results(self):
        key = self.filter_key
        query = self.search_edit.text().strip().lower()
        if key == "all":
            source = self.results
        else:
            source = [item for item in self.results if item.status == key]
        if not query:
            return source
        output = []
        for item in source:
            port_text = str(item.port)
            if query in item.ip.lower() or query in port_text or query in nt.guess_service(item.port).lower():
                output.append(item)
        return output

    def _refresh_table(self, keep_scroll=True):
        filtered = self._filtered_results()
        rows = self._apply_pager_state(filtered)

        status_tone = {
            "open": "success",
            "closed": "muted",
            "filtered": "warning",
            "error": "danger",
        }
        right = Qt.AlignRight | Qt.AlignVCenter
        row_specs = []
        for item in rows:
            service = nt.guess_service(item.port) or "—"
            latency = "—" if item.latency_ms is None else "{:.2f}".format(item.latency_ms)
            detail = item.detail or "—"
            row_specs.append(
                [
                    {"text": item.ip, "style": {"mono": True}},
                    {"text": str(item.port), "style": {"mono": True, "align": right}},
                    {
                        "text": service,
                        "style": {
                            "mono": True,
                            "tone": "muted" if service == "—" else "text",
                            "font_size": 12,
                        },
                    },
                    {
                        "text": nt.PORT_STATUS_LABELS.get(item.status, item.status),
                        "style": {"tone": status_tone.get(item.status, "text"), "bold": True},
                    },
                    {
                        "text": latency,
                        "style": {
                            "mono": True,
                            "align": right,
                            "tone": "muted" if item.latency_ms is None else "text",
                        },
                    },
                    {"text": detail, "style": {"tone": "muted" if detail == "—" else "text"}},
                ]
            )
        self.table.blockSignals(True)
        self._apply_table_rows(row_specs)
        self.table.blockSignals(False)
        if not keep_scroll:
            self.table.scrollToTop()

    def _expected_csv_names(self):
        return ["port_results.csv"]


# ---------------------------------------------------------------------------
# 主窗口
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.active_page = None
        self.setWindowTitle("网络探测工具")
        self.resize(1260, 850)
        self.setMinimumSize(1020, 700)

        central = QWidget()
        central.setObjectName("root")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        tab_strip = QFrame()
        tab_strip.setObjectName("tabStrip")
        tabs_layout = QHBoxLayout(tab_strip)
        tabs_layout.setContentsMargins(18, 10, 18, 10)
        tabs_layout.setSpacing(6)
        self.ping_tab = TabCard("ping", "Ping 探测")
        self.port_tab = TabCard("port", "端口探测")
        tabs_layout.addWidget(self.ping_tab, 1)
        tabs_layout.addWidget(self.port_tab, 1)
        root.addWidget(tab_strip)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(16, 12, 16, 14)
        content_layout.setSpacing(0)
        self.stack = QStackedWidget()
        content_layout.addWidget(self.stack)
        root.addWidget(content, 1)

        self.ping_page = PingPage()
        self.port_page = PortPage()
        self.pages = [self.ping_page, self.port_page]
        self.tabs = [self.ping_tab, self.port_tab]

        for index, page in enumerate(self.pages):
            card = QFrame()
            card.setObjectName("pageCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(0, 0, 0, 0)
            card_layout.setSpacing(0)
            card_layout.addWidget(page)
            self.stack.addWidget(card)
            self.tabs[index].clicked.connect(lambda idx=index: self.switch_tab(idx))
            page.status_changed.connect(self.tabs[index].set_status)
            page.start_requested.connect(self._on_start_requested)
            page.task_finished.connect(self._on_task_finished)

        self.switch_tab(0)

        self.start_shortcut = QShortcut("Ctrl+Return", self)
        self.start_shortcut.activated.connect(self._shortcut_start)
        self.start_shortcut2 = QShortcut("Ctrl+Enter", self)
        self.start_shortcut2.activated.connect(self._shortcut_start)
        self.cancel_shortcut = QShortcut("Esc", self)
        self.cancel_shortcut.activated.connect(self._shortcut_cancel)

        self._text_filter = TextSelectionFilter(self)
        enable_widget_text_selection(self, self._text_filter)

    def switch_tab(self, index):
        if index < 0 or index >= len(self.pages):
            return
        for idx, tab in enumerate(self.tabs):
            tab.set_active(idx == index)
        self.stack.setCurrentIndex(index)
        self.pages[index].on_shown()

    def _current_page(self):
        return self.pages[self.stack.currentIndex()]

    def _other_page(self, page):
        return self.port_page if page is self.ping_page else self.ping_page

    def _on_start_requested(self, page):
        if self.active_page is not None:
            show_message(
                self,
                "任务运行中",
                "同一时间只能运行一个探测任务，请等待当前任务完成或先取消。",
                QMessageBox.Information,
            )
            return
        if not page.start_task():
            return
        self.active_page = page
        self._other_page(page).set_external_busy(True)

    def _on_task_finished(self, page):
        if self.active_page is page:
            self.active_page = None
            self._other_page(page).set_external_busy(False)

    def _shortcut_start(self):
        page = self._current_page()
        if self.active_page is not None and self.active_page is not page:
            return
        if page.start_btn.isEnabled():
            page.trigger_start()

    def _shortcut_cancel(self):
        if self.active_page is None:
            return
        index = self.pages.index(self.active_page)
        if self.stack.currentIndex() != index:
            self.switch_tab(index)
        self.active_page.cancel_task()

    def closeEvent(self, event):
        if self.active_page is not None and self.active_page.running:
            if not ask_confirm(
                self,
                "任务运行中",
                "探测任务仍在运行，关闭窗口将取消任务；已完成的部分结果不会自动导出。是否继续关闭？",
                "取消任务并关闭",
                "继续等待",
            ):
                event.ignore()
                return
            page = self.active_page
            page.cancel_task()
            if page.task is not None:
                page.task.cancel()
                if page.task.thread is not None:
                    page.task.thread.join(timeout=1.0)
            self.active_page = None
        event.accept()


def main(argv=None):
    if hasattr(Qt, "AA_EnableHighDpiScaling"):
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    if hasattr(Qt, "AA_UseHighDpiPixmaps"):
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(argv if argv is not None else sys.argv)
    app.setStyle("Fusion")
    apply_style(app)
    window = MainWindow()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
