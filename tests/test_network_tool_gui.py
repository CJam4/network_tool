# -*- coding: utf-8 -*-
"""network_tool_gui.py 的离屏自动化测试。

运行：
  python -m unittest discover -s tests -v
需要 PyQt5；未安装时本模块自动跳过。
"""

import csv
import os
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import network_tool as nt  # noqa: E402

try:
    from PyQt5.QtCore import QCoreApplication, QEvent, Qt
    from PyQt5.QtGui import QColor, QFontInfo, QImage
    from PyQt5.QtTest import QTest
    from PyQt5.QtWidgets import QApplication, QFrame, QLabel, QStyle, QStyleOptionSpinBox, QWidget

    import network_tool_gui as gui
except (ImportError, SystemExit):
    gui = None


@unittest.skipIf(gui is None, "未安装 PyQt5，跳过 GUI 测试（pip install PyQt5==5.15.11）")
class GuiTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")
        gui.apply_style(cls.app)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.window = gui.MainWindow()
        self.window.setAttribute(Qt.WA_DontShowOnScreen, True)
        self.window.show()
        self.pump()
        self.ping = self.window.ping_page
        self.port = self.window.port_page

    def tearDown(self):
        try:
            for page in (self.ping, self.port):
                if page.task is not None:
                    page.task.cancel()
            self.window.active_page = None
            self.window.close()
            self.window.deleteLater()
            self.pump_for(0.02)
        finally:
            self.tmp.cleanup()

    def pump(self, cycles=4):
        for _ in range(cycles):
            self.app.processEvents()
            time.sleep(0.005)

    def pump_for(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            self.app.processEvents()
            time.sleep(0.01)

    def wait_until(self, predicate, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            self.app.processEvents()
            if predicate():
                for _ in range(4):
                    self.app.processEvents()
                return True
            time.sleep(0.01)
        self.app.processEvents()
        return bool(predicate())

    def prepare_ping(self, targets, out_dir, timeout=0.3, auto_export=None):
        page = self.ping
        page.spec_edit.setPlainText(targets)
        page.timeout_spin.setValue(timeout)
        page.workers_spin.setValue(8)
        if auto_export is not None:
            page.auto_export_check.setChecked(auto_export)
        page.output_edit.setText(str(out_dir))
        page._out_auto = False
        page._validate_inputs()
        self.assertTrue(page.is_valid, page.ip_parse_label.text())

    def prepare_port(self, targets, ports, out_dir, timeout=0.2, workers=8, auto_export=None):
        page = self.port
        page.spec_edit.setPlainText(targets)
        page.ports_edit.setPlainText(ports)
        page.timeout_spin.setValue(timeout)
        page.workers_spin.setValue(workers)
        if auto_export is not None:
            page.auto_export_check.setChecked(auto_export)
        page.output_edit.setText(str(out_dir))
        page._out_auto = False
        page._validate_inputs()
        self.assertTrue(page.is_valid, page.port_parse_label.text() + " / " + page.ip_parse_label.text())


class GuiLayoutAndValidationTests(GuiTestBase):
    def test_initial_two_tabs_and_empty_states(self):
        self.assertEqual(self.window.stack.count(), 2)
        self.assertEqual(self.window.stack.currentIndex(), 0)
        self.assertEqual(self.window.ping_tab.property("active"), "true")
        self.assertEqual(self.window.port_tab.property("active"), "false")
        self.assertEqual(self.window.ping_tab.pill.text(), "未运行")
        self.assertEqual(self.window.port_tab.pill.text(), "未运行")
        self.assertEqual(self.ping.right_stack.currentWidget(), self.ping.empty_page)
        self.assertEqual(self.port.right_stack.currentWidget(), self.port.empty_page)
        self.assertFalse(self.ping.start_btn.isEnabled())
        self.assertFalse(self.port.start_btn.isEnabled())
        self.assertTrue(self.ping.cancel_btn.isHidden())
        self.assertTrue(self.port.cancel_btn.isHidden())

        self.window.switch_tab(1)
        self.pump()
        self.assertEqual(self.window.stack.currentIndex(), 1)
        self.assertEqual(self.window.ping_tab.property("active"), "false")
        self.assertEqual(self.window.port_tab.property("active"), "true")
        self.assertEqual(self.window._current_page(), self.port)

    def test_redesign_removes_brand_and_hint_text(self):
        self.assertEqual(self.window.windowTitle(), "网络探测工具")
        self.assertIsNone(self.window.findChild(QFrame, "headerBar"))
        self.assertFalse(hasattr(self.window.ping_tab, "subtitle_label"))
        self.assertFalse(hasattr(self.window.port_tab, "subtitle_label"))
        self.assertEqual(self.window.ping_tab.title_label.text(), "Ping 探测")
        self.assertEqual(self.window.port_tab.title_label.text(), "端口探测")
        all_texts = "\n".join(label.text() for label in self.window.findChildren(QLabel))
        for banned in ("Network Tool", "网段探测台", "ICMP 存活探测", "TCP 端口扫描", "本页只做", "导入文本文件", "@文件"):
            self.assertNotIn(banned, all_texts)
        self.assertIn("填写左侧目标 IP 后开始探测。", all_texts)
        self.assertIn("填写左侧目标 IP 与端口后开始探测。", all_texts)
        self.assertFalse(self.ping.auto_export_check.isChecked())
        self.assertFalse(self.port.auto_export_check.isChecked())
        for page in (self.ping, self.port):
            self.assertEqual(page.auto_export_check.text(), "完成后自动导出 CSV")
            self.assertFalse(hasattr(page, "export_json_btn"))
        self.assertNotIn("JSON", "\n".join(label.text() for label in self.window.findChildren(QLabel)))

    def test_file_import_controls_removed(self):
        for page in (self.ping, self.port):
            self.assertFalse(hasattr(page, "import_btn"))
            self.assertFalse(hasattr(page, "_import_text_file"))
            self.assertTrue(hasattr(page, "example_btn"))
            self.assertEqual(page.example_btn.text(), "填入示例")
            self.assertNotIn("@文件", page.ip_parse_label.text())
            self.assertNotIn("导入", page.ip_parse_label.toolTip())
            self.assertNotIn("@文件", page.ip_parse_label.toolTip())
        self.assertFalse(hasattr(self.port, "import_ports_btn"))
        self.assertNotIn("@文件", self.port.port_parse_label.text())
        self.assertNotIn("导入", self.port.port_parse_label.toolTip())
        self.assertNotIn("@文件", self.port.port_parse_label.toolTip())

        import_buttons = [
            btn
            for btn in self.window.findChildren(gui.QPushButton)
            if "导入" in btn.text()
        ]
        self.assertEqual(import_buttons, [])
        all_tooltips = "\n".join(
            widget.toolTip()
            for widget in self.window.findChildren(gui.QWidget)
            if widget.toolTip()
        )
        self.assertNotIn("@文件", all_tooltips)
        self.assertNotIn("导入文件", all_tooltips)

        # 仍需手动填写与「填入示例」功能正常
        self.ping.example_btn.click()
        self.pump()
        self.assertTrue(self.ping.is_valid)
        self.assertEqual(len(self.ping.parsed_ips), 17)
        self.window.switch_tab(1)
        self.pump()
        self.port.example_btn.click()
        self.pump()
        self.assertTrue(self.port.is_valid)
        self.assertEqual(len(self.port.parsed_ips), 17)
        self.assertEqual(len(self.port.parsed_ports), 26)

    def test_default_output_dir_names_with_timestamp(self):
        import re
        ping_text = self.ping.output_edit.text()
        port_text = self.port.output_edit.text()
        self.assertRegex(ping_text.replace("\\", "/"), r"^nettool_results/ping_result_\d{8}_\d{6}$")
        self.assertRegex(port_text.replace("\\", "/"), r"^nettool_results/firewall_check_result_\d{8}_\d{6}$")
        self.assertEqual(self.ping.DEFAULT_OUTPUT_PREFIX, "ping_result")
        self.assertEqual(self.port.DEFAULT_OUTPUT_PREFIX, "firewall_check_result")
        self.assertRegex(self.ping._default_output_text().replace("\\", "/"), r"^nettool_results/ping_result_\d{8}_\d{6}$")
        self.assertRegex(self.port._default_output_text().replace("\\", "/"), r"^nettool_results/firewall_check_result_\d{8}_\d{6}$")
        self.ping.output_edit.setText(str(Path(self.tmp.name) / "custom"))
        self.ping._out_auto = False
        self.ping._reset_output_default()
        self.assertTrue(self.ping.output_edit.text().startswith("nettool_results" + os.sep + "ping_result_"))
        self.assertTrue(self.port.output_edit.text().startswith("nettool_results" + os.sep + "firewall_check_result_"))

    def test_three_part_shorthand_in_gui_validation(self):
        page = self.ping
        page.spec_edit.setPlainText("192.168.0")
        page._validate_inputs()
        self.assertTrue(page.is_valid, page.ip_parse_label.text())
        self.assertEqual(len(page.parsed_ips), 254)
        self.assertEqual(page.parsed_ips[0], "192.168.0.1")
        self.assertEqual(page.parsed_ips[-1], "192.168.0.254")
        self.assertEqual(page.ip_parse_label.text(), gui.IP_HINT)
        self.assertNotIn("已解析", page.ip_parse_label.text())
        self.assertEqual(page.ip_parse_label.property("tone"), "neutral")
        self.assertTrue(page.start_btn.isEnabled())
        self.assertEqual(page._build_config()["ips"][0], "192.168.0.1")

        page.spec_edit.setPlainText("192.168.0, 192.168.1.10-12")
        page._validate_inputs()
        self.assertEqual(len(page.parsed_ips), 257)
        self.assertEqual(page.parsed_ips[-3:], ["192.168.1.10", "192.168.1.11", "192.168.1.12"])

        page.max_ips_spin.setValue(100)
        page._validate_inputs()
        self.assertFalse(page.is_valid)
        self.assertIn("超过上限", page.ip_parse_label.text())
        self.assertFalse(page.start_btn.isEnabled())
        page.max_ips_spin.setValue(65536)

        page.spec_edit.setPlainText("192.168.256")
        page._validate_inputs()
        self.assertFalse(page.is_valid)
        self.assertIn("0-255", page.ip_parse_label.text())

        # 端口页共享同一解析规则
        self.port.spec_edit.setPlainText("192.168.7")
        self.port.ports_edit.setPlainText("80")
        self.port._validate_inputs()
        self.assertTrue(self.port.is_valid, self.port.ip_parse_label.text())
        self.assertEqual(len(self.port.parsed_ips), 254)
        self.assertEqual(self.port.parsed_ips[0], "192.168.7.1")
        self.assertEqual(self.port.ip_parse_label.text(), gui.IP_HINT)
        self.assertEqual(self.port.port_parse_label.text(), gui.PORT_HINT)
        self.assertNotIn("已解析", self.port.ip_parse_label.text() + self.port.port_parse_label.text())

    def test_labels_selectable_and_copyable(self):
        page = self.ping
        page._fill_example()
        self.pump()
        label = page.ip_parse_label
        self.assertTrue(int(label.textInteractionFlags()) & int(Qt.TextSelectableByMouse))
        self.assertEqual(label.focusPolicy(), Qt.ClickFocus)
        self.assertEqual(label.text(), gui.IP_HINT)
        label.setSelection(0, 2)
        self.pump()
        self.assertEqual(label.selectedText(), "支持")
        QApplication.clipboard().clear()
        label.setFocus()
        self.pump()
        QTest.keyClick(label, Qt.Key_C, Qt.ControlModifier)
        self.pump()
        self.assertEqual(QApplication.clipboard().text(), "支持")

        # 富文本横幅转纯文本复制
        rich = QLabel("<b>探测完成：</b>1 个 IP 可 Ping 通")
        self.assertEqual(gui.label_plain_text(rich), "探测完成：1 个 IP 可 Ping 通")

        # 标签页标题不参与文本选择，点击仍切换标签
        tab_title = self.window.ping_tab.title_label
        self.assertEqual(
            int(tab_title.textInteractionFlags())
            & int(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard),
            0,
        )
        self.assertTrue(tab_title.testAttribute(Qt.WA_TransparentForMouseEvents))
        self.window.switch_tab(1)
        self.pump()
        self.assertEqual(self.window._current_page(), self.port)
        self.assertFalse(self.ping.empty_page.findChild(QLabel, "emptyDesc").isVisible())

    def test_param_inputs_text_style_matches_ip_input(self):
        ping_spins = [
            self.ping.timeout_spin,
            self.ping.count_spin,
            self.ping.workers_spin,
            self.ping.max_ips_spin,
        ]
        port_spins = [
            self.port.timeout_spin,
            self.port.workers_spin,
            self.port.max_ips_spin,
            self.port.max_probes_spin,
        ]
        for spec_edit, spins in ((self.ping.spec_edit, ping_spins), (self.port.spec_edit, port_spins)):
            spec_info = QFontInfo(spec_edit.font())
            for spin in spins:
                info = QFontInfo(spin.font())
                self.assertEqual(info.family(), spec_info.family())
                self.assertEqual(info.pixelSize(), spec_info.pixelSize())
                self.assertEqual(info.weight(), spec_info.weight())
                self.assertEqual(info.bold(), spec_info.bold())
                self.assertFalse(info.bold())

    def test_ping_validation_and_limits(self):
        page = self.ping
        page.spec_edit.setPlainText("127.0.0.1, 127.0.0.2-3, 192.0.2.0/30")
        page._validate_inputs()
        self.assertTrue(page.is_valid)
        self.assertEqual(len(page.parsed_ips), 5)
        self.assertEqual(page.ip_parse_label.text(), gui.IP_HINT)
        self.assertNotIn("已解析", page.ip_parse_label.text())
        self.assertEqual(page.ip_parse_label.property("tone"), "neutral")
        self.assertTrue(page.start_btn.isEnabled())

        page.spec_edit.setPlainText("999.1.1.1")
        page._validate_inputs()
        self.assertFalse(page.is_valid)
        self.assertIn("输入有误", page.ip_parse_label.text())
        self.assertEqual(page.ip_parse_label.property("tone"), "danger")
        self.assertFalse(page.start_btn.isEnabled())

        page.spec_edit.setPlainText("192.0.2.0/28")
        page.max_ips_spin.setValue(5)
        page._validate_inputs()
        self.assertFalse(page.is_valid)
        self.assertIn("超过上限", page.ip_parse_label.text())
        page.max_ips_spin.setValue(65536)
        page._validate_inputs()
        self.assertTrue(page.is_valid)

    def test_port_validation_estimate_and_advanced_limit(self):
        page = self.port
        page._fill_example()
        self.pump()
        self.assertTrue(page.is_valid)
        self.assertEqual(len(page.parsed_ips), 17)
        self.assertEqual(len(page.parsed_ports), 26)
        self.assertEqual(page.estimate_value.text(), "442 次连接")
        self.assertIn("17 IP × 26 端口", page.estimate_note.text())
        self.assertEqual(page.ip_parse_label.text(), gui.IP_HINT)
        self.assertEqual(page.port_parse_label.text(), gui.PORT_HINT)
        self.assertNotIn("已解析", page.ip_parse_label.text() + page.port_parse_label.text())
        self.assertEqual(page.ip_parse_label.property("tone"), "neutral")
        self.assertEqual(page.port_parse_label.property("tone"), "neutral")
        self.assertTrue(page.start_btn.isEnabled())

        page.max_probes_spin.setValue(100)
        self.pump()
        self.assertFalse(page.is_valid)
        self.assertEqual(page.estimate_value.text(), "超出上限")
        self.assertIn("超过上限 100", page.estimate_note.text())
        self.assertEqual(page.estimate_value.property("tone"), "danger")
        self.assertFalse(page.start_btn.isEnabled())

        page.max_probes_spin.setValue(500000)
        self.pump()
        self.assertTrue(page.is_valid)

        page.ports_edit.setPlainText("1000-999")
        page._validate_inputs()
        self.assertFalse(page.is_valid)
        self.assertIn("输入有误", page.port_parse_label.text())

        page.ports_edit.setPlainText("1000-1200")
        page.spec_edit.setPlainText("example.com")
        page._validate_inputs()
        self.assertFalse(page.is_valid)
        self.assertIn("目标 IP 有误", page.estimate_note.text())

    def test_port_filter_chip_order_all_then_open(self):
        layout = self.port.chips_bar.layout()
        ordered_keys = []
        labels_by_key = {}
        for index in range(layout.count()):
            widget = layout.itemAt(index).widget()
            if widget is None or not isinstance(widget, gui.QPushButton):
                continue
            for key, chip in self.port._chip_by_key.items():
                if chip is widget:
                    ordered_keys.append(key)
                    labels_by_key[key] = widget.text()
                    break
        self.assertEqual(ordered_keys, ["all", "open", "closed", "filtered", "error"])
        self.assertTrue(labels_by_key["all"].startswith("全部"))
        self.assertTrue(labels_by_key["open"].startswith("仅开放"))
        self.assertEqual(self.port.filter_key, "open")
        self.assertTrue(self.port._chip_by_key["open"].isChecked())
        self.assertFalse(self.port._chip_by_key["all"].isChecked())

    def test_results_default_page_size_and_selector(self):
        self.assertEqual(gui.DEFAULT_PAGE_SIZE, 20)
        self.assertEqual(gui.PAGE_SIZE_OPTIONS, (20, 50, 100, 200))
        for page in (self.ping, self.port):
            combo = page.page_size_combo
            self.assertEqual([combo.itemText(i) for i in range(combo.count())], ["20 条", "50 条", "100 条", "200 条"])
            self.assertEqual([combo.itemData(i) for i in range(combo.count())], [20, 50, 100, 200])
            self.assertEqual(combo.currentText(), "20 条")
            self.assertEqual(page.page_size, 20)
            self.assertEqual(page.page_size_label.text(), "每页")
            self.assertEqual(page.page_info.text(), "第 0 / 0 页 · 共 0 条")
            self.assertEqual(page.page_label.text(), "0 / 0")
            self.assertFalse(page.prev_btn.isEnabled())
            self.assertFalse(page.next_btn.isEnabled())

        # 合成 45 条 Ping 结果：默认 20 条/页 -> 3 页（20 / 20 / 5）
        page = self.ping
        page.results = [
            nt.PingResult(
                ip="192.168.0.{}".format(i + 1),
                status="up" if i % 2 == 0 else "down",
                rtt_ms=0.5 if i % 2 == 0 else None,
                detail="" if i % 2 == 0 else "请求超时",
            )
            for i in range(45)
        ]
        page.filter_key = "all"
        page._select_filter("all")
        page._refresh_table()
        self.pump()
        self.assertEqual(page.page_info.text(), "第 1 / 3 页 · 共 45 条")
        self.assertEqual(page.page_label.text(), "1 / 3")
        self.assertEqual(page.table.rowCount(), 20)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.1")
        self.assertEqual(page.table.cell_text(19, 0), "192.168.0.20")
        self.assertFalse(page.prev_btn.isEnabled())
        self.assertTrue(page.next_btn.isEnabled())

        page.next_btn.click()
        self.pump()
        self.assertEqual(page.page_info.text(), "第 2 / 3 页 · 共 45 条")
        self.assertEqual(page.table.rowCount(), 20)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.21")
        self.assertEqual(page.table.cell_text(19, 0), "192.168.0.40")

        page.next_btn.click()
        self.pump()
        self.assertEqual(page.page_info.text(), "第 3 / 3 页 · 共 45 条")
        self.assertEqual(page.page_label.text(), "3 / 3")
        self.assertEqual(page.table.rowCount(), 5)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.41")
        self.assertEqual(page.table.cell_text(4, 0), "192.168.0.45")
        self.assertTrue(page.prev_btn.isEnabled())
        self.assertFalse(page.next_btn.isEnabled())

        # 在第 3 页切换每页条数：回到第 1 页并按新条数显示
        combo = page.page_size_combo
        combo.setCurrentIndex(combo.findData(50))
        self.pump()
        self.assertEqual(page.page_size, 50)
        self.assertEqual(combo.currentText(), "50 条")
        self.assertEqual(page.page_info.text(), "第 1 / 1 页 · 共 45 条")
        self.assertEqual(page.page_label.text(), "1 / 1")
        self.assertEqual(page.table.rowCount(), 45)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.1")
        self.assertEqual(page.table.cell_text(44, 0), "192.168.0.45")
        self.assertFalse(page.prev_btn.isEnabled())
        self.assertFalse(page.next_btn.isEnabled())

        # 两个页签各自独立记忆每页条数
        self.assertEqual(self.port.page_size, 20)
        self.assertEqual(self.port.page_size_combo.currentText(), "20 条")

        # 切到 100 条后筛选/搜索仍生效并从第 1 页开始
        combo.setCurrentIndex(combo.findData(100))
        self.pump()
        self.assertEqual(page.page_size, 100)
        self.assertEqual(page.table.rowCount(), 45)
        page.search_edit.setText("192.168.0.4")
        self.pump()
        # 45 个地址中匹配 .4、.40-.45 共 7 条
        self.assertEqual(page.page_info.text(), "第 1 / 1 页 · 共 7 条")
        self.assertEqual(page.table.rowCount(), 7)

        # 无结果时页信息归零、翻页禁用
        page.search_edit.setText("不存在的地址")
        self.pump()
        self.assertEqual(page.page_info.text(), "第 0 / 0 页 · 共 0 条")
        self.assertEqual(page.page_label.text(), "0 / 0")
        self.assertFalse(page.prev_btn.isEnabled())
        self.assertFalse(page.next_btn.isEnabled())
        self.assertEqual(page.table.rowCount(), 0)

        # 从第 2 页切换条数也会回到第 1 页
        page.search_edit.clear()
        page.page_size_combo.setCurrentIndex(combo.findData(20))
        page._refresh_table()
        page.page_index = 1
        page._refresh_table()
        self.pump()
        self.assertEqual(page.page_label.text(), "2 / 3")
        page.page_size_combo.setCurrentIndex(combo.findData(200))
        self.pump()
        self.assertEqual(page.page_label.text(), "1 / 1")
        self.assertEqual(page.table.rowCount(), 45)

    def test_param_spinboxes_have_clear_triangle_buttons(self):
        ping_spins = [
            self.ping.timeout_spin,
            self.ping.count_spin,
            self.ping.workers_spin,
            self.ping.max_ips_spin,
        ]
        port_spins = [
            self.port.timeout_spin,
            self.port.workers_spin,
            self.port.max_ips_spin,
            self.port.max_probes_spin,
        ]
        self.assertIsInstance(self.ping.timeout_spin, gui.ParamDoubleSpinBox)
        self.assertIsInstance(self.port.timeout_spin, gui.ParamDoubleSpinBox)
        for spin in ping_spins + port_spins:
            self.assertIsInstance(spin, (gui.ParamSpinBox, gui.ParamDoubleSpinBox))
            self.assertEqual(spin.objectName(), "paramSpin")

        def button_rects(spin):
            opt = QStyleOptionSpinBox()
            spin.initStyleOption(opt)
            style = spin.style()
            up = style.subControlRect(QStyle.CC_SpinBox, opt, QStyle.SC_SpinBoxUp, spin)
            down = style.subControlRect(QStyle.CC_SpinBox, opt, QStyle.SC_SpinBoxDown, spin)
            return up, down

        spin = self.ping.workers_spin
        up, down = button_rects(spin)
        self.assertLessEqual(up.width(), 24)
        self.assertLessEqual(down.width(), 24)
        self.assertEqual(up.width(), down.width())
        self.assertEqual(up.height(), down.height())
        self.assertEqual(up.bottom() + 1, down.top())

        # 上下按钮仍可正常步进
        spin.setValue(16)
        QTest.mouseClick(spin, Qt.LeftButton, Qt.NoModifier, up.center())
        self.pump()
        self.assertEqual(spin.value(), 16 + spin.singleStep())
        QTest.mouseClick(spin, Qt.LeftButton, Qt.NoModifier, down.center())
        self.pump()
        self.assertEqual(spin.value(), 16)

        double_spin = self.ping.timeout_spin
        double_spin.setValue(1.0)
        d_up, d_down = button_rects(double_spin)
        QTest.mouseClick(double_spin, Qt.LeftButton, Qt.NoModifier, d_up.center())
        self.pump()
        self.assertAlmostEqual(double_spin.value(), 1.1, places=3)
        QTest.mouseClick(double_spin, Qt.LeftButton, Qt.NoModifier, d_down.center())
        self.pump()
        self.assertAlmostEqual(double_spin.value(), 1.0, places=3)

        # 自绘三角：启用时按钮区存在深色三角像素，禁用时仍绘制但不抛异常
        def dark_pixels(spin, rect):
            image = spin.grab().toImage()
            dpr = image.width() / float(max(1, spin.width()))
            count = 0
            for y in range(int(rect.top() * dpr), int((rect.bottom() + 1) * dpr)):
                for x in range(int(rect.left() * dpr), int((rect.right() + 1) * dpr)):
                    if 0 <= x < image.width() and 0 <= y < image.height():
                        color = QColor(image.pixel(x, y))
                        if color.red() < 100 and color.green() < 100 and color.blue() < 110:
                            count += 1
            return count

        timeout_spin = self.ping.timeout_spin
        t_up, t_down = button_rects(timeout_spin)
        self.assertGreater(dark_pixels(timeout_spin, t_up), 4)
        self.assertGreater(dark_pixels(timeout_spin, t_down), 4)
        timeout_spin.setEnabled(False)
        self.pump()
        disabled_img = timeout_spin.grab()
        self.assertFalse(disabled_img.isNull())
        self.assertEqual(dark_pixels(timeout_spin, t_up), 0)
        timeout_spin.setEnabled(True)
        self.pump()

    def test_tab_icons_ping_kept_and_port_uses_pulse_wave(self):
        ping_icon = gui.TabIcon("ping", 24, "#1f2933")
        port_icon = gui.TabIcon("port", 24, "#1f2933")
        ping_icon.show()
        port_icon.show()
        self.pump()

        def grab_rgba(icon):
            return icon.grab().toImage().convertToFormat(QImage.Format_ARGB32)

        def dark_at(image, x, y):
            if x < 0 or y < 0 or x >= image.width() or y >= image.height():
                return False
            c = image.pixelColor(x, y)
            return c.alpha() > 120 and c.red() < 100 and c.green() < 100 and c.blue() < 110

        def dark_near(image, x, y, radius=2):
            for yy in range(int(y) - radius, int(y) + radius + 1):
                for xx in range(int(x) - radius, int(x) + radius + 1):
                    if dark_at(image, xx, yy):
                        return True
            return False

        ping_img = grab_rgba(ping_icon)
        port_img = grab_rgba(port_icon)
        scale_x = ping_img.width() / 24.0
        scale_y = ping_img.height() / 24.0

        # Ping 维持信号波纹：中心圆点 + 两侧弧线
        self.assertTrue(dark_near(ping_img, 12 * scale_x, 12 * scale_y, 1))
        self.assertTrue(dark_near(ping_img, 7.5 * scale_x, 12 * scale_y, 2))
        self.assertTrue(dark_near(ping_img, 16.5 * scale_x, 12 * scale_y, 2))

        # 端口探测为 03 心电脉冲波形：折线各段与顶点处有描边像素
        for vx, vy in ((3.0, 12.0), (8.5, 6.0), (11.7, 18.0), (14.0, 12.0), (20.0, 12.0)):
            self.assertTrue(dark_near(port_img, vx * scale_x, vy * scale_y, 2), (vx, vy))
        # 旧网络插头实心主体区域（如 16,9）不再填充
        self.assertFalse(dark_at(port_img, int(round(16 * scale_x)), int(round(9 * scale_y))))
        ping_icon.close()
        port_icon.close()

    def test_port_left_layout_spacing_matches_ping(self):
        self.window.switch_tab(1)
        self.pump()
        ping_lay = self.ping.findChild(QWidget, "leftContent").layout()
        port_lay = self.port.findChild(QWidget, "leftContent").layout()
        self.assertEqual(port_lay.spacing(), ping_lay.spacing())
        self.assertEqual(port_lay.contentsMargins().left(), ping_lay.contentsMargins().left())
        self.assertEqual(port_lay.contentsMargins().top(), ping_lay.contentsMargins().top())
        self.assertEqual(port_lay.contentsMargins().right(), ping_lay.contentsMargins().right())
        self.assertEqual(port_lay.contentsMargins().bottom(), ping_lay.contentsMargins().bottom())

        # 目标 IP 输入框与端口输入框等高（与 Ping 页一致），且端口页底部有弹性留白吸收多余高度
        self.assertEqual(self.ping.spec_edit.height(), self.port.spec_edit.height())
        self.assertEqual(self.port.ports_edit.height(), self.port.spec_edit.height())
        last_item = port_lay.itemAt(port_lay.count() - 1)
        self.assertIsNotNone(last_item.spacerItem())

        def visible_layout_items(layout):
            items = []
            for index in range(layout.count()):
                item = layout.itemAt(index)
                if item.spacerItem() is not None:
                    continue
                widget = item.widget()
                if widget is not None and widget.isHidden():
                    continue
                items.append(item)
            return items

        def assert_even_gaps(layout, spacing):
            prev_bottom = None
            for item in visible_layout_items(layout):
                geo = item.geometry()
                self.assertGreater(geo.height(), 0)
                if prev_bottom is not None:
                    self.assertEqual(geo.y() - prev_bottom, spacing)
                prev_bottom = geo.y() + geo.height()

        assert_even_gaps(port_lay, port_lay.spacing())
        # 展开高级设置后仍保持相同间距
        self.port.advanced_btn.click()
        self.pump()
        self.assertTrue(self.port.advanced_frame.isVisible())
        assert_even_gaps(port_lay, port_lay.spacing())
        self.port.advanced_btn.click()
        self.pump()

    def test_export_bar_single_row_and_open_dir_is_button(self):
        for index, page in ((0, self.ping), (1, self.port)):
            self.window.switch_tab(index)
            self.pump()
            bar = page.export_title.parentWidget()
            self.assertEqual(bar.objectName(), "exportBar")
            layout = bar.layout()
            self.assertIsInstance(layout, gui.QHBoxLayout)
            self.assertEqual(layout.count(), 4)
            self.assertEqual(
                [layout.itemAt(i).widget() for i in range(4)],
                [page.export_title, page.export_files, page.open_dir_btn, page.export_csv_btn],
            )
            self.assertEqual(page.open_dir_btn.text(), "打开输出目录")
            self.assertEqual(page.open_dir_btn.objectName(), "smallBtn")
            self.assertEqual(page.export_csv_btn.text(), "导出 CSV")
            self.assertEqual(page.export_csv_btn.objectName(), "smallBtn")
            self.assertEqual(page.export_csv_btn.objectName(), page.open_dir_btn.objectName())
            self.assertNotEqual(page.open_dir_btn.objectName(), "ghostBtn")
            self.assertNotEqual(page.export_csv_btn.objectName(), "exportBtn")
            self.assertEqual(page.export_csv_btn.font().bold(), page.open_dir_btn.font().bold())
            self.assertEqual(page.export_csv_btn.height(), page.open_dir_btn.height())

            # 显示结果页后检查四个控件位于同一水平行（垂直中心一致）
            if index == 0:
                page.results = [nt.PingResult(ip="127.0.0.1", status="up", rtt_ms=1.0, detail="")]
            else:
                page.results = [nt.PortResult(ip="127.0.0.1", port=80, status="open", latency_ms=0.5, detail="")]
            page.filter_key = "all"
            page._update_export_info()
            page.right_stack.setCurrentIndex(1)
            page._refresh_table()
            self.pump()
            centers = []
            for widget in (page.export_title, page.export_files, page.open_dir_btn, page.export_csv_btn):
                top_left = widget.mapTo(bar, widget.rect().topLeft())
                centers.append(top_left.y() + widget.height() / 2.0)
                self.assertGreater(widget.width(), 0)
            self.assertLessEqual(max(centers) - min(centers), 3.0)
            # 提示文字在标题右侧，按钮在提示文字右侧，而不是换到下一行
            self.assertGreater(page.export_files.mapTo(bar, page.export_files.rect().topLeft()).x(), page.export_title.mapTo(bar, page.export_title.rect().topLeft()).x())
            self.assertGreater(page.open_dir_btn.mapTo(bar, page.open_dir_btn.rect().topLeft()).x(), page.export_files.mapTo(bar, page.export_files.rect().topLeft()).x())
            self.assertGreater(page.export_csv_btn.mapTo(bar, page.export_csv_btn.rect().topLeft()).x(), page.open_dir_btn.mapTo(bar, page.open_dir_btn.rect().topLeft()).x())

    def test_reset_returns_to_empty_state(self):
        self.ping._fill_example()
        self.assertTrue(self.ping.is_valid)
        self.ping.page_size_combo.setCurrentIndex(self.ping.page_size_combo.findData(50))
        self.pump()
        self.assertEqual(self.ping.page_size, 50)
        self.ping.reset_page()
        self.pump()
        self.assertEqual(self.ping.state, "idle")
        self.assertEqual(self.ping.spec_edit.toPlainText(), "")
        self.assertFalse(self.ping.is_valid)
        self.assertFalse(self.ping.start_btn.isEnabled())
        self.assertEqual(self.ping.start_btn.text(), "开始探测")
        self.assertEqual(self.ping.right_stack.currentIndex(), 0)
        self.assertEqual(self.ping.table.rowCount(), 0)
        self.assertIn("nettool_results", self.ping.output_edit.text())
        self.assertIn("ping_result_", self.ping.output_edit.text())
        self.assertNotIn("ping_results_", self.ping.output_edit.text())
        self.assertFalse(self.ping.auto_export_check.isChecked())
        self.assertEqual(self.ping.page_size, gui.DEFAULT_PAGE_SIZE)
        self.assertEqual(self.ping.page_size_combo.currentText(), "20 条")
        self.assertEqual(self.ping.page_info.text(), "第 0 / 0 页 · 共 0 条")

        self.window.switch_tab(1)
        self.port._fill_example()
        self.assertTrue(self.port.is_valid)
        self.port.page_size_combo.setCurrentIndex(self.port.page_size_combo.findData(100))
        self.pump()
        self.assertEqual(self.port.page_size, 100)
        self.port.reset_page()
        self.pump()
        self.assertEqual(self.port.ports_edit.toPlainText(), "")
        self.assertEqual(self.port.estimate_value.text(), "—")
        self.assertEqual(self.port.right_stack.currentIndex(), 0)
        self.assertEqual(self.port.filter_key, "open")
        self.assertFalse(self.port.auto_export_check.isChecked())
        self.assertIn("nettool_results", self.port.output_edit.text())
        self.assertIn("firewall_check_result_", self.port.output_edit.text())
        self.assertEqual(self.port.page_size, gui.DEFAULT_PAGE_SIZE)
        self.assertEqual(self.port.page_size_combo.currentText(), "20 条")
        self.assertEqual(self.port.page_info.text(), "第 0 / 0 页 · 共 0 条")


class GuiPingTaskTests(GuiTestBase):
    def test_ping_task_exports_and_table_order(self):
        if nt._ping_executable() is None:
            self.skipTest("系统没有 ping 命令")
        out_dir = Path(self.tmp.name) / "ping_out"
        self.prepare_ping("127.0.0.1, 127.0.0.2, 192.0.2.1", out_dir, timeout=0.3, auto_export=True)
        page = self.ping
        page.start_btn.click()
        self.assertTrue(page.running)
        self.assertEqual(page.start_btn.text(), "探测中…")
        self.assertFalse(page.cancel_btn.isHidden())
        self.assertFalse(page.spec_edit.isEnabled())
        self.assertFalse(page.auto_export_check.isEnabled())
        self.assertEqual(page.right_stack.currentIndex(), 1)
        self.assertTrue(self.wait_until(lambda: not page.running and page.state in ("completed", "failed")))
        if page.state == "completed" and page.counts.get("error", 0) > 0 and page.counts.get("up", 0) == 0:
            self.skipTest("当前环境 ping 无权限或不可用：{}".format(page.results[0].detail if page.results else ""))

        self.assertEqual(page.state, "completed", page.banner_label.text())
        self.assertEqual(page.counts, {"up": 2, "down": 1, "error": 0})
        self.assertEqual(page.table.rowCount(), 3)
        self.assertEqual([page.table.cell_text(r, 0) for r in range(3)], ["127.0.0.1", "127.0.0.2", "192.0.2.1"])
        self.assertEqual([page.table.cell_text(r, 1) for r in range(3)], ["通", "通", "不通"])
        self.assertEqual(page.start_btn.text(), "重新探测")
        self.assertTrue(page.start_btn.isEnabled())
        self.assertTrue(page.cancel_btn.isHidden())
        self.assertTrue(page.spec_edit.isEnabled())
        self.assertTrue(page.header_pill.text().startswith("已完成"))
        self.assertEqual(self.window.ping_tab.pill.text(), "2 通")
        self.assertEqual(self.ping._chip_by_key["up"].text(), "通 2")

        self.assertTrue((out_dir / "ping_results.csv").is_file())
        self.assertFalse((out_dir / "summary.csv").exists())
        self.assertFalse((out_dir / "results.json").exists())
        self.assertFalse((out_dir / "port_results.csv").exists())
        self.assertEqual(page.export_title.text(), "已自动导出 1 个文件")
        self.assertEqual(page.export_files.text(), "ping_results.csv")
        self.assertTrue(page.open_dir_btn.isEnabled())
        self.assertFalse(hasattr(page, "export_json_btn"))
        self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["ping_results.csv"])

        self.assertTrue((out_dir / "ping_results.csv").read_bytes().startswith(b"\xef\xbb\xbf"))
        with open(str(out_dir / "ping_results.csv"), "r", encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 3)
        self.assertEqual([row["ip"] for row in rows], ["127.0.0.1", "127.0.0.2", "192.0.2.1"])
        self.assertEqual(rows[2]["status"], "down")
        self.assertEqual(rows[2]["detail"], "请求超时")

        page.reset_page()
        self.pump()
        self.assertEqual(page.state, "idle")
        self.assertFalse(page.has_results)
        self.assertEqual(page.right_stack.currentIndex(), 0)
        self.assertEqual(self.window.ping_tab.pill.text(), "未运行")
        self.assertEqual(page.start_btn.text(), "开始探测")
        self.assertFalse(page.start_btn.isEnabled())
        self.assertFalse(page.export_csv_btn.isEnabled())
        self.assertFalse(page.open_dir_btn.isEnabled())

    def test_manual_export_csv_only(self):
        if nt._ping_executable() is None:
            self.skipTest("系统没有 ping 命令")
        out_dir = Path(self.tmp.name) / "manual_out"
        self.prepare_ping("127.0.0.1", out_dir, timeout=0.4)
        page = self.ping
        self.assertFalse(page.auto_export_check.isChecked())
        page.start_btn.click()
        self.assertTrue(self.wait_until(lambda: not page.running and page.state in ("completed", "failed")))
        if page.state == "failed":
            self.skipTest("当前环境 ping 不可用：{}".format(page.banner_label.text()))
        self.assertEqual(page.state, "completed")
        self.assertFalse(out_dir.exists(), "默认不自动导出，完成后不应写出文件")
        self.assertEqual(page.export_title.text(), "尚未导出")
        self.assertEqual(page.export_files.text(), "点击右侧按钮导出到当前输出目录")
        self.assertTrue(page.export_csv_btn.isEnabled())
        self.assertFalse(hasattr(page, "export_json_btn"))
        self.assertFalse(page.open_dir_btn.isEnabled())

        page.export_csv_btn.click()
        self.pump()
        self.assertTrue((out_dir / "ping_results.csv").is_file())
        self.assertFalse((out_dir / "summary.csv").exists())
        self.assertFalse((out_dir / "results.json").exists())
        self.assertEqual(page.export_title.text(), "已导出 1 个文件")
        self.assertEqual(page.export_files.text(), "ping_results.csv")
        self.assertTrue(page.open_dir_btn.isEnabled())
        self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["ping_results.csv"])

        page.export_csv_btn.click()
        self.pump()
        self.assertEqual(page.export_title.text(), "已导出 1 个文件")
        self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["ping_results.csv"])


class GuiPortTaskTests(GuiTestBase):
    def test_port_task_filters_search_busy_and_exports(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(32)
        open_port = server.getsockname()[1]
        try:
            self.ping._fill_example()  # 让 Ping 页处于可开始状态，便于验证任务互斥解除
            self.assertTrue(self.ping.start_btn.isEnabled())
            self.window.switch_tab(1)
            out_dir = Path(self.tmp.name) / "port_out"
            self.prepare_port(
                "127.0.0.1, 192.0.2.1", "{},80,81".format(open_port), out_dir, timeout=0.2, workers=8, auto_export=True
            )
            page = self.port
            page.start_btn.click()
            self.pump(2)
            self.assertTrue(page.running)
            self.assertIs(self.window.active_page, page)
            self.assertFalse(self.ping.start_btn.isEnabled())
            self.assertIn("另一标签页", self.ping.hint_label.text())
            self.assertTrue(self.ping.spec_edit.isEnabled())
            self.assertTrue(self.wait_until(lambda: not page.running))

            self.assertEqual(page.state, "completed")
            self.assertEqual(page.counts, {"open": 1, "closed": 0, "filtered": 5, "error": 0})
            self.assertFalse(self.ping.external_busy)
            self.assertTrue(self.ping.start_btn.isEnabled())
            self.assertIn("Ctrl + Enter", self.ping.hint_label.text())
            self.assertEqual(self.window.port_tab.pill.text(), "1 开放")
            self.assertTrue(page.header_pill.text().startswith("已完成"))

            self.assertEqual(page.filter_key, "open")
            self.assertTrue(page._chip_by_key["open"].isChecked())
            self.assertEqual(page._chip_by_key["open"].text(), "仅开放 1")
            self.assertEqual(page._chip_by_key["all"].text(), "全部 6")
            self.assertEqual(page._chip_by_key["closed"].text(), "关闭 0")
            self.assertEqual(page._chip_by_key["filtered"].text(), "超时/过滤 5")
            self.assertEqual(page.table.rowCount(), 1)
            self.assertEqual(page.table.cell_text(0, 0), "127.0.0.1")
            self.assertEqual(page.table.cell_text(0, 1), str(open_port))
            self.assertEqual(page.table.cell_text(0, 3), "开放")

            page._chip_by_key["all"].click()
            self.pump()
            self.assertEqual(page.table.rowCount(), 6)
            ips = [page.table.cell_text(r, 0) for r in range(6)]
            self.assertEqual(ips, ["127.0.0.1", "127.0.0.1", "127.0.0.1", "192.0.2.1", "192.0.2.1", "192.0.2.1"])
            ports = [page.table.cell_text(r, 1) for r in range(6)]
            self.assertEqual(ports, ["80", "81", str(open_port), "80", "81", str(open_port)])
            self.assertEqual(page.table.cell_text(0, 3), "超时/过滤")
            self.assertEqual(page.table.cell_text(2, 3), "开放")
            self.assertEqual(page.page_info.text(), "第 1 / 1 页 · 共 6 条")

            page.search_edit.setText("192.0.2.1")
            self.pump()
            self.assertEqual(page.table.rowCount(), 3)
            self.assertEqual([page.table.cell_text(r, 0) for r in range(3)], ["192.0.2.1", "192.0.2.1", "192.0.2.1"])
            self.assertEqual(page.page_info.text(), "第 1 / 1 页 · 共 3 条")

            page.search_edit.setText(str(open_port))
            self.pump()
            self.assertEqual(page.table.rowCount(), 2)
            float(page.table.cell_text(0, 4))  # 耗时应为可解析的数字
            self.assertEqual(page.table.cell_text(0, 3), "开放")
            self.assertEqual(page.table.cell_text(1, 3), "超时/过滤")

            page.search_edit.clear()
            page._chip_by_key["filtered"].click()
            self.pump()
            self.assertEqual(page.table.rowCount(), 5)
            self.assertTrue(all(page.table.cell_text(r, 3) == "超时/过滤" for r in range(5)))

            page._chip_by_key["closed"].click()
            self.pump()
            self.assertEqual(page.table.rowCount(), 0)
            self.assertEqual(page.page_info.text(), "第 0 / 0 页 · 共 0 条")
            self.assertFalse(page.prev_btn.isEnabled())
            self.assertFalse(page.next_btn.isEnabled())

            self.assertTrue((out_dir / "port_results.csv").is_file())
            self.assertFalse((out_dir / "summary.csv").exists())
            self.assertFalse((out_dir / "results.json").exists())
            self.assertFalse((out_dir / "ping_results.csv").exists())
            self.assertEqual(page.export_title.text(), "已自动导出 1 个文件")
            self.assertEqual(page.export_files.text(), "port_results.csv")
            self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["port_results.csv"])
            with open(str(out_dir / "port_results.csv"), "r", encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 6)
            self.assertEqual(rows[0]["port"], "80")
            self.assertEqual(set(rows[0].keys()), {"ip", "port", "service", "status", "status_label", "latency_ms", "detail"})
            open_rows = [row for row in rows if row["status"] == "open"]
            self.assertEqual([(row["ip"], row["port"]) for row in open_rows], [("127.0.0.1", str(open_port))])
        finally:
            server.close()

    def test_port_pagination_and_filter_reset(self):
        self.window.switch_tab(1)
        out_dir = Path(self.tmp.name) / "pager_out"
        self.prepare_port("127.0.0.1, 127.0.0.2", "1-21", out_dir, timeout=0.1, workers=200, auto_export=False)
        page = self.port
        page.start_btn.click()
        self.assertTrue(self.wait_until(lambda: not page.running, timeout=25.0))
        self.assertEqual(page.state, "completed", page.banner_label.text())
        self.assertEqual(len(page.results), 42)
        self.assertEqual(page.page_size_combo.currentText(), "20 条")
        self.assertEqual(page.page_size, 20)

        page._chip_by_key["all"].click()
        self.pump()
        self.assertEqual(page.filter_key, "all")
        self.assertEqual(page.page_info.text(), "第 1 / 3 页 · 共 42 条")
        self.assertEqual(page.page_label.text(), "1 / 3")
        self.assertEqual(page.table.rowCount(), 20)
        self.assertFalse(page.prev_btn.isEnabled())
        self.assertTrue(page.next_btn.isEnabled())
        self.assertEqual(page.table.cell_text(0, 0), "127.0.0.1")
        self.assertEqual(page.table.cell_text(0, 1), "1")
        self.assertEqual(page.table.cell_text(19, 1), "20")

        page.next_btn.click()
        self.pump()
        self.assertEqual(page.page_info.text(), "第 2 / 3 页 · 共 42 条")
        self.assertEqual(page.page_label.text(), "2 / 3")
        self.assertEqual(page.table.rowCount(), 20)
        self.assertTrue(page.prev_btn.isEnabled())
        self.assertTrue(page.next_btn.isEnabled())
        self.assertEqual(page.table.cell_text(0, 0), "127.0.0.1")
        self.assertEqual(page.table.cell_text(0, 1), "21")
        self.assertEqual(page.table.cell_text(19, 0), "127.0.0.2")
        self.assertEqual(page.table.cell_text(19, 1), "19")

        page.next_btn.click()
        self.pump()
        self.assertEqual(page.page_info.text(), "第 3 / 3 页 · 共 42 条")
        self.assertEqual(page.page_label.text(), "3 / 3")
        self.assertEqual(page.table.rowCount(), 2)
        self.assertTrue(page.prev_btn.isEnabled())
        self.assertFalse(page.next_btn.isEnabled())
        self.assertEqual(page.table.cell_text(0, 0), "127.0.0.2")
        self.assertEqual(page.table.cell_text(0, 1), "20")
        self.assertEqual(page.table.cell_text(1, 1), "21")

        # 在第 3 页切换每页条数：回到第 1 页并显示全部 42 条
        combo = page.page_size_combo
        combo.setCurrentIndex(combo.findData(50))
        self.pump()
        self.assertEqual(page.page_size, 50)
        self.assertEqual(page.page_info.text(), "第 1 / 1 页 · 共 42 条")
        self.assertEqual(page.page_label.text(), "1 / 1")
        self.assertEqual(page.table.rowCount(), 42)
        self.assertEqual(page.table.cell_text(0, 1), "1")
        self.assertEqual(page.table.cell_text(41, 1), "21")
        self.assertFalse(page.prev_btn.isEnabled())
        self.assertFalse(page.next_btn.isEnabled())

        # 切回 20 条并搜索：筛选结果按 20 条重新分页
        combo.setCurrentIndex(combo.findData(20))
        self.pump()
        self.assertEqual(page.page_label.text(), "1 / 3")
        self.assertEqual(page.table.rowCount(), 20)
        page.search_edit.setText("127.0.0.2")
        self.pump()
        self.assertEqual(page.page_info.text(), "第 1 / 2 页 · 共 21 条")
        self.assertEqual(page.page_label.text(), "1 / 2")
        self.assertEqual(page.table.rowCount(), 20)
        self.assertTrue(all(page.table.cell_text(r, 0) == "127.0.0.2" for r in range(20)))
        self.assertTrue(page.next_btn.isEnabled())

        page.next_btn.click()
        self.pump()
        self.assertEqual(page.page_label.text(), "2 / 2")
        self.assertEqual(page.table.rowCount(), 1)
        self.assertEqual(page.table.cell_text(0, 0), "127.0.0.2")
        self.assertEqual(page.table.cell_text(0, 1), "21")
        self.assertFalse(page.next_btn.isEnabled())

        # 搜索后切换为 100 条：清空分页限制并保持搜索条件
        combo.setCurrentIndex(combo.findData(100))
        self.pump()
        self.assertEqual(page.page_info.text(), "第 1 / 1 页 · 共 21 条")
        self.assertEqual(page.table.rowCount(), 21)
        self.assertTrue(all(page.table.cell_text(r, 0) == "127.0.0.2" for r in range(21)))

        # 重置后恢复默认每页 20 条
        page.reset_page()
        self.pump()
        self.assertEqual(page.page_size, gui.DEFAULT_PAGE_SIZE)
        self.assertEqual(page.page_size_combo.currentText(), "20 条")
        self.assertEqual(page.page_info.text(), "第 0 / 0 页 · 共 0 条")

    def test_table_cells_selectable_and_copyable(self):
        if nt._ping_executable() is None:
            self.skipTest("系统没有 ping 命令")
        out_dir = Path(self.tmp.name) / "copy_out"
        self.prepare_ping("127.0.0.1, 192.0.2.1", out_dir, timeout=0.3)
        page = self.ping
        page.start_btn.click()
        self.assertTrue(self.wait_until(lambda: not page.running and page.state in ("completed", "failed")))
        if page.state == "failed" or (page.counts.get("up", 0) == 0 and page.counts.get("error", 0) > 0):
            self.skipTest("当前环境 ping 不可用")
        self.assertEqual(page.state, "completed", page.banner_label.text())
        self.assertEqual(page.table.rowCount(), 2)
        table = page.table

        # 每个单元格由可选中的 QLabel 承载：IP 与状态均可拖选部分文字后 Ctrl+C
        ip_label = table.cellWidget(0, 0)
        status_label = table.cellWidget(0, 1)
        self.assertIsInstance(ip_label, QLabel)
        self.assertIsInstance(status_label, QLabel)
        self.assertEqual(int(ip_label.textInteractionFlags()) & int(Qt.TextSelectableByMouse), int(Qt.TextSelectableByMouse))
        self.assertEqual(ip_label.focusPolicy(), Qt.ClickFocus)
        self.assertTrue(callable(getattr(ip_label, "_copy_menu_provider", None)))

        ip_label.setSelection(0, 3)
        self.pump()
        self.assertEqual(ip_label.selectedText(), "127")
        QApplication.clipboard().clear()
        ip_label.setFocus()
        self.pump()
        QTest.keyClick(ip_label, Qt.Key_C, Qt.ControlModifier)
        self.pump()
        self.assertEqual(QApplication.clipboard().text(), "127")

        status_label.setSelection(0, 1)
        self.pump()
        self.assertEqual(status_label.selectedText(), "通")
        QApplication.clipboard().clear()
        status_label.setFocus()
        self.pump()
        QTest.keyClick(status_label, Qt.Key_C, Qt.ControlModifier)
        self.pump()
        self.assertEqual(QApplication.clipboard().text(), "通")

        # 第二行状态与说明
        second_ip = table.cellWidget(1, 0)
        second_status = table.cellWidget(1, 1)
        second_detail = table.cellWidget(1, 3)
        self.assertEqual(second_status.text(), "不通")
        self.assertEqual(second_detail.text(), "请求超时")
        second_ip.setSelection(0, 9)
        self.pump()
        self.assertEqual(second_ip.selectedText(), "192.0.2.1")

        # 整行复制（右键菜单提供“复制整行 / 复制整行（含表头）”）
        self.assertEqual(table.row_values(0), ["127.0.0.1", "通", "1.00", "—"])
        self.assertEqual(table.row_as_tsv(1), "192.0.2.1\t不通\t—\t请求超时")
        self.assertEqual(
            table.row_as_tsv(1, include_header=True),
            "IP\t状态\t延迟 ms\t说明\n192.0.2.1\t不通\t—\t请求超时",
        )
        table.copy_row_to_clipboard(0)
        self.assertEqual(QApplication.clipboard().text(), "127.0.0.1\t通\t1.00\t—")

        # 减少 / 增加行时不能复用已被 Qt deleteLater 销毁的旧控件
        page.results = [page.results[0]]
        page._refresh_table()
        self.pump()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        self.pump()
        self.assertEqual(table.rowCount(), 1)
        self.assertIsNone(table.cellWidget(1, 0))
        self.assertEqual(table.cell_text(0, 0), "127.0.0.1")
        page.results = [
            nt.PingResult(ip="127.0.0.1", status="up", rtt_ms=1.0, detail=""),
            nt.PingResult(ip="127.0.0.2", status="down", rtt_ms=None, detail="请求超时"),
        ]
        page._refresh_table()
        self.pump()
        self.assertEqual(table.rowCount(), 2)
        self.assertEqual(table.cell_text(0, 0), "127.0.0.1")
        self.assertEqual(table.cell_text(1, 0), "127.0.0.2")
        self.assertEqual(table.cell_text(1, 1), "不通")
        self.assertTrue(table.cellWidget(1, 0).isVisible())

    def test_search_shrink_and_regrow_after_deferred_delete(self):
        page = self.ping
        page.results = [
            nt.PingResult(
                ip="192.168.{}.{}".format(i // 250, i % 250 + 1),
                status="up" if i % 2 == 0 else "down",
                rtt_ms=0.8 if i % 2 == 0 else None,
                detail="" if i % 2 == 0 else "请求超时",
            )
            for i in range(20)
        ]
        page.filter_key = "all"
        page._select_filter("all")
        page._refresh_table()
        self.pump()
        self.assertEqual(page.table.rowCount(), 20)

        # 搜索收窄到 1 行：尾部 19 行控件被 removeCellWidget/deleteLater 销毁
        page.search_edit.setText("192.168.0.20")
        self.pump()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        self.pump()
        self.assertEqual(page.table.rowCount(), 1)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.20")
        self.assertEqual(page.table.cell_text(0, 1), "不通")

        # 删字/改搜索使行数回升，不能再访问已销毁的控件
        page.search_edit.setText("192.168.0.1")
        self.pump()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        self.pump()
        self.assertEqual(page.table.rowCount(), 11)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.1")
        self.assertEqual(page.table.cell_text(10, 0), "192.168.0.19")

        page.search_edit.clear()
        self.pump()
        self.assertEqual(page.table.rowCount(), 20)
        self.assertEqual(page.table.cell_text(19, 0), "192.168.0.20")
        self.assertEqual(page.table.cell_text(19, 1), "不通")
        page.table.cellWidget(19, 1).setSelection(0, 2)
        self.pump()
        self.assertEqual(page.table.cellWidget(19, 1).selectedText(), "不通")

        # 搜不到结果（0 行）后再清空，同样正常恢复
        page.search_edit.setText("不存在的地址")
        self.pump()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        self.pump()
        self.assertEqual(page.table.rowCount(), 0)
        page.search_edit.clear()
        self.pump()
        self.assertEqual(page.table.rowCount(), 20)
        self.assertEqual(page.table.cell_text(0, 0), "192.168.0.1")
        self.assertEqual(page.table.cell_text(1, 3), "请求超时")

    def test_cancel_keeps_partial_results_and_exports_partial_csv(self):
        self.window.switch_tab(1)
        out_dir = Path(self.tmp.name) / "cancel_out"
        self.prepare_port(
            "192.0.2.1",
            "80,81,82,83,84,85,86,87,88,89",
            out_dir,
            timeout=0.25,
            workers=1,
            auto_export=True,
        )
        page = self.port
        page.start_btn.click()
        got = self.wait_until(lambda: (len(page.results) >= 1 and page.running) or not page.running, timeout=3.0)
        if not got or not page.running:
            self.skipTest("当前网络对 192.0.2.1 立即返回，任务过快完成，无法稳定验证取消")
        page.cancel_task()
        self.assertTrue(page._cancel_pending)
        self.assertFalse(page.cancel_btn.isEnabled())
        self.assertEqual(page.cancel_btn.text(), "正在取消…")
        self.assertEqual(self.window.port_tab.pill.text(), "取消中…")
        self.assertTrue(self.wait_until(lambda: not page.running, timeout=10.0))

        self.assertEqual(page.state, "cancelled", page.banner_label.text())
        completed = len(page.results)
        self.assertGreater(completed, 0)
        self.assertLess(completed, 10)
        self.assertIn("已取消", page.header_pill.text())
        self.assertEqual(self.window.port_tab.pill.text(), "已取消")
        self.assertEqual(page.banner.property("tone"), "warning")
        self.assertEqual(page.start_btn.text(), "重新探测")
        self.assertTrue(page.start_btn.isEnabled())
        self.assertTrue(page.cancel_btn.isHidden())
        self.assertEqual(sum(page.counts.values()), completed)

        self.assertTrue((out_dir / "port_results.csv").is_file())
        self.assertFalse((out_dir / "summary.csv").exists())
        self.assertFalse((out_dir / "results.json").exists())
        self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["port_results.csv"])
        with open(str(out_dir / "port_results.csv"), "r", encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), completed)
        self.assertEqual(rows[0]["ip"], "192.0.2.1")
        self.assertEqual(sum(row["status"] == "open" for row in rows), 0)
        self.assertEqual(page.export_title.text(), "已自动导出 1 个文件")
        self.assertEqual(page.export_files.text(), "port_results.csv")
        self.assertIn("已取消", page.banner_label.text())

if __name__ == "__main__":
    unittest.main()
