# -*- coding: utf-8 -*-
"""network_tool.py 的自动化测试：python -m unittest discover -s tests -v"""

import ast
import csv
import errno
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "network_tool.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import network_tool as nt  # noqa: E402


class SpecParsingTests(unittest.TestCase):
    def test_single_and_list_dedupe(self):
        self.assertEqual(nt.parse_ips("192.168.1.1"), ["192.168.1.1"])
        self.assertEqual(
            nt.parse_ips("192.168.1.1, 192.168.1.2;192.168.1.3\n192.168.1.1 # 注释"),
            ["192.168.1.1", "192.168.1.2", "192.168.1.3"],
        )

    def test_cidr(self):
        self.assertEqual(nt.parse_ips("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(nt.parse_ips("192.168.1.4/31"), ["192.168.1.4", "192.168.1.5"])
        self.assertEqual(nt.parse_ips("192.168.1.5/32"), ["192.168.1.5"])
        # 主机位非零的 CIDR 自动归一到网络地址
        self.assertEqual(nt.parse_ips("192.168.1.3/30"), ["192.168.1.1", "192.168.1.2"])

    def test_three_part_shorthand(self):
        ips = nt.parse_ips("192.168.0")
        self.assertEqual(len(ips), 254)
        self.assertEqual(ips[0], "192.168.0.1")
        self.assertEqual(ips[-1], "192.168.0.254")
        self.assertNotIn("192.168.0.0", ips)
        self.assertNotIn("192.168.0.255", ips)
        self.assertEqual(nt.parse_ips("192.168.0")[0:2], ["192.168.0.1", "192.168.0.2"])
        self.assertEqual(nt.parse_ips("10.0.0")[0], "10.0.0.1")
        self.assertEqual(len(nt.parse_ips("10.0.0")), 254)
        # 与完整 CIDR 一致，并去重
        self.assertEqual(nt.parse_ips("192.168.0,192.168.0.1,192.168.0.2"), ips)
        merged = nt.parse_ips("192.168.0,192.168.0.0/24")
        self.assertEqual(len(merged), 254)
        # 上限保护：254 个可用主机
        self.assertEqual(len(nt.parse_ips("192.168.0", max_ips=254)), 254)
        with self.assertRaises(nt.InputError) as ctx:
            nt.parse_ips("192.168.0", max_ips=253)
        self.assertIn("超过上限", str(ctx.exception))

    def test_three_part_shorthand_invalid(self):
        for spec in ["192.168.256", "999.1.2", "192.168.0.", "192.168.00", "192.168", "1.2.3.4.5"]:
            with self.subTest(spec=spec):
                with self.assertRaises(nt.InputError):
                    nt.parse_ips(spec)
        with self.assertRaises(nt.InputError) as ctx:
            nt.parse_ips("192.168.256")
        self.assertIn("0-255", str(ctx.exception))

    def test_ranges(self):
        self.assertEqual(
            nt.parse_ips("192.168.1.10-192.168.1.12"), ["192.168.1.10", "192.168.1.11", "192.168.1.12"]
        )
        self.assertEqual(nt.parse_ips("192.168.1.10-12"), ["192.168.1.10", "192.168.1.11", "192.168.1.12"])
        self.assertEqual(nt.parse_ips("192.168.1.10-10"), ["192.168.1.10"])
        self.assertEqual(
            nt.parse_ips("192.168.1.254-192.168.2.1"),
            ["192.168.1.254", "192.168.1.255", "192.168.2.0", "192.168.2.1"],
        )

    def test_mixed_dedupe_keeps_first_seen_order(self):
        self.assertEqual(
            nt.parse_ips("10.0.0.2,10.0.0.0/29,10.0.0.1"),
            ["10.0.0.2", "10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"],
        )

    def test_ip_limit(self):
        self.assertEqual(nt.parse_ips("10.0.0.0/30,10.0.0.1,10.0.0.2", max_ips=2), ["10.0.0.1", "10.0.0.2"])
        with self.assertRaises(nt.InputError) as ctx:
            nt.parse_ips("10.0.0.0/24", max_ips=10)
        self.assertIn("超过上限", str(ctx.exception))
        with self.assertRaises(nt.InputError):
            nt.parse_ips("10.0.0.1,10.0.0.2,10.0.0.3", max_ips=2)

    def test_invalid_ips(self):
        bad_specs = [
            "",
            "   ",
            "# only comment",
            "192.168.1.300",
            "192.168.1.5-3",
            "192.168.1.5-192.168.1.1",
            "192.168.1.10-256",
            "192.168.1.1-2-3",
            "192.168.1.1-",
            "-192.168.1.1",
            "example.com",
            "::1",
            "192.168.1.0/33",
            "192.168.1.1/24/8",
        ]
        for spec in bad_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(nt.InputError):
                    nt.parse_ips(spec)

    def test_at_file_with_comments_and_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            host_file = Path(tmp) / "hosts.txt"
            host_file.write_text("# 注释行\n192.168.1.1\n\n192.168.1.10-11  # 行内注释\n", encoding="utf-8-sig")
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(nt.parse_ips("@hosts.txt"), ["192.168.1.1", "192.168.1.10", "192.168.1.11"])
            finally:
                os.chdir(old_cwd)
            with self.assertRaises(nt.InputError):
                nt.parse_ips("@not_exists_12345.txt")

    def test_at_file_utf16(self):
        # Windows PowerShell 5.1 的 ">" 重定向默认生成带 BOM 的 UTF-16 LE 文件
        with tempfile.TemporaryDirectory() as tmp:
            host_file = Path(tmp) / "hosts_utf16.txt"
            host_file.write_text("192.168.1.7\n192.168.1.8\n", encoding="utf-16")
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(nt.parse_ips("@hosts_utf16.txt"), ["192.168.1.7", "192.168.1.8"])
            finally:
                os.chdir(old_cwd)

    def test_port_parsing(self):
        self.assertEqual(nt.parse_ports("80,443,1000-1002"), [80, 443, 1000, 1001, 1002])
        self.assertEqual(nt.parse_ports("443 80 80 22-24"), [22, 23, 24, 80, 443])
        self.assertEqual(nt.parse_ports("1000-1000"), [1000])

    def test_port_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            port_file = Path(tmp) / "ports.txt"
            port_file.write_text("# 常用端口\n80\n443\n8000-8002\n", encoding="utf-8")
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(nt.parse_ports("@ports.txt"), [80, 443, 8000, 8001, 8002])
            finally:
                os.chdir(old_cwd)

    def test_invalid_ports(self):
        for spec in ["", "0", "65536", "100-50", "abc", "80-abc", "-80", "80-", "1-2-3", "80 0"]:
            with self.subTest(spec=spec):
                with self.assertRaises(nt.InputError):
                    nt.parse_ports(spec)


class PingParsingTests(unittest.TestCase):
    WIN_UP = (
        "\n正在 Ping 127.0.0.1 具有 32 字节的数据:\n"
        "来自 127.0.0.1 的回复: 字节=32 时间<1ms TTL=128\n\n"
        "127.0.0.1 的 Ping 统计信息:\n    数据包: 已发送 = 1，已接收 = 1，丢失 = 0 (0% 丢失)，\n"
    )
    LINUX_UP = (
        "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n"
        "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.045 ms\n\n"
        "--- 127.0.0.1 ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss\n"
    )

    def test_windows_chinese_up_less_than_1ms(self):
        result = nt.parse_ping_output("127.0.0.1", self.WIN_UP, 0)
        self.assertEqual(result.status, "up")
        self.assertEqual(result.rtt_ms, 1.0)
        self.assertEqual(result.detail, "")

    def test_linux_up_decimal_rtt(self):
        result = nt.parse_ping_output("127.0.0.1", self.LINUX_UP, 0)
        self.assertEqual(result.status, "up")
        self.assertEqual(result.rtt_ms, 0.045)

    def test_multiple_replies_average(self):
        output = (
            "来自 10.0.0.1 的回复: 字节=32 时间=10ms TTL=64\n"
            "来自 10.0.0.1 的回复: 字节=32 时间=20ms TTL=64\n"
        )
        result = nt.parse_ping_output("10.0.0.1", output, 0)
        self.assertEqual(result.status, "up")
        self.assertEqual(result.rtt_ms, 15.0)

    def test_windows_unreachable_with_zero_returncode_is_down(self):
        output = (
            "正在 Ping 192.168.1.99 具有 32 字节的数据:\n"
            "来自 192.168.1.1 的回复: 无法访问目标主机。\n"
            "数据包: 已发送 = 1，已接收 = 1，丢失 = 0 (0% 丢失)，\n"
        )
        result = nt.parse_ping_output("192.168.1.99", output, 0)
        self.assertEqual(result.status, "down")
        self.assertEqual(result.detail, "目标主机不可达")
        self.assertIsNone(result.rtt_ms)

    def test_timeout(self):
        output = "正在 Ping 192.0.2.1 具有 32 字节的数据:\n请求超时。\n    数据包: 已发送 = 1，已接收 = 0，丢失 = 1 (100% 丢失)，\n"
        result = nt.parse_ping_output("192.0.2.1", output, 1)
        self.assertEqual(result.status, "down")
        self.assertEqual(result.detail, "请求超时")

    def test_linux_100_percent_loss(self):
        output = "PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.\n\n--- 192.0.2.1 ping statistics ---\n1 packets transmitted, 0 received, 100% packet loss, time 0ms\n"
        result = nt.parse_ping_output("192.0.2.1", output, 1)
        self.assertEqual(result.status, "down")
        self.assertEqual(result.detail, "无响应（100% 丢包）")

    def test_linux_network_unreachable_is_down(self):
        output = "PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.\nconnect: Network is unreachable\n"
        result = nt.parse_ping_output("10.0.0.1", output, 2)
        self.assertEqual(result.status, "down")
        self.assertEqual(result.detail, "网络不可达")

    def test_permission_denied_is_error(self):
        output = "ping: socket: Operation not permitted\n"
        result = nt.parse_ping_output("127.0.0.1", output, 2)
        self.assertEqual(result.status, "error")
        self.assertIn("权限不足", result.detail)

    def test_usage_error_is_error(self):
        result = nt.parse_ping_output("127.0.0.1", "ping: bad argument: xyz\n", 2)
        self.assertEqual(result.status, "error")
        self.assertIn("bad argument", result.detail)

    def test_build_command_flags_for_windows(self):
        from unittest import mock

        with mock.patch.object(nt.os, "name", "nt"), mock.patch.object(
            nt, "_ping_executable", return_value=r"C:\Windows\System32\ping.exe"
        ):
            cmd = nt.build_ping_command("127.0.0.1", timeout=0.5, count=2)
        self.assertEqual(cmd, [r"C:\Windows\System32\ping.exe", "-n", "2", "-w", "500", "-4", "127.0.0.1"])

    def test_build_command_flags_for_linux(self):
        from unittest import mock

        with mock.patch.object(nt.os, "name", "posix"), mock.patch.object(
            nt, "_ping_executable", return_value="/bin/ping"
        ):
            cmd = nt.build_ping_command("127.0.0.1", timeout=0.5, count=2)
        # Linux 的 -W 向上取整为 1 秒
        self.assertEqual(cmd, ["/bin/ping", "-n", "-c", "2", "-W", "1", "127.0.0.1"])

    def test_live_ping_localhost(self):
        if nt._ping_executable() is None:
            self.skipTest("系统缺少 ping 命令")
        result = nt.ping_host("127.0.0.1", timeout=0.5)
        if result.status == "error" and "权限" in result.detail:
            self.skipTest("当前环境无 ICMP 权限: {}".format(result.detail))
        self.assertEqual(result.status, "up", result)
        self.assertIsNotNone(result.rtt_ms)

    def test_live_ping_unreachable(self):
        if nt._ping_executable() is None:
            self.skipTest("系统缺少 ping 命令")
        result = nt.ping_host("192.0.2.1", timeout=0.3)
        if result.status == "error" and "权限" in result.detail:
            self.skipTest("当前环境无 ICMP 权限: {}".format(result.detail))
        self.assertEqual(result.status, "down", result)
        self.assertTrue(result.detail)


class PortProbeTests(unittest.TestCase):
    def test_classify_connect_result(self):
        self.assertEqual(nt.classify_connect_result(0)[0], "open")
        for code in (errno.ECONNREFUSED, 111, 10061):
            self.assertEqual(nt.classify_connect_result(code)[0], "closed", code)
        for code in (errno.ETIMEDOUT, errno.EWOULDBLOCK, 110, 10035, 10060):
            self.assertEqual(nt.classify_connect_result(code)[0], "filtered", code)
        for code in (10051, 10065, 101, 113):
            self.assertEqual(nt.classify_connect_result(code)[0], "filtered", code)
        for code in (10013, 13, 24, 10055, 99999):
            self.assertEqual(nt.classify_connect_result(code)[0], "error", code)

    def test_probe_open_port(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        port = server.getsockname()[1]
        try:
            result = nt.probe_port("127.0.0.1", port, timeout=1.0)
        finally:
            server.close()
        self.assertEqual(result.status, "open", result)
        self.assertIsNotNone(result.latency_ms)
        self.assertEqual(result.detail, "")

    def test_probe_closed_or_filtered_port(self):
        # 先占用再释放，得到一个确定没有监听者的端口。部分环境（防火墙）会直接丢包而不是回 RST，
        # 因此 closed 与 filtered 都是合理结果，但不能是 open 或 error。
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        result = nt.probe_port("127.0.0.1", port, timeout=0.2)
        self.assertIn(result.status, ("closed", "filtered"), result)
        self.assertLess(result.latency_ms, 1500)

    def test_probe_timeout_filtered(self):
        result = nt.probe_port("192.0.2.1", 80, timeout=0.15)
        self.assertEqual(result.status, "filtered", result)
        self.assertIsNotNone(result.detail)


class ExportOptionsTests(unittest.TestCase):
    def test_export_results_can_skip_summary(self):
        payload = {
            "config": {"ping_performed": True, "port_scan_performed": False},
            "summary": [],
            "ping_results": [
                nt.ping_to_dict(nt.PingResult(ip="127.0.0.1", status="up", rtt_ms=1.0, detail=""))
            ],
            "port_results": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            files = nt.export_results(
                Path(tmp), payload, include_csv=True, include_json=False, include_summary=False
            )
            self.assertEqual(set(files), {"ping_csv"})
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["ping_results.csv"])

        with tempfile.TemporaryDirectory() as tmp:
            files = nt.export_results(Path(tmp), payload, include_csv=True, include_json=False)
            self.assertEqual(set(files), {"summary_csv", "ping_csv"})
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["ping_results.csv", "summary.csv"])


class CliEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.server.bind(("127.0.0.1", 0))
        cls.server.listen(32)
        cls.open_port = cls.server.getsockname()[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def _run(self, args, timeout=60):
        cmd = [sys.executable, str(TOOL)] + args
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)

    def test_python38_syntax(self):
        source = TOOL.read_text(encoding="utf-8")
        ast.parse(source, filename=str(TOOL), feature_version=(3, 8))

    def test_full_scan_exports_all_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = [
                "-t",
                "127.0.0.1,127.0.0.2",
                "-p",
                "{},80".format(self.open_port),
                "--ping-timeout",
                "0.5",
                "--port-timeout",
                "0.25",
                "-o",
                tmp,
            ]
            proc = self._run(args)
            stdout = proc.stdout.decode("utf-8", "replace")
            stderr = proc.stderr.decode("utf-8", "replace")
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            self.assertIn("Ping 结果", stdout)
            self.assertIn("TCP 端口探测结果", stdout)

            for name in ("summary.csv", "ping_results.csv", "port_results.csv", "results.json"):
                self.assertTrue((Path(tmp) / name).is_file(), name)

            raw_summary = (Path(tmp) / "summary.csv").read_bytes()
            self.assertTrue(raw_summary.startswith(b"\xef\xbb\xbf"), "summary.csv 应带 UTF-8 BOM 便于 Excel 打开")

            payload = json.loads((Path(tmp) / "results.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["tool"], "network_tool")
            self.assertEqual(payload["config"]["ip_count"], 2)
            self.assertEqual(payload["config"]["port_count"], 2)
            self.assertEqual(payload["config"]["total_probes"], 4)
            self.assertEqual(len(payload["ping_results"]), 2)
            self.assertEqual(len(payload["port_results"]), 4)
            pairs = {(row["ip"], row["port"]) for row in payload["port_results"]}
            self.assertEqual(
                pairs,
                {
                    ("127.0.0.1", self.open_port),
                    ("127.0.0.1", 80),
                    ("127.0.0.2", self.open_port),
                    ("127.0.0.2", 80),
                },
            )
            open_rows = [row for row in payload["port_results"] if row["status"] == "open"]
            self.assertEqual([(row["ip"], row["port"]) for row in open_rows], [("127.0.0.1", self.open_port)])

            summary = {row["ip"]: row for row in payload["summary"]}
            self.assertEqual(summary["127.0.0.1"]["ping_status"], "up")
            self.assertEqual(summary["127.0.0.1"]["open_ports"], [self.open_port])
            self.assertEqual(summary["127.0.0.1"]["ports_probed"], 2)
            self.assertEqual(
                summary["127.0.0.1"]["open_port_count"]
                + summary["127.0.0.1"]["closed_port_count"]
                + summary["127.0.0.1"]["filtered_port_count"]
                + summary["127.0.0.1"]["port_error_count"],
                2,
            )

            with open(str(Path(tmp) / "port_results.csv"), "r", encoding="utf-8-sig", newline="") as handle:
                csv_rows = list(csv.DictReader(handle))
            self.assertEqual(len(csv_rows), 4)
            self.assertEqual(set(csv_rows[0].keys()), {"ip", "port", "service", "status", "status_label", "latency_ms", "detail"})

            with open(str(Path(tmp) / "summary.csv"), "r", encoding="utf-8-sig", newline="") as handle:
                csv_summary = list(csv.DictReader(handle))
            self.assertEqual(len(csv_summary), 2)
            csv_row = [row for row in csv_summary if row["ip"] == "127.0.0.1"][0]
            self.assertEqual(csv_row["open_ports"], str(self.open_port))

    def test_ping_only_and_quiet_and_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(
                ["-t", "127.0.0.1,127.0.0.1", "--ping-timeout", "0.5", "-q", "-o", tmp]
            )
            stdout = proc.stdout.decode("utf-8", "replace")
            stderr = proc.stderr.decode("utf-8", "replace")
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            self.assertIn("[Ping]", stdout)
            self.assertNotIn("Ping 结果", stdout)
            payload = json.loads((Path(tmp) / "results.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["config"]["ip_count"], 1)
            self.assertFalse(payload["config"]["port_scan_performed"])
            self.assertTrue(payload["config"]["ping_performed"])
            self.assertEqual(payload["port_results"], [])
            self.assertEqual(payload["summary"][0]["ports_probed"], 0)
            self.assertTrue((Path(tmp) / "summary.csv").is_file())
            self.assertTrue((Path(tmp) / "ping_results.csv").is_file())
            self.assertFalse((Path(tmp) / "port_results.csv").exists())
            self.assertEqual(payload["stats"]["ping"]["up"], 1)

    def test_ports_only_no_ping(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(
                [
                    "-t",
                    "127.0.0.1",
                    "-p",
                    str(self.open_port),
                    "--no-ping",
                    "--port-timeout",
                    "0.3",
                    "-o",
                    tmp,
                ]
            )
            stdout = proc.stdout.decode("utf-8", "replace")
            stderr = proc.stderr.decode("utf-8", "replace")
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            payload = json.loads((Path(tmp) / "results.json").read_text(encoding="utf-8"))
            self.assertFalse(payload["config"]["ping_performed"])
            self.assertTrue(payload["config"]["port_scan_performed"])
            self.assertEqual(payload["ping_results"], [])
            self.assertEqual(payload["summary"][0]["ping_status"], "skipped")
            self.assertEqual(payload["summary"][0]["open_ports"], [self.open_port])
            self.assertFalse((Path(tmp) / "ping_results.csv").exists())
            self.assertTrue((Path(tmp) / "port_results.csv").is_file())

    def test_ip_range_and_port_range_cartesian(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(
                [
                    "-t",
                    "127.0.0.1-2",
                    "-p",
                    "{}-{}".format(self.open_port, self.open_port + 2),
                    "--no-ping",
                    "--port-timeout",
                    "0.15",
                    "-o",
                    tmp,
                    "--max-probes",
                    "20",
                ]
            )
            stdout = proc.stdout.decode("utf-8", "replace")
            stderr = proc.stderr.decode("utf-8", "replace")
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            payload = json.loads((Path(tmp) / "results.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["config"]["ips"], ["127.0.0.1", "127.0.0.2"])
            self.assertEqual(payload["config"]["ports"], [self.open_port, self.open_port + 1, self.open_port + 2])
            self.assertEqual(len(payload["port_results"]), 6)

    def test_invalid_ip_exits_without_traceback(self):
        proc = self._run(["-t", "999.1.1.1"])
        stderr = proc.stderr.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("参数错误", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_max_ips_guard(self):
        proc = self._run(["-t", "10.0.0.0/24", "--max-ips", "10"])
        stderr = proc.stderr.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("超过上限", stderr)

    def test_max_probes_guard(self):
        proc = self._run(["-t", "127.0.0.1", "-p", "80,81,82", "--no-ping", "--max-probes", "2"])
        stderr = proc.stderr.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("超过上限", stderr)

    def test_no_ping_without_ports_rejected(self):
        proc = self._run(["-t", "127.0.0.1", "--no-ping"])
        stderr = proc.stderr.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("没有可执行的探测任务", stderr)

    def test_quiet_verbose_conflict(self):
        proc = self._run(["-t", "127.0.0.1", "-q", "-v"])
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
