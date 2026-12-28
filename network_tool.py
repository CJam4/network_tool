#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""network_tool.py - 跨平台网段 Ping 与 TCP 端口探测工具。

仅使用 Python 标准库，兼容 Python 3.8.10 及以上的 Windows / Linux。
请仅对你自己拥有或已获得明确授权的网络进行探测。
"""

import argparse
import codecs
import csv
import errno
import ipaddress
import json
import locale
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import unicodedata
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

TOOL_NAME = "network_tool"
VERSION = "1.1.0"

DEFAULT_PING_TIMEOUT = 1.0
DEFAULT_PORT_TIMEOUT = 0.5
DEFAULT_PING_WORKERS = 64
DEFAULT_PORT_WORKERS = 200
DEFAULT_MAX_IPS = 65536
DEFAULT_MAX_PROBES = 500000

PING_STATUS_LABELS = {
    "up": "通",
    "down": "不通",
    "error": "错误",
    "skipped": "未检测",
}
PORT_STATUS_LABELS = {
    "open": "开放",
    "closed": "关闭",
    "filtered": "超时/过滤",
    "error": "错误",
}
FILE_LABELS = {
    "summary_csv": "汇总表 CSV",
    "ping_csv": "Ping 明细 CSV",
    "port_csv": "端口明细 CSV",
    "json": "完整数据 JSON",
}

EXAMPLES = """\
示例（Windows / PowerShell / Linux 通用，Linux 下把 python 换成 python3；建议给 -t、-p 加引号）:
  # 1) 扫描一个 C 段：先 Ping，再探测常用端口
  python network_tool.py -t "192.168.1.0/24" -p "22,80,443,445,3389"

  # 2) IP 列表 + 范围 + 端口区间（多对多遍历）
  python network_tool.py -t "192.168.1.10-20,192.168.2.5" -p "80,1000-2000"

  # 3) 三段简写 192.168.0 等效于 192.168.0.0/24（展开为 .1-.254）
  python network_tool.py -t "192.168.0,192.168.1.0/24" -p "22,80,443"

  # 4) 从文件读取目标和端口（每行一个/多个，支持 # 注释），只做 Ping
  python network_tool.py -t "@examples/hosts.txt"

  # 5) 只做端口探测，指定输出目录，降低超时
  python network_tool.py -t "10.0.0.0/28" -p "1-1024" --no-ping --port-timeout 0.3 -o out

说明:
  - 仅支持 IPv4（含 192.168.0 这种三段 /24 简写）；端口探测为 TCP connect 探测。
  - 请仅扫描你拥有或已获明确授权的网络设备。
"""


_IPV4_THREE_PART_RE = re.compile(
    r"^(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})$"
)


class InputError(ValueError):
    """输入参数格式错误。"""


@dataclass
class PingResult:
    ip: str
    status: str  # up / down / error
    rtt_ms: Optional[float] = None
    detail: str = ""


@dataclass
class PortResult:
    ip: str
    port: int
    status: str  # open / closed / filtered / error
    latency_ms: Optional[float] = None
    detail: str = ""


# ---------------------------------------------------------------------------
# 输入解析
# ---------------------------------------------------------------------------

def _read_text_file(path: str) -> str:
    """读取文本文件，兼容 UTF-8（含 BOM）、UTF-16（PowerShell 重定向常见）、系统编码与 GBK。"""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise InputError("无法读取文件 '{}': {}".format(path, exc))
    if data.startswith(codecs.BOM_UTF16_LE) or data.startswith(codecs.BOM_UTF16_BE):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    encodings = ["utf-8-sig", locale.getpreferredencoding(False) or "utf-8", "gbk"]
    tried = set()
    for enc in encodings:
        key = enc.lower()
        if key in tried:
            continue
        tried.add(key)
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _iter_spec_tokens(spec: str, depth: int = 0) -> Iterable[str]:
    """把输入拆成 token，支持逗号/分号/空白分隔、# 注释与 @文件。"""
    if depth > 5:
        raise InputError("@ 文件嵌套层数过深")
    for raw_line in (spec or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        for token in re.split(r"[,;\s]+", line):
            token = token.strip()
            if not token:
                continue
            if token.startswith("@"):
                path = token[1:].strip()
                if len(path) >= 2 and path[0] == path[-1] and path[0] in ("'", '"'):
                    path = path[1:-1]
                if not path:
                    raise InputError("@ 后缺少文件名")
                content = _read_text_file(os.path.expanduser(path))
                for sub_token in _iter_spec_tokens(content, depth + 1):
                    yield sub_token
            else:
                yield token


def _expand_ip_token(token: str, max_ips: int) -> List[str]:
    """展开单个 IP token：单 IP、CIDR、完整范围、末段简写范围。"""
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise InputError("无效的 CIDR '{}'（{}）".format(token, exc))
        if network.version != 4:
            raise InputError("仅支持 IPv4，不支持 '{}'".format(token))
        if network.prefixlen >= 31:
            count = network.num_addresses
        else:
            count = network.num_addresses - 2
        if count > max_ips:
            raise InputError(
                "网段 '{}' 展开后共有 {} 个 IP，超过上限 {}；请缩小范围或调高 --max-ips".format(
                    token, count, max_ips
                )
            )
        return [str(ip) for ip in network.hosts()]

    if "-" in token:
        parts = token.split("-")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise InputError("无效的 IP 范围 '{}'，正确写法如 192.168.1.10-192.168.1.20 或 192.168.1.10-20".format(token))
        left, right = parts
        try:
            start_ip = ipaddress.IPv4Address(left)
        except ValueError:
            raise InputError("IP 范围起点无效: '{}'".format(token))
        start_int = int(start_ip)
        if right.isdigit():
            end_last = int(right)
            if end_last > 255:
                raise InputError("IP 范围简写终点超出 0-255: '{}'".format(token))
            end_int = (start_int - (start_int & 0xFF)) + end_last
            if end_int < start_int:
                raise InputError("IP 范围终点小于起点: '{}'".format(token))
        else:
            try:
                end_ip = ipaddress.IPv4Address(right)
            except ValueError:
                raise InputError("IP 范围终点无效: '{}'".format(token))
            end_int = int(end_ip)
            if end_int < start_int:
                raise InputError("IP 范围终点小于起点: '{}'".format(token))
        count = end_int - start_int + 1
        if count > max_ips:
            raise InputError(
                "范围 '{}' 展开后共有 {} 个 IP，超过上限 {}；请缩小范围或调高 --max-ips".format(
                    token, count, max_ips
                )
            )
        return [str(ipaddress.IPv4Address(value)) for value in range(start_int, end_int + 1)]

    # 三段简写：192.168.0 -> 192.168.0.0/24 的可用主机 .1-.254
    if token.count(".") == 2 and _IPV4_THREE_PART_RE.match(token):
        parts = [int(part) for part in token.split(".")]
        if any(part > 255 for part in parts):
            raise InputError("无效的三段 IPv4 简写 '{}'（每段需在 0-255）".format(token))
        network = ipaddress.IPv4Network(token + ".0/24")
        count = network.num_addresses - 2
        if count > max_ips:
            raise InputError(
                "网段 '{}' 展开后共有 {} 个 IP，超过上限 {}；请缩小范围或调高 --max-ips".format(
                    token, count, max_ips
                )
            )
        return [str(ip) for ip in network.hosts()]

    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        raise InputError("无效的 IP 或网段: '{}'".format(token))
    if addr.version != 4:
        raise InputError("仅支持 IPv4，不支持 '{}'".format(token))
    return [str(addr)]


def parse_ips(spec: str, max_ips: int = DEFAULT_MAX_IPS) -> List[str]:
    """解析 IP 规格，返回去重后的 IPv4 列表（保持输入/展开顺序）。

    支持单 IP、列表、CIDR、起止/末段简写范围、三段简写（192.168.0 等效
    192.168.0.0/24，展开为 .1-.254）与 @文件。
    """
    if max_ips < 1:
        raise InputError("--max-ips 必须 >= 1")
    tokens = list(_iter_spec_tokens(spec or ""))
    if not tokens:
        raise InputError("IP 列表为空")
    result = []  # type: List[str]
    seen = set()  # type: set
    for token in tokens:
        for ip in _expand_ip_token(token, max_ips):
            if ip in seen:
                continue
            if len(result) >= max_ips:
                raise InputError(
                    "展开后的 IP 数量超过上限 {}；请缩小范围或调高 --max-ips".format(max_ips)
                )
            seen.add(ip)
            result.append(ip)
    if not result:
        raise InputError("IP 列表为空")
    return result


def _validate_port_number(value: int, token: str) -> int:
    if value < 1 or value > 65535:
        raise InputError("端口超出 1-65535 范围: '{}'".format(token))
    return value


def parse_ports(spec: str) -> List[int]:
    """解析端口规格，返回去重并升序排列的端口列表。"""
    tokens = list(_iter_spec_tokens(spec or ""))
    if not tokens:
        raise InputError("端口列表为空")
    ports = set()  # type: set
    for token in tokens:
        if token.isdigit():
            ports.add(_validate_port_number(int(token), token))
        elif "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise InputError("无效的端口或端口区间: '{}'".format(token))
            start = _validate_port_number(int(parts[0]), token)
            end = _validate_port_number(int(parts[1]), token)
            if start > end:
                raise InputError("端口区间起点不能大于终点: '{}'".format(token))
            ports.update(range(start, end + 1))
        else:
            raise InputError("无效的端口或端口区间: '{}'".format(token))
    if not ports:
        raise InputError("端口列表为空")
    return sorted(ports)


# ---------------------------------------------------------------------------
# Ping（ICMP，调用系统 ping 命令）
# ---------------------------------------------------------------------------

PING_RTT_RE = re.compile(r"(?:time|时间)\s*([=<])\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)


def _decode_bytes(data: bytes) -> str:
    """按系统编码解码命令输出，避免中文 Windows 下 GBK 解码报错。"""
    if not data:
        return ""
    encodings = []
    if os.name == "nt":
        encodings.extend([locale.getpreferredencoding(False), "mbcs", "gbk", "utf-8"])
    else:
        encodings.extend(["utf-8", locale.getpreferredencoding(False)])
    tried = set()
    for enc in encodings:
        if not enc or enc.lower() in tried:
            continue
        tried.add(enc.lower())
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


@lru_cache(maxsize=1)
def _ping_executable() -> Optional[str]:
    exe = shutil.which("ping")
    if exe:
        return exe
    if os.name == "nt":
        candidate = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ping.exe")
        if os.path.isfile(candidate):
            return candidate
    return None


def build_ping_command(ip: str, timeout: float = DEFAULT_PING_TIMEOUT, count: int = 1) -> List[str]:
    """构造 Windows / Linux 对应的系统 ping 命令。"""
    exe = _ping_executable() or "ping"
    if os.name == "nt":
        wait_ms = max(1, int(math.ceil(timeout * 1000)))
        return [exe, "-n", str(count), "-w", str(wait_ms), "-4", ip]
    # Linux/iputils：-W 以秒为单位（向上取整），-n 禁止反向解析
    wait_s = max(1, int(math.ceil(timeout)))
    return [exe, "-n", "-c", str(count), "-W", str(wait_s), ip]


def _first_meaningful_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if lower.startswith("正在 ping") or lower.startswith("pinging") or lower.startswith("ping "):
            continue
        return stripped[:160]
    return ""


def parse_ping_output(ip: str, output: str, returncode: int) -> PingResult:
    """解析 ping 的输出。

    判定“通”必须同时满足：退出码为 0 且输出中包含 TTL=。
    这样可以避免 Windows 上收到 “无法访问目标主机” 时退出码仍为 0 的误判。
    """
    text = output or ""
    lower = text.lower()

    if returncode == 0 and "ttl=" in lower:
        values = [float(match.group(2)) for match in PING_RTT_RE.finditer(text)]
        rtt = round(sum(values) / len(values), 3) if values else None
        return PingResult(ip=ip, status="up", rtt_ms=rtt, detail="")

    permission_markers = ("operation not permitted", "permission denied", "权限不足", "不允许的操作")
    if any(marker in lower for marker in permission_markers):
        return PingResult(
            ip=ip,
            status="error",
            detail="ping 权限不足（Linux 需要 root/CAP_NET_RAW 或放开 ping_group_range）",
        )

    network_unreachable = ("network is unreachable" in lower) or ("网络不可达" in text)
    host_unreachable = ("no route to host" in lower) or ("没有到主机的路由" in text)
    if returncode == 0 or returncode == 1 or network_unreachable or host_unreachable:
        if "无法访问目标主机" in text or "destination host unreachable" in lower:
            detail = "目标主机不可达"
        elif "无法访问目标网" in text or "destination net unreachable" in lower:
            detail = "目标网络不可达"
        elif "请求超时" in text or "request timed out" in lower or "timed out" in lower:
            detail = "请求超时"
        elif "传输失败" in text or "general failure" in lower:
            detail = "传输失败"
        elif network_unreachable:
            detail = "网络不可达"
        elif host_unreachable:
            detail = "主机不可达"
        elif "100% packet loss" in lower or "100% 丢失" in text or "100% loss" in lower:
            detail = "无响应（100% 丢包）"
        else:
            detail = _first_meaningful_line(text) or "无响应"
        return PingResult(ip=ip, status="down", rtt_ms=None, detail=detail)

    detail = _first_meaningful_line(text) or "ping 命令执行失败（退出码 {}）".format(returncode)
    return PingResult(ip=ip, status="error", rtt_ms=None, detail=detail)


def ping_host(ip: str, timeout: float = DEFAULT_PING_TIMEOUT, count: int = 1) -> PingResult:
    """对单个 IPv4 地址执行系统 ping。"""
    command = build_ping_command(ip, timeout, count)
    process_timeout = max(3.0, (timeout + 1.0) * count + 2.0)
    run_kwargs = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "timeout": process_timeout,
        "check": False,
    }  # type: Dict[str, object]
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(command, **run_kwargs)
    except FileNotFoundError:
        return PingResult(
            ip=ip,
            status="error",
            detail="未找到 ping 命令（Linux 请安装 iputils-ping，Windows 请检查 System32\\ping.exe）",
        )
    except subprocess.TimeoutExpired:
        return PingResult(ip=ip, status="down", detail="请求超时（ping 进程超时）")
    except OSError as exc:
        return PingResult(ip=ip, status="error", detail="无法执行 ping: {}".format(exc))

    output = _decode_bytes(completed.stdout) + "\n" + _decode_bytes(completed.stderr)
    return parse_ping_output(ip, output, completed.returncode)


# ---------------------------------------------------------------------------
# TCP 端口探测
# ---------------------------------------------------------------------------

_REFUSED_CODES = frozenset([errno.ECONNREFUSED, 111, 10061])
_TIMEOUT_CODES = frozenset(
    value
    for value in (
        errno.ETIMEDOUT,
        errno.EWOULDBLOCK,
        errno.EAGAIN,
        110,
        10035,  # Windows WSAEWOULDBLOCK：带超时的 connect_ex 超时后可能返回该值
        10060,
        11,
        35,
        36,
    )
    if value is not None
)
_UNREACHABLE_CODES = frozenset(
    value
    for value in (
        getattr(errno, "EHOSTUNREACH", None),
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTDOWN", None),
        113,
        101,
        112,
        10051,
        10064,
        10065,
    )
    if value is not None
)
_ACCESS_CODES = frozenset(
    value for value in (getattr(errno, "EACCES", None), getattr(errno, "EPERM", None), 13, 1, 10013) if value is not None
)
_RESOURCE_CODES = frozenset(
    value
    for value in (
        getattr(errno, "EMFILE", None),
        getattr(errno, "ENFILE", None),
        getattr(errno, "ENOBUFS", None),
        24,
        23,
        105,
        10024,
        10023,
        10055,
    )
    if value is not None
)


def classify_connect_result(code: int) -> Tuple[str, str]:
    """把 connect_ex 返回码归类为 open / closed / filtered / error。"""
    if code == 0:
        return "open", ""
    if code in _REFUSED_CODES:
        return "closed", "防火墙通，但连接被拒绝（端口关闭）"
    if code in _TIMEOUT_CODES:
        return "filtered", "连接超时"
    if code in _UNREACHABLE_CODES:
        return "filtered", "主机或网络不可达"
    if code in _ACCESS_CODES:
        return "error", "权限被拒绝（错误码 {}）".format(code)
    if code in _RESOURCE_CODES:
        return "error", "本机资源不足（错误码 {}）".format(code)
    return "error", "连接错误（错误码 {}）".format(code)


def probe_port(ip: str, port: int, timeout: float = DEFAULT_PORT_TIMEOUT) -> PortResult:
    """对单个 (IP, 端口) 做 TCP connect 探测。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.perf_counter()
    try:
        code = sock.connect_ex((ip, port))
    except socket.timeout:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return PortResult(ip=ip, port=port, status="filtered", latency_ms=latency_ms, detail="连接超时")
    except OSError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        if exc.errno is None:
            return PortResult(ip=ip, port=port, status="error", latency_ms=latency_ms, detail="连接错误: {}".format(exc))
        status, detail = classify_connect_result(exc.errno)
        return PortResult(ip=ip, port=port, status=status, latency_ms=latency_ms, detail=detail)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    status, detail = classify_connect_result(code)
    if status == "open":
        detail = ""
    return PortResult(ip=ip, port=port, status=status, latency_ms=latency_ms, detail=detail)


@lru_cache(maxsize=None)
def guess_service(port: int) -> str:
    """按本机 services 数据库猜测 TCP 服务名，找不到返回空串。"""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# 并发调度
# ---------------------------------------------------------------------------

def _run_pool(
    tasks: Iterable[Tuple],
    worker_fn: Callable[[Tuple], object],
    workers: int,
    cancel_event: threading.Event,
    total: int,
    on_result: Optional[Callable[[object, int, int], None]] = None,
) -> List[object]:
    """有界提交的线程池执行器：同时挂起的 future 数量有上限，避免大任务占满内存。"""
    results = []  # type: List[object]
    task_iter = iter(tasks)
    exhausted = False
    window = max(16, min(4096, workers * 4))
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="nettool")
    pending = set()  # type: set
    try:
        while True:
            while len(pending) < window and not exhausted:
                try:
                    task = next(task_iter)
                except StopIteration:
                    exhausted = True
                    break
                pending.add(executor.submit(worker_fn, task))
            if not pending:
                break
            done, pending = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
            for future in done:
                result = future.result()
                results.append(result)
                if on_result is not None:
                    on_result(result, len(results), total)
    except BaseException:
        cancel_event.set()
        for future in pending:
            future.cancel()
        raise
    finally:
        executor.shutdown(wait=True)
    return results


def run_pings(
    ips: List[str],
    timeout: float,
    count: int,
    workers: int,
    verbose: bool,
    quiet: bool,
    cancel_event: threading.Event,
) -> List[PingResult]:
    total = len(ips)
    milestone = max(1, total // 10)

    def worker(task: Tuple) -> PingResult:
        ip = task[0]
        if cancel_event.is_set():
            return PingResult(ip=ip, status="error", detail="已取消")
        return ping_host(ip, timeout, count)

    def on_result(result: object, completed: int, _total: int) -> None:
        if quiet:
            return
        item = result  # type: PingResult
        if verbose:
            rtt = "-" if item.rtt_ms is None else "{:.2f}".format(item.rtt_ms)
            label = PING_STATUS_LABELS.get(item.status, item.status)
            print(
                "  {} {} {:>9} ms  {}".format(
                    _pad_display(label, 4), _pad_display(item.ip, 15), rtt, item.detail
                ).rstrip()
            )
        elif total >= 40 and (completed % milestone == 0 or completed == total):
            print("  进度 {}/{}".format(completed, total))

    tasks = ((ip,) for ip in ips)
    raw_results = _run_pool(tasks, worker, workers, cancel_event, total, on_result)
    order = {ip: index for index, ip in enumerate(ips)}
    results = [item for item in raw_results if isinstance(item, PingResult)]
    results.sort(key=lambda item: order.get(item.ip, len(order)))
    return results


def run_ports(
    ips: List[str],
    ports: List[int],
    timeout: float,
    workers: int,
    verbose: bool,
    quiet: bool,
    cancel_event: threading.Event,
) -> List[PortResult]:
    total = len(ips) * len(ports)
    milestone = max(1, total // 10)

    def worker(task: Tuple) -> PortResult:
        ip, port = task
        if cancel_event.is_set():
            return PortResult(ip=ip, port=port, status="error", detail="已取消")
        return probe_port(ip, port, timeout)

    def on_result(result: object, completed: int, _total: int) -> None:
        if quiet:
            return
        item = result  # type: PortResult
        if verbose or total >= 200:
            if item.status == "open":
                service = guess_service(item.port)
                suffix = "  ({})".format(service) if service else ""
                print("  [开放] {}:{}{}  耗时 {} ms".format(item.ip, item.port, suffix, _fmt_ms(item.latency_ms)))
        if not verbose and total >= 200 and (completed % milestone == 0 or completed == total):
            print("  进度 {}/{}".format(completed, total))

    tasks = ((ip, port) for ip in ips for port in ports)
    raw_results = _run_pool(tasks, worker, workers, cancel_event, total, on_result)
    order = {ip: index for index, ip in enumerate(ips)}
    results = [item for item in raw_results if isinstance(item, PortResult)]
    results.sort(key=lambda item: (order.get(item.ip, len(order)), item.port))
    return results


# ---------------------------------------------------------------------------
# 汇总与导出
# ---------------------------------------------------------------------------

def _fmt_ms(value: Optional[float]) -> str:
    if value is None:
        return "-"
    return "{:.2f}".format(value)


def build_summaries(
    ips: List[str],
    ping_results: List[PingResult],
    port_results: List[PortResult],
    ping_performed: bool,
    ports: List[int],
    port_performed: bool,
    partial: bool = False,
    ports_probed_by_ip: Optional[Dict[str, int]] = None,
) -> List[Dict[str, object]]:
    """按 IP 汇总结果。

    partial=True 用于取消后的部分结果：未获得 Ping 结果的 IP 标为“未检测”，
    而不是“错误”。ports_probed_by_ip 可指定每个 IP 实际完成的端口探测数
    （缺省时完整任务记为端口总数，保持原有 CLI 行为不变）。
    """
    ping_by_ip = {item.ip: item for item in ping_results}
    open_by_ip = {ip: [] for ip in ips}  # type: Dict[str, List[int]]
    counts_by_ip = {
        ip: {"open": 0, "closed": 0, "filtered": 0, "error": 0} for ip in ips
    }  # type: Dict[str, Dict[str, int]]
    for item in port_results:
        bucket = counts_by_ip.setdefault(item.ip, {"open": 0, "closed": 0, "filtered": 0, "error": 0})
        bucket[item.status] = bucket.get(item.status, 0) + 1
        if item.status == "open":
            open_by_ip.setdefault(item.ip, []).append(item.port)

    summaries = []  # type: List[Dict[str, object]]
    for ip in ips:
        ping = ping_by_ip.get(ip)
        if ping is not None:
            ping_status = ping.status
            ping_label = PING_STATUS_LABELS.get(ping.status, ping.status)
            rtt_ms = ping.rtt_ms
            ping_detail = ping.detail
        elif not ping_performed:
            ping_status, ping_label, rtt_ms, ping_detail = "skipped", PING_STATUS_LABELS["skipped"], None, ""
        elif partial:
            ping_status, ping_label, rtt_ms, ping_detail = (
                "skipped",
                PING_STATUS_LABELS["skipped"],
                None,
                "任务未完成，未探测",
            )
        else:
            ping_status, ping_label, rtt_ms, ping_detail = "error", PING_STATUS_LABELS["error"], None, "未获得 Ping 结果"
        bucket = counts_by_ip.get(ip, {"open": 0, "closed": 0, "filtered": 0, "error": 0})
        open_ports = sorted(open_by_ip.get(ip, []))
        if ports_probed_by_ip is not None:
            ports_probed = int(ports_probed_by_ip.get(ip, 0)) if port_performed else 0
        else:
            ports_probed = len(ports) if port_performed else 0
        summaries.append(
            {
                "ip": ip,
                "ping_status": ping_status,
                "ping_label": ping_label,
                "rtt_ms": rtt_ms,
                "ping_detail": ping_detail,
                "ports_probed": ports_probed,
                "open_ports": open_ports if port_performed else [],
                "open_port_count": bucket.get("open", 0) if port_performed else 0,
                "closed_port_count": bucket.get("closed", 0) if port_performed else 0,
                "filtered_port_count": bucket.get("filtered", 0) if port_performed else 0,
                "port_error_count": bucket.get("error", 0) if port_performed else 0,
            }
        )
    return summaries


def compute_stats(
    ips_count: int,
    ping_results: List[PingResult],
    port_results: List[PortResult],
    summaries: List[Dict[str, object]],
) -> Dict[str, object]:
    ping_counts = {"up": 0, "down": 0, "error": 0, "skipped": 0}
    for item in ping_results:
        ping_counts[item.status] = ping_counts.get(item.status, 0) + 1
    ping_counts["skipped"] = sum(1 for row in summaries if row["ping_status"] == "skipped")
    port_counts = {"open": 0, "closed": 0, "filtered": 0, "error": 0}
    for item in port_results:
        port_counts[item.status] = port_counts.get(item.status, 0) + 1
    return {
        "ips_total": ips_count,
        "ping": ping_counts,
        "ports": port_counts,
        "ips_with_open_ports": sum(1 for row in summaries if row["open_port_count"] > 0),
    }


def ping_to_dict(item: PingResult) -> Dict[str, object]:
    return {
        "ip": item.ip,
        "status": item.status,
        "status_label": PING_STATUS_LABELS.get(item.status, item.status),
        "rtt_ms": item.rtt_ms,
        "detail": item.detail,
    }


def port_to_dict(item: PortResult) -> Dict[str, object]:
    return {
        "ip": item.ip,
        "port": item.port,
        "service": guess_service(item.port),
        "status": item.status,
        "status_label": PORT_STATUS_LABELS.get(item.status, item.status),
        "latency_ms": item.latency_ms,
        "detail": item.detail,
    }


def export_results(
    output_dir: Path,
    payload: Dict[str, object],
    include_csv: bool = True,
    include_json: bool = True,
    include_summary: bool = True,
) -> Dict[str, str]:
    """导出 summary.csv / ping_results.csv / port_results.csv / results.json。

    include_csv / include_json / include_summary 默认为 True（CLI 始终导出全部）；
    GUI 仅导出当前功能的明细 CSV（include_summary=False、include_json=False）。
    """
    config = payload["config"]  # type: Dict[str, object]
    out_dir = Path(output_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {}  # type: Dict[str, str]

    if include_csv:
        if include_summary:
            summary_path = out_dir / "summary.csv"
            with open(str(summary_path), "w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(
                    [
                        "ip",
                        "ping_status",
                        "ping_label",
                        "rtt_ms",
                        "ping_detail",
                        "ports_probed",
                        "open_ports",
                        "open_port_count",
                        "closed_port_count",
                        "filtered_port_count",
                        "port_error_count",
                    ]
                )
                for row in payload["summary"]:  # type: ignore[union-attr]
                    writer.writerow(
                        [
                            row["ip"],
                            row["ping_status"],
                            row["ping_label"],
                            "" if row["rtt_ms"] is None else row["rtt_ms"],
                            row["ping_detail"],
                            row["ports_probed"],
                            ";".join(str(port) for port in row["open_ports"]),
                            row["open_port_count"],
                            row["closed_port_count"],
                            row["filtered_port_count"],
                            row["port_error_count"],
                        ]
                    )
            files["summary_csv"] = str(summary_path.resolve())

        if config.get("ping_performed"):
            ping_path = out_dir / "ping_results.csv"
            with open(str(ping_path), "w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["ip", "status", "status_label", "rtt_ms", "detail"])
                for row in payload["ping_results"]:  # type: ignore[union-attr]
                    writer.writerow(
                        [
                            row["ip"],
                            row["status"],
                            row["status_label"],
                            "" if row["rtt_ms"] is None else row["rtt_ms"],
                            row["detail"],
                        ]
                    )
            files["ping_csv"] = str(ping_path.resolve())

        if config.get("port_scan_performed"):
            port_path = out_dir / "port_results.csv"
            with open(str(port_path), "w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["ip", "port", "service", "status", "status_label", "latency_ms", "detail"])
                for row in payload["port_results"]:  # type: ignore[union-attr]
                    writer.writerow(
                        [
                            row["ip"],
                            row["port"],
                            row["service"],
                            row["status"],
                            row["status_label"],
                            "" if row["latency_ms"] is None else row["latency_ms"],
                            row["detail"],
                        ]
                    )
            files["port_csv"] = str(port_path.resolve())

    if include_json:
        json_path = out_dir / "results.json"
        with open(str(json_path), "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        files["json"] = str(json_path.resolve())
    return files


# ---------------------------------------------------------------------------
# 控制台展示
# ---------------------------------------------------------------------------

def _display_width(text: str) -> int:
    width = 0
    for char in str(text):
        if unicodedata.combining(char):
            continue
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def _truncate_display(text: str, max_width: Optional[int]) -> str:
    value = str(text).replace("\r", " ").replace("\n", " ").strip()
    if max_width is None or _display_width(value) <= max_width:
        return value
    out = []  # type: List[str]
    used = 0
    for char in value:
        char_width = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used + char_width > max_width - 1:
            break
        out.append(char)
        used += char_width
    return "".join(out) + "~"


def _pad_display(text: str, width: int) -> str:
    value = str(text)
    return value + " " * max(0, width - _display_width(value))


def _print_table(headers: List[str], rows: List[List[str]], max_widths: Optional[List[Optional[int]]] = None) -> None:
    if not rows:
        print("  （无）")
        return
    columns = len(headers)
    processed = []  # type: List[List[str]]
    for row in rows:
        cells = []
        for index in range(columns):
            raw = row[index] if index < len(row) else ""
            limit = max_widths[index] if max_widths and index < len(max_widths) else None
            cells.append(_truncate_display(str(raw), limit))
        processed.append(cells)
    widths = [_display_width(header) for header in headers]
    for row in processed:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], _display_width(cell))
    separator = "  "
    print("  " + separator.join(_pad_display(headers[i], widths[i]) for i in range(columns)).rstrip())
    print("  " + separator.join("-" * widths[i] for i in range(columns)))
    for row in processed:
        print("  " + separator.join(_pad_display(row[i], widths[i]) for i in range(columns)).rstrip())


def _print_ping_section(results: List[PingResult]) -> None:
    print("\nPing 结果（共 {} 个 IP）:".format(len(results)))
    rows = [
        [
            item.ip,
            PING_STATUS_LABELS.get(item.status, item.status),
            _fmt_ms(item.rtt_ms),
            item.detail,
        ]
        for item in results
    ]
    _print_table(["IP", "状态", "延迟(ms)", "说明"], rows, [15, 8, 10, 46])
    up = [item.ip for item in results if item.status == "up"]
    down = [item.ip for item in results if item.status == "down"]
    errors = ["{}（{}）".format(item.ip, item.detail) for item in results if item.status == "error"]
    for title, group in (("能 ping 通", up), ("ping 不通", down), ("探测错误", errors)):
        if not group:
            continue
        shown = ", ".join(group[:30])
        suffix = " ...（共 {} 个，完整列表见表格与导出文件）".format(len(group)) if len(group) > 30 else ""
        print("  {} ({}): {}{}".format(title, len(group), shown, suffix))


def _print_port_section(results: List[PortResult], verbose: bool) -> None:
    total = len(results)
    counts = {"open": 0, "closed": 0, "filtered": 0, "error": 0}
    for item in results:
        counts[item.status] = counts.get(item.status, 0) + 1
    print("\nTCP 端口探测结果（共 {} 次探测）:".format(total))
    print(
        "  统计: 开放 {} | 关闭 {} | 超时/过滤 {} | 错误 {}".format(
            counts["open"], counts["closed"], counts["filtered"], counts["error"]
        )
    )
    show_all = verbose or total <= 50
    if show_all:
        rows = [
            [
                item.ip,
                str(item.port),
                guess_service(item.port) or "-",
                PORT_STATUS_LABELS.get(item.status, item.status),
                _fmt_ms(item.latency_ms),
                item.detail,
            ]
            for item in results
        ]
        _print_table(["IP", "端口", "服务", "状态", "耗时(ms)", "说明"], rows, [15, 6, 12, 10, 10, 30])
        return
    open_results = [item for item in results if item.status == "open"]
    if open_results:
        print("  发现开放端口（共 {} 个；完整逐端口明细见 port_results.csv）:".format(len(open_results)))
        rows = [
            [item.ip, str(item.port), guess_service(item.port) or "-", _fmt_ms(item.latency_ms)]
            for item in open_results
        ]
        _print_table(["IP", "端口", "服务", "耗时(ms)"], rows, [15, 6, 12, 10])
    else:
        print("  未发现开放端口（完整逐端口明细见 port_results.csv）。")


def _print_summary_section(
    summaries: List[Dict[str, object]], ping_performed: bool, port_performed: bool
) -> None:
    print("\n汇总:")
    rows = []  # type: List[List[str]]
    for row in summaries:
        if ping_performed:
            ping_text = str(row["ping_label"])
            rtt_text = _fmt_ms(row["rtt_ms"])  # type: ignore[arg-type]
        else:
            ping_text, rtt_text = PING_STATUS_LABELS["skipped"], "-"
        if port_performed:
            open_text = ",".join(str(port) for port in row["open_ports"]) or "-"  # type: ignore[union-attr]
            closed_text = str(row["closed_port_count"])
            filtered_text = str(row["filtered_port_count"])
            error_text = str(row["port_error_count"])
        else:
            open_text = closed_text = filtered_text = error_text = "-"
        rows.append([str(row["ip"]), ping_text, rtt_text, open_text, closed_text, filtered_text, error_text])
    _print_table(
        ["IP", "Ping", "延迟(ms)", "开放端口", "关闭", "超时/过滤", "错误"],
        rows,
        [15, 8, 10, 32, 6, 10, 6],
    )


def _print_quiet_summary(stats: Dict[str, object], ping_performed: bool, port_performed: bool) -> None:
    if ping_performed:
        ping = stats["ping"]  # type: Dict[str, int]
        print(
            "[Ping] 通 {} | 不通 {} | 错误 {}".format(ping.get("up", 0), ping.get("down", 0), ping.get("error", 0))
        )
    if port_performed:
        ports = stats["ports"]  # type: Dict[str, int]
        print(
            "[端口] 开放 {} | 关闭 {} | 超时/过滤 {} | 错误 {} | 有开放端口的 IP {} 个".format(
                ports.get("open", 0),
                ports.get("closed", 0),
                ports.get("filtered", 0),
                ports.get("error", 0),
                stats.get("ips_with_open_ports", 0),
            )
        )


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

def _timeout_type(name: str, maximum: float) -> Callable[[str], float]:
    def parse(value: str) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError("{} 必须是数字（秒）".format(name))
        if not math.isfinite(number) or number <= 0 or number > maximum:
            raise argparse.ArgumentTypeError("{} 必须大于 0 且不超过 {} 秒".format(name, maximum))
        return number

    return parse


def _int_type(name: str, minimum: int, maximum: Optional[int] = None) -> Callable[[str], int]:
    def parse(value: str) -> int:
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise argparse.ArgumentTypeError("{} 必须是整数".format(name))
        if number < minimum or (maximum is not None and number > maximum):
            if maximum is None:
                raise argparse.ArgumentTypeError("{} 必须 >= {}".format(name, minimum))
            raise argparse.ArgumentTypeError("{} 必须在 {}..{} 之间".format(name, minimum, maximum))
        return number

    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network_tool.py",
        description="跨平台网段 Ping + TCP 端口探测工具（Python 3.8+，仅标准库）。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EXAMPLES,
    )
    parser.add_argument(
        "-t",
        "--targets",
        required=True,
        metavar="SPEC",
        help="目标 IPv4：逗号/空格/分号分隔；支持单 IP、CIDR、范围(192.168.1.10-20)、三段简写(192.168.0 = 192.168.0.0/24)及 @文件",
    )
    parser.add_argument(
        "-p",
        "--ports",
        metavar="SPEC",
        help="TCP 端口：逗号/空格/分号分隔；支持单个端口、区间(如 1000-2000)及 @文件；不填则只做 Ping",
    )
    parser.add_argument("--no-ping", action="store_true", help="跳过 Ping，只做端口探测（必须同时提供 -p/--ports）")
    parser.add_argument(
        "--ping-timeout",
        type=_timeout_type("--ping-timeout", 60.0),
        default=DEFAULT_PING_TIMEOUT,
        metavar="SEC",
        help="单次 Ping 超时秒数，0<值<=60（默认 %(default)s；Linux 下会向上取整到整秒）",
    )
    parser.add_argument(
        "--ping-count",
        type=_int_type("--ping-count", 1, 100),
        default=1,
        metavar="N",
        help="每个 IP 发送的 Ping 次数，1..100（默认 %(default)s）",
    )
    parser.add_argument(
        "--ping-workers",
        type=_int_type("--ping-workers", 1, 512),
        default=DEFAULT_PING_WORKERS,
        metavar="N",
        help="Ping 并发数，1..512（默认 %(default)s）",
    )
    parser.add_argument(
        "--port-timeout",
        type=_timeout_type("--port-timeout", 30.0),
        default=DEFAULT_PORT_TIMEOUT,
        metavar="SEC",
        help="单次 TCP 连接超时秒数，0<值<=30（默认 %(default)s）",
    )
    parser.add_argument(
        "--port-workers",
        type=_int_type("--port-workers", 1, 2048),
        default=DEFAULT_PORT_WORKERS,
        metavar="N",
        help="端口探测并发数，1..2048（默认 %(default)s）",
    )
    parser.add_argument(
        "--max-ips",
        type=_int_type("--max-ips", 1),
        default=DEFAULT_MAX_IPS,
        metavar="N",
        help="允许展开的最大 IP 数（默认 %(default)s），防止误输入超大网段",
    )
    parser.add_argument(
        "--max-probes",
        type=_int_type("--max-probes", 0),
        default=DEFAULT_MAX_PROBES,
        metavar="N",
        help="IP×端口组合数上限（默认 %(default)s；设为 0 表示不限制，请谨慎使用）",
    )
    parser.add_argument("-o", "--output", metavar="DIR", help="导出目录（默认 nettool_results/scan_时间戳，已存在则覆盖同名文件）")
    parser.add_argument("-v", "--verbose", action="store_true", help="逐条实时输出 Ping 与所有端口结果")
    parser.add_argument("-q", "--quiet", action="store_true", help="安静模式：不打印明细表，只输出统计与导出路径")
    parser.add_argument("--version", action="version", version="%(prog)s {}".format(VERSION))
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.quiet and args.verbose:
        parser.error("--quiet 与 --verbose 不能同时使用")

    try:
        ips = parse_ips(args.targets, max_ips=args.max_ips)
        port_spec = (args.ports or "").strip()
        ports = parse_ports(port_spec) if port_spec else []  # type: List[int]
        if args.no_ping and not ports:
            raise InputError("已指定 --no-ping 且未提供端口，没有可执行的探测任务")
        total_probes = len(ips) * len(ports)
        if ports and args.max_probes > 0 and total_probes > args.max_probes:
            raise InputError(
                "IP×端口组合共 {} 个，超过上限 {}；请缩小范围，或用 --max-probes 调高（设为 0 表示不限制）".format(
                    total_probes, args.max_probes
                )
            )
    except InputError as exc:
        parser.exit(2, "{}: 参数错误: {}\n".format(TOOL_NAME, exc))

    ping_performed = not args.no_ping
    port_performed = len(ports) > 0
    cancel_event = threading.Event()
    started_wall = datetime.now().astimezone()
    started = time.monotonic()

    if not args.quiet:
        print("=" * 72)
        print("{} v{} - 网段 Ping 与 TCP 端口探测".format(TOOL_NAME, VERSION))
        port_text = "{} 个".format(len(ports)) if port_performed else "0 个（跳过端口扫描）"
        combo_text = "{}".format(total_probes) if port_performed else "-"
        print("目标 IP: {} 个 | 端口: {} | IP×端口组合: {}".format(len(ips), port_text, combo_text))
        ping_text = (
            "Ping 超时 {:.2f}s x {} 次, 并发 {}".format(args.ping_timeout, args.ping_count, args.ping_workers)
            if ping_performed
            else "Ping: 跳过"
        )
        print("{} | 端口超时 {:.2f}s, 并发 {}".format(ping_text, args.port_timeout, args.port_workers))
        print("=" * 72)

    ping_results = []  # type: List[PingResult]
    port_results = []  # type: List[PortResult]
    phase_total = (1 if ping_performed else 0) + (1 if port_performed else 0)
    phase_index = 0
    try:
        if ping_performed:
            phase_index += 1
            if not args.quiet:
                print("\n[{}/{}] Ping 探测中（ICMP，共 {} 个 IP）...".format(phase_index, phase_total, len(ips)))
            ping_results = run_pings(
                ips, args.ping_timeout, args.ping_count, args.ping_workers, args.verbose, args.quiet, cancel_event
            )
            if not args.quiet:
                _print_ping_section(ping_results)
        if port_performed:
            phase_index += 1
            if not args.quiet:
                print(
                    "\n[{}/{}] TCP 端口探测中（{} 个 IP x {} 个端口 = {} 次连接）...".format(
                        phase_index, phase_total, len(ips), len(ports), total_probes
                    )
                )
            port_results = run_ports(
                ips, ports, args.port_timeout, args.port_workers, args.verbose, args.quiet, cancel_event
            )
            if not args.quiet:
                _print_port_section(port_results, args.verbose)
    except KeyboardInterrupt:
        cancel_event.set()
        sys.stdout.write("\n已中断，未完成的结果未导出。\n")
        return 130

    summaries = build_summaries(ips, ping_results, port_results, ping_performed, ports, port_performed)
    stats = compute_stats(len(ips), ping_results, port_results, summaries)
    duration = round(time.monotonic() - started, 2)

    if not args.quiet:
        _print_summary_section(summaries, ping_performed, port_performed)
    else:
        _print_quiet_summary(stats, ping_performed, port_performed)

    payload = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "generated_at": started_wall.isoformat(timespec="seconds"),
        "duration_seconds": duration,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "python": platform.python_version(),
        },
        "config": {
            "targets_input": args.targets,
            "ports_input": port_spec if port_performed else None,
            "ips": ips,
            "ports": ports if port_performed else [],
            "ip_count": len(ips),
            "port_count": len(ports) if port_performed else 0,
            "total_probes": total_probes,
            "ping_performed": ping_performed,
            "port_scan_performed": port_performed,
            "ping_timeout_seconds": args.ping_timeout,
            "ping_count": args.ping_count,
            "ping_workers": args.ping_workers,
            "port_timeout_seconds": args.port_timeout,
            "port_workers": args.port_workers,
        },
        "stats": stats,
        "summary": summaries,
        "ping_results": [ping_to_dict(item) for item in ping_results],
        "port_results": [port_to_dict(item) for item in port_results],
    }

    if args.output:
        output_dir = Path(args.output).expanduser()
    else:
        output_dir = Path("nettool_results") / ("scan_" + started_wall.strftime("%Y%m%d_%H%M%S"))

    try:
        files = export_results(output_dir, payload)
    except OSError as exc:
        sys.stderr.write("导出失败: {}\n".format(exc))
        return 1

    if not args.quiet:
        print("\n汇总统计: 能 ping 通 {} 个 | ping 不通 {} 个 | 错误 {} 个 | 开放端口 {} 个 | 耗时 {:.2f}s".format(
            stats["ping"].get("up", 0),
            stats["ping"].get("down", 0),
            stats["ping"].get("error", 0),
            stats["ports"].get("open", 0),
            duration,
        ))
    print("\n结果已导出:")
    for key in ("summary_csv", "ping_csv", "port_csv", "json"):
        if key in files:
            print("  - {}: {}".format(FILE_LABELS[key], files[key]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
