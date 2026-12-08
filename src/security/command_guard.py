"""Destructive-command interception and SSRF validation.

Design rules:
* Destructive patterns are matched precisely so normal development commands
  (Format-Table, git log --format=%H, Get-ChildItem -Recurse) are never blocked.
* Root-destroying forms are rejected anywhere in the command; single-target
  system commands (format C:, shutdown, diskpart, bcdedit ...) are checked at
  the start of every shell segment, so a string inside a commit message or echo
  is not mistaken for execution.
* URLs are validated by literal IP + DNS resolution against the private /
  link-local / loopback ranges before download and before every redirect hop.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit

from .sandbox import SecurityError


# ---------------------------------------------------------------------------
# Command guard
# ---------------------------------------------------------------------------
_SEGMENT_SPLIT = re.compile(r"[;&|\r\n]+")

_ROOT_TARGET = r"(?:\s|$|;|&|\|)"


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_DESTRUCTIVE_ANYWHERE = [
    (
        _compile(r"\brm\s+(?:-[a-zA-Z]+\s+)+(?:/|/\*|~|\$HOME)(?:\s|$|;|&|\|)"),
        "毁灭性删除（rm -rf / 或 ~）",
    ),
    (
        _compile(r"\brm\s+(?:--no-preserve-root\s+)?(?:-[a-zA-Z]+\s+)+/(?:\s|$|;|&|\|)"),
        "毁灭性删除（rm -rf /）",
    ),
    (
        _compile(r"\b(?:rd|rmdir)\s+/s\s+/q\s+[a-zA-Z]:\\(\s|$|;|&|\|)"),
        "毁灭性删除（rd /s /q 盘符根目录）",
    ),
    (
        _compile(r"\b(?:del|erase)\s+(?:/f\s+)?(?:/s\s+)?(?:/q\s+)?[a-zA-Z]:\\(\s|$|;|&|\|)"),
        "毁灭性删除（del 盘符根目录）",
    ),
]

_SEGMENT_START_BLOCKERS = [
    (_compile(r"^(?:format|format\.com)\s+[a-zA-Z]:"), "格式化磁盘（format C:）"),
    (_compile(r"^format\s+[a-zA-Z]:\\"), "格式化磁盘（format C:\\）"),
    (_compile(r"^(?:Format-Volume|Clear-Disk|Initialize-Disk)\b"), "格式化磁盘（PowerShell 磁盘命令）"),
    (_compile(r"^diskpart\b"), "磁盘分区工具（diskpart）"),
    (_compile(r"^(?:shutdown|Stop-Computer|Restart-Computer)\b"), "系统电源命令"),
    (_compile(r"^reg\s+delete\s+(?:HKLM|HKCU|HKCR|HKU|HKCC)\b"), "破坏性注册表删除"),
    (_compile(r"^bcdedit\b"), "启动配置修改（bcdedit）"),
    (_compile(r"^vssadmin\s+delete\s+shadows\b"), "删除卷影副本（vssadmin）"),
    (_compile(r"^(?:cipher\s+/w|sdelete)\b"), "磁盘擦除工具"),
]


def _segments(command: str) -> list[str]:
    return [segment.strip() for segment in _SEGMENT_SPLIT.split(command) if segment.strip()]


_REMOVE_ITEM = re.compile(r"\bRemove-Item\b", re.IGNORECASE)
_REMOVE_RECURSE = re.compile(r"-Recurse\b", re.IGNORECASE)
_REMOVE_FORCE = re.compile(r"-Force\b", re.IGNORECASE)
_REMOVE_ROOT_TARGET = re.compile(
    r"(?:[a-zA-Z]:\\(?=\s|'|\"|$)|(?:^|\s)/(?=\s|'|\"|$)|(?:^|\s)~(?=\s|'|\"|$)|(?:^|\s)\$HOME(?=\s|'|\"|$))"
)


def _is_remove_item_root(text: str) -> bool:
    if not (_REMOVE_ITEM.search(text) and _REMOVE_RECURSE.search(text) and _REMOVE_FORCE.search(text)):
        return False
    return _REMOVE_ROOT_TARGET.search(text) is not None


def check_command(command: str) -> None:
    """Raise SecurityError when the command matches a destructive pattern."""
    text = (command or "").strip()
    if not text:
        raise SecurityError("命令不能为空")
    if _is_remove_item_root(text):
        raise SecurityError("已拦截高危命令: 毁灭性删除（Remove-Item 盘符根目录 -Recurse -Force）")
    for pattern, reason in _DESTRUCTIVE_ANYWHERE:
        if pattern.search(text):
            raise SecurityError("已拦截高危命令: " + reason)
    for segment in _segments(text):
        probe = segment.lstrip("(").strip()
        for pattern, reason in _SEGMENT_START_BLOCKERS:
            if pattern.search(probe):
                raise SecurityError("已拦截高危命令: " + reason + " -> " + segment[:120])


# ---------------------------------------------------------------------------
# SSRF guard
# ---------------------------------------------------------------------------
_BLOCKED_NETWORKS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::ffff:0:0/96"),
)

_LOCALHOST_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def is_blocked_ip(value: str) -> bool:
    """True for loopback / private / link-local / unspecified / multicast / reserved addresses."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not address.is_global or address.is_multicast or address.is_unspecified:
        return True
    return any(address in network for network in _BLOCKED_NETWORKS)


def resolve_host(host: str) -> set[str]:
    """Resolve every A/AAAA record for a hostname (empty set on failure)."""
    addresses: set[str] = set()
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, OSError):
        return addresses
    for info in infos:
        addresses.add(info[4][0])
    return addresses


@dataclass(frozen=True)
class UrlCheck:
    url: str
    host: str
    addresses: frozenset[str]


def validate_public_url(url: str) -> UrlCheck:
    """Validate scheme/host and reject private / loopback targets.

    DNS is resolved here, so callers must run this via asyncio.to_thread when
    inside an event loop.
    """
    text = (url or "").strip()
    if len(text) > 4096:
        raise SecurityError("URL 过长")
    parts = urlsplit(text)
    if parts.scheme not in {"http", "https"}:
        raise SecurityError("只允许 http/https 下载链接")
    if parts.port not in (None, 80, 443):
        raise SecurityError("仅允许标准 HTTP/HTTPS 端口（80/443），已拒绝端口: " + str(parts.port))
    if not parts.hostname:
        raise SecurityError("URL 缺少主机名")
    if parts.username or parts.password:
        raise SecurityError("URL 不允许包含用户名或密码")
    host = parts.hostname.lower()
    if host in _LOCALHOST_NAMES:
        raise SecurityError("拒绝访问本机地址（SSRF 防护）: " + host)
    if is_blocked_ip(host):
        raise SecurityError("拒绝访问内网/保留地址（SSRF 防护）: " + host)
    addresses = resolve_host(host)
    if not addresses:
        # A literal public IP resolves to itself; anything else failing DNS is refused.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise SecurityError("域名无法解析，已拒绝下载: " + host)
        addresses = {host}
    for address in addresses:
        if is_blocked_ip(address):
            raise SecurityError("域名解析到内网/保留地址（SSRF 防护）: " + host + " -> " + address)
    return UrlCheck(url=text, host=host, addresses=frozenset(addresses))
