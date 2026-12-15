"""Destructive-command interception and SSRF validation.

Design rules:
* Destructive patterns are matched lexically (after normalizing wrappers,
  quotes, paths and flags) so normal development commands (Format-Table,
  git log --format=%H, Get-ChildItem -Recurse) are never blocked while
  bypass attempts (cmd /c, absolute paths, reordered flags, PowerShell aliases
  and flag abbreviations, C:\\* wildcards) are reliably caught.
* URLs are validated by literal IP + DNS resolution against private /
  link-local / loopback / NAT64 ranges before download and before every
  redirect hop.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from .sandbox import SecurityError

# ---------------------------------------------------------------------------
# Command guard
# ---------------------------------------------------------------------------
_SEGMENT_SPLIT = re.compile(r"[;&|\r\n]+")

_DISK_CMD_BLOCKERS = {
    "format-volume": "格式化磁盘（PowerShell 磁盘命令）",
    "clear-disk": "格式化磁盘（PowerShell 磁盘命令）",
    "initialize-disk": "格式化磁盘（PowerShell 磁盘命令）",
    "diskpart": "磁盘分区工具（diskpart）",
    "shutdown": "系统电源命令",
    "stop-computer": "系统电源命令",
    "restart-computer": "系统电源命令",
    "bcdedit": "启动配置修改（bcdedit）",
    "sdelete": "磁盘擦除工具",
}

_WRAPPER_PREFIXES = frozenset({"&", ".", "call", "env", "nohup", "sudo", "command"})
_PWSH_REMOVE_CMDS = frozenset({"remove-item", "ri", "rm", "del", "rd", "rmdir", "erase"})
_ROOT_DRIVE_RE = re.compile(r"^(?:[a-zA-Z]:[/\\]+\*?|[a-zA-Z]:)$")
_MSYS_ROOT_RE = re.compile(r"^/(?:[a-zA-Z](?:/\*?)?|\*)?$")
_REG_HIVES = frozenset({"hklm", "hkcu", "hkcr", "hku", "hkcc"})


def _strip_exe_name(token: str) -> str:
    cleaned = token.strip().strip('"').strip("'")
    name = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name


def _tokenize_segment(segment: str) -> list[str]:
    text = segment.strip().lstrip("(").rstrip(")").strip()
    if not text:
        return []
    try:
        tokens = shlex.split(text, posix=False)
    except ValueError:
        tokens = text.split()
    return [tok.strip('"').strip("'") for tok in tokens if tok.strip('"').strip("'")]


def _unwrap_tokens(tokens: list[str]) -> list[str]:
    """Strip common shell wrapper prefixes (cmd /c, & , env, call) to inspect the real command."""
    idx = 0
    while idx < len(tokens):
        low = _strip_exe_name(tokens[idx])
        if low in _WRAPPER_PREFIXES:
            idx += 1
            continue
        if low == "cmd" and idx + 1 < len(tokens) and tokens[idx + 1].lower() in {"/c", "/k"}:
            idx += 2
            continue
        break
    return tokens[idx:]


def _is_root_target(token: str) -> bool:
    t = token.strip().strip('"').strip("'")
    if not t:
        return False
    low = t.lower()
    if low in {"/", "/*", "~", "~/", "$home", "${home}", "$env:userprofile", "%userprofile%"}:
        return True
    if _ROOT_DRIVE_RE.match(t) or _MSYS_ROOT_RE.match(t):
        return True
    return False


def _is_recursive_flag(token: str) -> bool:
    low = token.lower()
    if low in {"/s", "--recursive"}:
        return True
    if low.startswith("-") and not low.startswith("--") and len(low) >= 2:
        # PowerShell abbreviation (-r, -rec, -recurse) or POSIX combined short flags (-rf, -r)
        if "-recurse".startswith(low):
            return True
        if "r" in low[1:] and low[1:].isalpha():
            return True
    return False


def _is_force_flag(token: str) -> bool:
    low = token.lower()
    if low in {"/f", "/q", "--force"}:
        return True
    if low.startswith("-") and not low.startswith("--") and len(low) >= 2:
        if "-force".startswith(low) and len(low) >= 3:
            return True
        if "f" in low[1:] and low[1:].isalpha():
            return True
    return False


def _check_segment_tokens(tokens: list[str], raw_segment: str) -> None:
    tokens = _unwrap_tokens(tokens)
    if not tokens:
        return
    cmd = _strip_exe_name(tokens[0])
    args = tokens[1:]

    # Direct single-command destructive blockers
    if cmd in _DISK_CMD_BLOCKERS:
        raise SecurityError("已拦截高危命令: " + _DISK_CMD_BLOCKERS[cmd] + " -> " + raw_segment[:120])

    # format C: / format.com C:
    if cmd == "format" and args and re.match(r"^[a-zA-Z]:", args[0]):
        raise SecurityError("已拦截高危命令: 格式化磁盘（format " + args[0] + "）")

    # reg delete HKLM/HKCU/...
    if cmd == "reg" and len(args) >= 2 and args[0].lower() == "delete":
        hive = args[1].split("\\", 1)[0].split("/", 1)[0].lower()
        if hive in _REG_HIVES:
            raise SecurityError("已拦截高危命令: 破坏性注册表删除 -> " + raw_segment[:120])

    # vssadmin delete shadows
    if cmd == "vssadmin" and len(args) >= 2 and args[0].lower() == "delete" and args[1].lower() == "shadows":
        raise SecurityError("已拦截高危命令: 删除卷影副本（vssadmin）")

    # cipher /w
    if cmd == "cipher" and any(a.lower().startswith("/w") for a in args):
        raise SecurityError("已拦截高危命令: 磁盘擦除工具（cipher /w）")

    # Destructive root deletion: rm / rd / rmdir / del / erase / Remove-Item / ri
    if cmd in _PWSH_REMOVE_CMDS:
        has_recurse = any(_is_recursive_flag(a) for a in args)
        has_force = any(_is_force_flag(a) for a in args)
        has_root = any(_is_root_target(a) for a in args)
        # Skip flag values only if a flag explicitly takes a path: check every arg token for root target
        if cmd == "rm":
            if has_recurse and has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（rm 根目录或主目录）")
        elif cmd in {"rd", "rmdir"}:
            if has_recurse and has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（rd/rmdir 根目录）")
        elif cmd in {"del", "erase"}:
            if has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（del/erase 盘符根目录）")
        elif cmd in {"remove-item", "ri"}:
            if has_recurse and has_force and has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（Remove-Item 根目录 -Recurse -Force）")


def _segments(command: str) -> list[str]:
    return [segment.strip() for segment in _SEGMENT_SPLIT.split(command) if segment.strip()]


def check_command(command: str) -> None:
    """Raise SecurityError when the command matches a destructive pattern."""
    text = (command or "").strip()
    if not text:
        raise SecurityError("命令不能为空")
    for segment in _segments(text):
        tokens = _tokenize_segment(segment)
        _check_segment_tokens(tokens, segment)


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
    ipaddress.ip_network("64:ff9b::/96"),   # NAT64 well-known prefix (RFC 6052)
    ipaddress.ip_network("64:ff9b:1::/48"), # NAT64 local-use prefix (RFC 8215)
)

_LOCALHOST_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def is_blocked_ip(value: str) -> bool:
    """True for loopback / private / link-local / unspecified / multicast / reserved / NAT64 addresses."""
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
        addresses.add(str(info[4][0]))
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
    try:
        port = parts.port
    except ValueError as exc:
        raise SecurityError("URL 端口无效") from exc
    if port not in (None, 80, 443):
        raise SecurityError("仅允许标准 HTTP/HTTPS 端口（80/443），已拒绝端口: " + str(port))
    if not parts.hostname:
        raise SecurityError("URL 缺少主机名")
    if parts.username or parts.password:
        raise SecurityError("URL 不允许包含用户名或密码")
    host = parts.hostname.lower().rstrip(".")
    if host in _LOCALHOST_NAMES:
        raise SecurityError("拒绝访问本机地址（SSRF 防护）: " + host)
    if is_blocked_ip(host):
        raise SecurityError("拒绝访问内网/保留地址（SSRF 防护）: " + host)
    addresses = resolve_host(host)
    if not addresses:
        # A literal public IP resolves to itself; anything else failing DNS is refused.
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise SecurityError("域名无法解析，已拒绝下载: " + host) from exc
        addresses = {host}
    for address in addresses:
        if is_blocked_ip(address):
            raise SecurityError("域名解析到内网/保留地址（SSRF 防护）: " + host + " -> " + address)
    return UrlCheck(url=text, host=host, addresses=frozenset(addresses))
