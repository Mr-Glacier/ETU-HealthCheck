# -*- coding: utf-8 -*-
"""安全相关工具：SSRF 校验、密码哈希、凭据加解密、邮箱与头校验。

设计原则：
- 任何用户输入在进入数据库或发起网络请求前，都必须经过本模块的校验。
- 不使用 eval/exec，不做字符串拼接 SQL，不信任任何客户端传入的排序字段。
"""

import ipaddress
import re
import socket
from typing import Dict, List, Union
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings

_hasher = PasswordHasher()

# ---- 常见内网/特殊地址段，用于阻断 SSRF ----
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]

# 请求头黑名单：由服务端发起请求时不允许客户端覆盖的头
BLOCKED_HEADERS = {
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
}

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")

# 头注入防护：值中不允许出现 CR/LF
_HEADER_VALUE_RE = re.compile(r"^[\x20-\x7e\u4e00-\u9fa5]*$")


class SecurityError(Exception):
    """安全校验失败，调用方应转换为 400/403 响应。"""


# --------------------------------------------------------------------------
# 密码哈希
# --------------------------------------------------------------------------
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        _hasher.verify(password_hash, password)
        return True
    except (VerifyMismatchError, VerificationError, InvalidHash):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHash:
        return True


# --------------------------------------------------------------------------
# 凭据加解密（Fernet，主密钥来自环境变量）
# --------------------------------------------------------------------------
def _fernet() -> Fernet:
    key = settings.fernet_key
    if not key:
        raise SecurityError("FERNET_KEY 未配置，无法加解密凭据")
    try:
        return Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise SecurityError("FERNET_KEY 格式非法") from exc


def encrypt_secret(plaintext: str) -> str:
    if plaintext is None:
        raise SecurityError("待加密内容为空")
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise SecurityError("凭据解密失败，密钥可能已变更") from exc


# --------------------------------------------------------------------------
# 邮箱校验
# --------------------------------------------------------------------------
def is_valid_email(email: str) -> bool:
    if not email or len(email) > 254:
        return False
    if not _EMAIL_RE.match(email):
        return False
    local = email.rsplit("@", 1)[0]
    return len(local) <= 64 and ".." not in local


def sanitize_email(email: str) -> str:
    """规范化并校验邮箱，同时防止邮件头注入。"""
    value = (email or "").strip()
    if "\r" in value or "\n" in value:
        raise SecurityError("邮箱包含非法字符")
    if not is_valid_email(value):
        raise SecurityError(f"邮箱格式非法: {value}")
    return value


# --------------------------------------------------------------------------
# 请求头校验
# --------------------------------------------------------------------------
def sanitize_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """过滤敏感头，阻断头注入。"""
    if not headers:
        return {}
    cleaned = {}
    for raw_key, raw_value in headers.items():
        key = str(raw_key).strip()
        if not key or not re.match(r"^[A-Za-z0-9\-_]+$", key):
            raise SecurityError(f"非法的请求头名称: {key}")
        if key.lower() in BLOCKED_HEADERS:
            raise SecurityError(f"不允许自定义请求头: {key}")
        value = "" if raw_value is None else str(raw_value)
        if "\r" in value or "\n" in value:
            raise SecurityError(f"请求头 {key} 含有非法字符")
        if len(value) > 4096:
            raise SecurityError(f"请求头 {key} 过长")
        cleaned[key] = value
    return cleaned


# --------------------------------------------------------------------------
# SSRF 校验
# --------------------------------------------------------------------------
def _host_is_allowed(host: str, allowlist: List[str]) -> bool:
    """空白名单表示不限制域名（仍会做内网 IP 阻断）。"""
    if not allowlist:
        return True
    host = host.lower()
    for pattern in allowlist:
        pattern = pattern.strip().lower()
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if host.endswith(suffix) and host != suffix[1:]:
                return True
        elif host == pattern:
            return True
    return False


def _resolve_and_check_ip(host: str) -> List[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """解析主机名并确保所有解析结果都不是内网地址（防 DNS rebinding）。"""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SecurityError(f"域名解析失败: {host}") from exc

    addresses = []
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        addresses.append(ip)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise SecurityError(f"目标地址指向内网或保留网段，已阻止: {addr}")
        for net in _BLOCKED_NETWORKS:
            if ip in net:
                raise SecurityError(f"目标地址指向内网或保留网段，已阻止: {addr}")
    if not addresses:
        raise SecurityError(f"域名未解析到有效地址: {host}")
    return addresses


def validate_probe_url(url: str, allowlist: List[str]) -> str:
    """校验探针 URL。返回规范化后的 URL。

    - 仅允许 http/https
    - 域名需在白名单内（白名单为空时不限制）
    - 解析后的 IP 不得指向内网/保留网段
    """
    if not url or len(url) > 2048:
        raise SecurityError("URL 为空或过长")

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SecurityError("URL 仅支持 http 与 https 协议")
    if not parsed.hostname:
        raise SecurityError("URL 缺少主机名")
    if parsed.username or parsed.password:
        raise SecurityError("URL 不允许携带用户名密码")

    host = parsed.hostname
    if not _host_is_allowed(host, allowlist):
        raise SecurityError(f"域名不在白名单内: {host}")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SecurityError("URL 端口非法") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SecurityError("URL 端口非法")

    _resolve_and_check_ip(host)

    # 仅保留 http/https scheme + netloc + path/query，去掉 fragment
    return parsed._replace(fragment="").geturl()


def is_header_value_safe(value: str) -> bool:
    return bool(_HEADER_VALUE_RE.match(value or ""))
