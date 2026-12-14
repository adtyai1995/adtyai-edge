#!/usr/bin/env python3
"""Synchronize ADTY AI stateless mainland edge Nginx configuration and certificates from origin.

Stdlib-only Python 3 script run by entrypoint.sh.
Fetches GET /api/adty/internal/edge/manifest using X-Adty-Edge-Token + ETag/304,
validates hostnames and anti-mass-deletion invariants, stages certificates (0644/0600)
and Nginx snippets in a temporary directory, pre-validates with `nginx -t -c` before
touching live files, atomically swaps configs into place, validates/reloads Nginx
(rolling back cleanly with preserved 0755 directory permissions on error).
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import http.client
import ipaddress
import json
import math
import os
import pathlib
import re
import select
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
RFC2606_RESERVED_TLDS = frozenset({"invalid", "example", "test", "localhost"})
DEFAULT_API_SUBDOMAIN_LABEL_RE = re.compile(r"^api-s[0-9]+(?:-[0-9]+)?$")
EDGE_PROBE_SUBDOMAIN_LABEL = "adty-edge-probe"
DEFAULT_RO_DIR = "/etc/nginx/adty-edge-ro"
DEFAULT_CONF_DIR = "/run/adty-edge"
MANAGED_TOP_FILES = ("stream-map.conf", "http80-hosts.conf", "origin-upstream.conf")

MAX_MANIFEST_BYTES = 16 * 1024 * 1024
NGINX_CMD_TIMEOUT_SECONDS = 15

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _warn(message: str) -> None:
    print(f"adty-edge-sync: WARNING: {message}", file=sys.stderr)


class SyncError(RuntimeError):
    """Raised when manifest fetch, validation, or Nginx reload fails."""


def _parse_env_int(src: dict[str, str], key: str, default: str, *, minimum: int) -> int:
    raw = src.get(key, default).strip() or default
    try:
        value = int(raw)
    except ValueError as exc:
        raise SyncError(f"Invalid integer for {key}: {raw!r}") from exc
    return max(minimum, value)


def _parse_env_float(src: dict[str, str], key: str, default: str) -> float:
    raw = src.get(key, default).strip() or default
    try:
        return float(raw)
    except ValueError as exc:
        raise SyncError(f"Invalid float for {key}: {raw!r}") from exc


@dataclass
class EdgeConfig:
    manifest_url: str
    edge_token: str
    conf_dir: pathlib.Path
    origin_connect_ip: str = ""
    ro_dir: pathlib.Path = pathlib.Path(DEFAULT_RO_DIR)
    origin_ca_file: str = ""
    nginx_bin: str = "nginx"
    nginx_conf: pathlib.Path = pathlib.Path("/etc/nginx/nginx.conf")
    nginx_pid_file: pathlib.Path = pathlib.Path("/run/nginx.pid")
    nginx_reload_cmd: str = "nginx -s reload"
    cert_retention_days: int = 7
    min_drop_ratio: float = 0.5
    allow_mass_drop: bool = False
    http_timeout: int = 20
    mainland_host: str = ""
    edge_node_ips: tuple[str, ...] = ()
    origin_client_cert_file: str = ""
    origin_client_key_file: str = ""

    def __post_init__(self) -> None:
        client_files = (self.origin_client_cert_file, self.origin_client_key_file)
        if any(client_files) and not all(client_files):
            raise SyncError("ORIGIN_CLIENT_CERT_FILE and ORIGIN_CLIENT_KEY_FILE must be set together")
        # Keep configured paths literal when Nginx reads them in TLS directives.
        if any(path and not re.fullmatch(r"/[A-Za-z0-9_./-]+", path) for path in client_files):
            raise SyncError("Origin client certificate and key require plain absolute file paths")
        if not math.isfinite(self.min_drop_ratio) or not (0.0 < self.min_drop_ratio <= 1.0):
            raise SyncError(
                f"MIN_DROP_RATIO must be in (0, 1], got {self.min_drop_ratio!r}"
            )
        self.origin_connect_ip = validate_connect_host(self.origin_connect_ip)
        self.mainland_host = self.mainland_host.strip().lower().rstrip(".")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "EdgeConfig":
        src = os.environ if env is None else env
        manifest_url = src.get("ORIGIN_MANIFEST_URL", "").strip()
        edge_token = src.get("EDGE_TOKEN", "").strip()
        origin_connect_ip = src.get("ORIGIN_CONNECT_IP", "").strip()
        if not manifest_url:
            raise SyncError("ORIGIN_MANIFEST_URL is required")
        if not edge_token:
            raise SyncError("EDGE_TOKEN is required")
        if not origin_connect_ip:
            raise SyncError(
                "ORIGIN_CONNECT_IP is required and must be a global public IPv4/IPv6 address"
            )
        raw_edge_ips = (src.get("EDGE_NODE_IPS") or src.get("EDGE_NODE_IP") or "").strip()
        env_edge_ips = tuple(
            tok for tok in re.split(r"[\s,;]+", raw_edge_ips) if tok
        )
        mainland_host = (
            src.get("MAINLAND_HOST") or src.get("DOMAIN_MAINLAND_TARGET") or ""
        ).strip()
        return cls(
            manifest_url=manifest_url,
            edge_token=edge_token,
            conf_dir=pathlib.Path(
                src.get("EDGE_CONF_DIR", DEFAULT_CONF_DIR).strip() or DEFAULT_CONF_DIR
            ),
            ro_dir=pathlib.Path(
                src.get("EDGE_RO_DIR", DEFAULT_RO_DIR).strip() or DEFAULT_RO_DIR
            ),
            origin_connect_ip=origin_connect_ip,
            origin_ca_file=src.get("ORIGIN_CA_FILE", "").strip(),
            origin_client_cert_file=src.get("ORIGIN_CLIENT_CERT_FILE", "").strip(),
            origin_client_key_file=src.get("ORIGIN_CLIENT_KEY_FILE", "").strip(),
            nginx_bin=src.get("NGINX_BIN", "nginx").strip() or "nginx",
            nginx_conf=pathlib.Path(
                src.get("NGINX_CONF", "/etc/nginx/nginx.conf").strip() or "/etc/nginx/nginx.conf"
            ),
            nginx_pid_file=pathlib.Path(src.get("NGINX_PID_FILE", "/run/nginx.pid").strip() or "/run/nginx.pid"),
            nginx_reload_cmd=src.get("NGINX_RELOAD_CMD", "nginx -s reload").strip()
            or "nginx -s reload",
            cert_retention_days=_parse_env_int(src, "CERT_RETENTION_DAYS", "7", minimum=1),
            min_drop_ratio=_parse_env_float(src, "MIN_DROP_RATIO", "0.5"),
            allow_mass_drop=src.get("ALLOW_MASS_DROP", "").strip() in {"1", "true", "yes"},
            http_timeout=_parse_env_int(src, "HTTP_TIMEOUT", "20", minimum=5),
            mainland_host=mainland_host,
            edge_node_ips=env_edge_ips,
        )


def _is_reserved_placeholder_host(host: str) -> bool:
    normalized = host.strip().lower().rstrip(".")
    if not normalized:
        return False
    tld = normalized.rsplit(".", 1)[-1]
    return tld in RFC2606_RESERVED_TLDS


def _canonical_ip(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_public_global_ip(ip: IPAddress) -> bool:
    target = _canonical_ip(ip)
    return (
        target.is_global
        and not target.is_private
        and not target.is_loopback
        and not target.is_link_local
        and not target.is_multicast
        and not target.is_reserved
        and not target.is_unspecified
    )


def _parse_ip_literal(raw: str) -> IPAddress | None:
    value = raw.strip()
    if not value:
        return None
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1]
        try:
            parsed = ipaddress.ip_address(inner)
        except ValueError:
            return None
        return parsed if isinstance(parsed, ipaddress.IPv6Address) else None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _parse_ip_collection(raw: Any) -> set[IPAddress]:
    tokens: list[str] = []
    if raw is None:
        return set()
    if isinstance(raw, str):
        tokens.extend(tok for tok in re.split(r"[\s,;]+", raw.strip()) if tok)
    elif isinstance(raw, (list, tuple, set)):
        for entry in raw:
            if isinstance(entry, str):
                tokens.extend(tok for tok in re.split(r"[\s,;]+", entry.strip()) if tok)
    result: set[IPAddress] = set()
    for tok in tokens:
        ip = _parse_ip_literal(tok)
        if ip is not None:
            result.add(_canonical_ip(ip))
    return result


def _resolve_host_ips(host: str) -> set[IPAddress]:
    resolved: set[IPAddress] = set()
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return resolved
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        addr = str(sockaddr[0]).split("%", 1)[0]
        ip = _parse_ip_literal(addr)
        if ip is not None:
            resolved.add(_canonical_ip(ip))
    return resolved


def validate_hostname(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if not host or len(host) > 253 or not HOSTNAME_RE.match(host):
        raise SyncError(f"Invalid hostname in manifest: {raw!r}")
    if _is_reserved_placeholder_host(host):
        raise SyncError(f"Reserved RFC 2606 placeholder hostname rejected: {raw!r}")
    return host


def validate_connect_host(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise SyncError(
            "ORIGIN_CONNECT_IP is required and must be a global public IPv4/IPv6 address"
        )
    ip = _parse_ip_literal(value)
    if ip is None:
        raise SyncError(
            f"ORIGIN_CONNECT_IP must be a single valid IPv4/IPv6 literal (hostnames are forbidden): {raw!r}"
        )
    if not _is_public_global_ip(ip):
        raise SyncError(
            f"ORIGIN_CONNECT_IP must be a global public IP address (rejected non-public IP): {raw!r}"
        )
    if isinstance(ip, ipaddress.IPv6Address):
        return f"[{ip.compressed}]"
    return ip.compressed


def _validate_passthrough_target(
    raw_target: str,
    *,
    mainland_targets: set[str],
    edge_node_ips: set[IPAddress],
    origin_ip: IPAddress | None,
    source_host: str = "",
    unresolved_hosts: set[str] | None = None,
) -> tuple[str | None, str | None]:
    raw = raw_target.strip()
    if not raw:
        return None, "empty passthrough target"

    ip = _parse_ip_literal(raw)
    if ip is not None:
        if not _is_public_global_ip(ip):
            return None, f"passthrough target {raw!r} is not a global public IP address"
        canon = _canonical_ip(ip)
        if canon in edge_node_ips:
            return None, f"passthrough target {raw!r} matches edge_node_ips (loop rejected)"
        if origin_ip is not None and canon == origin_ip:
            return None, f"passthrough target {raw!r} matches origin_connect_ip (rejected)"
        formatted = f"[{ip.compressed}]" if isinstance(ip, ipaddress.IPv6Address) else ip.compressed
        return formatted, None

    host = validate_hostname(raw)
    if host in mainland_targets:
        return None, f"passthrough target {host!r} equals mainland_target (loop rejected)"
    if source_host and host == source_host:
        return None, f"passthrough target {host!r} equals domain hostname itself (self-loop rejected)"
    resolved = _resolve_host_ips(host)
    if not resolved:
        if unresolved_hosts is not None:
            unresolved_hosts.add(host)
        return None, f"passthrough target {host!r} did not resolve to any address"
    for rip in resolved:
        if edge_node_ips and rip in edge_node_ips:
            return (
                None,
                f"passthrough target {host!r} resolves to edge node IP {rip.compressed} (loop rejected)",
            )
        if not _is_public_global_ip(rip):
            return (
                None,
                f"passthrough target {host!r} resolves to non-public IP {rip.compressed} (rejected)",
            )
        if origin_ip is not None and rip == origin_ip:
            return (
                None,
                f"passthrough target {host!r} resolves to origin_connect_ip {rip.compressed} (rejected)",
            )
    return host, None


def escape_nginx_regex(text: str) -> str:
    return re.escape(text)


def safe_file_slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]", "_", name.lower()).strip("._") or "cert"
    # Keep generated names short enough for the staging tree on Windows.  The
    # hostname itself may legally be 253 bytes, while the staging directory
    # already consumes part of Windows' path budget.  A stable digest keeps
    # distinct long hostnames from colliding without leaking the full name into
    # the filename.
    if len(slug) > 96:
        digest = hashlib.sha256(name.lower().encode("utf-8")).hexdigest()[:16]
        slug = f"{slug[:79].rstrip('._')}_{digest}"
    return slug


def parse_rejected_hosts(raw_entries: Any) -> tuple[str, ...]:
    if raw_entries is None:
        return ()
    if not isinstance(raw_entries, list):
        raise SyncError("manifest.rejected_hosts must be a list")

    exact_hosts: list[str] = []
    seen: set[str] = set()
    for raw in raw_entries:
        if not isinstance(raw, str):
            raise SyncError(f"Invalid rejected_hosts entry: {raw!r}")
        val = raw.strip()
        if not val:
            continue
        host = validate_hostname(val)
        if host not in seen:
            seen.add(host)
            exact_hosts.append(host)
    return tuple(exact_hosts)


def is_rejected_host(host: str, rejected_exact: set[str], platform_roots: set[str]) -> bool:
    if host in rejected_exact:
        return True
    first_label, _, remainder = host.partition(".")
    return remainder in platform_roots and bool(DEFAULT_API_SUBDOMAIN_LABEL_RE.match(first_label))


class DirectHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials an explicit IP while sending the URL hostname as TLS SNI."""

    def __init__(
        self,
        host: str,
        port: int,
        connect_host: str,
        timeout: int,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._connect_host = connect_host.strip("[]")

    def connect(self) -> None:
        sock = socket.create_connection((self._connect_host, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def fetch_manifest(cfg: EdgeConfig, etag: str = "") -> tuple[int, str, dict[str, Any] | None]:
    parsed = urllib.parse.urlparse(cfg.manifest_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise SyncError("ORIGIN_MANIFEST_URL must be an https:// URL")
    if _is_reserved_placeholder_host(parsed.hostname):
        raise SyncError(
            f"ORIGIN_MANIFEST_URL uses reserved RFC 2606 placeholder hostname: {parsed.hostname!r}"
        )
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise SyncError(f"ORIGIN_MANIFEST_URL has invalid port: {cfg.manifest_url!r}") from exc
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    ssl_ctx = ssl.create_default_context()
    if cfg.origin_ca_file:
        ssl_ctx.load_verify_locations(cafile=cfg.origin_ca_file)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cfg.origin_client_cert_file:
        try:
            ssl_ctx.load_cert_chain(
                certfile=cfg.origin_client_cert_file,
                keyfile=cfg.origin_client_key_file,
                password=lambda: b"",
            )
        except (OSError, ValueError) as exc:
            raise SyncError("Unable to load unencrypted origin client certificate and key") from exc

    connect_host = validate_connect_host(cfg.origin_connect_ip)
    conn: http.client.HTTPSConnection = DirectHTTPSConnection(
        host=parsed.hostname,
        port=port,
        connect_host=connect_host,
        timeout=cfg.http_timeout,
        context=ssl_ctx,
    )

    headers = {
        "Host": parsed.netloc,
        "X-Adty-Edge-Token": cfg.edge_token,
        "Accept": "application/json",
        "User-Agent": "adty-edge-sync/3.0",
    }
    if etag:
        headers["If-None-Match"] = etag

    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        raw_content_length = (resp.getheader("Content-Length") or "").strip()
        if raw_content_length:
            try:
                content_length = int(raw_content_length)
            except ValueError:
                content_length = -1
            if content_length > MAX_MANIFEST_BYTES:
                raise SyncError(
                    f"Manifest response Content-Length {content_length} exceeds {MAX_MANIFEST_BYTES} bytes limit"
                )
        body = resp.read(MAX_MANIFEST_BYTES + 1)
        if len(body) > MAX_MANIFEST_BYTES:
            raise SyncError(
                f"Manifest response exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)"
            )
        resp_etag = (resp.getheader("ETag") or "").strip()
        if resp.status == 304:
            return 304, resp_etag or etag, None
        # A non-200 response may still carry a contradictory API envelope.
        # Pass JSON objects to run_sync so it can classify status and body together.
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception as exc:
            if resp.status != 200:
                raise SyncError(f"Manifest request failed with HTTP {resp.status}") from None
            raise SyncError(f"Manifest response is not valid JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise SyncError("Manifest JSON must be an object")
        return resp.status, resp_etag, payload
    finally:
        conn.close()


def collect_manifest_wildcard_roots(manifest: dict[str, Any]) -> list[str]:
    if not bool(manifest.get("edge_mainland_enabled", False)):
        return []
    platform_roots = {
        validate_hostname(str(r))
        for r in (manifest.get("platform_root_domains") or [])
        if str(r).strip()
    }
    ready_roots: set[str] = set()
    for wc in manifest.get("wildcard_certs") or []:
        root = validate_hostname(str(wc.get("root_domain") or ""))
        cert_pem = str(wc.get("cert_pem") or "").strip()
        key_pem = str(wc.get("key_pem") or "").strip()
        if cert_pem and key_pem and (not platform_roots or root in platform_roots):
            ready_roots.add(root)
    return sorted(ready_roots)


def count_manifest_wildcards(manifest: dict[str, Any]) -> int:
    return len(collect_manifest_wildcard_roots(manifest))


def _manifest_allows_wildcard_degradation(
    cfg: EdgeConfig,
    manifest: dict[str, Any],
    prev_wildcard_roots: set[str] | None = None,
    prev_wildcard_count: int = 0,
) -> bool:
    """Return True only when the manifest explicitly declares every previously active
    wildcard root degraded AND provides a validated anti-loop passthrough_cf fallback target."""
    platform_roots = {
        validate_hostname(str(r))
        for r in (manifest.get("platform_root_domains") or [])
        if str(r).strip()
    }
    raw_degraded = manifest.get("wildcard_degraded_roots")
    if not platform_roots or not isinstance(raw_degraded, list) or not raw_degraded:
        return False
    degraded_roots = {
        validate_hostname(str(r))
        for r in raw_degraded
        if str(r).strip()
    }
    if prev_wildcard_roots:
        if not prev_wildcard_roots.issubset(degraded_roots):
            return False
    else:
        if not degraded_roots.issubset(platform_roots) or len(degraded_roots) < max(1, prev_wildcard_count):
            return False

    raw_fallback = str(manifest.get("fallback_origin") or "").strip()
    fallback_origin = validate_hostname(raw_fallback) if raw_fallback else ""
    raw_cf_target = str(manifest.get("cloudflare_cname_target") or "").strip() or fallback_origin
    if not raw_cf_target:
        return False
    origin_upstream_host = validate_connect_host(cfg.origin_connect_ip)
    origin_ip_parsed = _parse_ip_literal(origin_upstream_host)
    origin_ip = _canonical_ip(origin_ip_parsed) if origin_ip_parsed is not None else None

    mainland_targets: set[str] = set()
    for raw_mt in (
        manifest.get("mainland_target"),
        manifest.get("domain_mainland_target"),
        cfg.mainland_host,
    ):
        if isinstance(raw_mt, str):
            norm_mt = raw_mt.strip().lower().rstrip(".")
            if norm_mt:
                mainland_targets.add(norm_mt)
    edge_node_ips: set[IPAddress] = set()
    edge_node_ips.update(_parse_ip_collection(manifest.get("edge_node_ips")))
    edge_node_ips.update(_parse_ip_collection(manifest.get("edge_node_ip")))
    edge_node_ips.update(_parse_ip_collection(cfg.edge_node_ips))

    target, reject_reason = _validate_passthrough_target(
        raw_cf_target,
        mainland_targets=mainland_targets,
        edge_node_ips=edge_node_ips,
        origin_ip=origin_ip,
    )
    return target is not None and reject_reason is None


def check_mass_drop(
    cfg: EdgeConfig,
    manifest: dict[str, Any],
    prev_count: int,
    active_count: int,
    prev_wildcard_count: int = 0,
    active_wildcard_count: int = 0,
    prev_wildcard_roots: set[str] | None = None,
) -> None:
    if not bool(manifest.get("edge_mainland_enabled", False)) or cfg.allow_mass_drop:
        return
    if prev_wildcard_count > 0 and active_wildcard_count == 0:
        if not _manifest_allows_wildcard_degradation(
            cfg,
            manifest,
            prev_wildcard_roots=prev_wildcard_roots,
            prev_wildcard_count=prev_wildcard_count,
        ):
            raise SyncError(
                f"Refusing wildcard certificate drop from {prev_wildcard_count} to 0; "
                "set ALLOW_MASS_DROP=1 to override"
            )
    if prev_count >= 10 and active_count / prev_count < cfg.min_drop_ratio:
        raise SyncError(
            f"Refusing mass domain drop from {prev_count} to {active_count}; "
            "set ALLOW_MASS_DROP=1 to override"
        )


def _extract_main_site_host(manifest: dict[str, Any]) -> str:
    raw = manifest.get("main_site_host")
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise SyncError(f"manifest.main_site_host must be a string, got {type(raw).__name__}")
    return validate_hostname(raw) if raw.strip() else ""


def _parse_platform_subdomains(raw_subdomains: Any) -> list[str]:
    if raw_subdomains is None:
        return []
    if not isinstance(raw_subdomains, list):
        raise SyncError("manifest.platform_subdomains must be a list")
    result: list[str] = []
    seen: set[str] = set()
    for entry in raw_subdomains:
        if not isinstance(entry, str):
            raise SyncError(f"Invalid platform_subdomains entry: {entry!r}")
        raw_host = entry.strip()
        if not raw_host:
            continue
        host = validate_hostname(raw_host)
        if host not in seen:
            seen.add(host)
            result.append(host)
    result.sort()
    return result


def _use_subdomain_allowlist(manifest: dict[str, Any], platform_subdomains: list[str]) -> bool:
    raw_enforced = manifest.get("platform_subdomains_enforced")
    if raw_enforced is not None and not isinstance(raw_enforced, bool):
        raise SyncError("manifest.platform_subdomains_enforced must be a boolean")
    if raw_enforced is True:
        return True
    return len(platform_subdomains) > 0


def _wildcard_server_name_regex(root: str, rejected_exact: tuple[str, ...]) -> str:
    escaped_root = escape_nginx_regex(root)
    lookahead_parts = [r"api-s[0-9]+(-[0-9]+)?\."]
    suffix = "." + root
    for exact in rejected_exact:
        if exact.endswith(suffix):
            label = exact[: -len(suffix)]
            if "." not in label:
                lookahead_parts.append(f"{escape_nginx_regex(label)}\\.")
    if len(lookahead_parts) == 1:
        return f"~^(?!{lookahead_parts[0]})[a-z0-9-]+\\.{escaped_root}$"
    joined = "|".join(lookahead_parts)
    return f"~^(?!(?:{joined}))[a-z0-9-]+\\.{escaped_root}$"


def _render_site_server_block(
    *,
    comment: str,
    server_name: str,
    certs_dir: pathlib.Path,
    slug: str,
    origin_sni: str,
    allow_partner_docs: bool,
    cfg: EdgeConfig,
    redirect_only: bool = False,
) -> str:
    origin_client_tls = ""
    if cfg.origin_client_cert_file:
        origin_client_tls = (
            f"    proxy_ssl_certificate {cfg.origin_client_cert_file};\n"
            f"    proxy_ssl_certificate_key {cfg.origin_client_key_file};\n"
        )
    if redirect_only:
        return (
            f"# {comment}\n"
            "server {\n"
            "    listen 127.0.0.1:8443 ssl proxy_protocol;\n"
            f"    server_name {server_name};\n"
            f"    ssl_certificate     {certs_dir / (slug + '.pem')};\n"
            f"    ssl_certificate_key {certs_dir / (slug + '.key')};\n"
            "    ssl_protocols       TLSv1.2 TLSv1.3;\n"
            "    ssl_session_cache   shared:ADTY_SSL:16m;\n"
            "    ssl_session_timeout 1d;\n"
            "    ssl_session_tickets off;\n"
            f'    set $adty_origin_sni "{origin_sni}";\n'
            f"{origin_client_tls}"
            f"    include {cfg.ro_dir.as_posix()}/origin-proxy-redirect-only.conf;\n"
            "}\n"
        )
    allow_partner_flag = 1 if allow_partner_docs else 0
    return (
        f"# {comment}\n"
        "server {\n"
        "    listen 127.0.0.1:8443 ssl proxy_protocol;\n"
        f"    server_name {server_name};\n"
        f"    ssl_certificate     {certs_dir / (slug + '.pem')};\n"
        f"    ssl_certificate_key {certs_dir / (slug + '.key')};\n"
        "    ssl_protocols       TLSv1.2 TLSv1.3;\n"
        "    ssl_session_cache   shared:ADTY_SSL:16m;\n"
        "    ssl_session_timeout 1d;\n"
        "    ssl_session_tickets off;\n"
        f'    set $adty_origin_sni "{origin_sni}";\n'
        f"    set $adty_allow_partner_docs {allow_partner_flag};\n"
        f"{origin_client_tls}"
        f"    include {cfg.ro_dir.as_posix()}/origin-proxy.conf;\n"
        "}\n"
    )


def render_configs(
    manifest: dict[str, Any],
    cfg: EdgeConfig,
    certs_dir: pathlib.Path,
    unresolved_hosts: set[str] | None = None,
) -> tuple[dict[str, str], dict[str, tuple[str, str]], int]:
    """Validate manifest and return (relative_conf_files, cert_files, active_domain_count)."""
    edge_enabled = bool(manifest.get("edge_mainland_enabled", False))
    origin_upstream_host = validate_connect_host(cfg.origin_connect_ip)
    if not edge_enabled:
        # R3-P2-08: When edge acceleration is disabled, skip fallback_origin / domain /
        # cert validation and immediately render pure fail-closed :8444 configs.
        stream_conf = (
            "# Generated by sync-edge.py. Do not edit manually.\n"
            "map $ssl_preread_server_name $adty_cf_passthrough_target {\n"
            "    default 127.0.0.1:8444;\n"
            "}\n\n"
            "map $ssl_preread_server_name $adty_edge_backend {\n"
            "    default 127.0.0.1:8444;\n"
            "}\n"
        )
        http80_conf = (
            "# Generated by sync-edge.py. Do not edit manually.\n"
            "map $host $adty_http80_allowed {\n"
            "    default 0;\n"
            "}\n"
        )
        upstream_conf = (
            "# Generated by sync-edge.py. Do not edit manually.\n"
            "upstream adty_origin {\n"
            f"    server {origin_upstream_host}:443;\n"
            "    keepalive 32;\n"
            "}\n"
        )
        return (
            {
                "stream-map.conf": stream_conf,
                "http80-hosts.conf": http80_conf,
                "origin-upstream.conf": upstream_conf,
            },
            {},
            0,
        )
    fallback_origin = validate_hostname(str(manifest.get("fallback_origin") or ""))
    origin_ip_parsed = _parse_ip_literal(origin_upstream_host)
    origin_ip = _canonical_ip(origin_ip_parsed) if origin_ip_parsed is not None else None

    mainland_targets: set[str] = set()
    for raw_mt in (
        manifest.get("mainland_target"),
        manifest.get("domain_mainland_target"),
        cfg.mainland_host,
    ):
        if isinstance(raw_mt, str):
            norm_mt = raw_mt.strip().lower().rstrip(".")
            if norm_mt:
                mainland_targets.add(norm_mt)

    edge_node_ips: set[IPAddress] = set()
    edge_node_ips.update(_parse_ip_collection(manifest.get("edge_node_ips")))
    edge_node_ips.update(_parse_ip_collection(manifest.get("edge_node_ip")))
    edge_node_ips.update(_parse_ip_collection(cfg.edge_node_ips))

    raw_cf_target = str(manifest.get("cloudflare_cname_target") or "").strip() or fallback_origin
    default_cf_target, default_cf_reject_reason = _validate_passthrough_target(
        raw_cf_target,
        mainland_targets=mainland_targets,
        edge_node_ips=edge_node_ips,
        origin_ip=origin_ip,
        unresolved_hosts=unresolved_hosts,
    )
    if default_cf_reject_reason is not None:
        _warn(
            f"Rejecting default passthrough_cf upstream {raw_cf_target!r}: {default_cf_reject_reason}"
        )

    platform_roots = list(
        dict.fromkeys(
            validate_hostname(str(r))
            for r in (manifest.get("platform_root_domains") or [])
            if str(r).strip()
        )
    )
    platform_roots_set = set(platform_roots)
    rejected_exact = parse_rejected_hosts(manifest.get("rejected_hosts"))
    rejected_set = set(rejected_exact)
    platform_subdomains = _parse_platform_subdomains(manifest.get("platform_subdomains"))
    redirect_only_platform_subdomains = _parse_platform_subdomains(
        manifest.get("redirect_only_platform_subdomains")
    )
    redirect_only_platform_set = set(redirect_only_platform_subdomains)
    use_subdomain_allowlist = _use_subdomain_allowlist(manifest, platform_subdomains)
    main_site_host = _extract_main_site_host(manifest)

    wildcard_by_root: dict[str, dict[str, str]] = {}
    for wc in manifest.get("wildcard_certs") or []:
        root = validate_hostname(str(wc.get("root_domain") or ""))
        cert_pem = str(wc.get("cert_pem") or "").strip()
        key_pem = str(wc.get("key_pem") or "").strip()
        if cert_pem and key_pem:
            wildcard_by_root[root] = {"cert_pem": cert_pem + "\n", "key_pem": key_pem + "\n"}

    custom_domains: list[dict[str, Any]] = []
    seen_custom: set[str] = set()
    for item in manifest.get("custom_domains") or []:
        host = validate_hostname(str(item.get("hostname") or ""))
        if host in seen_custom or is_rejected_host(host, rejected_set, platform_roots_set):
            continue
        seen_custom.add(host)
        action = str(item.get("action") or "passthrough_cf").strip()
        if action not in {"terminate", "passthrough_cf"}:
            raise SyncError(f"Invalid custom domain action {action!r} for {host}")
        mode = str(item.get("mode") or "serve").strip()
        if mode not in {"serve", "redirect_only"}:
            raise SyncError(f"Invalid custom domain mode {mode!r} for {host}")
        cert_pem = str(item.get("cert_pem") or "").strip()
        key_pem = str(item.get("key_pem") or "").strip()
        raw_origin_sni = str(item.get("origin_sni") or "").strip()
        origin_sni = validate_hostname(raw_origin_sni) if raw_origin_sni else fallback_origin
        if action == "terminate" and (not cert_pem or not key_pem):
            action = "passthrough_cf"

        raw_passthrough_target = (
            str(item.get("passthrough_target") or "").strip()
            or str(item.get("cloudflare_cname_target") or "").strip()
            or str(item.get("upstream") or "").strip()
        )

        raw_is_main = item.get("is_main_site")
        if raw_is_main is not None:
            if not isinstance(raw_is_main, bool):
                raise SyncError(f"Invalid is_main_site for {host}: {raw_is_main!r}")
            allow_partner_docs = raw_is_main
        elif main_site_host:
            allow_partner_docs = host == main_site_host
        else:
            # Fail-Closed: never expose partner docs when main-site identity is unspecified.
            allow_partner_docs = False

        custom_domains.append(
            {
                "hostname": host,
                "action": action,
                "mode": mode,
                "origin_sni": origin_sni,
                "allow_partner_docs": allow_partner_docs,
                "cert_pem": cert_pem + "\n" if cert_pem else "",
                "key_pem": key_pem + "\n" if key_pem else "",
                "passthrough_target": raw_passthrough_target,
            }
        )

    subdomains_by_root: dict[str, list[str]] = {root: [] for root in platform_roots}
    redirect_subdomains_by_root: dict[str, list[str]] = {root: [] for root in platform_roots}
    if use_subdomain_allowlist:
        all_platform_subs = sorted(set(platform_subdomains) | redirect_only_platform_set)
        for sub in all_platform_subs:
            if sub in seen_custom or is_rejected_host(sub, rejected_set, platform_roots_set):
                continue
            first_label, _, parent_root = sub.partition(".")
            if first_label and parent_root in subdomains_by_root:
                if sub in redirect_only_platform_set:
                    redirect_subdomains_by_root[parent_root].append(sub)
                else:
                    subdomains_by_root[parent_root].append(sub)
    else:
        for sub in redirect_only_platform_subdomains:
            if sub in seen_custom or is_rejected_host(sub, rejected_set, platform_roots_set):
                continue
            first_label, _, parent_root = sub.partition(".")
            if first_label and parent_root in redirect_subdomains_by_root:
                redirect_subdomains_by_root[parent_root].append(sub)

    cert_files: dict[str, tuple[str, str]] = {}
    site_configs: dict[str, str] = {}
    passthrough_target_overrides: list[tuple[str, str]] = []
    backend_lines: list[str] = [
        "map $ssl_preread_server_name $adty_edge_backend {",
        "    default 127.0.0.1:8444;",
    ]
    http80_lines = [
        "# Generated by sync-edge.py. Do not edit manually.",
        "map $host $adty_http80_allowed {",
        "    default 0;",
    ]

    rendered_platform_subdomain_count = 0
    rendered_custom_count = 0

    if edge_enabled:
        # Emit explicit manifest rejected_hosts rules before any allow rules.
        for exact in rejected_exact:
            backend_lines.append(f"    {exact} 127.0.0.1:8444;")
            http80_lines.append(f"    {exact} 0;")

        for root in platform_roots:
            escaped_root = escape_nginx_regex(root)
            # Explicitly reject api-sN.<root> and collision-suffixed api-sN-M.<root> even if pointed here.
            backend_lines.append(f"    ~*^api-s[0-9]+(-[0-9]+)?\\.{escaped_root}$ 127.0.0.1:8444;")
            http80_lines.append(f"    ~*^api-s[0-9]+(-[0-9]+)?\\.{escaped_root}$ 0;")

            if use_subdomain_allowlist:
                allowed_subs = subdomains_by_root.get(root, [])
                redirect_subs = redirect_subdomains_by_root.get(root, [])
                if root in wildcard_by_root:
                    rendered_platform_subdomain_count += len(allowed_subs) + len(redirect_subs)
                    emit_subs = list(allowed_subs)
                    # Always allow the health-probe host to terminate TLS on 8443 when the
                    # wildcard cert is ready (unless explicitly rejected or owned by custom_domains),
                    # preventing false-negative probes from draining healthy HK edge nodes.
                    probe_host = f"{EDGE_PROBE_SUBDOMAIN_LABEL}.{root}"
                    if (
                        len(probe_host) <= 253
                        and probe_host not in emit_subs
                        and probe_host not in redirect_subs
                        and probe_host not in seen_custom
                        and not is_rejected_host(probe_host, rejected_set, platform_roots_set)
                    ):
                        emit_subs.append(probe_host)
                        emit_subs.sort()

                    slug = f"wildcard_{safe_file_slug(root)}"
                    if emit_subs or redirect_subs:
                        cert_files[slug] = (
                            wildcard_by_root[root]["cert_pem"],
                            wildcard_by_root[root]["key_pem"],
                        )
                    if emit_subs:
                        for sub in emit_subs:
                            backend_lines.append(f"    {sub} 127.0.0.1:8443;")
                            http80_lines.append(f"    {sub} 1;")
                        site_configs[f"sites/{slug}.conf"] = _render_site_server_block(
                            comment=f"Allowlisted platform website block for *.{root}",
                            server_name=" ".join(emit_subs),
                            certs_dir=certs_dir,
                            slug=slug,
                            origin_sni=fallback_origin,
                            allow_partner_docs=False,
                            cfg=cfg,
                            redirect_only=False,
                        )
                    if redirect_subs:
                        for sub in redirect_subs:
                            backend_lines.append(f"    {sub} 127.0.0.1:8443;")
                            http80_lines.append(f"    {sub} 1;")
                        site_configs[f"sites/wildcard_redirect_{safe_file_slug(root)}.conf"] = (
                            _render_site_server_block(
                                comment=f"Redirect-only platform website block for *.{root}",
                                server_name=" ".join(redirect_subs),
                                certs_dir=certs_dir,
                                slug=slug,
                                origin_sni=fallback_origin,
                                allow_partner_docs=False,
                                cfg=cfg,
                                redirect_only=True,
                            )
                        )
                else:
                    for sub in sorted(set(allowed_subs) | set(redirect_subs)):
                        if default_cf_target is None or default_cf_target == sub:
                            reason = (
                                default_cf_reject_reason
                                or f"passthrough target {default_cf_target!r} equals domain hostname itself (self-loop rejected)"
                            )
                            _warn(
                                f"Skipping passthrough_cf entry for {sub!r} (upstream {raw_cf_target!r}): {reason}"
                            )
                            continue
                        backend_lines.append(f"    {sub} 127.0.0.1:8445;")
                        http80_lines.append(f"    {sub} 1;")
                        rendered_platform_subdomain_count += 1
            else:
                redirect_subs = redirect_subdomains_by_root.get(root, [])
                if root in wildcard_by_root:
                    slug = f"wildcard_{safe_file_slug(root)}"
                    cert_files[slug] = (
                        wildcard_by_root[root]["cert_pem"],
                        wildcard_by_root[root]["key_pem"],
                    )
                    backend_lines.append(f"    ~*^[a-z0-9-]+\\.{escaped_root}$ 127.0.0.1:8443;")
                    http80_lines.append(f"    ~*^[a-z0-9-]+\\.{escaped_root}$ 1;")
                    site_configs[f"sites/{slug}.conf"] = _render_site_server_block(
                        comment=f"Wildcard platform website block for *.{root}",
                        server_name=_wildcard_server_name_regex(root, rejected_exact),
                        certs_dir=certs_dir,
                        slug=slug,
                        origin_sni=fallback_origin,
                        allow_partner_docs=False,
                        cfg=cfg,
                        redirect_only=False,
                    )
                    if redirect_subs:
                        site_configs[f"sites/wildcard_redirect_{safe_file_slug(root)}.conf"] = (
                            _render_site_server_block(
                                comment=f"Redirect-only platform website block for *.{root}",
                                server_name=" ".join(redirect_subs),
                                certs_dir=certs_dir,
                                slug=slug,
                                origin_sni=fallback_origin,
                                allow_partner_docs=False,
                                cfg=cfg,
                                redirect_only=True,
                            )
                        )
                else:
                    if default_cf_target is None:
                        _warn(
                            f"Skipping wildcard passthrough_cf entry for '*.{root}' (upstream {raw_cf_target!r}): {default_cf_reject_reason}"
                        )
                    else:
                        backend_lines.append(f"    ~*^[a-z0-9-]+\\.{escaped_root}$ 127.0.0.1:8445;")
                        http80_lines.append(f"    ~*^[a-z0-9-]+\\.{escaped_root}$ 1;")

        for dom in custom_domains:
            host = dom["hostname"]
            if dom["action"] == "terminate":
                slug = f"custom_{safe_file_slug(host)}"
                cert_files[slug] = (dom["cert_pem"], dom["key_pem"])
                backend_lines.append(f"    {host} 127.0.0.1:8443;")
                http80_lines.append(f"    {host} 1;")
                site_configs[f"sites/{slug}.conf"] = _render_site_server_block(
                    comment=f"Website block for {host}",
                    server_name=host,
                    certs_dir=certs_dir,
                    slug=slug,
                    origin_sni=dom["origin_sni"],
                    allow_partner_docs=dom["allow_partner_docs"],
                    cfg=cfg,
                    redirect_only=(dom["mode"] == "redirect_only"),
                )
                rendered_custom_count += 1
            else:
                raw_item_target = dom["passthrough_target"]
                if raw_item_target:
                    item_target, item_reject_reason = _validate_passthrough_target(
                        raw_item_target,
                        mainland_targets=mainland_targets,
                        edge_node_ips=edge_node_ips,
                        origin_ip=origin_ip,
                        source_host=host,
                        unresolved_hosts=unresolved_hosts,
                    )
                    effective_raw = raw_item_target
                else:
                    effective_raw = raw_cf_target
                    if default_cf_target is None:
                        item_target, item_reject_reason = None, default_cf_reject_reason
                    elif default_cf_target == host:
                        item_target = None
                        item_reject_reason = (
                            f"passthrough target {default_cf_target!r} equals domain hostname itself (self-loop rejected)"
                        )
                    else:
                        item_target, item_reject_reason = default_cf_target, None

                if item_target is None:
                    _warn(
                        f"Skipping passthrough_cf entry for {host!r} (upstream {effective_raw!r}): {item_reject_reason}"
                    )
                    continue

                if raw_item_target and item_target != default_cf_target:
                    passthrough_target_overrides.append((host, f"{item_target}:443"))
                backend_lines.append(f"    {host} 127.0.0.1:8445;")
                http80_lines.append(f"    {host} 1;")
                rendered_custom_count += 1

    backend_lines.append("}")
    http80_lines.append("}")

    default_passthrough_directive = (
        f"{default_cf_target}:443" if default_cf_target is not None else "127.0.0.1:8444"
    )
    stream_lines = [
        "# Generated by sync-edge.py. Do not edit manually.",
        "map $ssl_preread_server_name $adty_cf_passthrough_target {",
        f"    default {default_passthrough_directive};",
    ]
    for override_host, override_target in passthrough_target_overrides:
        stream_lines.append(f"    {override_host} {override_target};")
    stream_lines.append("}")
    stream_lines.append("")
    stream_lines.extend(backend_lines)

    upstream_conf = (
        "# Generated by sync-edge.py. Do not edit manually.\n"
        "upstream adty_origin {\n"
        f"    server {origin_upstream_host}:443;\n"
        "    keepalive 32;\n"
        "}\n"
    )

    files: dict[str, str] = {
        "stream-map.conf": "\n".join(stream_lines) + "\n",
        "http80-hosts.conf": "\n".join(http80_lines) + "\n",
        "origin-upstream.conf": upstream_conf,
    }
    files.update(site_configs)
    if not edge_enabled:
        active_count = 0
    elif use_subdomain_allowlist:
        active_count = rendered_platform_subdomain_count + rendered_custom_count
    else:
        active_count = len(wildcard_by_root) + rendered_custom_count
    return files, cert_files, active_count


def _atomic_write_text(path: pathlib.Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name[:48]}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def load_state(state_path: pathlib.Path) -> dict[str, Any]:
    if not state_path.exists():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state_path: pathlib.Path, state: dict[str, Any]) -> None:
    _atomic_write_text(state_path, json.dumps(state, indent=2) + "\n", 0o600)


def write_cert_pair(certs_dir: pathlib.Path, slug: str, cert_pem: str, key_pem: str) -> None:
    certs_dir.mkdir(parents=True, exist_ok=True)
    cert_path = certs_dir / f"{slug}.pem"
    key_path = certs_dir / f"{slug}.key"
    for path, content, mode in ((cert_path, cert_pem, 0o644), (key_path, key_pem, 0o600)):
        if path.exists() and path.read_text(encoding="utf-8") == content:
            os.chmod(path, mode)
            continue
        _atomic_write_text(path, content, mode)


def prune_expired_certs(
    certs_dir: pathlib.Path, active_slugs: set[str], retention_days: int, now: float
) -> None:
    if not certs_dir.exists():
        return
    cutoff = now - retention_days * 86400
    for entry in certs_dir.iterdir():
        if entry.suffix not in {".pem", ".key"} or entry.stem in active_slugs:
            continue
        try:
            if entry.stat().st_mtime < cutoff:
                entry.unlink()
        except OSError:
            pass


def _copy_cert_file(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> str:
    src_path = pathlib.Path(src)
    dst_path = pathlib.Path(dst)
    create_mode = 0o600 if src_path.suffix == ".key" else 0o644
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(dst_path, flags, create_mode)
    try:
        with os.fdopen(fd, "wb") as out_fh, src_path.open("rb") as in_fh:
            shutil.copyfileobj(in_fh, out_fh)
    except Exception:
        if dst_path.exists():
            dst_path.unlink()
        raise
    shutil.copystat(src_path, dst_path)
    if src_path.suffix == ".key":
        os.chmod(dst_path, 0o600)
    return str(dst_path)


def _copy_file_atomic(src: pathlib.Path, dst: pathlib.Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=f".{dst.name[:48]}.", suffix=".restore")
    try:
        with os.fdopen(fd, "wb") as out_fh, src.open("rb") as in_fh:
            shutil.copyfileobj(in_fh, out_fh)
        shutil.copystat(src, tmp_name)
        if dst.suffix == ".key":
            os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, dst)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _sync_dir_in_place(src_dir: pathlib.Path, target_dir: pathlib.Path, dir_mode: int = 0o755) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, dir_mode)

    expected_dirs: set[pathlib.Path] = set()
    expected_files: set[pathlib.Path] = set()
    for root_str, dirnames, filenames in os.walk(src_dir):
        rel_root = pathlib.Path(root_str).relative_to(src_dir)
        dest_root = target_dir if rel_root == pathlib.Path(".") else target_dir / rel_root
        dest_root.mkdir(parents=True, exist_ok=True)
        os.chmod(dest_root, dir_mode)
        for dirname in dirnames:
            rel_dir = pathlib.Path(dirname) if rel_root == pathlib.Path(".") else rel_root / dirname
            expected_dirs.add(rel_dir)
            sub_dest = target_dir / rel_dir
            sub_dest.mkdir(parents=True, exist_ok=True)
            os.chmod(sub_dest, dir_mode)
        for filename in filenames:
            rel_file = pathlib.Path(filename) if rel_root == pathlib.Path(".") else rel_root / filename
            expected_files.add(rel_file)
            _copy_file_atomic(pathlib.Path(root_str) / filename, target_dir / rel_file)

    for root_str, dirnames, filenames in os.walk(target_dir, topdown=False):
        rel_root = pathlib.Path(root_str).relative_to(target_dir)
        for filename in filenames:
            rel_file = pathlib.Path(filename) if rel_root == pathlib.Path(".") else rel_root / filename
            if rel_file not in expected_files:
                (target_dir / rel_file).unlink(missing_ok=True)
        for dirname in dirnames:
            rel_dir = pathlib.Path(dirname) if rel_root == pathlib.Path(".") else rel_root / dirname
            if rel_dir not in expected_dirs:
                shutil.rmtree(target_dir / rel_dir, ignore_errors=True)

    shutil.rmtree(src_dir, ignore_errors=True)


def _swap_dir(src_dir: pathlib.Path, target_dir: pathlib.Path, dir_mode: int = 0o755) -> None:
    os.chmod(src_dir, dir_mode)
    old_dir = target_dir.parent / f".{target_dir.name}.old-{secrets.token_hex(6)}"
    moved_old = False
    try:
        if target_dir.exists():
            try:
                target_dir.rename(old_dir)
            except OSError as exc:
                # OverlayFS rejects rename(2) on directories originating from an image
                # lowerdir with EXDEV; bind-mounted directories may also raise EBUSY.
                if exc.errno in (errno.EXDEV, errno.EBUSY):
                    _sync_dir_in_place(src_dir, target_dir, dir_mode=dir_mode)
                    return
                raise
            moved_old = True
        src_dir.rename(target_dir)
    except Exception:
        if moved_old and old_dir.exists() and not target_dir.exists():
            try:
                old_dir.rename(target_dir)
            except OSError:
                pass
        raise
    else:
        if moved_old and old_dir.exists():
            shutil.rmtree(old_dir, ignore_errors=True)


def _restore_dir_from_backup(
    backup_src: pathlib.Path,
    target_dir: pathlib.Path,
    *,
    copy_function: Any = shutil.copy2,
    enforce_key_mode: bool = False,
    dir_mode: int = 0o755,
) -> None:
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staged_dir = pathlib.Path(
        tempfile.mkdtemp(dir=target_dir.parent, prefix=f".{target_dir.name}.restore-")
    )
    try:
        shutil.copytree(
            backup_src,
            staged_dir,
            dirs_exist_ok=True,
            copy_function=copy_function,
        )
        os.chmod(staged_dir, dir_mode)
        for sub in staged_dir.rglob("*"):
            if sub.is_dir():
                os.chmod(sub, dir_mode)
        if enforce_key_mode:
            for key_file in staged_dir.rglob("*.key"):
                if key_file.is_file():
                    os.chmod(key_file, 0o600)
        _swap_dir(staged_dir, target_dir, dir_mode=dir_mode)
    except Exception:
        if staged_dir.exists():
            shutil.rmtree(staged_dir, ignore_errors=True)
        raise


def _prepare_validation_nginx_conf(
    cfg: EdgeConfig,
    stage_root: pathlib.Path,
    stage_certs: pathlib.Path,
    rendered_files: dict[str, str],
) -> pathlib.Path:
    val_dir = stage_root / ".validate"
    val_sites = val_dir / "sites"
    val_sites.mkdir(parents=True, exist_ok=True)
    os.chmod(val_dir, 0o755)
    os.chmod(val_sites, 0o755)

    live_certs_candidates = list(
        dict.fromkeys([str(cfg.conf_dir / "certs"), (cfg.conf_dir / "certs").as_posix()])
    )
    stage_certs_posix = stage_certs.as_posix()
    for rel, content in rendered_files.items():
        if rel.startswith("sites/"):
            val_content = content
            for prefix in live_certs_candidates:
                val_content = val_content.replace(prefix, stage_certs_posix)
            _atomic_write_text(val_sites / pathlib.Path(rel).name, val_content, 0o644)

    nginx_text = cfg.nginx_conf.read_text(encoding="utf-8")
    conf_dir_posix = cfg.conf_dir.as_posix()
    stage_root_posix = stage_root.as_posix()
    val_sites_posix = val_sites.as_posix()

    def _rewrite_path(match: re.Match[str]) -> str:
        rel = match.group(1)
        if rel in MANAGED_TOP_FILES:
            return f"{stage_root_posix}/{rel}"
        if rel == "sites/*.conf":
            return f"{val_sites_posix}/*.conf"
        return f"{conf_dir_posix}/{rel}"

    prefixes = sorted(
        {str(cfg.conf_dir), conf_dir_posix, DEFAULT_CONF_DIR},
        key=len,
        reverse=True,
    )
    pattern = re.compile(
        "(?:" + "|".join(re.escape(p) for p in prefixes) + r")/([^\s;\"']+)"
    )
    nginx_text = pattern.sub(_rewrite_path, nginx_text)

    val_nginx_conf = val_dir / "nginx.conf"
    _atomic_write_text(val_nginx_conf, nginx_text, 0o644)
    return val_nginx_conf


def _run_nginx_cmd(cmd: list[str], error_prefix: str) -> None:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=NGINX_CMD_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise SyncError(
            f"{error_prefix} timed out after {NGINX_CMD_TIMEOUT_SECONDS}s"
        ) from exc
    if proc.returncode != 0:
        stderr = (proc.stderr or proc.stdout or "").strip()
        raise SyncError(f"{error_prefix} failed: {stderr}")


@contextlib.contextmanager
def acquire_sync_lock(conf_dir: pathlib.Path) -> Iterator[None]:
    conf_dir.mkdir(parents=True, exist_ok=True)
    lock_path = conf_dir / ".sync.lock"
    fh = lock_path.open("a+", encoding="utf-8")
    locked = False
    try:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError as exc:
                if isinstance(exc, BlockingIOError) or exc.errno in (errno.EAGAIN, errno.EACCES):
                    raise SyncError(
                        f"Another sync-edge process holds lock {lock_path}"
                    ) from exc
                raise
        yield
    finally:
        if locked and fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def apply_and_reload(
    cfg: EdgeConfig,
    rendered_files: dict[str, str],
    cert_files: dict[str, tuple[str, str]],
    now: float | None = None,
    reload_nginx: bool = True,
    environment_changed: bool = False,
) -> None:
    now_ts = time.time() if now is None else now
    certs_dir = cfg.conf_dir / "certs"
    sites_dir = cfg.conf_dir / "sites"
    stage_root = None
    backup_dir = None

    def _rollback_snapshot() -> None:
        for name in MANAGED_TOP_FILES:
            bak = backup_dir / name
            dest = cfg.conf_dir / name
            if bak.exists():
                _copy_file_atomic(bak, dest)
            elif dest.exists():
                dest.unlink()
        _restore_dir_from_backup(backup_dir / "sites", sites_dir, dir_mode=0o755)
        _restore_dir_from_backup(
            backup_dir / "certs",
            certs_dir,
            copy_function=_copy_cert_file,
            enforce_key_mode=True,
            dir_mode=0o755,
        )

    snapshot_ready = False
    try:
        cfg.conf_dir.mkdir(parents=True, exist_ok=True)
        certs_dir.mkdir(parents=True, exist_ok=True)
        sites_dir.mkdir(parents=True, exist_ok=True)
        stage_root = pathlib.Path(tempfile.mkdtemp(dir=cfg.conf_dir, prefix=".stage-"))
        backup_dir = pathlib.Path(tempfile.mkdtemp(prefix="adty-edge-backup-"))
        old_workers = _snapshot_nginx_workers(cfg) if environment_changed and reload_nginx else None
        # Phase 1: render complete new certs and configs into an isolated staging directory
        # on the same filesystem without touching live files.
        os.chmod(stage_root, 0o755)
        stage_certs = stage_root / "certs"
        stage_sites = stage_root / "sites"
        stage_certs.mkdir(parents=True, exist_ok=True)
        stage_sites.mkdir(parents=True, exist_ok=True)
        os.chmod(stage_certs, 0o755)
        os.chmod(stage_sites, 0o755)

        if not environment_changed:
            shutil.copytree(certs_dir, stage_certs, dirs_exist_ok=True, copy_function=_copy_cert_file)
        for slug, (cert_pem, key_pem) in cert_files.items():
            write_cert_pair(stage_certs, slug, cert_pem, key_pem)

        for rel, content in rendered_files.items():
            _atomic_write_text(stage_root / rel, content, 0o644)

        # Phase 2: pre-validate staged configs via `nginx -t -c <staged>` before modifying live files.
        if cfg.nginx_conf.is_file():
            val_nginx_conf = _prepare_validation_nginx_conf(
                cfg, stage_root, stage_certs, rendered_files
            )
            _run_nginx_cmd(
                [cfg.nginx_bin, "-t", "-c", str(val_nginx_conf)],
                "staged nginx -t (live config untouched)",
            )

        # Phase 3: snapshot live files for rollback, atomically swap staged dirs/files, verify & reload.
        for name in MANAGED_TOP_FILES:
            src = cfg.conf_dir / name
            if src.exists():
                shutil.copy2(src, backup_dir / name)
        shutil.copytree(sites_dir, backup_dir / "sites")
        shutil.copytree(certs_dir, backup_dir / "certs", copy_function=_copy_cert_file)
        snapshot_ready = True

        try:
            _swap_dir(stage_certs, certs_dir, dir_mode=0o755)
            _swap_dir(stage_sites, sites_dir, dir_mode=0o755)
            for name in MANAGED_TOP_FILES:
                staged_top = stage_root / name
                if staged_top.exists():
                    os.replace(staged_top, cfg.conf_dir / name)

            try:
                _run_nginx_cmd([cfg.nginx_bin, "-t"], "nginx -t")
            except SyncError as exc:
                raise SyncError(f"{exc}; rolled back previous config") from exc

            if reload_nginx:
                try:
                    _run_nginx_cmd(shlex.split(cfg.nginx_reload_cmd), "nginx reload")
                    if old_workers is not None:
                        _wait_nginx_workers_replaced(cfg, old_workers)
                except SyncError as exc:
                    raise SyncError(f"{exc}; rolled back previous config") from exc
        except BaseException:
            if snapshot_ready and not environment_changed:
                _rollback_snapshot()
            raise

        prune_expired_certs(certs_dir, set(cert_files.keys()), cfg.cert_retention_days, now_ts)
    except BaseException:
        if environment_changed:
            # Neither staged validation nor reload failure may revive certificates
            # from an environment that has just been revoked.
            _activate_fail_closed(cfg, reload_nginx)
        raise
    finally:
        if stage_root is not None:
            shutil.rmtree(stage_root, ignore_errors=True)
        if backup_dir is not None:
            shutil.rmtree(backup_dir, ignore_errors=True)


def _nginx_master_pid(cfg: EdgeConfig) -> int:
    pid = int(cfg.nginx_pid_file.read_text().strip())
    if pid <= 1 or not pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().startswith(b"nginx: master process "):
        raise SyncError("Nginx master identity could not be verified")
    return pid


def _snapshot_nginx_workers(cfg: EdgeConfig) -> tuple[int, set[tuple[int, str]]]:
    master = _nginx_master_pid(cfg)
    workers = set()
    children = pathlib.Path(f"/proc/{master}/task/{master}/children").read_text().split()
    for raw_pid in children:
        pid = int(raw_pid)
        try:
            if pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().startswith(b"nginx: worker process"):
                # Include kernel start time so PID reuse cannot be mistaken for
                # an old worker still serving the previous environment.
                started = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]
                workers.add((pid, started))
        except FileNotFoundError:
            continue
    return master, workers


def _wait_nginx_workers_replaced(cfg: EdgeConfig, previous: tuple[int, set[tuple[int, str]]]) -> None:
    deadline = time.monotonic() + 5
    while True:
        current = _snapshot_nginx_workers(cfg)
        if current[0] != previous[0]:
            raise SyncError("Nginx master changed during certificate revocation")
        if current[1] and not current[1].intersection(previous[1]):
            return
        if time.monotonic() >= deadline:
            raise SyncError("Nginx did not retire workers holding revoked certificates")
        time.sleep(0.02)


def _stop_nginx_master(cfg: EdgeConfig) -> None:
    pid = _nginx_master_pid(cfg)
    # Linux pidfd pins the process identity. Stop never parses nginx.conf, and
    # can never signal an unrelated process that subsequently reuses this PID.
    descriptor = os.pidfd_open(pid)
    try:
        if _nginx_master_pid(cfg) != pid:
            raise SyncError("Nginx master changed before stop")
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        except ProcessLookupError:
            pass
        if not select.select([descriptor], [], [], 5)[0]:
            raise SyncError("Nginx master did not confirm shutdown")
    finally:
        os.close(descriptor)


def _activate_fail_closed(cfg: EdgeConfig, reload_nginx: bool) -> None:
    try:
        old_workers = _snapshot_nginx_workers(cfg) if reload_nginx else None
        files, _, _ = render_configs({"edge_mainland_enabled": False}, cfg, cfg.conf_dir / "certs")
        with tempfile.TemporaryDirectory(dir=cfg.conf_dir, prefix=".fail-closed-") as tmp:
            empty = pathlib.Path(tmp) / "empty"
            empty.mkdir()
            _sync_dir_in_place(empty, cfg.conf_dir / "sites")
            _sync_dir_in_place(empty, cfg.conf_dir / "certs")
            for name, content in files.items():
                _atomic_write_text(cfg.conf_dir / name, content, 0o644)
        _run_nginx_cmd([cfg.nginx_bin, "-t"], "fail-closed nginx -t")
        if reload_nginx:
            _run_nginx_cmd(shlex.split(cfg.nginx_reload_cmd), "fail-closed nginx reload")
            _wait_nginx_workers_replaced(cfg, old_workers)
    except BaseException as exc:
        # Old workers can still hold certificates in memory. Stop them if the
        # safe configuration cannot be activated; leaving old TLS running is unsafe.
        if reload_nginx:
            try:
                _stop_nginx_master(cfg)
            except BaseException as stop_exc:
                raise SyncError(f"Failed to activate safe config and stop Nginx: {stop_exc}") from exc
        outcome = "Nginx stopped" if reload_nginx else "startup aborted"
        raise SyncError(f"Nginx safe configuration could not be activated; {outcome}") from exc


def _certificate_free_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    safe = dict(manifest)
    safe["wildcard_certs"] = []
    safe["custom_domains"] = [
        {**item, "action": "passthrough_cf", "cert_pem": "", "key_pem": ""}
        for item in manifest.get("custom_domains") or []
    ]
    return safe


def run_sync(cfg: EdgeConfig, reload_nginx: bool = True) -> str:
    with acquire_sync_lock(cfg.conf_dir):
        state_path = cfg.conf_dir / ".manifest-state.json"
        state = load_state(state_path)
        prev_etag = str(state.get("etag") or "")
        previous_environment = state.get("certificate_environment")
        transition_pending = bool(state.get("environment_transition_pending"))
        environment_confirmed = previous_environment in ("production", "staging") and not transition_pending
        if not environment_confirmed:
            prev_etag = ""
        # Older state files may describe an incomplete render with no DNS record.
        pending_dns = state.get("unresolved_hosts")
        if not isinstance(pending_dns, list) or any(_resolve_host_ips(host) for host in pending_dns):
            prev_etag = ""
        prev_count = int(state.get("domain_count") or 0)
        prev_wildcard_count = int(state.get("wildcard_count") or 0)
        raw_prev_roots = state.get("wildcard_roots")
        prev_wildcard_roots: set[str] | None = None
        if isinstance(raw_prev_roots, list):
            parsed_prev = {
                validate_hostname(str(r))
                for r in raw_prev_roots
                if str(r).strip()
            }
            if parsed_prev:
                prev_wildcard_roots = parsed_prev

        try:
            status, etag, manifest = fetch_manifest(cfg, etag=prev_etag)
            # A mixed error/manifest revokes TLS even on HTTP 503. All other
            # HTTP errors and pure legacy API errors are ordinary fetch failures.
            api_failed = manifest is not None and manifest.get("success") is False
            if api_failed and manifest.keys() <= {"success", "message", "message_key", "message_params"}:
                raise SyncError(f"Manifest request failed with HTTP {status}: API returned success=false")
            if status not in (200, 304) and not api_failed:
                raise SyncError(f"Manifest request failed with HTTP {status}")
        except BaseException:
            if not environment_confirmed:
                _activate_fail_closed(cfg, reload_nginx)
            raise
        if status == 304 or manifest is None:
            if not environment_confirmed:
                _activate_fail_closed(cfg, reload_nginx)
                raise SyncError("Full manifest with certificate_environment required")
            return "unchanged"

        certs_dir = cfg.conf_dir / "certs"
        environment = manifest.get("certificate_environment")
        if api_failed or environment not in ("production", "staging"):
            try:
                save_state(state_path, {"environment_transition_pending": True})
            finally:
                _activate_fail_closed(cfg, reload_nginx)
            if api_failed:
                raise SyncError("Manifest fields conflict with success=false")
            raise SyncError("manifest.certificate_environment must be production or staging")
        environment_changed = environment != previous_environment or transition_pending
        if environment_changed:
            # Persist before touching live files so a crash/restart cannot accept
            # a 304 or restore the old environment from the previous state file.
            try:
                save_state(state_path, {"certificate_environment": environment, "environment_transition_pending": True})
            except BaseException:
                _activate_fail_closed(cfg, reload_nginx)
                raise
            try:
                safe_files, _, _ = render_configs(_certificate_free_manifest(manifest), cfg, certs_dir)
            except Exception:
                safe_files, _, _ = render_configs({"edge_mainland_enabled": False}, cfg, certs_dir)
            # Revoke old TLS first. The subsequent normal apply may roll back
            # only to this certificate-free configuration.
            apply_and_reload(cfg, safe_files, {}, reload_nginx=reload_nginx, environment_changed=True)
        unresolved_hosts: set[str] = set()
        rendered_files, cert_files, active_count = render_configs(manifest, cfg, certs_dir, unresolved_hosts)
        active_wildcard_roots = collect_manifest_wildcard_roots(manifest)
        active_wildcard_count = len(active_wildcard_roots)
        if not environment_changed:
            check_mass_drop(
                cfg,
                manifest,
                prev_count,
                active_count,
                prev_wildcard_count=prev_wildcard_count,
                active_wildcard_count=active_wildcard_count,
                prev_wildcard_roots=prev_wildcard_roots,
            )

        try:
            apply_and_reload(cfg, rendered_files, cert_files, reload_nginx=reload_nginx)
        except BaseException:
            if environment_changed:
                _activate_fail_closed(cfg, reload_nginx)
            raise
        save_state(
            state_path,
            {
                "etag": etag or f'"{manifest.get("version", "")}"',
                "version": str(manifest.get("version") or ""),
                "certificate_environment": environment,
                "environment_transition_pending": False,
                "domain_count": active_count,
                "unresolved_hosts": sorted(unresolved_hosts),
                "wildcard_count": active_wildcard_count,
                "wildcard_roots": active_wildcard_roots,
                "synced_at": int(time.time()),
            },
        )
        return "updated"


def _handle_sigterm(signum: int, _frame: Any) -> None:
    raise SystemExit(128 + signum)


def main(argv: list[str] | None = None) -> int:
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sigterm)
    parser = argparse.ArgumentParser(description="Sync ADTY AI edge Nginx manifest.")
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Validate generated config with `nginx -t` without reloading a running Nginx master.",
    )
    args = parser.parse_args(argv)
    try:
        cfg = EdgeConfig.from_env()
        result = run_sync(cfg, reload_nginx=not args.no_reload)
        print(f"adty-edge-sync: {result}")
        return 0
    except Exception as exc:
        print(f"adty-edge-sync: ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
