"""Unit tests for sync-edge.py and static edge configuration invariants."""

from __future__ import annotations

import contextlib
import errno
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

MODULE_PATH = pathlib.Path(__file__).resolve().parent / "sync-edge.py"
SPEC = importlib.util.spec_from_file_location("sync_edge", MODULE_PATH)
assert SPEC and SPEC.loader
sync_edge = importlib.util.module_from_spec(SPEC)
sys.modules["sync_edge"] = sync_edge
SPEC.loader.exec_module(sync_edge)


class SyncEdgeTests(unittest.TestCase):
    def setUp(self) -> None:
        # Fictional upstreams such as edge.example.net do not resolve here.
        # Production still rejects an empty answer. A test that needs a
        # specific answer patches _resolve_host_ips for that case.
        self._resolve_patch = mock.patch.object(
            sync_edge,
            "_resolve_host_ips",
            return_value={ipaddress.ip_address("9.9.9.9")},
        )
        self._resolve_patch.start()
        self.addCleanup(self._resolve_patch.stop)

    def _make_cfg(self, root: pathlib.Path, **overrides: object) -> object:
        kwargs: dict[str, object] = {
            "manifest_url": "https://origin.example.net/api/adty/internal/edge/manifest",
            "edge_token": "secret-token",
            "conf_dir": root,
            "origin_connect_ip": "104.18.0.1",
            "nginx_bin": "nginx",
            "nginx_conf": root / "missing-nginx.conf",
            "nginx_reload_cmd": "nginx -s reload",
        }
        kwargs.update(overrides)
        return sync_edge.EdgeConfig(**kwargs)

    def test_render_wildcard_custom_and_main_site_origin_sni(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v1",
                "edge_mainland_enabled": True,
                "main_site_host": "www.example.com",
                "platform_root_domains": ["sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [
                    {
                        "root_domain": "sites.example.net",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nWILD\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWILDKEY\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "www.example.com",
                        "mode": "serve",
                        "action": "terminate",
                        "is_main_site": True,
                        "origin_sni": "www.example.com",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nMAIN\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nMAINKEY\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "shop.example.org",
                        "mode": "serve",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nSHOP\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nSHOPKEY\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "pending.example.org",
                        "mode": "serve",
                        "action": "passthrough_cf",
                    },
                ],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 4)
            self.assertIn("wildcard_sites.example.net", certs)
            self.assertIn("custom_www.example.com", certs)
            self.assertIn("custom_shop.example.org", certs)
            self.assertNotIn("custom_pending.example.org", certs)

            stream_map = files["stream-map.conf"]
            self.assertIn("~*^api-s[0-9]+(-[0-9]+)?\\.sites\\.example\\.net$ 127.0.0.1:8444;", stream_map)
            self.assertIn("www.example.com 127.0.0.1:8443;", stream_map)
            self.assertIn("shop.example.org 127.0.0.1:8443;", stream_map)
            self.assertIn("pending.example.org 127.0.0.1:8445;", stream_map)

            http80_hosts = files["http80-hosts.conf"]
            self.assertIn("~*^api-s[0-9]+(-[0-9]+)?\\.sites\\.example\\.net$ 0;", http80_hosts)
            self.assertIn("pending.example.org 1;", http80_hosts)

            main_conf = files["sites/custom_www.example.com.conf"]
            self.assertIn('set $adty_origin_sni "www.example.com";', main_conf)
            self.assertIn("ssl_session_tickets off;", main_conf)
            self.assertIn("set $adty_allow_partner_docs 1;", main_conf)
            self.assertIn("include /etc/nginx/adty-edge-ro/origin-proxy.conf;", main_conf)
            self.assertNotIn("ssl http2", main_conf)

            shop_conf = files["sites/custom_shop.example.org.conf"]
            self.assertIn('set $adty_origin_sni "origin.example.net";', shop_conf)
            self.assertIn("set $adty_allow_partner_docs 0;", shop_conf)
            self.assertIn("include /etc/nginx/adty-edge-ro/origin-proxy.conf;", shop_conf)

            wildcard_conf = files["sites/wildcard_sites.example.net.conf"]
            self.assertIn('set $adty_origin_sni "origin.example.net";', wildcard_conf)
            self.assertIn("set $adty_allow_partner_docs 0;", wildcard_conf)
            self.assertIn("include /etc/nginx/adty-edge-ro/origin-proxy.conf;", wildcard_conf)
            self.assertIn(
                "server_name ~^(?!api-s[0-9]+(-[0-9]+)?\\.)[a-z0-9-]+\\.sites\\.example\\.net$;",
                wildcard_conf,
            )

            upstream_conf = files["origin-upstream.conf"]
            self.assertIn("server 104.18.0.1:443;", upstream_conf)

    def test_partner_docs_fails_closed_when_is_main_site_and_main_site_host_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v-fail-closed",
                "edge_mainland_enabled": True,
                "platform_root_domains": [],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [],
                "custom_domains": [
                    {
                        "hostname": "unmarked.example.org",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nU\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nUK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "explicit-main.example.com",
                        "action": "terminate",
                        "is_main_site": True,
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nM\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nMK\n-----END EC PRIVATE KEY-----",
                    },
                ],
            }
            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertIn("set $adty_allow_partner_docs 0;", files["sites/custom_unmarked.example.org.conf"])
            self.assertIn("set $adty_allow_partner_docs 1;", files["sites/custom_explicit-main.example.com.conf"])

    def test_partner_docs_flag_respects_main_site_host_and_is_main_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v2",
                "edge_mainland_enabled": True,
                "main_site_host": "www.example.com",
                "platform_root_domains": ["sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [
                    {
                        "root_domain": "sites.example.net",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "www.example.com",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nM\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nMK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "shop.example.org",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nS\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nSK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "brand.example.org",
                        "action": "terminate",
                        "is_main_site": True,
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nBK\n-----END EC PRIVATE KEY-----",
                    },
                ],
            }
            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertIn("set $adty_allow_partner_docs 0;", files["sites/wildcard_sites.example.net.conf"])
            self.assertIn("set $adty_allow_partner_docs 1;", files["sites/custom_www.example.com.conf"])
            self.assertIn("set $adty_allow_partner_docs 0;", files["sites/custom_shop.example.org.conf"])
            self.assertIn("set $adty_allow_partner_docs 1;", files["sites/custom_brand.example.org.conf"])

    def test_rejected_hosts_exact_exclusion_and_strict_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v3",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "rejected_hosts": [
                    "api.sites.example.net",
                    "api.example.org",
                ],
                "wildcard_certs": [
                    {
                        "root_domain": "sites.example.net",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "api.example.org",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nAK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "shop.example.org",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nS\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nSK\n-----END EC PRIVATE KEY-----",
                    },
                ],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 2)  # 1 wildcard + 1 non-rejected custom domain
            self.assertNotIn("custom_api.example.org", certs)
            self.assertIn("custom_shop.example.org", certs)
            self.assertNotIn("sites/custom_api.example.org.conf", files)

            stream_map = files["stream-map.conf"]
            http80_hosts = files["http80-hosts.conf"]
            self.assertIn("api.sites.example.net 127.0.0.1:8444;", stream_map)
            self.assertIn("api.example.org 127.0.0.1:8444;", stream_map)
            self.assertIn("api.example.org 0;", http80_hosts)
            self.assertNotIn("api.example.org 1;", http80_hosts)

            self.assertLess(
                stream_map.index("api.sites.example.net 127.0.0.1:8444;"),
                stream_map.index("~*^[a-z0-9-]+\\.sites\\.example\\.net$ 127.0.0.1:8443;"),
            )

            wildcard_conf = files["sites/wildcard_sites.example.net.conf"]
            server_match = re.search(r"server_name\s+~(\^[^\s;]+);", wildcard_conf)
            self.assertIsNotNone(server_match)
            assert server_match
            wc_re = re.compile(server_match.group(1))
            for blocked in ("api-s1.sites.example.net", "api.sites.example.net"):
                self.assertIsNone(wc_re.search(blocked), blocked)
            for allowed in ("shop.sites.example.net", "docs.sites.example.net"):
                self.assertIsNotNone(wc_re.search(allowed), allowed)

            # Invalid or legacy wildcard rejected_hosts patterns must raise SyncError.
            for bad_entries in (["bad;host"], ["gw-*.sites.example.net"], ["*.internal.sites.example.net"], ["grpc-*"]):
                with self.assertRaises(sync_edge.SyncError, msg=str(bad_entries)):
                    sync_edge.render_configs(dict(manifest, rejected_hosts=bad_entries), cfg, root / "certs")

    def test_platform_subdomains_allowlist_mode_includes_probe_host_and_passthrough_http80(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v4",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["sites.example.net", "pending.example.net"],
                "platform_subdomains_enforced": True,
                "platform_subdomains": [
                    "shop.sites.example.net",
                    "blog.sites.example.net",
                    "api-s2.sites.example.net",
                    "blocked.sites.example.net",
                    "trial.pending.example.net",
                ],
                "rejected_hosts": ["blocked.sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [
                    {
                        "root_domain": "sites.example.net",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 3)  # blog, shop, trial (api-s2 & blocked excluded; synthetic probe not inflated)
            self.assertIn("wildcard_sites.example.net", certs)

            stream_map = files["stream-map.conf"]
            http80_hosts = files["http80-hosts.conf"]
            # Probe host automatically allowed on 8443 when wildcard cert is ready.
            self.assertIn("adty-edge-probe.sites.example.net 127.0.0.1:8443;", stream_map)
            self.assertIn("blog.sites.example.net 127.0.0.1:8443;", stream_map)
            self.assertIn("shop.sites.example.net 127.0.0.1:8443;", stream_map)
            self.assertIn("trial.pending.example.net 127.0.0.1:8445;", stream_map)
            # F-P1-03: passthrough subdomain without wildcard cert still gets HTTP 80 -> 443 redirect.
            self.assertIn("trial.pending.example.net 1;", http80_hosts)
            # Probe host NOT added for root without wildcard cert.
            self.assertNotIn("adty-edge-probe.pending.example.net", stream_map)
            # Wildcard regex allow rules must NOT be emitted in allowlist mode.
            self.assertNotIn("~*^[a-z0-9-]+\\.sites\\.example\\.net$ 127.0.0.1:8443;", stream_map)
            self.assertNotIn("~*^[a-z0-9-]+\\.pending\\.example\\.net$ 127.0.0.1:8445;", stream_map)
            self.assertNotIn("api-s2.sites.example.net 127.0.0.1:8443;", stream_map)
            self.assertNotIn("blocked.sites.example.net 127.0.0.1:8443;", stream_map)

            self.assertIn("adty-edge-probe.sites.example.net 1;", http80_hosts)
            self.assertIn("blog.sites.example.net 1;", http80_hosts)
            self.assertIn("shop.sites.example.net 1;", http80_hosts)
            self.assertNotIn("~*^[a-z0-9-]+\\.sites\\.example\\.net$ 1;", http80_hosts)

            wc_conf = files["sites/wildcard_sites.example.net.conf"]
            self.assertIn(
                "server_name adty-edge-probe.sites.example.net blog.sites.example.net shop.sites.example.net;",
                wc_conf,
            )
            self.assertIn("set $adty_allow_partner_docs 0;", wc_conf)

            # When origin explicitly lists adty-edge-probe.<root>, no duplicate entries are emitted.
            manifest_with_probe = dict(
                manifest,
                platform_subdomains=["adty-edge-probe.sites.example.net", "shop.sites.example.net"],
            )
            files_dup, _, _ = sync_edge.render_configs(manifest_with_probe, cfg, root / "certs")
            self.assertEqual(
                files_dup["stream-map.conf"].count("adty-edge-probe.sites.example.net 127.0.0.1:8443;"),
                1,
            )
            self.assertEqual(
                files_dup["http80-hosts.conf"].count("adty-edge-probe.sites.example.net 1;"),
                1,
            )

            # Dict entries in platform_subdomains are rejected (dead compat shell removed).
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.render_configs(
                    dict(manifest, platform_subdomains=[{"hostname": "shop.sites.example.net"}]),
                    cfg,
                    root / "certs",
                )

    def test_platform_subdomains_enforced_empty_list_fails_closed_but_keeps_probe_alive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            base_manifest = {
                "version": "v-zero-subsites",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["sites.example.net"],
                "platform_subdomains_enforced": True,
                "platform_subdomains": [],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [
                    {
                        "root_domain": "sites.example.net",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [],
            }

            files, certs, count = sync_edge.render_configs(base_manifest, cfg, root / "certs")
            self.assertEqual(count, 0)
            self.assertIn("wildcard_sites.example.net", certs)
            stream_map = files["stream-map.conf"]
            http80_hosts = files["http80-hosts.conf"]
            # Strictly Fail-Closed: NO wildcard regex fallback!
            self.assertNotIn("~*^[a-z0-9-]+\\.sites\\.example\\.net$", stream_map)
            self.assertNotIn("~*^[a-z0-9-]+\\.sites\\.example\\.net$", http80_hosts)
            # Only the health probe host terminates TLS on 8443.
            self.assertIn("adty-edge-probe.sites.example.net 127.0.0.1:8443;", stream_map)
            self.assertIn(
                "server_name adty-edge-probe.sites.example.net;",
                files["sites/wildcard_sites.example.net.conf"],
            )

            # If probe host is explicitly in rejected_hosts, nothing is allowed at all.
            rejected_probe_manifest = dict(
                base_manifest,
                rejected_hosts=["adty-edge-probe.sites.example.net"],
            )
            files_rej, certs_rej, count_rej = sync_edge.render_configs(
                rejected_probe_manifest, cfg, root / "certs"
            )
            self.assertEqual(count_rej, 0)
            self.assertEqual(certs_rej, {})
            self.assertNotIn("sites/wildcard_sites.example.net.conf", files_rej)
            self.assertIn("adty-edge-probe.sites.example.net 127.0.0.1:8444;", files_rej["stream-map.conf"])
            self.assertNotIn("127.0.0.1:8443;", files_rej["stream-map.conf"])

            # Non-boolean platform_subdomains_enforced must raise SyncError.
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.render_configs(
                    dict(base_manifest, platform_subdomains_enforced="true"),
                    cfg,
                    root / "certs",
                )

    def test_wildcard_passthrough_without_cert_emits_http80_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v-passthrough-wildcard",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["pending.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [],
                "custom_domains": [],
            }
            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 0)
            self.assertEqual(certs, {})
            self.assertIn("~*^[a-z0-9-]+\\.pending\\.example\\.net$ 127.0.0.1:8445;", files["stream-map.conf"])
            self.assertIn("~*^[a-z0-9-]+\\.pending\\.example\\.net$ 1;", files["http80-hosts.conf"])
            # API reject regex still precedes wildcard allow regex in http80-hosts.conf.
            self.assertLess(
                files["http80-hosts.conf"].index("~*^api-s[0-9]+(-[0-9]+)?\\.pending\\.example\\.net$ 0;"),
                files["http80-hosts.conf"].index("~*^[a-z0-9-]+\\.pending\\.example\\.net$ 1;"),
            )

    def test_staged_prevalidation_keeps_live_files_untouched_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "sites").mkdir(parents=True)
            (root / "certs").mkdir(parents=True)
            (root / "stream-map.conf").write_text("LIVE_STREAM\n", encoding="utf-8")
            (root / "http80-hosts.conf").write_text("LIVE_HTTP\n", encoding="utf-8")
            (root / "origin-upstream.conf").write_text("LIVE_UPSTREAM\n", encoding="utf-8")
            (root / "sites" / "live.conf").write_text("LIVE_SITE\n", encoding="utf-8")
            (root / "certs" / "live.pem").write_text("LIVE_CERT\n", encoding="utf-8")
            (root / "certs" / "live.key").write_text("LIVE_KEY\n", encoding="utf-8")

            nginx_conf = root / "nginx.conf"
            nginx_conf.write_text((MODULE_PATH.parent / "nginx.conf").read_text(encoding="utf-8"), encoding="utf-8")
            cfg = self._make_cfg(root, nginx_conf=nginx_conf)

            observed_cmds: list[list[str]] = []

            def fail_staged(cmd: list[str], **_kwargs: object) -> mock.Mock:
                observed_cmds.append(cmd)
                # Inspect the staged nginx.conf passed to `-c` to ensure live paths were redirected.
                self.assertEqual(cmd[:3], ["nginx", "-t", "-c"])
                staged_text = pathlib.Path(cmd[3]).read_text(encoding="utf-8")
                self.assertIn(".stage-", staged_text)
                self.assertIn(".validate/sites/*.conf", staged_text)
                # Live files must still be completely untouched during pre-validation.
                self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "LIVE_STREAM\n")
                self.assertFalse((root / "sites" / "bad.conf").exists())
                return mock.Mock(returncode=1, stderr="invalid directive in staged conf", stdout="")

            with mock.patch.object(sync_edge.subprocess, "run", side_effect=fail_staged):
                with self.assertRaisesRegex(sync_edge.SyncError, "staged nginx -t"):
                    sync_edge.apply_and_reload(
                        cfg,
                        {
                            "stream-map.conf": "BAD_STREAM\n",
                            "http80-hosts.conf": "BAD_HTTP\n",
                            "origin-upstream.conf": "BAD_UPSTREAM\n",
                            "sites/bad.conf": f"ssl_certificate {root / 'certs' / 'new.pem'};\n",
                        },
                        {"new": ("NEW_PEM\n", "NEW_KEY\n")},
                    )

            self.assertEqual(len(observed_cmds), 1)
            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "LIVE_STREAM\n")
            self.assertTrue((root / "sites" / "live.conf").exists())
            self.assertFalse((root / "sites" / "bad.conf").exists())
            self.assertFalse((root / "certs" / "new.pem").exists())
            leftovers = [p.name for p in root.iterdir() if p.name.startswith(".")]
            self.assertEqual(leftovers, [])

    def test_staged_prevalidation_success_commits_with_0755_dirs_and_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nginx_conf = root / "nginx.conf"
            nginx_conf.write_text((MODULE_PATH.parent / "nginx.conf").read_text(encoding="utf-8"), encoding="utf-8")
            cfg = self._make_cfg(root, nginx_conf=nginx_conf)

            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=ok) as run_mock:
                sync_edge.apply_and_reload(
                    cfg,
                    {
                        "stream-map.conf": "NEW_STREAM\n",
                        "http80-hosts.conf": "NEW_HTTP\n",
                        "origin-upstream.conf": "NEW_UPSTREAM\n",
                        "sites/ok.conf": "NEW_SITE\n",
                    },
                    {"ok": ("PEM\n", "KEY\n")},
                    reload_nginx=True,
                )

            self.assertEqual(run_mock.call_count, 3)
            self.assertEqual(run_mock.call_args_list[0][0][0][:3], ["nginx", "-t", "-c"])
            self.assertEqual(run_mock.call_args_list[1][0][0], ["nginx", "-t"])
            self.assertEqual(run_mock.call_args_list[2][0][0], ["nginx", "-s", "reload"])
            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "NEW_STREAM\n")
            self.assertTrue((root / "sites" / "ok.conf").exists())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((root / "sites").stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE((root / "certs").stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE((root / "certs" / "ok.key").stat().st_mode), 0o600)

    def test_apply_rollback_on_nginx_test_failure_preserves_0755_dir_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "sites").mkdir(parents=True)
            (root / "certs").mkdir(parents=True)
            (root / "stream-map.conf").write_text("OLD_STREAM\n", encoding="utf-8")
            (root / "sites" / "old.conf").write_text("OLD_SITE\n", encoding="utf-8")
            cfg = self._make_cfg(root)

            failed = mock.Mock(returncode=1, stderr="bad syntax", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=failed):
                with self.assertRaises(sync_edge.SyncError):
                    sync_edge.apply_and_reload(
                        cfg,
                        {
                            "stream-map.conf": "NEW_STREAM\n",
                            "http80-hosts.conf": "NEW_HTTP\n",
                            "origin-upstream.conf": "NEW_UPSTREAM\n",
                            "sites/new.conf": "NEW_SITE\n",
                        },
                        {},
                    )

            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "OLD_STREAM\n")
            self.assertTrue((root / "sites" / "old.conf").exists())
            self.assertFalse((root / "sites" / "new.conf").exists())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((root / "sites").stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE((root / "certs").stat().st_mode), 0o755)
            leftovers = [
                p.name
                for p in root.iterdir()
                if ".restore-" in p.name or ".old-" in p.name or ".stage-" in p.name or p.name.endswith(".tmp")
            ]
            self.assertEqual(leftovers, [])

    def test_no_reload_mode_skips_nginx_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=ok) as run_mock:
                sync_edge.apply_and_reload(
                    cfg,
                    {
                        "stream-map.conf": "S\n",
                        "http80-hosts.conf": "H\n",
                        "origin-upstream.conf": "U\n",
                    },
                    {},
                    reload_nginx=False,
                )
            self.assertEqual(run_mock.call_count, 1)
            self.assertEqual(run_mock.call_args[0][0], ["nginx", "-t"])
            self.assertEqual(run_mock.call_args.kwargs.get("timeout"), sync_edge.NGINX_CMD_TIMEOUT_SECONDS)

    def test_mass_drop_protection_domain_count_and_wildcard_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            sync_edge.save_state(
                root / ".manifest-state.json",
                {"certificate_environment": "production", "etag": '"old"', "version": "old", "domain_count": 20, "wildcard_count": 0, "synced_at": 1},
            )
            small_manifest = {
                "certificate_environment": "production",
                "version": "new",
                "edge_mainland_enabled": True,
                "platform_root_domains": [],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [],
                "custom_domains": [],
            }
            with mock.patch.object(
                sync_edge, "fetch_manifest", return_value=(200, '"new"', small_manifest)
            ):
                with self.assertRaises(sync_edge.SyncError):
                    sync_edge.run_sync(cfg)

            # Wildcard drop from >0 to 0 must be blocked even when total domain_count < 10.
            sync_edge.save_state(
                root / ".manifest-state.json",
                {"certificate_environment": "production", "etag": '"old2"', "version": "old2", "domain_count": 1, "wildcard_count": 1, "synced_at": 1},
            )
            with mock.patch.object(
                sync_edge, "fetch_manifest", return_value=(200, '"new2"', small_manifest)
            ):
                with self.assertRaisesRegex(sync_edge.SyncError, "wildcard certificate drop"):
                    sync_edge.run_sync(cfg)

            # Allowed when ALLOW_MASS_DROP=1.
            cfg_override = self._make_cfg(root, allow_mass_drop=True)
            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(
                sync_edge, "fetch_manifest", return_value=(200, '"new3"', small_manifest)
            ), mock.patch.object(sync_edge.subprocess, "run", return_value=ok):
                self.assertEqual(sync_edge.run_sync(cfg_override), "updated")

            # Allowed when edge_mainland_enabled=False.
            sync_edge.save_state(
                root / ".manifest-state.json",
                {"certificate_environment": "production", "etag": '"old4"', "version": "old4", "domain_count": 2, "wildcard_count": 1, "synced_at": 1},
            )
            disabled_manifest = dict(small_manifest, edge_mainland_enabled=False)
            with mock.patch.object(
                sync_edge, "fetch_manifest", return_value=(200, '"new4"', disabled_manifest)
            ), mock.patch.object(sync_edge.subprocess, "run", return_value=ok):
                self.assertEqual(sync_edge.run_sync(cfg), "updated")

    def test_mass_drop_compares_the_full_retained_ratio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = {"edge_mainland_enabled": True}
            cfg = self._make_cfg(root)
            with self.assertRaisesRegex(sync_edge.SyncError, "mass domain drop"):
                sync_edge.check_mass_drop(cfg, manifest, prev_count=11, active_count=5)
            sync_edge.check_mass_drop(cfg, manifest, prev_count=10, active_count=5)
            sync_edge.check_mass_drop(cfg, manifest, prev_count=11, active_count=6)
            sync_edge.check_mass_drop(cfg, manifest, prev_count=9, active_count=0)

            custom = self._make_cfg(root, min_drop_ratio=0.55)
            sync_edge.check_mass_drop(custom, manifest, prev_count=100, active_count=55)
            with self.assertRaisesRegex(sync_edge.SyncError, "mass domain drop"):
                sync_edge.check_mass_drop(custom, manifest, prev_count=101, active_count=55)

    def test_from_env_validation_wraps_value_errors_and_min_drop_ratio_bounds(self) -> None:
        base = {
            "ORIGIN_MANIFEST_URL": "https://origin.example.net/api/adty/internal/edge/manifest",
            "EDGE_TOKEN": "tok",
            "ORIGIN_CONNECT_IP": "104.18.0.1",
        }
        invalid_cases = [
            {"ORIGIN_CONNECT_IP": ""},
            {"ORIGIN_CONNECT_IP": "origin.adtyaicf.top"},
            {"ORIGIN_CONNECT_IP": "127.0.0.1"},
            {"ORIGIN_CONNECT_IP": "198.51.100.10"},
            {"CERT_RETENTION_DAYS": "not-an-int"},
            {"HTTP_TIMEOUT": "abc"},
            {"MIN_DROP_RATIO": "not-a-float"},
            {"MIN_DROP_RATIO": "0"},
            {"MIN_DROP_RATIO": "-0.5"},
            {"MIN_DROP_RATIO": "1.2"},
            {"MIN_DROP_RATIO": "nan"},
            {"MIN_DROP_RATIO": "inf"},
        ]
        for extra in invalid_cases:
            env = dict(base, **extra)
            with self.assertRaises(sync_edge.SyncError, msg=str(extra)):
                sync_edge.EdgeConfig.from_env(env)

        env_missing_ip = {
            "ORIGIN_MANIFEST_URL": base["ORIGIN_MANIFEST_URL"],
            "EDGE_TOKEN": base["EDGE_TOKEN"],
        }
        with self.assertRaisesRegex(sync_edge.SyncError, "ORIGIN_CONNECT_IP"):
            sync_edge.EdgeConfig.from_env(env_missing_ip)

        valid_cfg = sync_edge.EdgeConfig.from_env(
            dict(
                base,
                MIN_DROP_RATIO="1.0",
                MAINLAND_HOST="CN.ADTYAICF.TOP.",
                EDGE_NODE_IPS="1.1.1.1, 8.8.8.8",
            )
        )
        self.assertEqual(valid_cfg.min_drop_ratio, 1.0)
        self.assertEqual(valid_cfg.conf_dir, pathlib.Path("/run/adty-edge"))
        self.assertEqual(valid_cfg.ro_dir, pathlib.Path("/etc/nginx/adty-edge-ro"))
        self.assertEqual(valid_cfg.mainland_host, "cn.adtyaicf.top")
        self.assertEqual(valid_cfg.edge_node_ips, ("1.1.1.1", "8.8.8.8"))
        self.assertEqual(
            sync_edge.validate_connect_host("2606:4700:4700::1111"),
            "[2606:4700:4700::1111]",
        )
        self.assertEqual(
            sync_edge.validate_connect_host("[2606:4700:4700::1111]"),
            "[2606:4700:4700::1111]",
        )

    def test_fetch_manifest_enforces_max_size_and_valid_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg_bad_port = self._make_cfg(
                root,
                manifest_url="https://origin.example.net:99999/manifest",
            )
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.fetch_manifest(cfg_bad_port)

            cfg = self._make_cfg(root)

            # Reject oversized Content-Length header immediately.
            fake_resp_hdr = mock.Mock()
            fake_resp_hdr.status = 200
            fake_resp_hdr.getheader.side_effect = lambda name: (
                str(sync_edge.MAX_MANIFEST_BYTES + 1) if name.lower() == "content-length" else ""
            )
            fake_conn_hdr = mock.Mock()
            fake_conn_hdr.getresponse.return_value = fake_resp_hdr
            with mock.patch.object(sync_edge, "DirectHTTPSConnection", return_value=fake_conn_hdr):
                with self.assertRaisesRegex(sync_edge.SyncError, "Content-Length"):
                    sync_edge.fetch_manifest(cfg)
            fake_resp_hdr.read.assert_not_called()

            # Reject oversized streamed response body when Content-Length is absent.
            fake_resp_body = mock.Mock()
            fake_resp_body.status = 200
            fake_resp_body.getheader.return_value = ""
            fake_resp_body.read.return_value = b"x" * (sync_edge.MAX_MANIFEST_BYTES + 1)
            fake_conn_body = mock.Mock()
            fake_conn_body.getresponse.return_value = fake_resp_body
            with mock.patch.object(sync_edge, "DirectHTTPSConnection", return_value=fake_conn_body):
                with self.assertRaisesRegex(sync_edge.SyncError, "maximum allowed size"):
                    sync_edge.fetch_manifest(cfg)
            fake_resp_body.read.assert_called_once_with(sync_edge.MAX_MANIFEST_BYTES + 1)

    def test_sync_lock_flock_acquire_release_and_contention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            fake_fcntl = mock.Mock()
            fake_fcntl.LOCK_EX = 2
            fake_fcntl.LOCK_NB = 4
            fake_fcntl.LOCK_UN = 8

            with mock.patch.object(sync_edge, "fcntl", fake_fcntl):
                with sync_edge.acquire_sync_lock(root):
                    self.assertTrue((root / ".sync.lock").exists())
                self.assertEqual(fake_fcntl.flock.call_count, 2)
                self.assertEqual(fake_fcntl.flock.call_args_list[0][0][1], 6)
                self.assertEqual(fake_fcntl.flock.call_args_list[1][0][1], 8)

            # Lock contention blocks run_sync before touching network.
            fake_fcntl.flock.reset_mock()
            fake_fcntl.flock.side_effect = BlockingIOError("busy")
            with mock.patch.object(sync_edge, "fcntl", fake_fcntl), mock.patch.object(
                sync_edge, "fetch_manifest"
            ) as fetch_mock:
                with self.assertRaisesRegex(sync_edge.SyncError, "holds lock"):
                    sync_edge.run_sync(cfg)
                fetch_mock.assert_not_called()

    def test_atomic_write_uses_mkstemp_and_os_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            state_path = root / ".manifest-state.json"
            with mock.patch.object(
                sync_edge.tempfile, "mkstemp", wraps=tempfile.mkstemp
            ) as mkstemp_spy, mock.patch.object(
                sync_edge.os, "replace", wraps=os.replace
            ) as replace_spy:
                sync_edge.save_state(state_path, {"version": "v1"})
            self.assertGreaterEqual(mkstemp_spy.call_count, 1)
            self.assertGreaterEqual(replace_spy.call_count, 1)
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["version"], "v1")
            self.assertFalse(state_path.with_suffix(".tmp").exists())

            cfg = self._make_cfg(root)
            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(
                sync_edge.tempfile, "mkstemp", wraps=tempfile.mkstemp
            ) as mkstemp_spy2, mock.patch.object(
                sync_edge.subprocess, "run", return_value=ok
            ):
                sync_edge.apply_and_reload(
                    cfg,
                    {
                        "stream-map.conf": "S\n",
                        "http80-hosts.conf": "H\n",
                        "origin-upstream.conf": "U\n",
                    },
                    {},
                    reload_nginx=False,
                )
            self.assertGreaterEqual(mkstemp_spy2.call_count, 3)

    def test_subprocess_timeouts_handled_cleanly_for_nginx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)

            # 1) nginx -t timeout -> SyncError + rollback.
            (root / "stream-map.conf").write_text("OLD\n", encoding="utf-8")
            with mock.patch.object(
                sync_edge.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["nginx", "-t"], timeout=15),
            ) as test_mock:
                with self.assertRaisesRegex(sync_edge.SyncError, "nginx -t timed out after 15s; rolled back"):
                    sync_edge.apply_and_reload(
                        cfg,
                        {"stream-map.conf": "NEW\n", "http80-hosts.conf": "H\n", "origin-upstream.conf": "U\n"},
                        {},
                    )
                self.assertEqual(
                    test_mock.call_args.kwargs.get("timeout"), sync_edge.NGINX_CMD_TIMEOUT_SECONDS
                )
            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "OLD\n")

            # 2) nginx reload timeout -> SyncError + rollback.
            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(
                sync_edge.subprocess,
                "run",
                side_effect=[ok, subprocess.TimeoutExpired(cmd=["nginx", "-s", "reload"], timeout=15)],
            ) as reload_mock:
                with self.assertRaisesRegex(
                    sync_edge.SyncError, "nginx reload timed out after 15s; rolled back"
                ):
                    sync_edge.apply_and_reload(
                        cfg,
                        {"stream-map.conf": "NEW\n", "http80-hosts.conf": "H\n", "origin-upstream.conf": "U\n"},
                        {},
                        reload_nginx=True,
                    )
                self.assertEqual(
                    reload_mock.call_args_list[1].kwargs.get("timeout"),
                    sync_edge.NGINX_CMD_TIMEOUT_SECONDS,
                )
            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "OLD\n")

    def test_collision_suffixed_api_subdomain_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v1",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [
                    {
                        "root_domain": "sites.example.net",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nWILD\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWILDKEY\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [],
            }
            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")

            stream_match = re.search(r"~\*(\^api-s[^\s]+)\s+127\.0\.0\.1:8444;", files["stream-map.conf"])
            http80_match = re.search(r"~\*(\^api-s[^\s]+)\s+0;", files["http80-hosts.conf"])
            server_match = re.search(
                r"server_name\s+~(\^\(\?!api-s[^\s;]+);",
                files["sites/wildcard_sites.example.net.conf"],
            )
            self.assertIsNotNone(stream_match)
            self.assertIsNotNone(http80_match)
            self.assertIsNotNone(server_match)
            assert stream_match and http80_match and server_match

            stream_reject_re = re.compile(stream_match.group(1), re.IGNORECASE)
            http80_reject_re = re.compile(http80_match.group(1), re.IGNORECASE)
            wildcard_server_re = re.compile(server_match.group(1))

            for blocked_host in (
                "api-s1.sites.example.net",
                "api-s1-1.sites.example.net",
                "api-s42-9.sites.example.net",
            ):
                self.assertIsNotNone(stream_reject_re.search(blocked_host), blocked_host)
                self.assertIsNotNone(http80_reject_re.search(blocked_host), blocked_host)
                self.assertIsNone(wildcard_server_re.search(blocked_host), blocked_host)

            for allowed_host in (
                "shop.sites.example.net",
                "s1.sites.example.net",
                "api-docs.sites.example.net",
                "api-s1-shop.sites.example.net",
            ):
                self.assertIsNone(stream_reject_re.search(allowed_host), allowed_host)
                self.assertIsNone(http80_reject_re.search(allowed_host), allowed_host)
                self.assertIsNotNone(wildcard_server_re.search(allowed_host), allowed_host)

    def test_apply_rollback_restores_certs_and_permissions_on_test_and_reload_failure(self) -> None:
        for fail_mode in ("test", "reload"):
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                certs_dir = root / "certs"
                (root / "sites").mkdir(parents=True)
                certs_dir.mkdir(parents=True)
                (root / "stream-map.conf").write_text("OLD_STREAM\n", encoding="utf-8")
                (root / "http80-hosts.conf").write_text("OLD_HTTP\n", encoding="utf-8")
                (root / "origin-upstream.conf").write_text("OLD_UPSTREAM\n", encoding="utf-8")
                (root / "sites" / "old.conf").write_text("OLD_SITE\n", encoding="utf-8")
                (certs_dir / "old_site.pem").write_text("OLD_CERT_PEM\n", encoding="utf-8")
                (certs_dir / "old_site.key").write_text("OLD_CERT_KEY\n", encoding="utf-8")
                (certs_dir / "shared.pem").write_text("OLD_SHARED_PEM\n", encoding="utf-8")
                (certs_dir / "shared.key").write_text("OLD_SHARED_KEY\n", encoding="utf-8")
                os.chmod(certs_dir / "old_site.key", 0o600)
                os.chmod(certs_dir / "shared.key", 0o600)
                cfg = self._make_cfg(root)

                if fail_mode == "test":
                    side_effect = [mock.Mock(returncode=1, stderr="bad cert or syntax", stdout="")]
                    err_pat = "nginx -t failed.*rolled back"
                else:
                    side_effect = [
                        mock.Mock(returncode=0, stderr="", stdout=""),
                        mock.Mock(returncode=1, stderr="signal process failed", stdout=""),
                    ]
                    err_pat = "nginx reload failed.*rolled back"

                with mock.patch.object(sync_edge.subprocess, "run", side_effect=side_effect):
                    with self.assertRaisesRegex(sync_edge.SyncError, err_pat):
                        sync_edge.apply_and_reload(
                            cfg,
                            {
                                "stream-map.conf": "NEW_STREAM\n",
                                "http80-hosts.conf": "NEW_HTTP\n",
                                "origin-upstream.conf": "NEW_UPSTREAM\n",
                                "sites/new.conf": "NEW_SITE\n",
                            },
                            {
                                "shared": ("NEW_SHARED_PEM\n", "NEW_SHARED_KEY\n"),
                                "new_site": ("NEW_CERT_PEM\n", "NEW_CERT_KEY\n"),
                            },
                            reload_nginx=True,
                        )

                self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "OLD_STREAM\n")
                self.assertEqual((root / "http80-hosts.conf").read_text(encoding="utf-8"), "OLD_HTTP\n")
                self.assertEqual((root / "origin-upstream.conf").read_text(encoding="utf-8"), "OLD_UPSTREAM\n")
                self.assertTrue((root / "sites" / "old.conf").exists())
                self.assertFalse((root / "sites" / "new.conf").exists())
                self.assertEqual((certs_dir / "old_site.pem").read_text(encoding="utf-8"), "OLD_CERT_PEM\n")
                self.assertEqual((certs_dir / "old_site.key").read_text(encoding="utf-8"), "OLD_CERT_KEY\n")
                self.assertEqual((certs_dir / "shared.pem").read_text(encoding="utf-8"), "OLD_SHARED_PEM\n")
                self.assertEqual((certs_dir / "shared.key").read_text(encoding="utf-8"), "OLD_SHARED_KEY\n")
                self.assertFalse((certs_dir / "new_site.pem").exists())
                self.assertFalse((certs_dir / "new_site.key").exists())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE((root / "sites").stat().st_mode), 0o755)
                    self.assertEqual(stat.S_IMODE(certs_dir.stat().st_mode), 0o755)
                    self.assertEqual(stat.S_IMODE((certs_dir / "old_site.key").stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE((certs_dir / "shared.key").stat().st_mode), 0o600)

    def test_static_nginx_and_origin_proxy_security_and_cache_invariants(self) -> None:
        repo_root = MODULE_PATH.parent
        nginx_conf = (repo_root / "nginx.conf").read_text(encoding="utf-8")
        origin_proxy_conf = (repo_root / "origin-proxy.conf").read_text(encoding="utf-8")
        origin_proxy_common = (repo_root / "origin-proxy-common.inc").read_text(encoding="utf-8")

        # Keepalive preserved for HTTP/1.1 while WebSocket still upgrades.
        self.assertRegex(
            nginx_conf,
            r"map \$http_upgrade \$connection_upgrade\s*\{\s*default upgrade;\s*''\s+\"\";\s*\}",
        )
        self.assertNotIn("''      close;", nginx_conf)

        # Access logs never carry a query string, and the payment result token in
        # the path is masked; localhost healthz; no http80-extra.
        log_req_match = re.search(
            r"map \$uri \$adty_log_request \{(.*?)\n    \}", nginx_conf, re.DOTALL
        )
        self.assertIsNotNone(log_req_match)
        assert log_req_match
        log_req_block = log_req_match.group(1)
        self.assertRegex(
            log_req_block,
            r'default\s+"\$request_method \$uri \$server_protocol";',
        )
        self.assertNotRegex(log_req_block, r"default\s+\$request;")
        pay_pat_match = re.search(
            r'~(\^[^\s]+)\s+"\$request_method /pay/result/\[redacted\] \$server_protocol";',
            log_req_block,
        )
        self.assertIsNotNone(pay_pat_match)
        assert pay_pat_match
        pay_re = re.compile(pay_pat_match.group(1))
        for pay_path in ("/pay/result/abc123", "/pay/result/", "/pay/result/a/b"):
            self.assertIsNotNone(pay_re.search(pay_path), pay_path)
        for other_path in ("/", "/api/status", "/pay/results", "/reset", "/docs/pay/result/x"):
            self.assertIsNone(pay_re.search(other_path), other_path)
        # The one-time team registration link carries its secret in the path too.
        team_pat_match = re.search(
            r'~(\^[^\s]+)\s+"\$request_method /team-register/\[redacted\] \$server_protocol";',
            log_req_block,
        )
        self.assertIsNotNone(team_pat_match, "the team registration code must be masked in the access log")
        assert team_pat_match
        team_re = re.compile(team_pat_match.group(1))
        for team_path in ("/team-register/abc123", "/team-register/", "/team-register/a/b"):
            self.assertIsNotNone(team_re.search(team_path), team_path)
        for other_path in ("/", "/team-registers", "/team", "/docs/team-register/x", "/pay/result/abc"):
            self.assertIsNone(team_re.search(other_path), other_path)
        self.assertIn('"$adty_log_request"', nginx_conf)
        self.assertNotIn('"$request"', nginx_conf)
        self.assertNotIn("http80-extra", nginx_conf)
        # The error log writes the whole request line, query string included, when a
        # request fails upstream, and cannot be masked. Inside http only a level
        # that never carries a request line may be kept.
        http_error_log = re.search(r"\n    error_log\s+\S+\s+(\w+);", nginx_conf)
        self.assertIsNotNone(http_error_log, "http must set its own error_log level")
        assert http_error_log
        self.assertIn(http_error_log.group(1), ("crit", "alert", "emerg"))
        for container_directive in (
            "user nginx;",
            "http2 on;",
            "error_log /dev/stderr warn;",
            "access_log /dev/stdout adty_edge;",
            "listen 127.0.0.1:8080;",
            "location = /healthz {",
            'return 200 "ok\\n";',
            "include /run/adty-edge/stream-map.conf;",
            "include /run/adty-edge/listen-443.conf;",
            "include /run/adty-edge/http80-hosts.conf;",
            "include /run/adty-edge/origin-upstream.conf;",
            "include /run/adty-edge/listen-80.conf;",
            "include /run/adty-edge/sites/*.conf;",
        ):
            self.assertIn(container_directive, nginx_conf)
        self.assertNotIn("/etc/nginx/adty-edge/", nginx_conf)

        # R1-P1-26: stream{} and http{} map/server_names hash buckets must be 512 to accommodate 253-byte FQDNs.
        stream_block_match = re.search(r"stream \{(.*?)^\}", nginx_conf, re.DOTALL | re.MULTILINE)
        http_block_match = re.search(r"http \{(.*?)^\}", nginx_conf, re.DOTALL | re.MULTILINE)
        self.assertIsNotNone(stream_block_match)
        self.assertIsNotNone(http_block_match)
        assert stream_block_match and http_block_match
        stream_block = stream_block_match.group(1)
        http_block = http_block_match.group(1)
        self.assertIn("map_hash_bucket_size 512;", stream_block)
        self.assertIn("map_hash_max_size 16384;", stream_block)
        self.assertIn("proxy_timeout 300s;", stream_block)
        # GAP-P0-02: :8445 CF passthrough server must also enable ssl_preread so $adty_cf_passthrough_target works per-domain.
        pass_server_match = re.search(
            r"server\s*\{[^{}]*listen 127\.0\.0\.1:8445 proxy_protocol;(.*?)\}",
            stream_block,
            re.DOTALL,
        )
        self.assertIsNotNone(pass_server_match)
        assert pass_server_match
        self.assertIn("ssl_preread on;", pass_server_match.group(1))
        self.assertIn("proxy_protocol off;", pass_server_match.group(1))
        self.assertIn("map_hash_bucket_size 512;", http_block)
        self.assertIn("map_hash_max_size 16384;", http_block)
        self.assertIn("server_names_hash_bucket_size 512;", http_block)
        self.assertIn("server_names_hash_max_size 16384;", http_block)

        # R1-P2-16: edge cache diagnostic header stays brand-neutral for white-label subsites.
        self.assertNotIn("X-Adty-Edge-Cache", origin_proxy_conf)
        self.assertEqual(
            origin_proxy_conf.count("add_header X-Edge-Cache $upstream_cache_status always;"),
            6,
        )

        # P3-9: relax upstream proxy timeouts for long console/SSE responses.
        self.assertIn("proxy_read_timeout 300s;", origin_proxy_conf)
        self.assertIn("proxy_send_timeout 300s;", origin_proxy_conf)

        # F-P2-03: no forged CF-IPCountry "CN"; actively strip untrusted client header.
        self.assertNotIn('CF-IPCountry "CN"', origin_proxy_common)
        self.assertIn('proxy_set_header CF-IPCountry "";', origin_proxy_common)
        for common_directive in (
            "proxy_pass https://adty_origin;",
            "proxy_http_version 1.1;",
            "proxy_set_header CF-Connecting-IP $remote_addr;",
            "proxy_set_header X-Real-IP $remote_addr;",
            "proxy_set_header X-Forwarded-For $remote_addr;",
            "proxy_ssl_verify on;",
            "proxy_ssl_trusted_certificate /etc/nginx/adty-edge-ro/origin-ca-bundle.pem;",
            "proxy_ssl_verify_depth 3;",
            "proxy_hide_header Alt-Svc;",
        ):
            self.assertIn(common_directive, origin_proxy_common)
        self.assertNotIn("cloudflare-origin-ca.pem", origin_proxy_common)
        self.assertNotIn("/etc/nginx/adty-edge/", origin_proxy_common)
        self.assertEqual(
            origin_proxy_conf.count("include /etc/nginx/adty-edge-ro/origin-proxy-common.inc;"),
            10,
        )
        self.assertNotIn("/etc/nginx/adty-edge/", origin_proxy_conf)

        # F-P0-02: NO cache key may include $request_uri (prevents ?rand= DoS).
        self.assertNotIn("$request_uri", origin_proxy_conf)
        self.assertIn('proxy_cache_key "$scheme$uri";', origin_proxy_conf)
        # The host-agnostic /static/ cache never stores an HTML page fallback.
        static_match = re.search(r"location \^~ /static/ \{(.*?)\n\}", origin_proxy_conf, re.DOTALL)
        self.assertIsNotNone(static_match)
        assert static_match
        self.assertIn("proxy_no_cache $adty_static_not_asset;", static_match.group(1))
        self.assertRegex(
            nginx_conf,
            r"map \$upstream_http_content_type \$adty_static_not_asset \{\s*default\s+0;\s*~\*\^text/html\s+1;\s*\}",
        )
        self.assertGreaterEqual(origin_proxy_conf.count('proxy_cache_key "$scheme$host$uri";'), 5)
        self.assertNotRegex(nginx_conf + origin_proxy_conf, r"(?m)^\s*limit_(?:req|conn)(?:_zone)?\s")
        # DEC-045: no business concurrency cap at the edge, including max_conns on the origin upstream.
        for source in ("sync-edge.py", "entrypoint.sh"):
            self.assertNotIn("max_conns", (repo_root / source).read_text(encoding="utf-8"), source)
        self.assertNotIn("max_conns", nginx_conf + origin_proxy_conf)
        self.assertNotIn("proxy_cache_valid 404", origin_proxy_conf)

        # F-P3-03: case-insensitive partner docs block, and /docs/ omits `^~` so the regex takes precedence.
        partner_match = re.search(r"location ~\*\s+(\^/docs[^\s]+)\s*\{", origin_proxy_conf)
        self.assertIsNotNone(partner_match)
        assert partner_match
        partner_re = re.compile(partner_match.group(1), re.IGNORECASE)
        for blocked_path in (
            "/docs/guides/partner",
            "/docs/guides/partner/",
            "/docs/Guides/Partner",
            "/docs/guides/partner.html",
            "/docs/zh-cn/guides/partner",
            "/docs/ZH-CN/Guides/Partner/",
            "/DOCS/guides/partner/setup",
        ):
            self.assertIsNotNone(partner_re.search(blocked_path), blocked_path)
        for ok_path in ("/docs/guides/quickstart", "/docs/zh-cn/guides/", "/docs/assets/app.js"):
            self.assertIsNone(partner_re.search(ok_path), ok_path)
        self.assertNotIn("location ^~ /docs/ {", origin_proxy_conf)
        self.assertIn("location /docs/ {", origin_proxy_conf)

        # F-P0-02 & R1-A-64: /docs/assets/ separates white-label rewritten JS (5m) from pure immutable assets (7d)
        # and drops the dead /hashmap.json regex branch (/docs/hashmap.json is served by location /docs/).
        docs_assets_match = re.search(
            r"location \^~ /docs/assets/ \{(.*?)^\}", origin_proxy_conf, re.DOTALL | re.MULTILINE
        )
        self.assertIsNotNone(docs_assets_match)
        assert docs_assets_match
        docs_assets_block = docs_assets_match.group(1)
        self.assertIn("location ~* guides_partner {", docs_assets_block)
        self.assertNotIn("hashmap.json", docs_assets_block)

        wl_match = re.search(
            r"location ~\*\s+(\([^\s]+\)\$)\s*\{(.*?)\n    \}", docs_assets_block, re.DOTALL
        )
        self.assertIsNotNone(wl_match)
        assert wl_match
        wl_re = re.compile(wl_match.group(1), re.IGNORECASE)
        wl_block = wl_match.group(2)
        self.assertLess(docs_assets_block.index("guides_partner"), docs_assets_block.index(wl_match.group(1)))
        self.assertIn("proxy_cache_valid 200 5m;", wl_block)
        self.assertIn("proxy_ignore_headers Set-Cookie Cache-Control Expires;", wl_block)
        self.assertIn('proxy_cache_key "$scheme$host$uri";', wl_block)
        for wl_path in (
            "/docs/assets/chunks/@localSearchIndexroot.a1b2c3.js",
            "/docs/assets/chunks/@localSearchIndexzh-cn.d4e5f6.js",
            "/docs/assets/index.md.a1b2c3.js",
            "/docs/assets/zh-cn_integrations_advanced_index.md.a1b2c3.lean.js",
        ):
            self.assertIsNotNone(wl_re.search(wl_path), wl_path)
        for immutable_path in (
            "/docs/assets/style.a1b2c3.css",
            "/docs/assets/app.a1b2c3.js",
            "/docs/assets/chunks/framework.a1b2c3.js",
            "/docs/assets/inter-roman-latin.a1b2c3.woff2",
            "/docs/assets/hashmap.json",
        ):
            self.assertIsNone(wl_re.search(immutable_path), immutable_path)
        # Outer /docs/assets/ keeps 7d for pure immutable hashed assets.
        self.assertIn("proxy_cache_valid 200 7d;", docs_assets_block)

        # /docs/ HTML actually caches for 5m per-host by ignoring origin private Cache-Control.
        docs_html_match = re.search(
            r"location /docs/ \{(.*?)^\}", origin_proxy_conf, re.DOTALL | re.MULTILINE
        )
        self.assertIsNotNone(docs_html_match)
        assert docs_html_match
        docs_html_block = docs_html_match.group(1)
        self.assertIn("proxy_cache_valid 200 5m;", docs_html_block)
        self.assertIn("proxy_ignore_headers Set-Cookie Cache-Control Expires;", docs_html_block)
        self.assertIn('proxy_cache_key "$scheme$host$uri";', docs_html_block)

    def test_stateless_no_certbot_sanitized_repo_hardened_compose_healthcheck_and_entrypoint(self) -> None:
        repo_root = MODULE_PATH.parent

        # Both RSA and ECC Cloudflare Origin CA roots are bundled offline and parse as valid X.509 certs.
        for cert_name in ("cloudflare-origin-ca-rsa.pem", "cloudflare-origin-ca-ecc.pem"):
            cert_path = repo_root / "certs" / cert_name
            self.assertTrue(cert_path.is_file(), f"Missing {cert_path}")
            pem_text = cert_path.read_text(encoding="utf-8")
            self.assertIn("-----BEGIN CERTIFICATE-----", pem_text)
            ctx = ssl.create_default_context()
            ctx.load_verify_locations(cafile=str(cert_path))

        # R1-A-64: Private repository preserves real default infrastructure domains (secrets & VPS IP stay blank placeholders)
        # while keeping zero legacy certbot remnants across all repository files.
        env_example = (repo_root / ".env.example").read_text(encoding="utf-8")
        for expected_env in (
            "ORIGIN_MANIFEST_URL=https://origin.adtyaicf.top/api/adty/internal/edge/manifest",
            "MAINLAND_HOST=cn.adtyaicf.top",
            "EDGE_IMAGE=ghcr.io/adtyai1995/adtyai-edge:sha-0000000",
        ):
            self.assertIn(expected_env, env_example)
        self.assertNotIn("ORIGIN_HOST=", env_example)
        self.assertRegex(env_example, r"(?m)^ORIGIN_CONNECT_IP=\s*$")
        self.assertRegex(env_example, r"(?m)^EDGE_TOKEN=\s*$")
        self.assertNotIn("origin.example.com", env_example)
        self.assertNotIn(".invalid", env_example)

        readme = (repo_root / "README.md").read_text(encoding="utf-8")
        for expected_readme in (
            "origin.adtyaicf.top",
            "cn.adtyaicf.top",
            "edge.adtyaicf.top",
            "adtyai-fz.top",
            "www.adtyai.com",
            "/etc/nginx/adty-edge-ro",
            "/run/adty-edge",
            "/licenses/LICENSE",
        ):
            self.assertIn(expected_readme, readme)
        self.assertNotIn("ORIGIN_HOST=", readme)
        self.assertNotIn("origin.example.com", readme)
        self.assertNotIn("cn.example.net", readme)
        self.assertNotRegex(readme, r"limit_(?:req|conn)")

        # TOOL-02: Every relative Markdown link in README.md must point to an existing repo file.
        for link_target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", readme):
            target = link_target.strip().split("#", 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            self.assertTrue(
                (repo_root / target).exists(),
                f"Broken relative link in README.md: {link_target!r}",
            )

        for filename in (
            ".env.example",
            "README.md",
            "compose.yaml",
            "Dockerfile",
            "nginx.conf",
            "origin-proxy.conf",
            "origin-proxy-redirect-only.conf",
            "origin-proxy-common.inc",
            "entrypoint.sh",
            "sync-edge.py",
        ):
            content = (repo_root / filename).read_text(encoding="utf-8")
            for legacy_certbot in ("/etc/letsencrypt", "APEX_REDIRECT_HOST", "http80-extra"):
                self.assertNotIn(legacy_certbot, content, f"{filename} still contains {legacy_certbot}")

        # F-P2-01, F-P2-04, TOOL-08 & R1-A-43: Dockerfile pins base image by @sha256 digest,
        # separates RO assets from runtime dir, purges base curl, never installs certbot,
        # and HEALTHCHECK hits 127.0.0.1:8080/healthz.
        dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(dockerfile, r"(?m)^FROM nginx:1\.28-bookworm@sha256:[0-9a-f]{64}$")
        self.assertIn("EDGE_RO_DIR=/etc/nginx/adty-edge-ro", dockerfile)
        self.assertIn("EDGE_CONF_DIR=/run/adty-edge", dockerfile)
        self.assertIn("ORIGIN_CA_FILE=/etc/nginx/adty-edge-ro/origin-ca-bundle.pem", dockerfile)
        self.assertIn("COPY origin-proxy-redirect-only.conf /etc/nginx/adty-edge-ro/origin-proxy-redirect-only.conf", dockerfile)
        self.assertIn("COPY LICENSE /licenses/LICENSE", dockerfile)
        self.assertIn("apt-get purge -y --auto-remove curl;", dockerfile)
        self.assertNotIn("/etc/nginx/adty-edge/", dockerfile)
        self.assertNotIn("certbot", dockerfile)
        self.assertNotIn("adty-acme", dockerfile)
        hc_match = re.search(r"HEALTHCHECK[^\n]*\\\n\s*CMD\s+(\[[^\n]+\])", dockerfile)
        self.assertIsNotNone(hc_match)
        assert hc_match
        hc_argv = json.loads(hc_match.group(1))
        self.assertEqual(hc_argv[:2], ["python3", "-c"])
        hc_code = hc_argv[2]
        compile(hc_code, "<dockerfile-healthcheck>", "exec")
        self.assertIn("/run/nginx.pid", hc_code)
        self.assertIn("8080", hc_code)
        self.assertIn("/healthz", hc_code)
        self.assertNotIn("8443", hc_code)

        # R1-A-43: compose.yaml enforces read_only, minimal capabilities, tmpfs /run & /run/adty-edge & /tmp,
        # non-tmpfs disk volume for /var/cache/nginx, and immutable sha- image pinning (no :latest or default :main).
        compose = (repo_root / "compose.yaml").read_text(encoding="utf-8")
        self.assertNotIn(":latest", compose)
        self.assertNotIn(":-ghcr.io/adtyai1995/adtyai-edge:main", compose)
        self.assertIn("${EDGE_IMAGE:?", compose)
        self.assertIn("sha-", compose)
        self.assertIn("read_only: true", compose)
        self.assertIn("stop_grace_period: 30s", compose)
        self.assertIn("pids_limit: 256", compose)
        self.assertIn("no-new-privileges:true", compose)
        self.assertIn("cap_drop:", compose)
        self.assertIn("- ALL", compose)
        self.assertIn("cap_add:", compose)
        for cap in ("NET_BIND_SERVICE", "CHOWN", "SETUID", "SETGID"):
            self.assertIn(f"- {cap}", compose)
        self.assertNotIn("DAC_OVERRIDE", compose)
        self.assertIn("tmpfs:", compose)
        self.assertIn("/run:rw,noexec,nosuid", compose)
        self.assertIn("/run/adty-edge:rw,noexec,nosuid", compose)
        self.assertIn("/tmp:rw,noexec,nosuid", compose)
        tmpfs_section = compose.split("tmpfs:", 1)[1].split("volumes:", 1)[0]
        self.assertNotIn("/var/cache/nginx", tmpfs_section)
        self.assertNotIn("/etc/nginx/adty-edge", tmpfs_section)
        self.assertIn("edge_cache:/var/cache/nginx", compose)

        # F-P1-04 & R1-A-43: entrypoint.sh registers trap BEFORE sync, uses /run/adty-edge,
        # strictly validates public ORIGIN_CONNECT_IP (no 127.0.0.1 fallback), and avoids recursive chown -R.
        entrypoint = (repo_root / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn('CONF_DIR="${EDGE_CONF_DIR:-/run/adty-edge}"', entrypoint)
        self.assertNotIn("ORIGIN_CONNECT_IP:-127.0.0.1", entrypoint)
        self.assertNotIn('BOOTSTRAP_UPSTREAM="127.0.0.1"', entrypoint)
        self.assertIn("ipaddress.ip_address", entrypoint)
        self.assertIn("is_global", entrypoint)
        self.assertNotIn("chown -R", entrypoint)
        self.assertLess(
            entrypoint.index("trap cleanup SIGTERM SIGINT"),
            entrypoint.index("run_sync --no-reload"),
        )
        self.assertIn("SYNC_PID=$!", entrypoint)
        self.assertIn("SLEEP_PID=$!", entrypoint)
        self.assertIn('kill -TERM "${SYNC_PID}"', entrypoint)

        # GitHub Actions workflow pins all actions to 40-char SHAs, disables :latest, separates RO/runtime dirs in smoke,
        # runs bash -n, verifies healthz & no certbot.
        workflow = (repo_root / ".github" / "workflows" / "ghcr.yml").read_text(encoding="utf-8")
        uses_refs = re.findall(r"uses:\s*([^\s#]+)", workflow)
        self.assertGreaterEqual(len(uses_refs), 6)
        for ref in uses_refs:
            self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$", f"Unpinned action: {ref}")
        self.assertIn("bash -n entrypoint.sh", workflow)
        self.assertIn("/healthz", workflow)
        self.assertIn("LONG_HOST", workflow)
        self.assertIn('test "${#LONG_HOST}" -eq 253', workflow)
        self.assertNotIn("! command -v curl", workflow)
        self.assertNotIn("! command -v certbot", workflow)
        self.assertIn("if command -v curl >/dev/null 2>&1 || command -v certbot >/dev/null 2>&1; then", workflow)
        self.assertIn("test -f /licenses/LICENSE", workflow)
        self.assertIn("--read-only", workflow)
        self.assertIn("--cap-drop ALL", workflow)
        self.assertIn("/run/adty-edge/", workflow)
        self.assertIn("/etc/nginx/adty-edge-ro/", workflow)
        self.assertNotIn("/etc/nginx/adty-edge/", workflow)
        top_section = workflow.split("jobs:", 1)[0]
        self.assertNotIn("packages: write", top_section)
        self.assertIn("concurrency:", top_section)
        self.assertIn(
            "group: ghcr-${{ github.workflow }}-${{ (github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/')) && github.sha || github.ref }}",
            top_section,
        )
        self.assertIn(
            "cancel-in-progress: ${{ github.ref != 'refs/heads/main' && !startsWith(github.ref, 'refs/tags/') }}",
            top_section,
        )
        test_section = workflow.split("  test:", 1)[1].split("  publish:", 1)[0]
        self.assertNotIn("packages: write", test_section)
        self.assertIn("timeout-minutes: 15", test_section)
        publish_section = workflow.split("  publish:", 1)[1].split("  promote-main:", 1)[0]
        self.assertIn("packages: write", publish_section)
        self.assertIn("timeout-minutes: 30", publish_section)
        self.assertIn("latest=false", publish_section)
        self.assertIn("type=sha,prefix=sha-,format=short,enable={{is_default_branch}}", publish_section)
        self.assertNotIn("value=main", publish_section)
        self.assertNotIn("value=latest", publish_section)
        promote_section = workflow.split("  promote-main:", 1)[1]
        self.assertIn("packages: write", promote_section)
        self.assertIn("ghcr-promote-main-${{ github.repository }}", promote_section)
        self.assertIn('gh api "repos/${GITHUB_REPOSITORY}/commits/main" --jq .sha', promote_section)
        self.assertIn('docker buildx imagetools create --tag "${image}:main" "${image}@${IMAGE_DIGEST}"', promote_section)

    def test_ghcr_workflow_smoke_script_valid_bash_and_python(self) -> None:
        workflow_path = MODULE_PATH.parent / ".github" / "workflows" / "ghcr.yml"
        lines = workflow_path.read_text(encoding="utf-8").splitlines()

        # Extract the literal YAML `run: |` block for the smoke-test step using YAML block-scalar indentation rules.
        smoke_idx = next(
            i for i, line in enumerate(lines) if "Smoke test container Nginx bootstrap and healthz" in line
        )
        run_idx = next(i for i in range(smoke_idx + 1, len(lines)) if lines[i].lstrip().startswith("run: |"))
        block_lines: list[str] = []
        base_indent: int | None = None
        for line in lines[run_idx + 1 :]:
            if line.strip() == "":
                block_lines.append("")
                continue
            indent = len(line) - len(line.lstrip(" "))
            if base_indent is None:
                base_indent = indent
            if indent < base_indent:
                break
            block_lines.append(line[base_indent:])
        self.assertIsNotNone(base_indent)
        run_script = "\n".join(block_lines).rstrip("\n") + "\n"

        # Outer heredoc delimiter must be unindented so bash never silently swallows the rest of the smoke script.
        smoke_match = re.search(r"<<'SMOKE_EOF'\n(.*?)\nSMOKE_EOF\n", run_script, re.DOTALL)
        self.assertIsNotNone(smoke_match, "SMOKE_EOF heredoc missing or improperly indented")
        assert smoke_match
        inner_bash = smoke_match.group(1) + "\n"

        # Every embedded Python snippet must compile cleanly (catches YAML-induced IndentationError before push).
        long_host_match = re.search(r"LONG_HOST=\"\$\(python3 -c 'print\(([^'\n]+)\)'\)\"", inner_bash)
        self.assertIsNotNone(long_host_match, "LONG_HOST python3 generator missing from ghcr.yml smoke test")
        assert long_host_match
        evaluated_long_host = eval(long_host_match.group(1), {"__builtins__": {}}, {})
        self.assertIsInstance(evaluated_long_host, str)
        self.assertEqual(len(evaluated_long_host), 253)
        self.assertTrue(all(1 <= len(label) <= 63 for label in evaluated_long_host.split(".")))
        self.assertEqual(sync_edge.validate_hostname(evaluated_long_host), evaluated_long_host)

        py_match = re.search(r"python3 - <<'PY'\n(.*?)\nPY\n", inner_bash, re.DOTALL)
        self.assertIsNotNone(py_match, "embedded python3 - <<'PY' block missing or improperly indented")
        assert py_match
        compile(py_match.group(1) + "\n", "<ghcr-smoke-healthz>", "exec")

        if os.name != "nt":
            for label, script in (("outer-run", run_script), ("inner-smoke", inner_bash)):
                res = subprocess.run(
                    ["bash", "-n"],
                    input=script,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"{label} bash -n failed: {res.stderr}")

    @unittest.skipIf(os.name == "nt", "POSIX shell signal/exec test runs on Linux/macOS")
    def test_entrypoint_ipv6_brackets_and_graceful_sigterm_posix(self) -> None:
        repo_root = MODULE_PATH.parent
        ep_src = (repo_root / "entrypoint.sh").read_text(encoding="utf-8")

        # 1) Syntax check with bash -n.
        syntax = subprocess.run(
            ["bash", "-n", str(repo_root / "entrypoint.sh")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        # 2) Bare public IPv6 ORIGIN_CONNECT_IP is bracketed, invalid values fail fast, and SIGTERM interrupts sync.
        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            fake_bin = td / "bin"
            fake_bin.mkdir()
            (fake_bin / "chown").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            sig_log = td / "sync_sig.log"
            started_flag = td / "sync_started"
            (fake_bin / "python3").write_text(
                "#!/usr/bin/env bash\n"
                'if [ "${1:-}" = "/opt/adtyai-edge/sync-edge.py" ]; then\n'
                "  sleep 30 >/dev/null 2>&1 &\n"
                "  child=$!\n"
                f'  trap \'echo GOT_SIGTERM > "{sig_log}"; kill $child 2>/dev/null || true; exit 143\' TERM\n'
                f'  echo STARTED > "{started_flag}"\n'
                "  wait $child\n"
                "  exit $?\n"
                "fi\n"
                f'exec "{sys.executable}" "$@"\n',
                encoding="utf-8",
            )
            (fake_bin / "nginx").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            for tool in fake_bin.iterdir():
                os.chmod(tool, 0o755)

            ep_copy = td / "entrypoint.sh"
            ep_copy.write_text(
                ep_src.replace("/var/cache/nginx/", str(td / "cache") + "/"),
                encoding="utf-8",
            )
            os.chmod(ep_copy, 0o755)

            conf_dir = td / "conf"
            base_env = dict(
                os.environ,
                PATH=f"{fake_bin}:{os.environ.get('PATH', '')}",
                EDGE_CONF_DIR=str(conf_dir),
                ORIGIN_MANIFEST_URL="https://origin.adtyaicf.top/api/adty/internal/edge/manifest",
                EDGE_TOKEN="secret-token",
                ENABLE_IPV6="0",
            )

            for bad_ip in ("", "127.0.0.1", "10.0.0.1", "198.51.100.10", "2001:db8::1", "origin.adtyaicf.top"):
                bad_res = subprocess.run(
                    ["bash", str(ep_copy)],
                    env=dict(base_env, ORIGIN_CONNECT_IP=bad_ip),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                self.assertNotEqual(bad_res.returncode, 0, f"expected failure for {bad_ip!r}")

            env = dict(base_env, ORIGIN_CONNECT_IP="2606:4700:4700::1111")
            t0 = time.monotonic()
            proc = subprocess.Popen(
                ["bash", str(ep_copy)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                for _ in range(100):
                    if started_flag.exists():
                        break
                    time.sleep(0.05)
                self.assertTrue(started_flag.exists(), "initial sync subprocess did not start")

                upstream = (conf_dir / "origin-upstream.conf").read_text(encoding="utf-8")
                self.assertIn("server [2606:4700:4700::1111]:443;", upstream)

                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5)
                elapsed = time.monotonic() - t0
                self.assertEqual(proc.returncode, 0, f"stdout={stdout!r} stderr={stderr!r}")
                self.assertLess(elapsed, 4.0)
                self.assertEqual(sig_log.read_text(encoding="utf-8").strip(), "GOT_SIGTERM")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)

    def test_long_hostnames_render_and_stage_without_enametoolong(self) -> None:
        long_term_host = ".".join(["a" * 60, "b" * 60, "c" * 60, "d" * 58, "example.org"])
        long_pass_host = ".".join(["p" * 50, "q" * 50, "r" * 50, "s" * 50, "example.org"])
        long_rejected_host = ".".join(["x" * 52, "y" * 52, "z" * 52, "w" * 52, "example.org"])
        self.assertEqual(len(long_term_host), 253)
        self.assertTrue(all(1 <= len(label) <= 63 for label in long_term_host.split(".")))
        self.assertEqual(sync_edge.validate_hostname(long_term_host), long_term_host)
        with self.assertRaises(sync_edge.SyncError):
            sync_edge.validate_hostname(".".join(["a" * 60, "b" * 60, "c" * 60, "d" * 59, "example.org"]))
        self.assertGreater(len(long_pass_host), 200)
        self.assertLessEqual(len(long_pass_host), 253)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nginx_conf = root / "nginx.conf"
            nginx_conf.write_text((MODULE_PATH.parent / "nginx.conf").read_text(encoding="utf-8"), encoding="utf-8")
            cfg = self._make_cfg(root, nginx_conf=nginx_conf)
            manifest = {
                "version": "v-long-hosts",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "rejected_hosts": [long_rejected_host],
                "wildcard_certs": [],
                "custom_domains": [
                    {
                        "hostname": long_term_host,
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nLONG\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nLONGKEY\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": long_pass_host,
                        "action": "passthrough_cf",
                    },
                ],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 2)
            self.assertIn(f"{long_term_host} 127.0.0.1:8443;", files["stream-map.conf"])
            self.assertIn(f"{long_pass_host} 127.0.0.1:8445;", files["stream-map.conf"])
            self.assertIn(f"{long_rejected_host} 127.0.0.1:8444;", files["stream-map.conf"])
            self.assertIn(f"{long_term_host} 1;", files["http80-hosts.conf"])
            self.assertIn(f"{long_pass_host} 1;", files["http80-hosts.conf"])
            self.assertIn(f"{long_rejected_host} 0;", files["http80-hosts.conf"])

            site_rel_keys = [k for k in files if k.startswith("sites/")]
            self.assertEqual(len(site_rel_keys), 1)
            site_filename = pathlib.Path(site_rel_keys[0]).name
            self.assertLess(len(site_filename), 200)
            self.assertIn(f"server_name {long_term_host};", files[site_rel_keys[0]])
            for slug in certs:
                self.assertLess(len(slug), 190)

            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=ok):
                sync_edge.apply_and_reload(cfg, files, certs, reload_nginx=False)
            self.assertTrue((root / site_rel_keys[0]).is_file())

    def test_safe_file_slug_bounds_long_hostname_and_is_stable(self) -> None:
        host = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 56, "example.org"])
        slug = sync_edge.safe_file_slug(host)
        self.assertLessEqual(len(slug), 96)
        self.assertEqual(slug, sync_edge.safe_file_slug(host))
        self.assertNotEqual(slug, sync_edge.safe_file_slug(host[:-1]))

    def test_apply_and_rollback_handle_overlayfs_exdev_directory_rename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sites_dir = root / "sites"
            certs_dir = root / "certs"
            sites_dir.mkdir(parents=True, exist_ok=True)
            certs_dir.mkdir(parents=True, exist_ok=True)
            (sites_dir / "stale.conf").write_text("# stale\n", encoding="utf-8")
            (certs_dir / "existing.pem").write_text("OLD_CERT", encoding="utf-8")
            (certs_dir / "existing.key").write_text("OLD_KEY", encoding="utf-8")

            cfg = self._make_cfg(root)
            rendered = {
                "stream-map.conf": "map $ssl_preread_server_name $adty_edge_backend {\n    default 127.0.0.1:8444;\n    www.example.com 127.0.0.1:8443;\n}\n",
                "http80-hosts.conf": "map $host $adty_http80_allowed {\n    default 0;\n    www.example.com 1;\n}\n",
                "origin-upstream.conf": "upstream adty_origin {\n    server 1.2.3.4:443;\n}\n",
                "sites/custom_www_example_com.conf": "# live site\n",
            }
            certs = {
                "custom_www_example_com": ("NEW_CERT", "NEW_KEY"),
            }

            orig_rename = pathlib.Path.rename

            def fake_rename(self_path: pathlib.Path, target: pathlib.Path):
                if self_path in (sites_dir, certs_dir):
                    raise OSError(errno.EXDEV, "Invalid cross-device link", str(self_path), str(target))
                return orig_rename(self_path, target)

            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(pathlib.Path, "rename", new=fake_rename), mock.patch.object(
                sync_edge.subprocess, "run", return_value=ok
            ):
                sync_edge.apply_and_reload(cfg, rendered, certs, reload_nginx=False)

            self.assertFalse((sites_dir / "stale.conf").exists())
            self.assertTrue((sites_dir / "custom_www_example_com.conf").is_file())
            self.assertEqual((certs_dir / "custom_www_example_com.pem").read_text(encoding="utf-8"), "NEW_CERT")
            self.assertEqual((certs_dir / "custom_www_example_com.key").read_text(encoding="utf-8"), "NEW_KEY")
            if os.name != "nt":
                self.assertEqual(os.stat(certs_dir / "custom_www_example_com.key").st_mode & 0o777, 0o600)

            # Verify rollback also succeeds without EXDEV when reload fails.
            bad_rendered = dict(rendered)
            bad_rendered["sites/custom_www_example_com.conf"] = "# broken\n"
            bad_rendered["sites/new_broken.conf"] = "# broken2\n"
            reload_fail = mock.Mock(returncode=1, stderr="reload failed", stdout="")
            with mock.patch.object(pathlib.Path, "rename", new=fake_rename), mock.patch.object(
                sync_edge.subprocess, "run", side_effect=[ok, reload_fail]
            ):
                with self.assertRaises(sync_edge.SyncError):
                    sync_edge.apply_and_reload(cfg, bad_rendered, certs, reload_nginx=True)

            self.assertFalse((sites_dir / "new_broken.conf").exists())
            self.assertEqual((sites_dir / "custom_www_example_com.conf").read_text(encoding="utf-8"), "# live site\n")

    def test_rfc2606_reserved_placeholder_hosts_rejected(self) -> None:
        for bad_host in (
            "example.invalid",
            "sites.example.invalid",
            "origin.example.invalid",
            "ORIGIN.EXAMPLE.INVALID.",
            "foo.invalid",
            "foo.example",
            "sub.foo.example",
            "foo.test",
            "api.localhost",
            "sub.localhost",
        ):
            with self.assertRaisesRegex(sync_edge.SyncError, "RFC 2606", msg=bad_host):
                sync_edge.validate_hostname(bad_host)

        # Non-reserved lookalikes and standard test fixture domains remain accepted.
        for ok_host in (
            "www.example.com",
            "origin.example.net",
            "shop.example.org",
            "test.brand.example.com",
            "myinvalid.example.org",
            "example.brand.example.net",
            "localhost.brand.example.com",
        ):
            self.assertEqual(sync_edge.validate_hostname(ok_host), ok_host)

        for bad_connect in ("origin.example.invalid", "db.localhost", "probe.test", "edge.example"):
            with self.assertRaisesRegex(sync_edge.SyncError, "hostnames are forbidden", msg=bad_connect):
                sync_edge.validate_connect_host(bad_connect)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # ORIGIN_MANIFEST_URL must also reject reserved placeholder hosts before any network dial.
            for bad_url in (
                "https://origin.example.invalid/api/adty/internal/edge/manifest",
                "https://origin.test/manifest",
                "https://origin.example/manifest",
                "https://localhost/manifest",
            ):
                cfg_bad = self._make_cfg(root, manifest_url=bad_url)
                with mock.patch.object(sync_edge, "DirectHTTPSConnection") as conn_mock:
                    with self.assertRaisesRegex(sync_edge.SyncError, "RFC 2606", msg=bad_url):
                        sync_edge.fetch_manifest(cfg_bad)
                    conn_mock.assert_not_called()

            cfg = self._make_cfg(root)
            base_manifest = {
                "version": "v-rfc2606",
                "edge_mainland_enabled": True,
                "main_site_host": "www.example.com",
                "platform_root_domains": ["sites.example.net"],
                "fallback_origin": "origin.example.net",
                "cloudflare_cname_target": "edge.example.net",
                "wildcard_certs": [],
                "custom_domains": [],
            }
            bad_manifests = [
                dict(base_manifest, fallback_origin="origin.example.invalid"),
                dict(base_manifest, cloudflare_cname_target="edge.example.invalid"),
                dict(base_manifest, platform_root_domains=["sites.example.invalid"]),
                dict(base_manifest, main_site_host="www.example.invalid"),
                dict(base_manifest, platform_subdomains=["shop.sites.example.invalid"]),
                dict(base_manifest, rejected_hosts=["api.example.invalid"]),
                dict(
                    base_manifest,
                    wildcard_certs=[
                        {
                            "root_domain": "sites.example.invalid",
                            "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                            "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                        }
                    ],
                ),
                dict(
                    base_manifest,
                    custom_domains=[{"hostname": "shop.example.invalid", "action": "passthrough_cf"}],
                ),
                dict(
                    base_manifest,
                    custom_domains=[
                        {
                            "hostname": "shop.example.org",
                            "action": "passthrough_cf",
                            "origin_sni": "origin.example.invalid",
                        }
                    ],
                ),
            ]
            for bad_manifest in bad_manifests:
                with self.assertRaisesRegex(sync_edge.SyncError, "RFC 2606"):
                    sync_edge.render_configs(bad_manifest, cfg, root / "certs")

    def test_origin_connect_ip_strict_global_public_validation(self) -> None:
        # Global public IPv4/IPv6 literals are accepted and normalized.
        self.assertEqual(sync_edge.validate_connect_host("1.1.1.1"), "1.1.1.1")
        self.assertEqual(sync_edge.validate_connect_host(" 8.8.8.8 "), "8.8.8.8")
        self.assertEqual(sync_edge.validate_connect_host("104.18.0.1"), "104.18.0.1")
        self.assertEqual(
            sync_edge.validate_connect_host("2606:4700:4700::1111"),
            "[2606:4700:4700::1111]",
        )
        self.assertEqual(
            sync_edge.validate_connect_host("[2606:4700:4700::1111]"),
            "[2606:4700:4700::1111]",
        )
        self.assertEqual(
            sync_edge.validate_connect_host("2001:4860:4860:0000:0000:0000:0000:8888"),
            "[2001:4860:4860::8888]",
        )

        # Empty, hostnames, multi-values, and bracketed IPv4 are rejected.
        for bad_literal in (
            "",
            "   ",
            "origin.adtyaicf.top",
            "origin.example.com",
            "localhost",
            "1.1.1.1,8.8.8.8",
            "1.1.1.1 8.8.8.8",
            "[1.1.1.1]",
            "999.1.1.1",
        ):
            with self.assertRaises(sync_edge.SyncError, msg=bad_literal):
                sync_edge.validate_connect_host(bad_literal)

        # Private, loopback, link-local, CGNAT, multicast, reserved, unspecified,
        # RFC 5737 / RFC 3849 documentation ranges, and IPv4-mapped loopback are rejected.
        for non_public in (
            "127.0.0.1",
            "::1",
            "[::1]",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "240.0.0.1",
            "192.0.2.1",
            "198.51.100.10",
            "203.0.113.1",
            "2001:db8::1",
            "[2001:db8::1]",
            "::ffff:127.0.0.1",
        ):
            with self.assertRaisesRegex(sync_edge.SyncError, "non-public", msg=non_public):
                sync_edge.validate_connect_host(non_public)

        # Direct EdgeConfig construction also rejects empty or non-public origin_connect_ip.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for bad_ip in ("", "127.0.0.1", "198.51.100.10", "origin.adtyaicf.top"):
                with self.assertRaises(sync_edge.SyncError, msg=bad_ip):
                    self._make_cfg(root, origin_connect_ip=bad_ip)

    def test_passthrough_cf_anti_loop_guard_rejects_loops_without_breaking_valid_sites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            valid_cert = "-----BEGIN CERTIFICATE-----\nVALID\n-----END CERTIFICATE-----"
            valid_key = "-----BEGIN EC PRIVATE KEY-----\nVALIDKEY\n-----END EC PRIVATE KEY-----"

            def base_manifest(**overrides: object) -> dict[str, object]:
                data: dict[str, object] = {
                    "version": "v-loop",
                    "edge_mainland_enabled": True,
                    "main_site_host": "www.adtyai.com",
                    "platform_root_domains": ["adtyai-fz.top", "pending-fz.top"],
                    "platform_subdomains_enforced": True,
                    "platform_subdomains": ["shop.adtyai-fz.top", "wait.pending-fz.top"],
                    "fallback_origin": "origin.adtyaicf.top",
                    "cloudflare_cname_target": "edge.adtyaicf.top",
                    "wildcard_certs": [
                        {
                            "root_domain": "adtyai-fz.top",
                            "cert_pem": valid_cert,
                            "key_pem": valid_key,
                        }
                    ],
                    "custom_domains": [
                        {
                            "hostname": "www.adtyai.com",
                            "action": "terminate",
                            "is_main_site": True,
                            "cert_pem": valid_cert,
                            "key_pem": valid_key,
                        },
                        {
                            "hostname": "pending.brand.com",
                            "action": "passthrough_cf",
                        },
                    ],
                }
                data.update(overrides)
                return data

            # 1) Default cf_target matches manifest mainland_target (case-insensitive, trailing dot).
            cfg = self._make_cfg(root)
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                files, certs, count = sync_edge.render_configs(
                    base_manifest(
                        mainland_target="cn.adtyaicf.top",
                        cloudflare_cname_target="CN.ADTYAICF.TOP.",
                    ),
                    cfg,
                    root / "certs",
                )
            warn_out = stderr_buf.getvalue()
            self.assertIn("WARNING:", warn_out)
            self.assertIn("mainland_target", warn_out)
            self.assertIn("pending.brand.com", warn_out)
            # Valid terminate sites remain intact while passthrough entries are refused.
            self.assertEqual(count, 2)  # shop.adtyai-fz.top + www.adtyai.com
            self.assertIn("custom_www.adtyai.com", certs)
            self.assertIn("wildcard_adtyai-fz.top", certs)
            self.assertIn("www.adtyai.com 127.0.0.1:8443;", files["stream-map.conf"])
            self.assertIn("shop.adtyai-fz.top 127.0.0.1:8443;", files["stream-map.conf"])
            self.assertIn("default 127.0.0.1:8444;", files["stream-map.conf"])
            self.assertNotIn("cn.adtyaicf.top", files["stream-map.conf"])
            self.assertNotIn("pending.brand.com 127.0.0.1:8445;", files["stream-map.conf"])
            self.assertNotIn("pending.brand.com 1;", files["http80-hosts.conf"])
            self.assertNotIn("wait.pending-fz.top 127.0.0.1:8445;", files["stream-map.conf"])
            self.assertNotIn("wait.pending-fz.top 1;", files["http80-hosts.conf"])

            # 2) MAINLAND_HOST from EdgeConfig blocks default cf_target loop even without manifest mainland_target.
            cfg_env_ml = self._make_cfg(root, mainland_host="cn.adtyaicf.top")
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                files_env, _, count_env = sync_edge.render_configs(
                    base_manifest(cloudflare_cname_target="cn.adtyaicf.top"),
                    cfg_env_ml,
                    root / "certs",
                )
            self.assertIn("WARNING:", stderr_buf.getvalue())
            self.assertEqual(count_env, 2)
            self.assertNotIn("pending.brand.com 127.0.0.1:8445;", files_env["stream-map.conf"])
            self.assertIn("www.adtyai.com 127.0.0.1:8443;", files_env["stream-map.conf"])

            # 3) IP upstream matching edge_node_ips, origin_connect_ip, or non-public IP is rejected.
            for bad_ip_target, expected_hint in (
                ("1.1.1.1", "edge_node_ips"),
                ("8.8.8.8", "edge_node_ips"),
                ("104.18.0.1", "origin_connect_ip"),
                ("127.0.0.1", "not a global public IP"),
                ("10.0.0.5", "not a global public IP"),
                ("198.51.100.10", "not a global public IP"),
                ("::1", "not a global public IP"),
                ("[fe80::1]", "not a global public IP"),
            ):
                cfg_ips = self._make_cfg(root, edge_node_ips=("8.8.8.8",))
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    files_ip, _, count_ip = sync_edge.render_configs(
                        base_manifest(
                            edge_node_ips=["1.1.1.1"],
                            cloudflare_cname_target=bad_ip_target,
                        ),
                        cfg_ips,
                        root / "certs",
                    )
                self.assertIn(expected_hint, stderr_buf.getvalue(), msg=bad_ip_target)
                self.assertEqual(count_ip, 2, msg=bad_ip_target)
                self.assertIn("www.adtyai.com 127.0.0.1:8443;", files_ip["stream-map.conf"])
                self.assertNotIn("pending.brand.com 127.0.0.1:8445;", files_ip["stream-map.conf"])

            # 4) Per-entry passthrough_target isolates bad entries without breaking valid passthrough_cf or terminate sites.
            cfg_per_item = self._make_cfg(root, mainland_host="cn.adtyaicf.top")
            stderr_buf = io.StringIO()
            with mock.patch.object(
                sync_edge,
                "_resolve_host_ips",
                return_value={ipaddress.ip_address("104.18.0.2")},
            ), contextlib.redirect_stderr(stderr_buf):
                files_mix, _, count_mix = sync_edge.render_configs(
                    base_manifest(
                        edge_node_ips=["1.1.1.1"],
                        custom_domains=[
                            {
                                "hostname": "www.adtyai.com",
                                "action": "terminate",
                                "is_main_site": True,
                                "cert_pem": valid_cert,
                                "key_pem": valid_key,
                            },
                            {
                                "hostname": "good-pass.brand.com",
                                "action": "passthrough_cf",
                            },
                            {
                                "hostname": "loop-ml.brand.com",
                                "action": "passthrough_cf",
                                "passthrough_target": "cn.adtyaicf.top",
                            },
                            {
                                "hostname": "loop-edge-ip.brand.com",
                                "action": "passthrough_cf",
                                "passthrough_target": "1.1.1.1",
                            },
                            {
                                "hostname": "loop-private-ip.brand.com",
                                "action": "passthrough_cf",
                                "passthrough_target": "192.168.1.10",
                            },
                            {
                                "hostname": "loop-self.brand.com",
                                "action": "passthrough_cf",
                                "passthrough_target": "loop-self.brand.com",
                            },
                            {
                                "hostname": "custom-pub-ip.brand.com",
                                "action": "passthrough_cf",
                                "passthrough_target": "104.18.0.9",
                            },
                        ],
                    ),
                    cfg_per_item,
                    root / "certs",
                )
            mix_warn = stderr_buf.getvalue()
            for blocked in (
                "loop-ml.brand.com",
                "loop-edge-ip.brand.com",
                "loop-private-ip.brand.com",
                "loop-self.brand.com",
            ):
                self.assertIn(blocked, mix_warn)
                self.assertNotIn(f"{blocked} 127.0.0.1:8445;", files_mix["stream-map.conf"])
                self.assertNotIn(f"{blocked} 1;", files_mix["http80-hosts.conf"])
            # Valid sites (shop, wait, www, good-pass, custom-pub-ip) all render cleanly.
            self.assertEqual(count_mix, 5)
            self.assertIn("www.adtyai.com 127.0.0.1:8443;", files_mix["stream-map.conf"])
            self.assertIn("good-pass.brand.com 127.0.0.1:8445;", files_mix["stream-map.conf"])
            self.assertIn("custom-pub-ip.brand.com 104.18.0.9:443;", files_mix["stream-map.conf"])
            self.assertIn("custom-pub-ip.brand.com 127.0.0.1:8445;", files_mix["stream-map.conf"])
            self.assertIn("default edge.adtyaicf.top:443;", files_mix["stream-map.conf"])

            # 5) Hostname resolving to an edge node IP is rejected by DNS-based anti-loop guard.
            stderr_buf = io.StringIO()
            with mock.patch.object(
                sync_edge,
                "_resolve_host_ips",
                return_value={ipaddress.ip_address("1.1.1.1")},
            ), contextlib.redirect_stderr(stderr_buf):
                files_dns, _, count_dns = sync_edge.render_configs(
                    base_manifest(edge_node_ips=["1.1.1.1"]),
                    cfg,
                    root / "certs",
                )
            self.assertIn("resolves to edge node IP 1.1.1.1", stderr_buf.getvalue())
            self.assertEqual(count_dns, 2)
            self.assertNotIn("pending.brand.com 127.0.0.1:8445;", files_dns["stream-map.conf"])
            self.assertIn("www.adtyai.com 127.0.0.1:8443;", files_dns["stream-map.conf"])

            # 6) GAP-P1-19: Even when edge_node_ips is empty, hostnames resolving to non-public or origin IPs are rejected.
            for bad_resolved_ip, expected_msg in (
                ("127.0.0.1", "non-public IP"),
                ("10.0.0.8", "non-public IP"),
                ("169.254.169.254", "non-public IP"),
                ("104.18.0.1", "origin_connect_ip"),
            ):
                stderr_buf = io.StringIO()
                with mock.patch.object(
                    sync_edge,
                    "_resolve_host_ips",
                    return_value={ipaddress.ip_address(bad_resolved_ip)},
                ), contextlib.redirect_stderr(stderr_buf):
                    files_empty_ips, _, count_empty_ips = sync_edge.render_configs(
                        base_manifest(),
                        cfg,
                        root / "certs",
                    )
                self.assertIn(expected_msg, stderr_buf.getvalue(), msg=bad_resolved_ip)
                self.assertEqual(count_empty_ips, 2, msg=bad_resolved_ip)
                self.assertNotIn("pending.brand.com 127.0.0.1:8445;", files_empty_ips["stream-map.conf"])

            # 7) A hostname that resolves to no address is rejected. Do not pin it.
            stderr_buf = io.StringIO()
            with mock.patch.object(
                sync_edge,
                "_resolve_host_ips",
                return_value=set(),
            ), contextlib.redirect_stderr(stderr_buf):
                files_unresolved, _, count_unresolved = sync_edge.render_configs(
                    base_manifest(),
                    cfg,
                    root / "certs",
                )
            self.assertIn("did not resolve", stderr_buf.getvalue())
            self.assertEqual(count_unresolved, 2)
            self.assertNotIn("pending.brand.com 127.0.0.1:8445;", files_unresolved["stream-map.conf"])

            # The origin's manifest stays identical across a local DNS outage.
            def fetch(cfg, etag):
                return (304, etag, None) if etag else (200, '"stable"', dict(base_manifest(), certificate_environment="production"))

            with mock.patch.object(sync_edge, "fetch_manifest", side_effect=fetch), \
                 mock.patch.object(sync_edge, "apply_and_reload") as apply, \
                 mock.patch.object(sync_edge, "_resolve_host_ips", return_value=set()) as resolve:
                self.assertEqual(sync_edge.run_sync(cfg), "updated")
                self.assertNotIn("pending.brand.com 127.0.0.1:8445;", apply.call_args.args[1]["stream-map.conf"])
                self.assertEqual(sync_edge.run_sync(cfg), "unchanged")
                resolve.return_value = {ipaddress.ip_address("9.9.9.9")}
                self.assertEqual(sync_edge.run_sync(cfg), "updated")
                self.assertIn("pending.brand.com 127.0.0.1:8445;", apply.call_args.args[1]["stream-map.conf"])
                self.assertEqual(sync_edge.run_sync(cfg), "unchanged")
                self.assertEqual(apply.call_count, 3, "initial unknown environment first revokes any old TLS")

    def test_redirect_only_domains_disable_edge_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            valid_cert = "-----BEGIN CERTIFICATE-----\nVALID\n-----END CERTIFICATE-----"
            valid_key = "-----BEGIN EC PRIVATE KEY-----\nVALIDKEY\n-----END EC PRIVATE KEY-----"
            manifest = {
                "version": "v-redirect-only",
                "edge_mainland_enabled": True,
                "main_site_host": "www.adtyai.com",
                "platform_root_domains": ["adtyai-fz.top"],
                "platform_subdomains_enforced": True,
                "platform_subdomains": ["active.adtyai-fz.top", "closed.adtyai-fz.top"],
                "redirect_only_platform_subdomains": ["closed.adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [
                    {
                        "root_domain": "adtyai-fz.top",
                        "cert_pem": valid_cert,
                        "key_pem": valid_key,
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "closed-custom.brand.com",
                        "action": "terminate",
                        "mode": "redirect_only",
                        "cert_pem": valid_cert,
                        "key_pem": valid_key,
                    },
                    {
                        "hostname": "serve-custom.brand.com",
                        "action": "terminate",
                        "mode": "serve",
                        "cert_pem": valid_cert,
                        "key_pem": valid_key,
                    },
                ],
            }
            files, _, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 4)
            # Active platform subdomain uses cached origin-proxy.conf; closed platform subdomain uses uncached redirect-only conf.
            self.assertIn("active.adtyai-fz.top", files["sites/wildcard_adtyai-fz.top.conf"])
            self.assertNotIn("closed.adtyai-fz.top", files["sites/wildcard_adtyai-fz.top.conf"])
            self.assertIn("origin-proxy.conf;", files["sites/wildcard_adtyai-fz.top.conf"])
            self.assertIn("closed.adtyai-fz.top", files["sites/wildcard_redirect_adtyai-fz.top.conf"])
            self.assertIn("origin-proxy-redirect-only.conf;", files["sites/wildcard_redirect_adtyai-fz.top.conf"])
            # Custom redirect_only domain uses origin-proxy-redirect-only.conf; serve domain uses origin-proxy.conf.
            self.assertIn("origin-proxy-redirect-only.conf;", files["sites/custom_closed-custom.brand.com.conf"])
            self.assertIn("origin-proxy.conf;", files["sites/custom_serve-custom.brand.com.conf"])
            # Static redirect-only template explicitly turns off proxy_cache and keeps 421 + internal path guards.
            redirect_tpl = (MODULE_PATH.parent / "origin-proxy-redirect-only.conf").read_text(encoding="utf-8")
            self.assertIn("return 421;", redirect_tpl)
            self.assertIn("location ^~ /api/adty/internal/", redirect_tpl)
            self.assertIn("proxy_cache off;", redirect_tpl)

    def test_disabled_edge_renders_fail_closed_without_fallback_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v-disabled-empty-fallback",
                "edge_mainland_enabled": False,
                "fallback_origin": "",
                "cloudflare_cname_target": "",
                "platform_root_domains": [],
                "wildcard_certs": [],
                "custom_domains": [],
            }
            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 0)
            self.assertEqual(certs, {})
            self.assertEqual(set(files.keys()), {"stream-map.conf", "http80-hosts.conf", "origin-upstream.conf"})
            self.assertIn("default 127.0.0.1:8444;", files["stream-map.conf"])
            self.assertIn("default 0;", files["http80-hosts.conf"])

    def test_wildcard_degraded_roots_allows_controlled_passthrough_drop_only_with_valid_cf_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v-degraded-wildcards",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["adtyai-fz.top"],
                "platform_subdomains_enforced": True,
                "platform_subdomains": ["shop.adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [],
                "wildcard_degraded_roots": ["adtyai-fz.top"],
                "custom_domains": [],
            }
            with mock.patch.object(
                sync_edge,
                "_resolve_host_ips",
                return_value={ipaddress.ip_address("104.21.10.1")},
            ):
                # Explicit wildcard_degraded_roots + validated passthrough target allows 1 -> 0 degradation.
                sync_edge.check_mass_drop(cfg, manifest, prev_count=1, active_count=1, prev_wildcard_count=1, active_wildcard_count=0)

            # Without wildcard_degraded_roots, 1 -> 0 drop must still be refused.
            undeclared = dict(manifest, wildcard_degraded_roots=[])
            with mock.patch.object(
                sync_edge,
                "_resolve_host_ips",
                return_value={ipaddress.ip_address("104.21.10.1")},
            ):
                with self.assertRaisesRegex(sync_edge.SyncError, "Refusing wildcard certificate drop"):
                    sync_edge.check_mass_drop(cfg, undeclared, prev_count=1, active_count=1, prev_wildcard_count=1, active_wildcard_count=0)

            # Multi-root platform: root2 never had a wildcard cert, only root1 was previously active
            # and is now explicitly degraded -> must allow 1 -> 0 degradation instead of deadlocking.
            multi_root_manifest = dict(
                manifest,
                platform_root_domains=["adtyai-fz.top", "adtyai-fz2.top"],
                wildcard_degraded_roots=["adtyai-fz.top"],
            )
            with mock.patch.object(
                sync_edge,
                "_resolve_host_ips",
                return_value={ipaddress.ip_address("104.21.10.1")},
            ):
                sync_edge.check_mass_drop(
                    cfg,
                    multi_root_manifest,
                    prev_count=1,
                    active_count=1,
                    prev_wildcard_count=1,
                    active_wildcard_count=0,
                    prev_wildcard_roots={"adtyai-fz.top"},
                )
                # Legacy state without wildcard_roots still allows 1 -> 0 when >= 1 platform root is degraded.
                sync_edge.check_mass_drop(
                    cfg,
                    multi_root_manifest,
                    prev_count=1,
                    active_count=1,
                    prev_wildcard_count=1,
                    active_wildcard_count=0,
                )
                # If BOTH roots were previously active, degrading only root1 must still be refused.
                with self.assertRaisesRegex(sync_edge.SyncError, "Refusing wildcard certificate drop"):
                    sync_edge.check_mass_drop(
                        cfg,
                        multi_root_manifest,
                        prev_count=1,
                        active_count=1,
                        prev_wildcard_count=2,
                        active_wildcard_count=0,
                        prev_wildcard_roots={"adtyai-fz.top", "adtyai-fz2.top"},
                    )

            # With loop-rejected passthrough target, degradation must still be refused.
            loop_manifest = dict(manifest, cloudflare_cname_target="mainland.adtyai.com", mainland_target="mainland.adtyai.com")
            with self.assertRaisesRegex(sync_edge.SyncError, "Refusing wildcard certificate drop"):
                sync_edge.check_mass_drop(cfg, loop_manifest, prev_count=1, active_count=1, prev_wildcard_count=1, active_wildcard_count=0)

    def test_origin_proxy_blocks_partner_routes_case_insensitively_on_subsites(self) -> None:
        conf_path = pathlib.Path(__file__).resolve().parent / "origin-proxy.conf"
        conf = conf_path.read_text(encoding="utf-8")
        marker = "location ~* ^/(?:partner|api/adty/partner)(?:/|$) {"
        self.assertIn(marker, conf)
        idx = conf.index(marker)
        block = conf[idx : conf.index("}", idx + len(marker)) + 1]
        self.assertIn("if ($adty_allow_partner_docs = 0)", block)
        self.assertIn("return 404;", block)
        # Ensure partner routes are never cross-site cached.
        after = conf[idx : idx + 400]
        self.assertIn("proxy_cache off;", after)


class CertificateEnvironmentTests(unittest.TestCase):
    _make_cfg = SyncEdgeTests._make_cfg

    def setUp(self):
        SyncEdgeTests.setUp(self)
        if self._testMethodName != "test_real_nginx_environment_switch_handshakes":
            for name, value in [("_snapshot_nginx_workers", (123, {(124, "old")})), ("_wait_nginx_workers_replaced", None)]:
                patch = mock.patch.object(sync_edge, name, return_value=value)
                patch.start()
                self.addCleanup(patch.stop)
    @staticmethod
    def _manifest(environment: str, *, material: bool = True, key: bool = True) -> dict:
        return {
            "version": environment,
            "certificate_environment": environment,
            "edge_mainland_enabled": True,
            "fallback_origin": "origin.example.net",
            "cloudflare_cname_target": "cf.example.net",
            "platform_root_domains": ["example.net"],
            "wildcard_certs": [{"root_domain": "example.net", "cert_pem": f"{environment} cert" if material else "", "key_pem": f"{environment} key" if material and key else ""}],
            "custom_domains": [{"hostname": "customer.example.com", "action": "terminate", "cert_pem": f"{environment} custom cert" if material else "", "key_pem": f"{environment} custom key" if material and key else ""}],
        }

    def _seed_previous(self, root: pathlib.Path, environment: str | None) -> object:
        (root / "sites").mkdir()
        (root / "certs").mkdir()
        (root / "certs" / "old.pem").write_text("OLD_CERT")
        (root / "certs" / "old.key").write_text("OLD_KEY")
        (root / "sites" / "old.conf").write_text("OLD_TLS :8443")
        (root / "stream-map.conf").write_text("OLD_TLS :8443")
        nginx_conf = root / "nginx.conf"
        nginx_conf.write_text((MODULE_PATH.parent / "nginx.conf").read_text())
        state = {"etag": '"old"', "domain_count": 20, "wildcard_count": 1, "wildcard_roots": ["example.net"], "unresolved_hosts": []}
        if environment is not None:
            state["certificate_environment"] = environment
        sync_edge.save_state(root / ".manifest-state.json", state)
        return self._make_cfg(root, nginx_conf=nginx_conf)

    def test_environment_switch_never_retains_old_keys(self) -> None:
        for previous, target in [("production", "staging"), ("staging", "production"), (None, "production")]:
            for material, key, safe_cf in [(False, False, True), (True, False, True), (False, False, False), (True, True, True)]:
                with self.subTest(previous=previous, target=target, material=material, key=key, safe_cf=safe_cf), tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    cfg = self._seed_previous(root, previous)
                    manifest = self._manifest(target, material=material, key=key)
                    if not safe_cf:
                        manifest["domain_mainland_target"] = manifest["cloudflare_cname_target"]
                    with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"new"', manifest)), mock.patch.object(sync_edge, "_run_nginx_cmd"):
                        self.assertEqual(sync_edge.run_sync(cfg), "updated")
                    self.assertFalse((root / "certs" / "old.key").exists())
                    self.assertFalse((root / "sites" / "old.conf").exists())
                    text = (root / "stream-map.conf").read_text()
                    if not material or not key:
                        self.assertNotIn("127.0.0.1:8443;", text)
                        self.assertEqual(list((root / "certs").iterdir()), [])
                        self.assertEqual("127.0.0.1:8445;" in text, safe_cf)
                    else:
                        for path in (root / "certs").glob("*.key"):
                            self.assertIn(target, path.read_text())
                    state = sync_edge.load_state(root / ".manifest-state.json")
                    self.assertEqual(state.get("certificate_environment"), target)
                    self.assertFalse(state.get("environment_transition_pending"))

    def test_cross_environment_failures_cannot_restore_old_tls(self) -> None:
        for previous, target in [("production", "staging"), ("staging", "production")]:
            for phase in ["staged nginx -t", "nginx -t", "nginx reload"]:
                for attempt in [1, 2]:
                    with self.subTest(previous=previous, target=target, phase=phase, attempt=attempt), tempfile.TemporaryDirectory() as tmp:
                        root = pathlib.Path(tmp)
                        cfg = self._seed_previous(root, previous)
                        seen = 0
                        def fail_once(cmd, prefix):
                            nonlocal seen
                            if prefix.startswith("staged"):
                                staged = pathlib.Path(cmd[3]).parent.parent / "certs"
                                self.assertFalse((staged / "old.key").exists(), "cross-environment staging copied an old key")
                            if prefix.startswith(phase):
                                seen += 1
                                if seen == attempt:
                                    raise sync_edge.SyncError("injected " + phase)
                        with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"new"', self._manifest(target))), mock.patch.object(sync_edge, "_run_nginx_cmd", side_effect=fail_once):
                            with self.assertRaises(sync_edge.SyncError):
                                sync_edge.run_sync(cfg)
                        self.assertFalse((root / "certs" / "old.key").exists())
                        self.assertNotIn("127.0.0.1:8443;", (root / "stream-map.conf").read_text())
                        with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"new"', self._manifest(target))), mock.patch.object(sync_edge, "_run_nginx_cmd"):
                            self.assertEqual(sync_edge.run_sync(cfg), "updated", "restart/retry must recover using target material")
                        self.assertFalse((root / "certs" / "old.key").exists())

    @staticmethod
    def _manifest_response(status: int, body: dict):
        conn = mock.Mock()
        response = conn.getresponse.return_value
        response.status = status
        response.getheader.side_effect = lambda name: '"new"' if name == "ETag" else ""
        response.read.return_value = json.dumps(body).encode()
        return mock.patch.object(sync_edge, "DirectHTTPSConnection", return_value=conn)

    def test_manifest_api_errors_follow_fetch_failure_policy(self) -> None:
        unavailable = "Service temporarily unavailable"
        error = {"success": False, "message": unavailable, "message_key": unavailable}
        legacy = {"success": False, "message": "Operation failed", "message_key": "Operation failed"}
        for status, body, previous, pending in [
            (503, error, "production", False),
            (503, dict(error, message_params={}), "staging", False),
            (503, self._manifest("staging"), "production", False),
            (200, legacy, "production", False),
            (200, {"success": False, "message": "internal detail"}, "staging", False),
            (200, legacy, None, False),
            (200, legacy, "unknown", False),
            (200, legacy, "staging", True),
        ]:
            with self.subTest(status=status, previous=previous, pending=pending), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                cfg = self._seed_previous(root, previous)
                state_path = root / ".manifest-state.json"
                state = sync_edge.load_state(state_path)
                state["environment_transition_pending"] = pending
                sync_edge.save_state(state_path, state)
                expected = "HTTP 503" if status == 503 else "success=false"
                with self._manifest_response(status, body), mock.patch.object(sync_edge, "_run_nginx_cmd") as nginx:
                    with self.assertRaisesRegex(sync_edge.SyncError, expected) as failure:
                        sync_edge.run_sync(cfg)
                if "message" in body:
                    self.assertNotIn(body["message"], str(failure.exception))
                if previous in ("production", "staging") and not pending:
                    nginx.assert_not_called()
                    self.assertEqual(sync_edge.load_state(state_path), state)
                    self.assertEqual((root / "certs" / "old.key").read_text(), "OLD_KEY")
                    self.assertEqual((root / "certs" / "old.pem").read_text(), "OLD_CERT")
                    self.assertEqual((root / "sites" / "old.conf").read_text(), "OLD_TLS :8443")
                    self.assertEqual((root / "stream-map.conf").read_text(), "OLD_TLS :8443")
                else:
                    self.assertFalse((root / "certs" / "old.key").exists())
                    self.assertNotIn("OLD_TLS", (root / "stream-map.conf").read_text())

    def test_invalid_environment_revokes_unknown_old_tls(self) -> None:
        missing = self._manifest("production")
        del missing["certificate_environment"]
        mixed = [
            {"success": False, "message": "failed", "version": "new"},
            {"success": False, "edge_mainland_enabled": False},
            {"success": False, "certificate_environment": "production"},
            dict(self._manifest("staging"), success=False),
        ]
        for status, manifest in [
            (200, missing),
            *((200, self._manifest(env)) for env in [None, "", "preview", 1]),
            (200, {"success": 0, "message": "not a boolean"}),
            *((status, body) for status in (200, 503) for body in mixed),
        ]:
            with self.subTest(status=status, fields=list(manifest), env=manifest.get("certificate_environment")), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                cfg = self._seed_previous(root, "production")
                with self._manifest_response(status, manifest), mock.patch.object(sync_edge, "_run_nginx_cmd"):
                    with self.assertRaisesRegex(sync_edge.SyncError, "certificate_environment|success=false"):
                        sync_edge.run_sync(cfg)
                self.assertEqual(sync_edge.load_state(root / ".manifest-state.json"), {"environment_transition_pending": True})
                self.assertEqual(list((root / "certs").iterdir()), [])
                self.assertEqual(list((root / "sites").iterdir()), [])
                self.assertNotIn(":8443", (root / "stream-map.conf").read_text())

    def test_fetch_failure_respects_pending_or_unknown_environment(self) -> None:
        for previous, pending in [(None, False), ("staging", True), ("production", False)]:
            with self.subTest(previous=previous, pending=pending), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                cfg = self._seed_previous(root, previous)
                state_path = root / ".manifest-state.json"
                state = sync_edge.load_state(state_path)
                state["environment_transition_pending"] = pending
                sync_edge.save_state(state_path, state)
                with mock.patch.object(sync_edge, "fetch_manifest", side_effect=sync_edge.SyncError("network unavailable")), mock.patch.object(sync_edge, "_run_nginx_cmd"):
                    with self.assertRaisesRegex(sync_edge.SyncError, "network unavailable"):
                        sync_edge.run_sync(cfg)
                should_preserve = previous is not None and not pending
                self.assertEqual((root / "certs" / "old.key").exists(), should_preserve)
                self.assertEqual("OLD_TLS" in (root / "stream-map.conf").read_text(), should_preserve)

    def test_safe_reload_failure_stops_old_nginx_workers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._seed_previous(root, "production")
            commands = []
            def fail_until_stop(cmd, prefix):
                commands.append(cmd)
                if "stop" not in cmd:
                    raise sync_edge.SyncError("injected validation failure")
            with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"new"', self._manifest("staging"))), mock.patch.object(sync_edge, "_run_nginx_cmd", side_effect=fail_until_stop), mock.patch.object(sync_edge, "_stop_nginx_master") as stop:
                with self.assertRaisesRegex(sync_edge.SyncError, "Nginx stopped"):
                    sync_edge.run_sync(cfg)
            stop.assert_called_once_with(cfg)
            self.assertFalse((root / "certs" / "old.key").exists())
            self.assertNotIn("127.0.0.1:8443;", (root / "stream-map.conf").read_text())

    def test_safe_file_preparation_failure_stops_master(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._seed_previous(root, "production")
            with mock.patch.object(sync_edge, "_atomic_write_text", side_effect=OSError("tmpfs full")), mock.patch.object(sync_edge, "_stop_nginx_master") as stop:
                with self.assertRaisesRegex(sync_edge.SyncError, "Nginx stopped"):
                    sync_edge._activate_fail_closed(cfg, True)
            stop.assert_called_once_with(cfg)

    @unittest.skipUnless(os.environ.get("ADTY_TEST_NGINX") == "1", "requires isolated Nginx/OpenSSL container")
    def test_real_nginx_environment_switch_handshakes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            root.chmod(0o755)
            nginx_conf = root / "nginx.conf"
            nginx_conf.write_text((MODULE_PATH.parent / "nginx.conf").read_text().replace("/run/adty-edge", str(root)).replace("/run/nginx.pid", str(root / "nginx.pid")))
            (root / "listen-443.conf").write_text("listen 127.0.0.1:24443;\n")
            (root / "listen-80.conf").write_text("listen 127.0.0.1:24080 default_server;\n")
            wrapper = root / "nginx-wrapper"
            wrapper.write_text('#!/bin/sh\nfor arg in "$@"; do\n  if [ "$arg" = "-c" ]; then exec /usr/sbin/nginx "$@"; fi\ndone\nexec /usr/sbin/nginx -c ' + str(nginx_conf) + ' "$@"\n')
            wrapper.chmod(0o755)
            cfg = self._make_cfg(root, nginx_bin=str(wrapper), nginx_conf=nginx_conf, nginx_reload_cmd=f"{wrapper} -s reload")
            cfg.nginx_pid_file = root / "nginx.pid"
            manifests = {}
            fingerprints = {}
            for env in ["production", "staging"]:
                cert, key = root / f"{env}.pem", root / f"{env}.key"
                subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=shop.example.net"], check=True, capture_output=True)
                manifest = self._manifest(env)
                manifest["custom_domains"] = []
                manifest["domain_mainland_target"] = "cf.example.net"  # no external connections during degradation
                manifest["wildcard_certs"][0].update(cert_pem=cert.read_text(), key_pem=key.read_text())
                manifests[env] = manifest
                fingerprints[env] = ssl.PEM_cert_to_DER_cert(cert.read_text())
            tls = ssl._create_unverified_context()
            def peer():
                try:
                    with socket.create_connection(("127.0.0.1", 24443), timeout=0.3) as raw:
                        with tls.wrap_socket(raw, server_hostname="shop.example.net") as conn:
                            return conn.getpeercert(binary_form=True)
                except (OSError, ssl.SSLError):
                    return None
            def wait_for_peer(expected):
                deadline = time.monotonic() + 5
                while True:
                    actual = peer()
                    if actual == expected:
                        return
                    if time.monotonic() >= deadline:
                        self.fail("Nginx served the wrong environment certificate after reload")
                    time.sleep(0.02)
            # Prepare startup without a running master, then use real reloads.
            with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"production"', manifests["production"])):
                sync_edge.run_sync(cfg, reload_nginx=False)
            subprocess.run([str(wrapper)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            try:
                wait_for_peer(fingerprints["production"])
                # A legacy business error must not interrupt established production TLS.
                with self._manifest_response(200, {"success": False, "message": "Operation failed"}):
                    with self.assertRaisesRegex(sync_edge.SyncError, "success=false"):
                        sync_edge.run_sync(cfg)
                wait_for_peer(fingerprints["production"])
                for env in ["staging", "production"]:
                    missing = dict(manifests[env], wildcard_certs=[])
                    with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"missing"', missing)):
                        sync_edge.run_sync(cfg)
                    wait_for_peer(None)
                    with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, f'"{env}"', manifests[env])):
                        sync_edge.run_sync(cfg)
                    wait_for_peer(fingerprints[env])
                # Real staged Nginx rejects corrupt same-environment material;
                # the original production worker/config remains usable.
                bad = dict(manifests["production"], wildcard_certs=[{"root_domain": "example.net", "cert_pem": "invalid", "key_pem": "invalid"}])
                with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"bad"', bad)):
                    with self.assertRaises(sync_edge.SyncError):
                        sync_edge.run_sync(cfg)
                wait_for_peer(fingerprints["production"])
                # A successful signaller exit alone is not a revocation ACK.
                # Drop the first HUP and require the real worker barrier to fail
                # closed before target material can replace the safe files.
                real_command = sync_edge._run_nginx_cmd
                lost_hup = False
                def drop_one_hup(cmd, prefix):
                    nonlocal lost_hup
                    if prefix == "nginx reload" and not lost_hup:
                        lost_hup = True
                        return
                    return real_command(cmd, prefix)
                with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"staging"', manifests["staging"])), mock.patch.object(sync_edge, "_run_nginx_cmd", side_effect=drop_one_hup):
                    with self.assertRaises(sync_edge.SyncError):
                        sync_edge.run_sync(cfg)
                wait_for_peer(None)
                with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"production"', manifests["production"])):
                    sync_edge.run_sync(cfg)
                wait_for_peer(fingerprints["production"])
                # Signaller commands also parse nginx.conf. A broken config
                # must not prevent fail-close from stopping the live master.
                nginx_conf.write_text(nginx_conf.read_text() + "\ninvalid_directive;\n")
                with mock.patch.object(sync_edge, "fetch_manifest", return_value=(200, '"staging"', manifests["staging"])):
                    with self.assertRaises(sync_edge.SyncError):
                        sync_edge.run_sync(cfg)
                wait_for_peer(None)
                self.assertFalse((root / "nginx.pid").exists(), "bad configuration prevented stopping the old master")
            finally:
                subprocess.run([str(wrapper), "-s", "stop"], capture_output=True)


if __name__ == "__main__":
    unittest.main()
