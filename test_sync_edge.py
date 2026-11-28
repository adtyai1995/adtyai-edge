"""Unit tests for sync-edge.py and static edge configuration invariants."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

MODULE_PATH = pathlib.Path(__file__).resolve().parent / "sync-edge.py"
SPEC = importlib.util.spec_from_file_location("sync_edge", MODULE_PATH)
assert SPEC and SPEC.loader
sync_edge = importlib.util.module_from_spec(SPEC)
sys.modules["sync_edge"] = sync_edge
SPEC.loader.exec_module(sync_edge)


class SyncEdgeTests(unittest.TestCase):
    def _make_cfg(self, root: pathlib.Path, **overrides: object) -> object:
        kwargs = {
            "manifest_url": "https://origin.adtyaicf.top/api/adty/internal/edge/manifest",
            "edge_token": "secret-token",
            "conf_dir": root,
            "origin_connect_ip": "198.51.100.10",
            "nginx_bin": "nginx",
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
                "platform_root_domains": ["adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [
                    {
                        "root_domain": "adtyai-fz.top",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nWILD\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWILDKEY\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "www.adtyai.com",
                        "mode": "serve",
                        "action": "terminate",
                        "origin_sni": "www.adtyai.com",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nMAIN\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nMAINKEY\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "shop.example.com",
                        "mode": "serve",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nSHOP\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nSHOPKEY\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "pending.example.com",
                        "mode": "serve",
                        "action": "passthrough_cf",
                    },
                ],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 4)
            self.assertIn("wildcard_adtyai-fz.top", certs)
            self.assertIn("custom_www.adtyai.com", certs)
            self.assertIn("custom_shop.example.com", certs)
            self.assertNotIn("custom_pending.example.com", certs)

            stream_map = files["stream-map.conf"]
            self.assertIn("~*^api-s[0-9]+(-[0-9]+)?\\.adtyai\\-fz\\.top$ 127.0.0.1:8444;", stream_map)
            self.assertIn("www.adtyai.com 127.0.0.1:8443;", stream_map)
            self.assertIn("shop.example.com 127.0.0.1:8443;", stream_map)
            self.assertIn("pending.example.com 127.0.0.1:8445;", stream_map)

            http80_hosts = files["http80-hosts.conf"]
            self.assertIn("~*^api-s[0-9]+(-[0-9]+)?\\.adtyai\\-fz\\.top$ 0;", http80_hosts)

            main_conf = files["sites/custom_www.adtyai.com.conf"]
            self.assertIn('set $adty_origin_sni "www.adtyai.com";', main_conf)
            self.assertIn("ssl_session_tickets off;", main_conf)
            self.assertIn("set $adty_allow_partner_docs 1;", main_conf)
            self.assertNotIn("ssl http2", main_conf)

            shop_conf = files["sites/custom_shop.example.com.conf"]
            self.assertIn('set $adty_origin_sni "origin.adtyaicf.top";', shop_conf)
            self.assertIn("ssl_session_tickets off;", shop_conf)

            wildcard_conf = files["sites/wildcard_adtyai-fz.top.conf"]
            self.assertIn('set $adty_origin_sni "origin.adtyaicf.top";', wildcard_conf)
            self.assertIn("ssl_session_tickets off;", wildcard_conf)
            self.assertIn("set $adty_allow_partner_docs 0;", wildcard_conf)
            self.assertIn(
                "server_name ~^(?!api-s[0-9]+(-[0-9]+)?\\.)[a-z0-9-]+\\.adtyai\\-fz\\.top$;",
                wildcard_conf,
            )

            upstream_conf = files["origin-upstream.conf"]
            self.assertIn("server 198.51.100.10:443 max_conns=200;", upstream_conf)

    def test_partner_docs_flag_respects_main_site_host_and_is_main_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v2",
                "edge_mainland_enabled": True,
                "main_site_host": "www.adtyai.com",
                "platform_root_domains": ["adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [
                    {
                        "root_domain": "adtyai-fz.top",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "www.adtyai.com",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nM\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nMK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "shop.example.com",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nS\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nSK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "brand.example.com",
                        "action": "terminate",
                        "is_main_site": True,
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nBK\n-----END EC PRIVATE KEY-----",
                    },
                ],
            }
            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertIn("set $adty_allow_partner_docs 0;", files["sites/wildcard_adtyai-fz.top.conf"])
            self.assertIn("set $adty_allow_partner_docs 1;", files["sites/custom_www.adtyai.com.conf"])
            self.assertIn("set $adty_allow_partner_docs 0;", files["sites/custom_shop.example.com.conf"])
            self.assertIn("set $adty_allow_partner_docs 1;", files["sites/custom_brand.example.com.conf"])

    def test_rejected_hosts_exact_prefix_and_wildcard_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v3",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "rejected_hosts": [
                    "api.adtyai-fz.top",
                    "api.example.com",
                    "gw-*.adtyai-fz.top",
                    "*.internal.adtyai-fz.top",
                    "grpc-*",
                ],
                "wildcard_certs": [
                    {
                        "root_domain": "adtyai-fz.top",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [
                    {
                        "hostname": "api.example.com",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nAK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "grpc-edge.example.com",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nG\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nGK\n-----END EC PRIVATE KEY-----",
                    },
                    {
                        "hostname": "shop.example.com",
                        "action": "terminate",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nS\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nSK\n-----END EC PRIVATE KEY-----",
                    },
                ],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 2)  # 1 wildcard + 1 non-rejected custom domain
            self.assertNotIn("custom_api.example.com", certs)
            self.assertNotIn("custom_grpc-edge.example.com", certs)
            self.assertIn("custom_shop.example.com", certs)
            self.assertNotIn("sites/custom_api.example.com.conf", files)
            self.assertNotIn("sites/custom_grpc-edge.example.com.conf", files)

            stream_map = files["stream-map.conf"]
            http80_hosts = files["http80-hosts.conf"]
            self.assertIn("api.adtyai-fz.top 127.0.0.1:8444;", stream_map)
            self.assertIn("api.example.com 127.0.0.1:8444;", stream_map)
            self.assertIn("~*^gw\\-[a-z0-9-]*\\.adtyai\\-fz\\.top$ 127.0.0.1:8444;", stream_map)
            self.assertIn("~*^[a-z0-9.-]+\\.internal\\.adtyai\\-fz\\.top$ 127.0.0.1:8444;", stream_map)
            self.assertIn("~*^grpc\\-[a-z0-9-]*\\. 127.0.0.1:8444;", stream_map)
            self.assertIn("api.example.com 0;", http80_hosts)
            self.assertNotIn("api.example.com 1;", http80_hosts)

            # Rejected rules must precede wildcard allow rules in stream-map.conf.
            self.assertLess(
                stream_map.index("~*^gw\\-[a-z0-9-]*\\.adtyai\\-fz\\.top$ 127.0.0.1:8444;"),
                stream_map.index("~*^[a-z0-9-]+\\.adtyai\\-fz\\.top$ 127.0.0.1:8443;"),
            )

            wildcard_conf = files["sites/wildcard_adtyai-fz.top.conf"]
            server_match = re.search(r"server_name\s+~(\^[^\s;]+);", wildcard_conf)
            self.assertIsNotNone(server_match)
            assert server_match
            wc_re = re.compile(server_match.group(1))
            for blocked in (
                "api-s1.adtyai-fz.top",
                "api.adtyai-fz.top",
                "gw-1.adtyai-fz.top",
                "grpc-node.adtyai-fz.top",
            ):
                self.assertIsNone(wc_re.search(blocked), blocked)
            for allowed in ("shop.adtyai-fz.top", "docs.adtyai-fz.top"):
                self.assertIsNotNone(wc_re.search(allowed), allowed)

            # Invalid rejected_hosts patterns must raise SyncError.
            bad_manifest = dict(manifest, rejected_hosts=["bad;host"])
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.render_configs(bad_manifest, cfg, root / "certs")
            bad_manifest2 = dict(manifest, rejected_hosts=["*.*.adtyai-fz.top"])
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.render_configs(bad_manifest2, cfg, root / "certs")

    def test_platform_subdomains_allowlist_mode_prevents_random_subdomain_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v4",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["adtyai-fz.top", "pending-fz.top"],
                "platform_subdomains": [
                    "shop.adtyai-fz.top",
                    "blog.adtyai-fz.top",
                    "api-s2.adtyai-fz.top",
                    "blocked.adtyai-fz.top",
                    "trial.pending-fz.top",
                ],
                "rejected_hosts": ["blocked.adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [
                    {
                        "root_domain": "adtyai-fz.top",
                        "cert_pem": "-----BEGIN CERTIFICATE-----\nW\n-----END CERTIFICATE-----",
                        "key_pem": "-----BEGIN EC PRIVATE KEY-----\nWK\n-----END EC PRIVATE KEY-----",
                    }
                ],
                "custom_domains": [],
            }

            files, certs, count = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertEqual(count, 3)  # blog, shop, trial (api-s2 & blocked excluded)
            self.assertIn("wildcard_adtyai-fz.top", certs)

            stream_map = files["stream-map.conf"]
            http80_hosts = files["http80-hosts.conf"]
            self.assertIn("blog.adtyai-fz.top 127.0.0.1:8443;", stream_map)
            self.assertIn("shop.adtyai-fz.top 127.0.0.1:8443;", stream_map)
            self.assertIn("trial.pending-fz.top 127.0.0.1:8445;", stream_map)
            # Wildcard regex allow rules must NOT be emitted in allowlist mode.
            self.assertNotIn("~*^[a-z0-9-]+\\.adtyai\\-fz\\.top$ 127.0.0.1:8443;", stream_map)
            self.assertNotIn("~*^[a-z0-9-]+\\.pending\\-fz\\.top$ 127.0.0.1:8445;", stream_map)
            self.assertNotIn("api-s2.adtyai-fz.top 127.0.0.1:8443;", stream_map)
            self.assertNotIn("blocked.adtyai-fz.top 127.0.0.1:8443;", stream_map)

            self.assertIn("blog.adtyai-fz.top 1;", http80_hosts)
            self.assertIn("shop.adtyai-fz.top 1;", http80_hosts)
            self.assertNotIn("~*^[a-z0-9-]+\\.adtyai\\-fz\\.top$ 1;", http80_hosts)

            wc_conf = files["sites/wildcard_adtyai-fz.top.conf"]
            self.assertIn("server_name blog.adtyai-fz.top shop.adtyai-fz.top;", wc_conf)
            self.assertIn("ssl_session_tickets off;", wc_conf)
            self.assertIn("set $adty_allow_partner_docs 0;", wc_conf)

    def test_apply_rollback_on_nginx_test_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "sites").mkdir(parents=True)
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
            # No leftover rollback temp directories or .tmp files.
            leftovers = [p.name for p in root.iterdir() if ".restore-" in p.name or ".old-" in p.name or p.name.endswith(".tmp")]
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
                {"etag": '"old"', "version": "old", "domain_count": 20, "wildcard_count": 0, "synced_at": 1},
            )
            small_manifest = {
                "version": "new",
                "edge_mainland_enabled": True,
                "platform_root_domains": [],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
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
                {"etag": '"old2"', "version": "old2", "domain_count": 1, "wildcard_count": 1, "synced_at": 1},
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
                {"etag": '"old4"', "version": "old4", "domain_count": 2, "wildcard_count": 1, "synced_at": 1},
            )
            disabled_manifest = dict(small_manifest, edge_mainland_enabled=False)
            with mock.patch.object(
                sync_edge, "fetch_manifest", return_value=(200, '"new4"', disabled_manifest)
            ), mock.patch.object(sync_edge.subprocess, "run", return_value=ok):
                self.assertEqual(sync_edge.run_sync(cfg), "updated")

    def test_mass_drop_protection_enforced_on_secondary_apex_reload_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cert_root = root / "letsencrypt" / "live"
            webroot = root / "acme-webroot"
            cfg = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="https://www.adtyai.com",
                apex_cert_root=cert_root,
                apex_webroot=webroot,
            )
            initial_fp = sync_edge.compute_apex_fingerprint(cfg)
            sync_edge.save_state(
                root / ".manifest-state.json",
                {
                    "etag": '"v1"',
                    "version": "v1",
                    "domain_count": 1,
                    "wildcard_count": 1,
                    "apex_fingerprint": initial_fp,
                    "synced_at": 900,
                },
            )
            dropped_manifest = {
                "version": "v2",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [],
                "custom_domains": [],
            }

            def fake_certbot(cmd: list[str], **_kwargs: object) -> mock.Mock:
                if cmd and cmd[0] == "certbot":
                    live_dir = cert_root / "adtyai.com"
                    live_dir.mkdir(parents=True, exist_ok=True)
                    (live_dir / "fullchain.pem").write_text(
                        "-----BEGIN CERTIFICATE-----\nAPEX\n-----END CERTIFICATE-----\n",
                        encoding="utf-8",
                    )
                    (live_dir / "privkey.pem").write_text(
                        "-----BEGIN PRIVATE KEY-----\nAPEXKEY\n-----END PRIVATE KEY-----\n",
                        encoding="utf-8",
                    )
                return mock.Mock(returncode=0, stderr="", stdout="")

            # First fetch returns 304; apex cert issuance succeeds; secondary fetch returns dropped manifest.
            with mock.patch.object(
                sync_edge,
                "fetch_manifest",
                side_effect=[(304, '"v1"', None), (200, '"v2"', dropped_manifest)],
            ), mock.patch.object(
                sync_edge, "probe_apex_http01_readiness", return_value=(True, "verified")
            ), mock.patch.object(sync_edge.subprocess, "run", side_effect=fake_certbot):
                with self.assertRaisesRegex(sync_edge.SyncError, "wildcard certificate drop"):
                    sync_edge.run_sync(cfg, reload_nginx=True)

            self.assertFalse((root / "sites" / "apex_adtyai.com.conf").exists())

    def test_render_apex_redirect_before_and_after_cert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cert_root = root / "letsencrypt" / "live"
            webroot = root / "acme-webroot"
            cfg = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="",
                apex_cert_root=cert_root,
                apex_webroot=webroot,
            )
            manifest = {
                "version": "v1",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [],
                "custom_domains": [],
            }

            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertIn("http80-extra/apex_adtyai.com.conf", files)
            self.assertNotIn("sites/apex_adtyai.com.conf", files)
            self.assertNotIn("adtyai.com 127.0.0.1:8443;", files["stream-map.conf"])
            http80_conf = files["http80-extra/apex_adtyai.com.conf"]
            self.assertIn("server_name adtyai.com;", http80_conf)
            self.assertIn("/.well-known/acme-challenge/", http80_conf)
            self.assertIn("return 301 https://www.adtyai.com$request_uri;", http80_conf)

            live_dir = cert_root / "adtyai.com"
            live_dir.mkdir(parents=True)
            (live_dir / "fullchain.pem").write_text(
                "-----BEGIN CERTIFICATE-----\nAPEX\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            (live_dir / "privkey.pem").write_text(
                "-----BEGIN PRIVATE KEY-----\nAPEXKEY\n-----END PRIVATE KEY-----\n",
                encoding="utf-8",
            )

            files2, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertIn("adtyai.com 127.0.0.1:8443;", files2["stream-map.conf"])
            self.assertIn("sites/apex_adtyai.com.conf", files2)
            apex_https = files2["sites/apex_adtyai.com.conf"]
            self.assertIn("server_name adtyai.com;", apex_https)
            self.assertIn("ssl_session_tickets off;", apex_https)
            self.assertIn("if ($host != $ssl_server_name)", apex_https)
            self.assertIn("return 301 https://www.adtyai.com$request_uri;", apex_https)
            self.assertNotIn("ssl http2", apex_https)

    def test_apex_target_validation_rejects_loop_invalid_url_and_bad_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for bad_target in (
                "https://adtyai.com",
                "http://www.adtyai.com",
                "https://www.adtyai.com/foo",
                "https://www.adtyai.com:99999",
                "https://www.adtyai.com:notaport",
            ):
                cfg_bad = self._make_cfg(
                    root,
                    apex_redirect_host="adtyai.com",
                    apex_redirect_target=bad_target,
                )
                with self.assertRaises(sync_edge.SyncError, msg=bad_target):
                    sync_edge.normalize_apex_redirect(cfg_bad)

    def test_from_env_validation_wraps_value_errors_and_min_drop_ratio_bounds(self) -> None:
        base = {
            "ORIGIN_MANIFEST_URL": "https://origin.adtyaicf.top/api/adty/internal/edge/manifest",
            "EDGE_TOKEN": "tok",
        }
        invalid_cases = [
            {"CERT_RETENTION_DAYS": "not-an-int"},
            {"HTTP_TIMEOUT": "abc"},
            {"APEX_RENEW_WITHIN_SECONDS": "xyz"},
            {"APEX_RETRY_BACKOFF_SECONDS": "bad"},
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

        valid_cfg = sync_edge.EdgeConfig.from_env(dict(base, MIN_DROP_RATIO="1.0"))
        self.assertEqual(valid_cfg.min_drop_ratio, 1.0)

    def test_fetch_manifest_enforces_max_size_and_valid_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg_bad_port = self._make_cfg(
                root,
                manifest_url="https://origin.adtyaicf.top:99999/manifest",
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

    def test_subprocess_timeouts_handled_cleanly_for_openssl_certbot_and_nginx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cert_root = root / "letsencrypt" / "live"
            live_dir = cert_root / "adtyai.com"
            live_dir.mkdir(parents=True)
            (live_dir / "fullchain.pem").write_text(
                "-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----\n", encoding="utf-8"
            )
            (live_dir / "privkey.pem").write_text(
                "-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n", encoding="utf-8"
            )
            cfg = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="https://www.adtyai.com",
                apex_cert_root=cert_root,
                apex_webroot=root / "acme",
            )

            # 1) openssl timeout -> SyncError with 10s timeout passed.
            with mock.patch.object(
                sync_edge.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["openssl"], timeout=10),
            ) as run_mock:
                with self.assertRaisesRegex(sync_edge.SyncError, "openssl checkend timed out"):
                    sync_edge.apex_cert_needs_renewal(cfg, "adtyai.com")
                self.assertEqual(run_mock.call_args.kwargs.get("timeout"), sync_edge.OPENSSL_TIMEOUT_SECONDS)

            # 2) certbot timeout -> records failure backoff and returns False without raising.
            with mock.patch.object(
                sync_edge, "apex_cert_needs_renewal", return_value=True
            ), mock.patch.object(
                sync_edge, "probe_apex_http01_readiness", return_value=(True, "ok")
            ), mock.patch.object(
                sync_edge.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["certbot"], timeout=90),
            ) as certbot_mock:
                self.assertFalse(sync_edge.ensure_apex_cert(cfg, now=2000.0))
                self.assertEqual(
                    certbot_mock.call_args.kwargs.get("timeout"), sync_edge.CERTBOT_TIMEOUT_SECONDS
                )
            apex_state = sync_edge.load_state(root / ".apex-cert-state.json")
            self.assertEqual(apex_state.get("last_failed_at"), 2000)
            self.assertIn("timed out", str(apex_state.get("last_error")))

            # 3) nginx -t timeout -> SyncError + rollback.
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

            # 4) nginx reload timeout -> SyncError + rollback.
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

    def test_apex_skipped_when_already_in_manifest_custom_domains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(
                root,
                apex_redirect_host="www.adtyai.com",
                apex_redirect_target="https://alt.adtyai.com",
            )
            manifest = {
                "version": "v1",
                "edge_mainland_enabled": True,
                "platform_root_domains": [],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [],
                "custom_domains": [
                    {
                        "hostname": "www.adtyai.com",
                        "mode": "serve",
                        "action": "passthrough_cf",
                    }
                ],
            }
            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertNotIn("http80-extra/apex_www.adtyai.com.conf", files)
            self.assertNotIn("sites/apex_www.adtyai.com.conf", files)

    def test_apply_rollback_restores_http80_extra_and_prunes_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "sites").mkdir(parents=True)
            (root / "http80-extra").mkdir(parents=True)
            (root / "http80-extra" / "old_apex.conf").write_text("OLD_APEX\n", encoding="utf-8")
            cfg = self._make_cfg(root)

            failed = mock.Mock(returncode=1, stderr="syntax error", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=failed):
                with self.assertRaises(sync_edge.SyncError):
                    sync_edge.apply_and_reload(
                        cfg,
                        {
                            "stream-map.conf": "S\n",
                            "http80-hosts.conf": "H\n",
                            "origin-upstream.conf": "U\n",
                            "http80-extra/new_apex.conf": "NEW_APEX\n",
                        },
                        {},
                    )

            self.assertTrue((root / "http80-extra" / "old_apex.conf").exists())
            self.assertFalse((root / "http80-extra" / "new_apex.conf").exists())

            ok = mock.Mock(returncode=0, stderr="", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=ok):
                sync_edge.apply_and_reload(
                    cfg,
                    {
                        "stream-map.conf": "S\n",
                        "http80-hosts.conf": "H\n",
                        "origin-upstream.conf": "U\n",
                    },
                    {},
                )
            self.assertFalse((root / "http80-extra" / "old_apex.conf").exists())

    def test_ensure_apex_cert_skips_when_probe_not_ready_and_reloads_when_issued(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cert_root = root / "letsencrypt" / "live"
            webroot = root / "acme-webroot"
            cfg = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="https://www.adtyai.com",
                apex_cert_root=cert_root,
                apex_webroot=webroot,
            )

            with mock.patch.object(
                sync_edge,
                "probe_apex_http01_readiness",
                return_value=(False, "Server=cloudflare"),
            ), mock.patch.object(sync_edge.subprocess, "run") as run_mock:
                self.assertFalse(sync_edge.ensure_apex_cert(cfg, now=1000.0))
                run_mock.assert_not_called()

            manifest = {
                "version": "v1",
                "edge_mainland_enabled": True,
                "platform_root_domains": [],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [],
                "custom_domains": [],
            }
            initial_fp = sync_edge.compute_apex_fingerprint(cfg)
            sync_edge.save_state(
                root / ".manifest-state.json",
                {
                    "etag": '"v1"',
                    "version": "v1",
                    "domain_count": 0,
                    "wildcard_count": 0,
                    "apex_fingerprint": initial_fp,
                    "synced_at": 900,
                },
            )

            def fake_certbot(cmd: list[str], **_kwargs: object) -> mock.Mock:
                if cmd and cmd[0] == "certbot":
                    live_dir = cert_root / "adtyai.com"
                    live_dir.mkdir(parents=True, exist_ok=True)
                    (live_dir / "fullchain.pem").write_text(
                        "-----BEGIN CERTIFICATE-----\nISSUED\n-----END CERTIFICATE-----\n",
                        encoding="utf-8",
                    )
                    (live_dir / "privkey.pem").write_text(
                        "-----BEGIN PRIVATE KEY-----\nISSUEDKEY\n-----END PRIVATE KEY-----\n",
                        encoding="utf-8",
                    )
                return mock.Mock(returncode=0, stderr="", stdout="")

            fetch_responses = [(304, '"v1"', None), (200, '"v1"', manifest)]
            with mock.patch.object(
                sync_edge, "fetch_manifest", side_effect=fetch_responses
            ) as fetch_mock, mock.patch.object(
                sync_edge,
                "probe_apex_http01_readiness",
                return_value=(True, "verified"),
            ), mock.patch.object(sync_edge.subprocess, "run", side_effect=fake_certbot):
                result = sync_edge.run_sync(cfg, reload_nginx=True)

            self.assertEqual(result, "updated")
            self.assertEqual(fetch_mock.call_count, 2)
            self.assertEqual(fetch_mock.call_args_list[1].kwargs.get("etag"), "")
            self.assertTrue((root / "sites" / "apex_adtyai.com.conf").exists())
            self.assertIn(
                "adtyai.com 127.0.0.1:8443;",
                (root / "stream-map.conf").read_text(encoding="utf-8"),
            )

    def test_collision_suffixed_api_subdomain_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            manifest = {
                "version": "v1",
                "edge_mainland_enabled": True,
                "platform_root_domains": ["adtyai-fz.top"],
                "fallback_origin": "origin.adtyaicf.top",
                "cloudflare_cname_target": "edge.adtyaicf.top",
                "wildcard_certs": [
                    {
                        "root_domain": "adtyai-fz.top",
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
                files["sites/wildcard_adtyai-fz.top.conf"],
            )
            self.assertIsNotNone(stream_match)
            self.assertIsNotNone(http80_match)
            self.assertIsNotNone(server_match)
            assert stream_match and http80_match and server_match

            stream_reject_re = re.compile(stream_match.group(1), re.IGNORECASE)
            http80_reject_re = re.compile(http80_match.group(1), re.IGNORECASE)
            wildcard_server_re = re.compile(server_match.group(1))

            for blocked_host in (
                "api-s1.adtyai-fz.top",
                "api-s1-1.adtyai-fz.top",
                "api-s42-9.adtyai-fz.top",
            ):
                self.assertIsNotNone(stream_reject_re.search(blocked_host), blocked_host)
                self.assertIsNotNone(http80_reject_re.search(blocked_host), blocked_host)
                self.assertIsNone(wildcard_server_re.search(blocked_host), blocked_host)

            for allowed_host in (
                "shop.adtyai-fz.top",
                "s1.adtyai-fz.top",
                "api-docs.adtyai-fz.top",
                "api-s1-shop.adtyai-fz.top",
            ):
                self.assertIsNone(stream_reject_re.search(allowed_host), allowed_host)
                self.assertIsNone(http80_reject_re.search(allowed_host), allowed_host)
                self.assertIsNotNone(wildcard_server_re.search(allowed_host), allowed_host)

    def test_apply_rollback_restores_certs_on_nginx_test_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            certs_dir = root / "certs"
            (root / "sites").mkdir(parents=True)
            (root / "http80-extra").mkdir(parents=True)
            certs_dir.mkdir(parents=True)
            (root / "stream-map.conf").write_text("OLD_STREAM\n", encoding="utf-8")
            (root / "sites" / "old.conf").write_text("OLD_SITE\n", encoding="utf-8")
            (root / "http80-extra" / "old_apex.conf").write_text("OLD_APEX\n", encoding="utf-8")
            (certs_dir / "old_site.pem").write_text("OLD_CERT_PEM\n", encoding="utf-8")
            (certs_dir / "old_site.key").write_text("OLD_CERT_KEY\n", encoding="utf-8")
            (certs_dir / "shared.pem").write_text("OLD_SHARED_PEM\n", encoding="utf-8")
            (certs_dir / "shared.key").write_text("OLD_SHARED_KEY\n", encoding="utf-8")
            os.chmod(certs_dir / "old_site.key", 0o600)
            os.chmod(certs_dir / "shared.key", 0o600)
            cfg = self._make_cfg(root)

            failed = mock.Mock(returncode=1, stderr="bad cert or syntax", stdout="")
            with mock.patch.object(sync_edge.subprocess, "run", return_value=failed):
                with self.assertRaisesRegex(sync_edge.SyncError, "nginx -t failed; rolled back"):
                    sync_edge.apply_and_reload(
                        cfg,
                        {
                            "stream-map.conf": "NEW_STREAM\n",
                            "http80-hosts.conf": "NEW_HTTP\n",
                            "origin-upstream.conf": "NEW_UPSTREAM\n",
                            "sites/new.conf": "NEW_SITE\n",
                            "http80-extra/new_apex.conf": "NEW_APEX\n",
                        },
                        {
                            "shared": ("NEW_SHARED_PEM\n", "NEW_SHARED_KEY\n"),
                            "new_site": ("NEW_CERT_PEM\n", "NEW_CERT_KEY\n"),
                        },
                    )

            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "OLD_STREAM\n")
            self.assertTrue((root / "sites" / "old.conf").exists())
            self.assertFalse((root / "sites" / "new.conf").exists())
            self.assertTrue((root / "http80-extra" / "old_apex.conf").exists())
            self.assertFalse((root / "http80-extra" / "new_apex.conf").exists())
            self.assertEqual((certs_dir / "old_site.pem").read_text(encoding="utf-8"), "OLD_CERT_PEM\n")
            self.assertEqual((certs_dir / "old_site.key").read_text(encoding="utf-8"), "OLD_CERT_KEY\n")
            self.assertEqual((certs_dir / "shared.pem").read_text(encoding="utf-8"), "OLD_SHARED_PEM\n")
            self.assertEqual((certs_dir / "shared.key").read_text(encoding="utf-8"), "OLD_SHARED_KEY\n")
            self.assertFalse((certs_dir / "new_site.pem").exists())
            self.assertFalse((certs_dir / "new_site.key").exists())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((certs_dir / "old_site.key").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((certs_dir / "shared.key").stat().st_mode), 0o600)

    def test_apply_rollback_on_nginx_reload_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            certs_dir = root / "certs"
            (root / "sites").mkdir(parents=True)
            (root / "http80-extra").mkdir(parents=True)
            certs_dir.mkdir(parents=True)
            (root / "stream-map.conf").write_text("OLD_STREAM\n", encoding="utf-8")
            (root / "http80-hosts.conf").write_text("OLD_HTTP\n", encoding="utf-8")
            (root / "origin-upstream.conf").write_text("OLD_UPSTREAM\n", encoding="utf-8")
            (root / "sites" / "old.conf").write_text("OLD_SITE\n", encoding="utf-8")
            (root / "http80-extra" / "old_apex.conf").write_text("OLD_APEX\n", encoding="utf-8")
            (certs_dir / "old_site.pem").write_text("OLD_CERT_PEM\n", encoding="utf-8")
            (certs_dir / "old_site.key").write_text("OLD_CERT_KEY\n", encoding="utf-8")
            (certs_dir / "shared.pem").write_text("OLD_SHARED_PEM\n", encoding="utf-8")
            (certs_dir / "shared.key").write_text("OLD_SHARED_KEY\n", encoding="utf-8")
            os.chmod(certs_dir / "old_site.key", 0o600)
            os.chmod(certs_dir / "shared.key", 0o600)
            cfg = self._make_cfg(root)

            test_ok = mock.Mock(returncode=0, stderr="", stdout="")
            reload_fail = mock.Mock(returncode=1, stderr="signal process failed", stdout="")
            with mock.patch.object(
                sync_edge.subprocess, "run", side_effect=[test_ok, reload_fail]
            ) as run_mock:
                with self.assertRaisesRegex(sync_edge.SyncError, "nginx reload failed; rolled back"):
                    sync_edge.apply_and_reload(
                        cfg,
                        {
                            "stream-map.conf": "NEW_STREAM\n",
                            "http80-hosts.conf": "NEW_HTTP\n",
                            "origin-upstream.conf": "NEW_UPSTREAM\n",
                            "sites/new.conf": "NEW_SITE\n",
                            "http80-extra/new_apex.conf": "NEW_APEX\n",
                        },
                        {
                            "shared": ("NEW_SHARED_PEM\n", "NEW_SHARED_KEY\n"),
                            "new_site": ("NEW_CERT_PEM\n", "NEW_CERT_KEY\n"),
                        },
                        reload_nginx=True,
                    )

            self.assertEqual(run_mock.call_count, 2)
            self.assertEqual(run_mock.call_args_list[0][0][0], ["nginx", "-t"])
            self.assertEqual(run_mock.call_args_list[1][0][0], ["nginx", "-s", "reload"])
            self.assertEqual((root / "stream-map.conf").read_text(encoding="utf-8"), "OLD_STREAM\n")
            self.assertEqual((root / "http80-hosts.conf").read_text(encoding="utf-8"), "OLD_HTTP\n")
            self.assertEqual(
                (root / "origin-upstream.conf").read_text(encoding="utf-8"), "OLD_UPSTREAM\n"
            )
            self.assertTrue((root / "sites" / "old.conf").exists())
            self.assertFalse((root / "sites" / "new.conf").exists())
            self.assertTrue((root / "http80-extra" / "old_apex.conf").exists())
            self.assertFalse((root / "http80-extra" / "new_apex.conf").exists())
            self.assertEqual((certs_dir / "old_site.pem").read_text(encoding="utf-8"), "OLD_CERT_PEM\n")
            self.assertEqual((certs_dir / "old_site.key").read_text(encoding="utf-8"), "OLD_CERT_KEY\n")
            self.assertEqual((certs_dir / "shared.pem").read_text(encoding="utf-8"), "OLD_SHARED_PEM\n")
            self.assertEqual((certs_dir / "shared.key").read_text(encoding="utf-8"), "OLD_SHARED_KEY\n")
            self.assertFalse((certs_dir / "new_site.pem").exists())
            self.assertFalse((certs_dir / "new_site.key").exists())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((certs_dir / "old_site.key").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((certs_dir / "shared.key").stat().st_mode), 0o600)

    def test_static_nginx_and_origin_proxy_security_and_container_invariants(self) -> None:
        repo_root = MODULE_PATH.parent
        nginx_conf = (repo_root / "nginx.conf").read_text(encoding="utf-8")
        origin_proxy_conf = (repo_root / "origin-proxy.conf").read_text(encoding="utf-8")
        origin_proxy_common = (repo_root / "origin-proxy-common.inc").read_text(encoding="utf-8")

        # E-P0-01: keepalive preserved for HTTP/1.1 while WebSocket still upgrades.
        self.assertRegex(
            nginx_conf,
            r"map \$http_upgrade \$connection_upgrade\s*\{\s*default upgrade;\s*''\s+\"\";\s*\}",
        )
        self.assertNotIn("''      close;", nginx_conf)

        # Reset-password query redaction in nginx.conf while preserving containerized Nginx settings.
        self.assertIn("map $uri $adty_log_request {", nginx_conf)
        self.assertIn('/user/reset   "$request_method $uri $server_protocol";', nginx_conf)
        self.assertIn('/user/reset/  "$request_method $uri $server_protocol";', nginx_conf)
        self.assertIn('"$adty_log_request"', nginx_conf)
        self.assertNotIn('"$request"', nginx_conf)
        for container_directive in (
            "user nginx;",
            "http2 on;",
            "error_log /dev/stderr warn;",
            "access_log /dev/stdout adty_edge;",
            "include /etc/nginx/adty-edge/listen-443.conf;",
            "include /etc/nginx/adty-edge/listen-80.conf;",
            "include /etc/nginx/adty-edge/http80-extra/*.conf;",
        ):
            self.assertIn(container_directive, nginx_conf)

        # E-P3-01 & E-P1-03: shared origin-proxy-common.inc enforces strict TLS and overrides client IP headers.
        for common_directive in (
            "proxy_pass https://adty_origin;",
            "proxy_http_version 1.1;",
            "proxy_set_header CF-Connecting-IP $remote_addr;",
            "proxy_set_header X-Real-IP $remote_addr;",
            "proxy_set_header X-Forwarded-For $remote_addr;",
            "proxy_ssl_verify on;",
            "proxy_ssl_trusted_certificate /etc/nginx/adty-edge/origin-ca-bundle.pem;",
            "proxy_ssl_verify_depth 3;",
            "proxy_hide_header Alt-Svc;",
        ):
            self.assertIn(common_directive, origin_proxy_common)
        self.assertNotIn("cloudflare-origin-ca.pem", origin_proxy_common)
        self.assertNotIn("proxy_ssl_verify_depth 2;", origin_proxy_common)

        # origin-proxy.conf delegates repeated directives to origin-proxy-common.inc.
        self.assertGreaterEqual(
            origin_proxy_conf.count("include /etc/nginx/adty-edge/origin-proxy-common.inc;"), 6
        )
        self.assertNotIn("proxy_ssl_trusted_certificate", origin_proxy_conf)
        self.assertNotIn("cloudflare-origin-ca.pem", origin_proxy_conf)

        # Prefix internal endpoint blocking + metrics/pprof blocking + PWA icon caching + no 404 caching.
        self.assertIn("location ^~ /api/adty/internal/ {", origin_proxy_conf)
        self.assertNotIn("location = /api/adty/internal/", origin_proxy_conf)
        self.assertIn("location = /metrics {", origin_proxy_conf)
        self.assertIn("location ^~ /metrics/ {", origin_proxy_conf)
        self.assertIn("location = /debug/pprof {", origin_proxy_conf)
        self.assertIn("location ^~ /debug/pprof/ {", origin_proxy_conf)
        self.assertNotIn("proxy_cache_valid 404", origin_proxy_conf)
        for pwa_icon in (
            r"android-chrome-192x192\.png",
            r"android-chrome-512x512\.png",
            r"maskable-512x512\.png",
            r"mstile-150x150\.png",
        ):
            self.assertIn(pwa_icon, origin_proxy_conf)

        # E-P0-02: /docs/assets/ isolated by $host + partner guide paths and chunks blocked on non-main-site hosts.
        docs_assets_match = re.search(
            r"location \^~ /docs/assets/ \{(.*?)^\}", origin_proxy_conf, re.DOTALL | re.MULTILINE
        )
        self.assertIsNotNone(docs_assets_match)
        assert docs_assets_match
        docs_assets_block = docs_assets_match.group(1)
        self.assertIn('proxy_cache_key "$scheme$host$request_uri";', docs_assets_block)
        self.assertNotIn('proxy_cache_key "$scheme$request_uri";', docs_assets_block)
        self.assertIn("location ~* guides_partner {", docs_assets_block)
        self.assertIn("if ($adty_allow_partner_docs = 0)", docs_assets_block)
        self.assertIn("location ^~ /docs/guides/partner {", origin_proxy_conf)
        self.assertIn("location ^~ /docs/zh-cn/guides/partner {", origin_proxy_conf)

    def test_bundled_cloudflare_origin_ca_certs_dockerfile_entrypoint_ci_and_readme(self) -> None:
        repo_root = MODULE_PATH.parent

        # E-P0-03: Both RSA and ECC Cloudflare Origin CA roots are bundled offline and parse as valid X.509 certs.
        for cert_name in ("cloudflare-origin-ca-rsa.pem", "cloudflare-origin-ca-ecc.pem"):
            cert_path = repo_root / "certs" / cert_name
            self.assertTrue(cert_path.is_file(), f"Missing {cert_path}")
            pem_text = cert_path.read_text(encoding="utf-8")
            self.assertIn("-----BEGIN CERTIFICATE-----", pem_text)
            self.assertIn("-----END CERTIFICATE-----", pem_text)
            ctx = ssl.create_default_context()
            ctx.load_verify_locations(cafile=str(cert_path))

        # E-P0-03, E-P1-05, E-P2-02, E-P3-01: Dockerfile invariants.
        dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM nginx:1.28-bookworm", dockerfile)
        self.assertNotIn("curl", dockerfile)
        self.assertIn("COPY certs/cloudflare-origin-ca-rsa.pem", dockerfile)
        self.assertIn("COPY certs/cloudflare-origin-ca-ecc.pem", dockerfile)
        self.assertIn("COPY origin-proxy-common.inc /etc/nginx/adty-edge/origin-proxy-common.inc", dockerfile)
        self.assertIn("cloudflare-origin-ca-rsa.pem", dockerfile)
        self.assertIn("cloudflare-origin-ca-ecc.pem", dockerfile)
        self.assertIn("origin-ca-bundle.pem", dockerfile)

        # Validate HEALTHCHECK python snippet syntax and checks (/run/nginx.pid, /proc workers, 127.0.0.1:8443).
        hc_match = re.search(r"HEALTHCHECK[^\n]*\\\n\s*CMD\s+(\[[^\n]+\])", dockerfile)
        self.assertIsNotNone(hc_match)
        assert hc_match
        hc_argv = json.loads(hc_match.group(1))
        self.assertEqual(hc_argv[:2], ["python3", "-c"])
        hc_code = hc_argv[2]
        compile(hc_code, "<dockerfile-healthcheck>", "exec")
        self.assertIn("/run/nginx.pid", hc_code)
        self.assertIn("/proc", hc_code)
        self.assertIn("127.0.0.1", hc_code)
        self.assertIn("8443", hc_code)

        # E-P1-05: entrypoint.sh polls Nginx every 5s and triggers sync at SYNC_INTERVAL.
        entrypoint = (repo_root / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn("STEP=5", entrypoint)
        self.assertIn('kill -0 "${NGINX_PID}"', entrypoint)
        self.assertIn('ELAPSED=$((ELAPSED + STEP))', entrypoint)

        # E-P2-01: GitHub Actions workflow pins all actions to 40-char commit SHAs and scopes packages: write.
        workflow = (repo_root / ".github" / "workflows" / "ghcr.yml").read_text(encoding="utf-8")
        uses_refs = re.findall(r"uses:\s*([^\s#]+)", workflow)
        self.assertGreaterEqual(len(uses_refs), 6)
        for ref in uses_refs:
            self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$", f"Unpinned action: {ref}")
        self.assertIn("jobs:\n  test:", workflow)
        self.assertIn("\n  publish:\n", workflow)
        top_section = workflow.split("jobs:", 1)[0]
        self.assertNotIn("packages: write", top_section)
        test_section = workflow.split("  test:", 1)[1].split("  publish:", 1)[0]
        self.assertNotIn("packages: write", test_section)
        publish_section = workflow.split("  publish:", 1)[1]
        self.assertIn("packages: write", publish_section)

        # E-P1-02: README documents single-node HTTP-01 constraint for APEX_REDIRECT_HOST.
        readme = (repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn("APEX_REDIRECT_HOST", readme)
        self.assertIn("HTTP-01", readme)
        self.assertIn("单香港", readme)


if __name__ == "__main__":
    unittest.main()
