"""Unit tests for sync-edge.py."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import re
import stat
import tempfile
import unittest
from unittest import mock

MODULE_PATH = pathlib.Path(__file__).resolve().parent / "sync-edge.py"
SPEC = importlib.util.spec_from_file_location("sync_edge", MODULE_PATH)
assert SPEC and SPEC.loader
sync_edge = importlib.util.module_from_spec(SPEC)
import sys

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
            self.assertNotIn("ssl http2", main_conf)

            shop_conf = files["sites/custom_shop.example.com.conf"]
            self.assertIn('set $adty_origin_sni "origin.adtyaicf.top";', shop_conf)

            wildcard_conf = files["sites/wildcard_adtyai-fz.top.conf"]
            self.assertIn('set $adty_origin_sni "origin.adtyaicf.top";', wildcard_conf)
            self.assertIn(
                "server_name ~^(?!api-s[0-9]+(-[0-9]+)?\\.)[a-z0-9-]+\\.adtyai\\-fz\\.top$;",
                wildcard_conf,
            )

            upstream_conf = files["origin-upstream.conf"]
            self.assertIn("server 198.51.100.10:443 max_conns=200;", upstream_conf)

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

    def test_mass_drop_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg = self._make_cfg(root)
            sync_edge.save_state(
                root / ".manifest-state.json",
                {"etag": '"old"', "version": "old", "domain_count": 20, "synced_at": 1},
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

            # Before cert exists: HTTP-80 ACME + 301 is emitted, HTTPS 443 block is NOT emitted yet.
            files, _, _ = sync_edge.render_configs(manifest, cfg, root / "certs")
            self.assertIn("http80-extra/apex_adtyai.com.conf", files)
            self.assertNotIn("sites/apex_adtyai.com.conf", files)
            self.assertNotIn("adtyai.com 127.0.0.1:8443;", files["stream-map.conf"])
            http80_conf = files["http80-extra/apex_adtyai.com.conf"]
            self.assertIn("server_name adtyai.com;", http80_conf)
            self.assertIn("/.well-known/acme-challenge/", http80_conf)
            self.assertIn("return 301 https://www.adtyai.com$request_uri;", http80_conf)

            # Once cert exists: HTTPS 301 server block and stream map entry are emitted.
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
            self.assertIn("if ($host != $ssl_server_name)", apex_https)
            self.assertIn("return 301 https://www.adtyai.com$request_uri;", apex_https)
            self.assertNotIn("ssl http2", apex_https)

    def test_apex_target_validation_rejects_loop_and_invalid_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg_loop = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="https://adtyai.com",
            )
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.normalize_apex_redirect(cfg_loop)

            cfg_http = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="http://www.adtyai.com",
            )
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.normalize_apex_redirect(cfg_http)

            cfg_path = self._make_cfg(
                root,
                apex_redirect_host="adtyai.com",
                apex_redirect_target="https://www.adtyai.com/foo",
            )
            with self.assertRaises(sync_edge.SyncError):
                sync_edge.normalize_apex_redirect(cfg_path)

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

            # When DNS still points to Cloudflare, certbot must NOT be invoked.
            with mock.patch.object(
                sync_edge,
                "probe_apex_http01_readiness",
                return_value=(False, "Server=cloudflare"),
            ), mock.patch.object(sync_edge.subprocess, "run") as run_mock:
                self.assertFalse(sync_edge.ensure_apex_cert(cfg, now=1000.0))
                run_mock.assert_not_called()

            # When probe passes and certbot issues a cert during run_sync, Nginx is re-rendered
            # and reloaded even if origin manifest previously returned 304.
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

        # Reset-password query redaction in nginx.conf while preserving containerized Nginx 1.26 settings.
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

        # Prefix internal endpoint blocking + PWA icon caching while preserving origin-ca-bundle.pem & depth 3.
        self.assertIn("location ^~ /api/adty/internal/ {", origin_proxy_conf)
        self.assertNotIn("location = /api/adty/internal/", origin_proxy_conf)
        for pwa_icon in (
            r"android-chrome-192x192\.png",
            r"android-chrome-512x512\.png",
            r"maskable-512x512\.png",
            r"mstile-150x150\.png",
        ):
            self.assertIn(pwa_icon, origin_proxy_conf)
        self.assertEqual(
            origin_proxy_conf.count(
                "proxy_ssl_trusted_certificate /etc/nginx/adty-edge/origin-ca-bundle.pem;"
            ),
            6,
        )
        self.assertEqual(origin_proxy_conf.count("proxy_ssl_verify_depth 3;"), 6)
        self.assertNotIn("cloudflare-origin-ca.pem", origin_proxy_conf)
        self.assertNotIn("proxy_ssl_verify_depth 2;", origin_proxy_conf)


if __name__ == "__main__":
    unittest.main()
