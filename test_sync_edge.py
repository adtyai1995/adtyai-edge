"""Unit tests for sync-edge.py."""

from __future__ import annotations

import importlib.util
import pathlib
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
            self.assertIn("~*^api-s[0-9]+\\.adtyai\\-fz\\.top$ 127.0.0.1:8444;", stream_map)
            self.assertIn("www.adtyai.com 127.0.0.1:8443;", stream_map)
            self.assertIn("shop.example.com 127.0.0.1:8443;", stream_map)
            self.assertIn("pending.example.com 127.0.0.1:8445;", stream_map)

            main_conf = files["sites/custom_www.adtyai.com.conf"]
            self.assertIn('set $adty_origin_sni "www.adtyai.com";', main_conf)
            self.assertNotIn("ssl http2", main_conf)

            shop_conf = files["sites/custom_shop.example.com.conf"]
            self.assertIn('set $adty_origin_sni "origin.adtyaicf.top";', shop_conf)

            wildcard_conf = files["sites/wildcard_adtyai-fz.top.conf"]
            self.assertIn('set $adty_origin_sni "origin.adtyaicf.top";', wildcard_conf)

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


if __name__ == "__main__":
    unittest.main()
