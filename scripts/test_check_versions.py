#!/usr/bin/env python3
"""Deterministic unit tests for scripts/check-versions.py (zero network calls)."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stdout


def _load_module():
    script_path = pathlib.Path(__file__).with_name("check-versions.py")
    spec = importlib.util.spec_from_file_location("check_versions", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cv = _load_module()


def _hex(ch: str) -> str:
    return ch * 64


def _base_lock() -> dict:
    return {
        "schema": 1,
        "base": {
            "debian_image": f"debian:trixie-slim@sha256:{_hex('2')}",
            "apt_packages_lock": f"sha256:{_hex('3')}",
            "last_updated": "2026-04-01",
        },
        "toolchains": {
            "go": {
                "version": "1.26.2",
                "gopls_version": "v0.18.1",
                "gopls_zip_sha256": _hex("5"),
                "amd64_sha256": _hex("4"),
                "arm64_sha256": _hex("5"),
            },
            "rust": {
                "version": "1.88.0",
                "amd64_sha256": _hex("6"),
                "arm64_sha256": _hex("7"),
            },
            "node": {
                "version": "22.14.0",
                "amd64_sha256": _hex("8"),
                "arm64_sha256": _hex("9"),
            },
            "uv": {
                "version": "0.6.9",
                "amd64_sha256": _hex("b"),
                "arm64_sha256": _hex("c"),
            },
        },
        "cli": {
            "gh": {
                "version": "2.68.1",
                "amd64_sha256": _hex("d"),
                "arm64_sha256": _hex("e"),
            }
        },
        "agents": {},
    }


def _matching_upstream(lock: dict) -> dict:
    up = copy.deepcopy(lock)
    up.pop("schema", None)
    up["base"].pop("last_updated", None)
    return up


class CheckVersionsPlanTest(unittest.TestCase):
    def test_no_changes_within_weekly_cadence(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 4),
            base_cadence_days=7,
        )
        for key in (
            "rebuild_base",
            "rebuild_go",
            "rebuild_rust",
            "rebuild_web",
            "rebuild_full",
            "rebuild_cli",
            "rebuild_agents",
        ):
            self.assertFalse(plan[key], f"expected {key} to be False")
        self.assertEqual(plan["reasons"], [])
        self.assertEqual(updated, lock)

    def test_debian_digest_change_deferred_within_weekly_cadence(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        upstream["base"]["debian_image"] = f"debian:trixie-slim@sha256:{_hex('f')}"

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 5),
            base_cadence_days=7,
        )
        self.assertFalse(plan["rebuild_base"])
        self.assertEqual(updated["base"]["debian_image"], lock["base"]["debian_image"])
        self.assertEqual(updated["base"]["last_updated"], "2026-04-01")

    def test_weekly_cadence_triggers_full_cascade_and_updates_base(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        new_debian = f"debian:trixie-slim@sha256:{_hex('f')}"
        upstream["base"]["debian_image"] = new_debian

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 8),
            base_cadence_days=7,
        )
        for key in (
            "rebuild_base",
            "rebuild_go",
            "rebuild_rust",
            "rebuild_web",
            "rebuild_full",
            "rebuild_cli",
            "rebuild_agents",
        ):
            self.assertTrue(plan[key], f"expected {key} to be True")
        self.assertEqual(updated["base"]["debian_image"], new_debian)
        self.assertEqual(updated["base"]["last_updated"], "2026-04-08")
        self.assertTrue(any("weekly base cadence" in r for r in plan["reasons"]))

    def test_trivy_fixable_high_or_critical_triggers_immediate_base_rebuild(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        with tempfile.TemporaryDirectory() as tmp:
            trivy_path = pathlib.Path(tmp) / "trivy.json"
            trivy_path.write_text(
                json.dumps(
                    {
                        "Results": [
                            {
                                "Target": "base (debian 13)",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2026-99999",
                                        "PkgName": "openssl",
                                        "Severity": "HIGH",
                                        "FixedVersion": "3.4.2-1",
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            findings = cv.extract_fixable_cves([trivy_path])
            self.assertEqual(len(findings), 1)

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=findings,
            today=dt.date(2026, 4, 2),
            base_cadence_days=7,
        )
        self.assertTrue(plan["rebuild_base"])
        self.assertTrue(plan["rebuild_go"])
        self.assertTrue(plan["rebuild_rust"])
        self.assertTrue(plan["rebuild_web"])
        self.assertTrue(plan["rebuild_full"])
        self.assertTrue(plan["rebuild_cli"])
        self.assertTrue(plan["rebuild_agents"])
        self.assertEqual(updated["base"]["last_updated"], "2026-04-02")
        self.assertTrue(any("CVE-2026-99999" in r for r in plan["reasons"]))

    def test_trivy_unfixed_and_medium_and_null_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trivy_path = pathlib.Path(tmp) / "trivy.json"
            trivy_path.write_text(
                json.dumps(
                    {
                        "Results": [
                            {"Target": "clean", "Vulnerabilities": None},
                            {
                                "Target": "base",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2026-10001",
                                        "PkgName": "glibc",
                                        "Severity": "CRITICAL",
                                        "FixedVersion": "",
                                    },
                                    {
                                        "VulnerabilityID": "CVE-2026-10002",
                                        "PkgName": "curl",
                                        "Severity": "MEDIUM",
                                        "FixedVersion": "8.13.0-1",
                                    },
                                ],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            findings = cv.extract_fixable_cves([trivy_path])
            self.assertEqual(findings, [])

    def test_go_and_gopls_change_cascades_to_full_cli_agents(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        upstream["toolchains"]["go"]["gopls_version"] = "v0.18.2"
        upstream["toolchains"]["go"]["gopls_zip_sha256"] = _hex("f")

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 3),
        )
        self.assertFalse(plan["rebuild_base"])
        self.assertTrue(plan["rebuild_go"])
        self.assertFalse(plan["rebuild_rust"])
        self.assertFalse(plan["rebuild_web"])
        self.assertTrue(plan["rebuild_full"])
        self.assertTrue(plan["rebuild_cli"])
        self.assertTrue(plan["rebuild_agents"])
        self.assertEqual(updated["toolchains"]["go"]["gopls_version"], "v0.18.2")
        self.assertEqual(updated["toolchains"]["go"]["gopls_zip_sha256"], _hex("f"))

    def test_rust_only_change_cascades_to_full_cli_agents(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        upstream["toolchains"]["rust"]["version"] = "1.89.0"

        plan, _ = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 3),
        )
        self.assertFalse(plan["rebuild_base"])
        self.assertFalse(plan["rebuild_go"])
        self.assertTrue(plan["rebuild_rust"])
        self.assertFalse(plan["rebuild_web"])
        self.assertTrue(plan["rebuild_full"])
        self.assertTrue(plan["rebuild_cli"])
        self.assertTrue(plan["rebuild_agents"])

    def test_web_uv_change_cascades_to_full_cli_agents(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        upstream["toolchains"]["uv"]["version"] = "0.6.10"

        plan, _ = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 3),
        )
        self.assertFalse(plan["rebuild_base"])
        self.assertFalse(plan["rebuild_go"])
        self.assertFalse(plan["rebuild_rust"])
        self.assertTrue(plan["rebuild_web"])
        self.assertTrue(plan["rebuild_full"])
        self.assertTrue(plan["rebuild_cli"])
        self.assertTrue(plan["rebuild_agents"])

    def test_cli_gh_only_change_rebuilds_tier3_only(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        upstream["cli"]["gh"]["version"] = "2.69.0"

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 3),
        )
        self.assertFalse(plan["rebuild_base"])
        self.assertFalse(plan["rebuild_go"])
        self.assertFalse(plan["rebuild_rust"])
        self.assertFalse(plan["rebuild_web"])
        self.assertFalse(plan["rebuild_full"])
        self.assertTrue(plan["rebuild_cli"])
        self.assertTrue(plan["rebuild_agents"])
        self.assertEqual(updated["cli"]["gh"]["version"], "2.69.0")

    def test_agents_only_change_rebuilds_agents_only(self) -> None:
        lock = _base_lock()
        upstream = _matching_upstream(lock)
        upstream["agents"] = {"lock_sha256": f"sha256:{_hex('f')}"}

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 3),
        )
        self.assertFalse(plan["rebuild_base"])
        self.assertFalse(plan["rebuild_go"])
        self.assertFalse(plan["rebuild_rust"])
        self.assertFalse(plan["rebuild_web"])
        self.assertFalse(plan["rebuild_full"])
        self.assertFalse(plan["rebuild_cli"])
        self.assertTrue(plan["rebuild_agents"])
        self.assertEqual(updated["agents"], upstream["agents"])

    def test_zero_placeholder_digests_trigger_immediate_population(self) -> None:
        lock = _base_lock()
        lock["base"]["debian_image"] = f"debian:trixie-slim@sha256:{_hex('0')}"
        upstream = _matching_upstream(_base_lock())

        plan, updated = cv.compute_plan(
            lock,
            upstream,
            trivy_findings=[],
            today=dt.date(2026, 4, 2),
        )
        self.assertTrue(plan["rebuild_base"])
        self.assertEqual(updated["base"]["debian_image"], upstream["base"]["debian_image"])

    def test_invalid_sha256_and_malicious_versions_rejected_fail_closed(self) -> None:
        lock = _base_lock()

        bad_sha = _matching_upstream(lock)
        bad_sha["toolchains"]["go"]["amd64_sha256"] = "not-a-valid-sha256"
        with self.assertRaises(ValueError):
            cv.compute_plan(lock, bad_sha, trivy_findings=[], today=dt.date(2026, 4, 3))

        for bad_ver in ("../evil", "1.26.2\nfoo=bar", "1.26.2;id", "v1.26.2", ""):
            bad_go = _matching_upstream(lock)
            bad_go["toolchains"]["go"]["version"] = bad_ver
            with self.assertRaises(ValueError, msg=f"expected {bad_ver!r} to fail"):
                cv.compute_plan(lock, bad_go, trivy_findings=[], today=dt.date(2026, 4, 3))

        for bad_gopls in ("0.18.1", "v0.18.1-rc1", "v0.18.1/../../x"):
            bad_gp = _matching_upstream(lock)
            bad_gp["toolchains"]["go"]["gopls_version"] = bad_gopls
            with self.assertRaises(ValueError, msg=f"expected {bad_gopls!r} to fail"):
                cv.compute_plan(lock, bad_gp, trivy_findings=[], today=dt.date(2026, 4, 3))

        bad_gh = _matching_upstream(lock)
        bad_gh["cli"]["gh"]["version"] = "2.68.1?foo=bar"
        with self.assertRaises(ValueError):
            cv.compute_plan(lock, bad_gh, trivy_findings=[], today=dt.date(2026, 4, 3))

    def test_url_and_redirect_validation_and_auth_stripping(self) -> None:
        self.assertEqual(cv.validate_https_url("https://go.dev/dl/?mode=json"), "https://go.dev/dl/?mode=json")
        self.assertEqual(
            cv.validate_https_url("https://objects.githubusercontent.com/pkg/file.sha256"),
            "https://objects.githubusercontent.com/pkg/file.sha256",
        )
        self.assertEqual(
            cv.validate_https_url("https://storage.googleapis.com/proxy-golang-org-prod/v0.21.0.zip"),
            "https://storage.googleapis.com/proxy-golang-org-prod/v0.21.0.zip",
        )

        rejected = [
            "http://go.dev/dl/?mode=json",
            "file:///etc/passwd",
            "https://127.0.0.1/dl",
            "https://169.254.169.254/latest/meta-data/",
            "https://untrusted.example.invalid/release.json",
            "https://user:pass@go.dev/dl/",
            "https://go.dev:8443/dl/",
            "https://go.dev/dl/\nX-Test: 1",
        ]
        for bad_url in rejected:
            with self.assertRaises(ValueError, msg=f"expected {bad_url!r} to be rejected"):
                cv.validate_https_url(bad_url)

        handler = cv.SafeRedirectHandler()
        orig = urllib.request.Request(
            "https://api.github.com/repos/cli/cli/releases/latest",
            headers={"Authorization": "Bearer secret-token", "User-Agent": "test"},
        )

        # Cross-host redirect to allowed host strips Authorization header.
        cross = handler.redirect_request(
            orig,
            None,
            302,
            "Found",
            {},
            "https://objects.githubusercontent.com/assets/gh_checksums.txt",
        )
        self.assertIsNotNone(cross)
        all_hdrs = {k.lower() for k in list(cross.headers.keys()) + list(cross.unredirected_hdrs.keys())}
        self.assertNotIn("authorization", all_hdrs)

        # Same-host redirect preserves Authorization header.
        same = handler.redirect_request(
            orig,
            None,
            302,
            "Found",
            {},
            "https://api.github.com/repositories/12345/releases/latest",
        )
        self.assertIsNotNone(same)
        same_hdrs = {k.lower() for k in list(same.headers.keys()) + list(same.unredirected_hdrs.keys())}
        self.assertIn("authorization", same_hdrs)

        # Redirect to HTTP, private IP, or disallowed host is blocked.
        for bad_target in (
            "http://objects.githubusercontent.com/x",
            "https://169.254.169.254/latest/meta-data/",
            "https://evil.example.invalid/x",
        ):
            with self.assertRaises(ValueError, msg=f"expected redirect to {bad_target!r} to fail"):
                handler.redirect_request(orig, None, 302, "Found", {}, bad_target)

    def test_bounded_response_read(self) -> None:
        ok_stream = io.BytesIO(b"x" * 16)
        self.assertEqual(cv._read_bounded(ok_stream, 16, "test"), b"x" * 16)

        too_big = io.BytesIO(b"x" * 17)
        with self.assertRaises(ValueError):
            cv._read_bounded(too_big, 16, "test")

    def test_single_checksum_validation(self) -> None:
        fname = "uv-x86_64-unknown-linux-gnu.tar.gz"
        self.assertEqual(cv.extract_single_checksum(f"{_hex('b')}  {fname}\n", fname, "uv"), _hex("b"))
        self.assertEqual(cv.extract_single_checksum(f"{_hex('b')}\n", fname, "uv"), _hex("b"))

        with self.assertRaises(ValueError):
            cv.extract_single_checksum(f"{_hex('b')}  wrong.tar.gz\n", fname, "uv")
        with self.assertRaises(ValueError):
            cv.extract_single_checksum(f"{_hex('b')}  {fname}\n{_hex('c')}  other.tar.gz\n", fname, "uv")

    def test_raw_agents_lock_hashing_and_atomic_write_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sample = root / "agents.lock.json"
            raw_bytes = b'{\r\n  "schema": 1,\r\n  "npm": []\r\n}\r\n'
            sample.write_bytes(raw_bytes)
            self.assertEqual(cv.sha256_file_raw(sample), hashlib.sha256(raw_bytes).hexdigest())
            self.assertNotEqual(cv.sha256_file_raw(sample), cv.sha256_file_normalized(sample))

            out_path = root / "versions.lock.json"
            cv.write_json_atomic(out_path, {"schema": 1})
            mode = stat.S_IMODE(os.stat(out_path).st_mode)
            self.assertEqual(mode, 0o644)

    def test_cli_main_updates_lockfile_and_writes_github_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lock_path = root / "versions.lock.json"
            up_path = root / "upstream.json"
            gh_out = root / "github_output.txt"

            lock = _base_lock()
            upstream = _matching_upstream(lock)
            upstream["cli"]["gh"]["version"] = "2.70.0"

            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            up_path.write_text(json.dumps(upstream, indent=2) + "\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cv.main(
                    [
                        "--lock-file",
                        str(lock_path),
                        "--upstream-json",
                        str(up_path),
                        "--today",
                        "2026-04-03",
                        "--update",
                        "--github-output",
                        str(gh_out),
                    ]
                )
            self.assertEqual(rc, 0)
            plan = json.loads(buf.getvalue())
            self.assertTrue(plan["rebuild_cli"])
            self.assertTrue(plan["rebuild_agents"])
            self.assertFalse(plan["rebuild_full"])

            reloaded = json.loads(lock_path.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["cli"]["gh"]["version"], "2.70.0")

            gh_lines = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
            self.assertEqual(gh_lines["any_rebuild"], "true")
            self.assertEqual(gh_lines["rebuild_cli"], "true")
            self.assertEqual(gh_lines["rebuild_base"], "false")

    def test_offline_upstream_parsers(self) -> None:
        go_json = [
            {
                "version": "go1.26.2",
                "stable": True,
                "files": [
                    {"os": "linux", "arch": "amd64", "kind": "archive", "sha256": _hex("2")},
                    {"os": "linux", "arch": "arm64", "kind": "archive", "sha256": _hex("3")},
                ],
            }
        ]
        parsed_go = cv.parse_go_dl_json(go_json)
        self.assertEqual(parsed_go["version"], "1.26.2")
        self.assertEqual(parsed_go["amd64_sha256"], _hex("2"))
        self.assertEqual(parsed_go["arm64_sha256"], _hex("3"))

        rust_toml = "\n".join(
            [
                "[pkg.rust]",
                'version = "1.88.0 (6b00bc388 2025-06-23)"',
                "[pkg.rust.target.x86_64-unknown-linux-gnu]",
                f'xz_hash = "{_hex("4")}"',
                "[pkg.rust.target.aarch64-unknown-linux-gnu]",
                f'xz_hash = "{_hex("5")}"',
            ]
        )
        parsed_rust = cv.parse_rust_channel_toml(rust_toml)
        self.assertEqual(parsed_rust["version"], "1.88.0")
        self.assertEqual(parsed_rust["amd64_sha256"], _hex("4"))
        self.assertEqual(parsed_rust["arm64_sha256"], _hex("5"))

        sums_text = f"{_hex('6')}  gh_2.68.1_linux_amd64.tar.gz\n{_hex('7')} *gh_2.68.1_linux_arm64.tar.gz\n"
        parsed_sums = cv.parse_shasums_text(sums_text)
        self.assertEqual(parsed_sums["gh_2.68.1_linux_amd64.tar.gz"], _hex("6"))
        self.assertEqual(parsed_sums["gh_2.68.1_linux_arm64.tar.gz"], _hex("7"))

        node_index = [
            {"version": "v23.9.0", "lts": False},
            {"version": "v22.14.0", "lts": "Jod"},
        ]
        self.assertEqual(cv.parse_node_index_json(node_index), "22.14.0")


if __name__ == "__main__":
    unittest.main()
