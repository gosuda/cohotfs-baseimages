#!/usr/bin/env python3
"""Compare versions.lock.json against upstream releases and Trivy CVE scans.

Emits a deterministic JSON build plan on stdout:
{
  "rebuild_base": bool,
  "rebuild_go": bool,
  "rebuild_rust": bool,
  "rebuild_web": bool,
  "rebuild_full": bool,
  "rebuild_cli": bool,
  "rebuild_agents": bool,
  "reasons": [...]
}
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None

ZERO_SHA256 = "0" * 64
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PREFIXED_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_DIGEST_RE = re.compile(r"^[a-z0-9._:/-]+@sha256:[0-9a-f]{64}$")
USER_AGENT = "cohotfs-baseimages-check-versions/1"

DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
GOPLS_ZIP_MAX_BYTES = 32 * 1024 * 1024

ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "go.dev",
        "proxy.golang.org",
        "storage.googleapis.com",
        "static.rust-lang.org",
        "nodejs.org",
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "hub.docker.com",
        "auth.docker.io",
        "registry-1.docker.io",
    }
)

VERSION_REGEXES: dict[str, re.Pattern[str]] = {
    "go": re.compile(r"^[0-9]+\.[0-9]+(\.[0-9]+)?$"),
    "gopls_version": re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$"),
    "rust": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$"),
    "node": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$"),
    "uv": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$"),
    "gh": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$"),
}


def validate_version(value: Any, kind: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{kind} version must be a string")
    trimmed = value.strip()
    pattern = VERSION_REGEXES.get(kind)
    if pattern is None:
        raise ValueError(f"unknown version validator kind: {kind!r}")
    if not pattern.match(trimmed):
        raise ValueError(f"invalid {kind} version string: {value!r}")
    return trimmed


def validate_hex64(value: Any, label: str, *, allow_zero: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    normalized = value.strip().lower()
    if not HEX64_RE.match(normalized):
        raise ValueError(f"{label} must be a 64-character lowercase hex SHA-256 digest, got {value!r}")
    if not allow_zero and normalized == ZERO_SHA256:
        raise ValueError(f"{label} must not be the all-zero placeholder digest")
    return normalized


def validate_prefixed_digest(value: Any, label: str, *, allow_zero: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    normalized = value.strip().lower()
    if not PREFIXED_DIGEST_RE.match(normalized):
        raise ValueError(f"{label} must match sha256:<64-hex>, got {value!r}")
    if not allow_zero and normalized.endswith(ZERO_SHA256):
        raise ValueError(f"{label} must not be the all-zero placeholder digest")
    return normalized


def validate_image_digest(value: Any, label: str, *, allow_zero: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    trimmed = value.strip()
    if not IMAGE_DIGEST_RE.match(trimmed):
        raise ValueError(f"{label} must match <image>@sha256:<64-hex>, got {value!r}")
    if not allow_zero and trimmed.endswith(f"@sha256:{ZERO_SHA256}"):
        raise ValueError(f"{label} must not use the all-zero placeholder digest")
    return trimmed


def validate_https_url(url: Any, *, allowed_hosts: frozenset[str] = ALLOWED_HOSTS) -> str:
    if not isinstance(url, str) or not url:
        raise ValueError("URL must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        raise ValueError(f"URL contains illegal whitespace or control characters: {url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"only https URLs are permitted, got scheme {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs with embedded credentials are not permitted")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid URL port in {url!r}") from exc
    if port not in (None, 443):
        raise ValueError(f"non-standard port {port} is not permitted")
    host = (parsed.hostname or "").lower()
    if not host or host.endswith("."):
        raise ValueError(f"invalid URL hostname in {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literal URLs are not permitted: {host!r}")
    if host not in allowed_hosts:
        raise ValueError(f"host {host!r} is not in the upstream allowlist")
    return url


def is_zero_digest(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    s = value.strip().lower()
    return s == "" or s == ZERO_SHA256 or s.endswith(f"sha256:{ZERO_SHA256}")


def sha256_file_raw(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_file_normalized(path: pathlib.Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS + host allowlist on redirects and strip Authorization cross-host."""

    def __init__(self, allowed_hosts: frozenset[str] = ALLOWED_HOSTS) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_https_url(resolved, allowed_hosts=self.allowed_hosts)
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if new_req is not None:
            orig_host = (urllib.parse.urlsplit(req.full_url).hostname or "").lower()
            dest_host = (urllib.parse.urlsplit(resolved).hostname or "").lower()
            if orig_host != dest_host:
                for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                    for key in list(hdr_dict.keys()):
                        if key.lower() == "authorization":
                            del hdr_dict[key]
        return new_req


def _read_bounded(stream: Any, max_bytes: int, label: str) -> bytes:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"response from {label} exceeded limit of {max_bytes} bytes")
    return data


def _http_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    timeout: int = 30,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[bytes, Any]:
    validate_https_url(url)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method=method)
    opener = urllib.request.build_opener(SafeRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        validate_https_url(resp.geturl())
        return _read_bounded(resp, max_bytes, url), resp.headers


def extract_fixable_cves(trivy_paths: list[pathlib.Path]) -> list[dict[str, str]]:
    seen: set[tuple[str, str, str]] = set()
    findings: list[dict[str, str]] = []
    for path in trivy_paths:
        if not path.exists():
            continue
        raw = path.read_text(encoding="utf-8").strip()
        if not raw:
            continue
        data = json.loads(raw)
        results = data.get("Results")
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            vulns = result.get("Vulnerabilities")
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                severity = str(vuln.get("Severity", "")).upper()
                fixed = str(vuln.get("FixedVersion") or "").strip()
                if severity not in {"CRITICAL", "HIGH"} or not fixed:
                    continue
                vuln_id = str(vuln.get("VulnerabilityID") or "UNKNOWN").strip()
                pkg_name = str(vuln.get("PkgName") or "").strip()
                key = (severity, vuln_id, pkg_name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    {
                        "severity": severity,
                        "id": vuln_id,
                        "pkg": pkg_name,
                        "fixed_version": fixed,
                    }
                )
    findings.sort(key=lambda item: (0 if item["severity"] == "CRITICAL" else 1, item["id"], item["pkg"]))
    return findings


def parse_shasums_text(content: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 1 and HEX64_RE.match(parts[0].lower()):
            mapping[""] = parts[0].lower()
            continue
        if len(parts) >= 2 and HEX64_RE.match(parts[0].lower()):
            filename = parts[-1].lstrip("*")
            mapping[filename] = parts[0].lower()
    return mapping


def extract_single_checksum(content: str, expected_filename: str, label: str) -> str:
    mapping = parse_shasums_text(content)
    if len(mapping) != 1:
        raise ValueError(f"expected exactly 1 checksum entry for {label}, found {len(mapping)}")
    fname, digest = next(iter(mapping.items()))
    if fname not in ("", expected_filename):
        raise ValueError(f"checksum filename mismatch for {label}: expected {expected_filename!r}, got {fname!r}")
    return validate_hex64(digest, label)


def parse_go_dl_json(releases: list[dict[str, Any]]) -> dict[str, str]:
    for release in releases:
        if not isinstance(release, dict) or not release.get("stable"):
            continue
        raw_version = str(release.get("version", "")).strip()
        version_raw = raw_version[2:] if raw_version.startswith("go") else raw_version
        version = validate_version(version_raw, "go")
        amd64_sha = ""
        arm64_sha = ""
        for entry in release.get("files") or []:
            if not isinstance(entry, dict):
                continue
            if entry.get("os") != "linux" or entry.get("kind") != "archive":
                continue
            arch = entry.get("arch")
            sha = str(entry.get("sha256", "")).strip().lower()
            if arch == "amd64":
                amd64_sha = validate_hex64(sha, "go amd64_sha256")
            elif arch == "arm64":
                arm64_sha = validate_hex64(sha, "go arm64_sha256")
        if version and amd64_sha and arm64_sha:
            return {
                "version": version,
                "amd64_sha256": amd64_sha,
                "arm64_sha256": arm64_sha,
            }
    raise ValueError("no stable Go release with linux amd64/arm64 archives found")


def parse_rust_channel_toml(content: str) -> dict[str, str]:
    if tomllib is not None:
        parsed = tomllib.loads(content)
        rust_pkg = parsed["pkg"]["rust"]
        raw_version = str(rust_pkg["version"]).strip()
        version = validate_version(raw_version.split()[0], "rust")
        targets = rust_pkg["target"]
        amd64_sha = validate_hex64(targets["x86_64-unknown-linux-gnu"]["xz_hash"], "rust amd64_sha256")
        arm64_sha = validate_hex64(targets["aarch64-unknown-linux-gnu"]["xz_hash"], "rust arm64_sha256")
        return {
            "version": version,
            "amd64_sha256": amd64_sha,
            "arm64_sha256": arm64_sha,
        }

    section = ""
    version = ""
    amd64_sha = ""
    arm64_sha = ""
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" not in line:
            continue
        k, v = [part.strip() for part in line.split("=", 1)]
        v = v.strip('"')
        if section == "pkg.rust" and k == "version":
            version = validate_version(v.split()[0], "rust")
        elif section == "pkg.rust.target.x86_64-unknown-linux-gnu" and k == "xz_hash":
            amd64_sha = validate_hex64(v, "rust amd64_sha256")
        elif section == "pkg.rust.target.aarch64-unknown-linux-gnu" and k == "xz_hash":
            arm64_sha = validate_hex64(v, "rust arm64_sha256")
    if not (version and amd64_sha and arm64_sha):
        raise ValueError("failed to extract Rust stable version and xz_hash from channel manifest")
    return {
        "version": version,
        "amd64_sha256": amd64_sha,
        "arm64_sha256": arm64_sha,
    }


def parse_node_index_json(releases: list[dict[str, Any]]) -> str:
    for release in releases:
        if not isinstance(release, dict):
            continue
        lts = release.get("lts")
        if isinstance(lts, str) and lts.strip():
            ver = str(release.get("version", "")).strip()
            if ver:
                return validate_version(ver.lstrip("v"), "node")
    raise ValueError("no LTS Node.js release found in index.json")


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_debian_digest(repo: str = "library/debian", tag: str = "trixie-slim") -> str:
    token_url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    raw_token, _ = _http_request(token_url)
    token = json.loads(raw_token.decode("utf-8"))["token"]
    manifest_url = f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}"
    accept = ", ".join(
        [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ]
    )
    body, headers = _http_request(
        manifest_url,
        headers={"Authorization": f"Bearer {token}", "Accept": accept},
        method="HEAD",
    )
    digest = (headers.get("Docker-Content-Digest") or "").strip().lower()
    if not digest:
        body, headers = _http_request(
            manifest_url,
            headers={"Authorization": f"Bearer {token}", "Accept": accept},
            method="GET",
        )
        digest = (headers.get("Docker-Content-Digest") or "").strip().lower()
        if not digest:
            digest = f"sha256:{hashlib.sha256(body).hexdigest()}"
    validate_prefixed_digest(digest, "debian_image digest")
    short_repo = repo[len("library/") :] if repo.startswith("library/") else repo
    return validate_image_digest(f"{short_repo}:{tag}@{digest}", "debian_image")


def fetch_upstream_live(
    *,
    base_containerfile: pathlib.Path | None,
    agents_lock: pathlib.Path | None,
) -> dict[str, Any]:
    upstream: dict[str, Any] = {"base": {}, "toolchains": {}, "cli": {}}

    upstream["base"]["debian_image"] = fetch_debian_digest()
    if base_containerfile is not None and base_containerfile.exists():
        upstream["base"]["apt_packages_lock"] = f"sha256:{sha256_file_normalized(base_containerfile)}"

    # Go and pinned gopls source zip
    go_raw, _ = _http_request("https://go.dev/dl/?mode=json")
    go_info = parse_go_dl_json(json.loads(go_raw.decode("utf-8")))
    gopls_raw, _ = _http_request("https://proxy.golang.org/golang.org/x/tools/gopls/@latest")
    gopls_ver = validate_version(json.loads(gopls_raw.decode("utf-8")).get("Version"), "gopls_version")
    gopls_zip_bytes, _ = _http_request(
        f"https://proxy.golang.org/golang.org/x/tools/gopls/@v/{gopls_ver}.zip",
        max_bytes=GOPLS_ZIP_MAX_BYTES,
    )
    go_info["gopls_version"] = gopls_ver
    go_info["gopls_zip_sha256"] = validate_hex64(hashlib.sha256(gopls_zip_bytes).hexdigest(), "go.gopls_zip_sha256")
    upstream["toolchains"]["go"] = go_info

    # Rust
    rust_raw, _ = _http_request("https://static.rust-lang.org/dist/channel-rust-stable.toml")
    upstream["toolchains"]["rust"] = parse_rust_channel_toml(rust_raw.decode("utf-8"))

    # Node.js LTS
    node_idx_raw, _ = _http_request("https://nodejs.org/dist/index.json")
    node_ver = parse_node_index_json(json.loads(node_idx_raw.decode("utf-8")))
    node_sums_raw, _ = _http_request(f"https://nodejs.org/dist/v{node_ver}/SHASUMS256.txt")
    node_sums = parse_shasums_text(node_sums_raw.decode("utf-8"))
    upstream["toolchains"]["node"] = {
        "version": node_ver,
        "amd64_sha256": validate_hex64(node_sums[f"node-v{node_ver}-linux-x64.tar.xz"], "node amd64_sha256"),
        "arm64_sha256": validate_hex64(node_sums[f"node-v{node_ver}-linux-arm64.tar.xz"], "node arm64_sha256"),
    }

    # uv
    uv_rel_raw, _ = _http_request(
        "https://api.github.com/repos/astral-sh/uv/releases/latest",
        headers=_github_headers(),
    )
    uv_rel = json.loads(uv_rel_raw.decode("utf-8"))
    uv_ver = validate_version(str(uv_rel["tag_name"]).strip().lstrip("v"), "uv")
    uv_assets = {a["name"]: a["browser_download_url"] for a in uv_rel.get("assets") or []}
    uv_amd64_tar = "uv-x86_64-unknown-linux-gnu.tar.gz"
    uv_arm64_tar = "uv-aarch64-unknown-linux-gnu.tar.gz"
    uv_amd64_raw, _ = _http_request(uv_assets[f"{uv_amd64_tar}.sha256"])
    uv_arm64_raw, _ = _http_request(uv_assets[f"{uv_arm64_tar}.sha256"])
    upstream["toolchains"]["uv"] = {
        "version": uv_ver,
        "amd64_sha256": extract_single_checksum(uv_amd64_raw.decode("utf-8"), uv_amd64_tar, "uv amd64_sha256"),
        "arm64_sha256": extract_single_checksum(uv_arm64_raw.decode("utf-8"), uv_arm64_tar, "uv arm64_sha256"),
    }

    # gh CLI
    gh_rel_raw, _ = _http_request(
        "https://api.github.com/repos/cli/cli/releases/latest",
        headers=_github_headers(),
    )
    gh_rel = json.loads(gh_rel_raw.decode("utf-8"))
    gh_ver = validate_version(str(gh_rel["tag_name"]).strip().lstrip("v"), "gh")
    gh_assets = {a["name"]: a["browser_download_url"] for a in gh_rel.get("assets") or []}
    gh_sums_raw, _ = _http_request(gh_assets[f"gh_{gh_ver}_checksums.txt"])
    gh_sums = parse_shasums_text(gh_sums_raw.decode("utf-8"))
    upstream["cli"]["gh"] = {
        "version": gh_ver,
        "amd64_sha256": validate_hex64(gh_sums[f"gh_{gh_ver}_linux_amd64.tar.gz"], "gh amd64_sha256"),
        "arm64_sha256": validate_hex64(gh_sums[f"gh_{gh_ver}_linux_arm64.tar.gz"], "gh arm64_sha256"),
    }

    # Optional agents lockfile (raw-byte SHA-256 matching sha256sum in build.yml and dev-agents/Containerfile)
    if agents_lock is not None and agents_lock.exists():
        agents_doc = json.loads(agents_lock.read_text(encoding="utf-8"))
        has_entries = any(
            isinstance(agents_doc.get(k), list) and len(agents_doc[k]) > 0
            for k in ("npm", "pypi", "binaries")
        )
        if has_entries:
            upstream["agents"] = {"lock_sha256": f"sha256:{sha256_file_raw(agents_lock)}"}
        else:
            upstream["agents"] = {}

    return upstream


def _check_artifact_entry(
    lock_entry: dict[str, Any],
    upstream_entry: dict[str, Any] | None,
    *,
    label: str,
    extra_version_keys: tuple[str, ...] = (),
    extra_sha_keys: tuple[str, ...] = (),
) -> tuple[bool, list[str], dict[str, Any]]:
    updated = copy.deepcopy(lock_entry)
    if not upstream_entry:
        return False, [], updated

    changes: list[str] = []
    if "version" in upstream_entry:
        ver = validate_version(upstream_entry["version"], label)
        if ver != lock_entry.get("version"):
            changes.append(f"{label} version {lock_entry.get('version')} -> {ver}")
        updated["version"] = ver

    for sha_key in ("amd64_sha256", "arm64_sha256") + extra_sha_keys:
        if sha_key in upstream_entry:
            sha = validate_hex64(upstream_entry[sha_key], f"{label}.{sha_key}")
            if sha != str(lock_entry.get(sha_key, "")).lower():
                changes.append(f"{label} {sha_key} updated")
            updated[sha_key] = sha

    for key in extra_version_keys:
        if key in upstream_entry:
            val = validate_version(upstream_entry[key], key)
            if val != lock_entry.get(key):
                changes.append(f"{label} {key} {lock_entry.get(key)} -> {val}")
            updated[key] = val

    return bool(changes), changes, updated


def compute_plan(
    lock: dict[str, Any],
    upstream: dict[str, Any],
    *,
    trivy_findings: list[dict[str, str]],
    today: dt.date,
    base_cadence_days: int = 7,
    forces: dict[str, bool] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if lock.get("schema") != 1:
        raise ValueError(f"unsupported versions.lock.json schema: {lock.get('schema')!r}")

    forces = forces or {}
    force_all = bool(forces.get("all", False))
    updated_lock = copy.deepcopy(lock)
    reasons: list[str] = []

    # Tier 1: base
    rebuild_base = False
    base_lock = lock.get("base") or {}
    up_base = upstream.get("base") or {}

    up_debian = ""
    if "debian_image" in up_base and up_base["debian_image"] is not None:
        up_debian = validate_image_digest(up_base["debian_image"], "upstream.base.debian_image")

    up_apt_lock = ""
    if "apt_packages_lock" in up_base and up_base["apt_packages_lock"] is not None:
        up_apt_lock = validate_prefixed_digest(up_base["apt_packages_lock"], "upstream.base.apt_packages_lock")

    if force_all or forces.get("base"):
        rebuild_base = True
        reasons.append("base rebuild forced")

    if trivy_findings:
        rebuild_base = True
        summary = ", ".join(f"{f['id']}({f['severity']})" for f in trivy_findings[:5])
        if len(trivy_findings) > 5:
            summary += f" (+{len(trivy_findings) - 5} more)"
        reasons.append(f"fixable CVE detected in base: {summary}")

    if up_debian and is_zero_digest(base_lock.get("debian_image")):
        rebuild_base = True
        reasons.append("base debian_image placeholder requires population")

    if up_apt_lock and up_apt_lock != str(base_lock.get("apt_packages_lock", "")).lower():
        rebuild_base = True
        reasons.append("base apt_packages_lock changed")

    last_updated_raw = str(base_lock.get("last_updated") or "").strip()
    days_elapsed: int | None = None
    if last_updated_raw:
        try:
            days_elapsed = (today - dt.date.fromisoformat(last_updated_raw)).days
        except ValueError:
            days_elapsed = None

    if days_elapsed is None or days_elapsed >= base_cadence_days:
        rebuild_base = True
        if days_elapsed is None:
            reasons.append("base last_updated missing or invalid; weekly cadence triggered")
        elif up_debian and up_debian != base_lock.get("debian_image"):
            reasons.append(f"weekly base cadence reached ({days_elapsed}d >= {base_cadence_days}d) with new debian_image")
        else:
            reasons.append(f"weekly base cadence reached ({days_elapsed}d >= {base_cadence_days}d)")

    if rebuild_base:
        if up_debian:
            updated_lock["base"]["debian_image"] = up_debian
        if up_apt_lock:
            updated_lock["base"]["apt_packages_lock"] = up_apt_lock
        updated_lock["base"]["last_updated"] = today.isoformat()

    # Tier 2: toolchains
    tc_lock = lock.get("toolchains") or {}
    up_tc = upstream.get("toolchains") or {}

    go_changed, go_reasons, go_updated = _check_artifact_entry(
        tc_lock.get("go") or {},
        up_tc.get("go"),
        label="go",
        extra_version_keys=("gopls_version",),
        extra_sha_keys=("gopls_zip_sha256",),
    )
    rebuild_go = go_changed or force_all or bool(forces.get("go"))
    if go_changed:
        updated_lock["toolchains"]["go"] = go_updated
        reasons.extend(go_reasons)
    elif forces.get("go"):
        reasons.append("dev-go rebuild forced")

    rust_changed, rust_reasons, rust_updated = _check_artifact_entry(
        tc_lock.get("rust") or {},
        up_tc.get("rust"),
        label="rust",
    )
    rebuild_rust = rust_changed or force_all or bool(forces.get("rust"))
    if rust_changed:
        updated_lock["toolchains"]["rust"] = rust_updated
        reasons.extend(rust_reasons)
    elif forces.get("rust"):
        reasons.append("dev-rust rebuild forced")

    node_changed, node_reasons, node_updated = _check_artifact_entry(
        tc_lock.get("node") or {},
        up_tc.get("node"),
        label="node",
    )
    uv_changed, uv_reasons, uv_updated = _check_artifact_entry(
        tc_lock.get("uv") or {},
        up_tc.get("uv"),
        label="uv",
    )
    rebuild_web = node_changed or uv_changed or force_all or bool(forces.get("web"))
    if node_changed:
        updated_lock["toolchains"]["node"] = node_updated
        reasons.extend(node_reasons)
    if uv_changed:
        updated_lock["toolchains"]["uv"] = uv_updated
        reasons.extend(uv_reasons)
    if forces.get("web") and not (node_changed or uv_changed):
        reasons.append("dev-web rebuild forced")

    # Tier 3: cli & agents
    cli_lock = lock.get("cli") or {}
    up_cli = upstream.get("cli") or {}
    gh_changed, gh_reasons, gh_updated = _check_artifact_entry(
        cli_lock.get("gh") or {},
        up_cli.get("gh"),
        label="gh",
    )
    rebuild_cli = gh_changed or force_all or bool(forces.get("cli"))
    if gh_changed:
        updated_lock["cli"]["gh"] = gh_updated
        reasons.extend(gh_reasons)
    elif forces.get("cli"):
        reasons.append("dev-cli rebuild forced")

    rebuild_agents = force_all or bool(forces.get("agents"))
    if "agents" in upstream and upstream["agents"] is not None:
        if not isinstance(upstream["agents"], dict):
            raise ValueError("upstream.agents must be a JSON object")
        if "lock_sha256" in upstream["agents"]:
            validate_prefixed_digest(upstream["agents"]["lock_sha256"], "upstream.agents.lock_sha256")
        if upstream["agents"] != (lock.get("agents") or {}):
            rebuild_agents = True
            updated_lock["agents"] = copy.deepcopy(upstream["agents"])
            reasons.append("agents lock changed")
    elif forces.get("agents"):
        reasons.append("dev-agents rebuild forced")

    # Downward tier cascades
    if rebuild_base:
        rebuild_go = True
        rebuild_rust = True
        rebuild_web = True
        rebuild_full = True
        rebuild_cli = True
        rebuild_agents = True
    else:
        rebuild_full = rebuild_go or rebuild_rust or rebuild_web or force_all or bool(forces.get("full"))
        if forces.get("full") and not (rebuild_go or rebuild_rust or rebuild_web):
            reasons.append("dev-full rebuild forced")
        if rebuild_full:
            rebuild_cli = True
            rebuild_agents = True
        if rebuild_cli:
            rebuild_agents = True

    plan = {
        "rebuild_base": rebuild_base,
        "rebuild_go": rebuild_go,
        "rebuild_rust": rebuild_rust,
        "rebuild_web": rebuild_web,
        "rebuild_full": rebuild_full,
        "rebuild_cli": rebuild_cli,
        "rebuild_agents": rebuild_agents,
        "reasons": reasons,
    }
    return plan, updated_lock


def write_json_atomic(path: pathlib.Path, data: dict[str, Any]) -> None:
    payload = json.dumps(data, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".versions.lock.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_github_outputs(path: pathlib.Path, plan: dict[str, Any]) -> None:
    any_rebuild = any(
        plan[k]
        for k in (
            "rebuild_base",
            "rebuild_go",
            "rebuild_rust",
            "rebuild_web",
            "rebuild_full",
            "rebuild_cli",
            "rebuild_agents",
        )
    )
    lines = [f"{k}={str(plan[k]).lower()}" for k in plan if k.startswith("rebuild_")]
    lines.append(f"any_rebuild={str(any_rebuild).lower()}")
    with path.open("a", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute conditional rebuild plan from versions.lock.json.")
    parser.add_argument("--lock-file", type=pathlib.Path, default=pathlib.Path("versions.lock.json"))
    parser.add_argument("--upstream-json", type=pathlib.Path, default=None)
    parser.add_argument("--trivy-json", type=pathlib.Path, action="append", default=[])
    parser.add_argument("--today", type=str, default=None, help="Override UTC date (YYYY-MM-DD) for testing")
    parser.add_argument("--base-cadence-days", type=int, default=7)
    parser.add_argument("--base-containerfile", type=pathlib.Path, default=None)
    parser.add_argument("--agents-lock", type=pathlib.Path, default=None)
    parser.add_argument("--update", action="store_true", help="Write updated versions back to --lock-file")
    parser.add_argument("--github-output", type=pathlib.Path, default=None)
    parser.add_argument("--force-all", action="store_true")
    parser.add_argument("--force-base", action="store_true")
    parser.add_argument("--force-go", action="store_true")
    parser.add_argument("--force-rust", action="store_true")
    parser.add_argument("--force-web", action="store_true")
    parser.add_argument("--force-full", action="store_true")
    parser.add_argument("--force-cli", action="store_true")
    parser.add_argument("--force-agents", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    lock = json.loads(args.lock_file.read_text(encoding="utf-8"))
    if args.upstream_json is not None:
        upstream = json.loads(args.upstream_json.read_text(encoding="utf-8"))
    else:
        upstream = fetch_upstream_live(
            base_containerfile=args.base_containerfile,
            agents_lock=args.agents_lock,
        )

    today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
    trivy_findings = extract_fixable_cves(args.trivy_json)
    forces = {
        "all": args.force_all,
        "base": args.force_base,
        "go": args.force_go,
        "rust": args.force_rust,
        "web": args.force_web,
        "full": args.force_full,
        "cli": args.force_cli,
        "agents": args.force_agents,
    }

    plan, updated_lock = compute_plan(
        lock,
        upstream,
        trivy_findings=trivy_findings,
        today=today,
        base_cadence_days=args.base_cadence_days,
        forces=forces,
    )

    if args.update and updated_lock != lock:
        write_json_atomic(args.lock_file, updated_lock)

    if args.github_output is not None:
        write_github_outputs(args.github_output, plan)

    sys.stdout.write(json.dumps(plan, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
