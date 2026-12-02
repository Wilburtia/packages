#!/usr/bin/env python3
"""Build Wilburtia's flat APT repository from signed OITUI GitHub Releases."""

from __future__ import annotations

import argparse
import bz2
import datetime as dt
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

SOURCE_REPOSITORY = "realtweety/Tellus-OITUI"
MINIMUM_TAG = (0, 4, 2)  # First stable release with signed SHA256SUMS manifests.
ARCHITECTURE = "iphoneos-arm64"
ALLOWED_PACKAGES = {
    "com.wilburt.oitcore",
    "com.wilburt.oiti",
    "com.wilburt.tellus",
}
TRUSTED_SOURCE_KEYS = (
    "ee5637ae091ca8d079f8385a7b74186f80045bc0ed01aa254c95157a929442f9",
    "7f6176d77eb31a9b56916e3507895e8cd6f094c8bca0a1c51fc89293f604afab",
)
USER_AGENT = "Wilburtia-APT-Repository/1.0"


class RepositoryError(RuntimeError):
    pass


def http_bytes(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RepositoryError(f"Download failed for {url}: {exc}") from exc


def github_releases() -> list[dict]:
    releases: list[dict] = []
    page = 1
    while True:
        url = f"https://api.github.com/repos/{SOURCE_REPOSITORY}/releases?per_page=100&page={page}"
        try:
            payload = json.loads(http_bytes(url))
        except json.JSONDecodeError as exc:
            raise RepositoryError("GitHub returned invalid release JSON") from exc
        if not isinstance(payload, list):
            raise RepositoryError(f"Unexpected GitHub releases response: {payload!r}")
        releases.extend(payload)
        if len(payload) < 100:
            return releases
        page += 1


def stable_tag_version(tag: str) -> tuple[int, int, int] | None:
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", tag)
    return tuple(int(part) for part in match.groups()) if match else None


def parse_sha256sums(data: bytes) -> dict[str, str]:
    checksums: dict[str, str] = {}
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise RepositoryError("SHA256SUMS is not UTF-8 text") from exc
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64})\s+[* ]?(.+?)\s*", line)
        if not match:
            raise RepositoryError(f"Malformed SHA256SUMS line {number}: {line!r}")
        digest, filename = match.groups()
        if Path(filename).name != filename or filename in {".", ".."}:
            raise RepositoryError(f"Unsafe filename in SHA256SUMS: {filename!r}")
        if filename in checksums:
            raise RepositoryError(f"Duplicate SHA256SUMS entry: {filename}")
        checksums[filename] = digest.lower()
    if not checksums:
        raise RepositoryError("SHA256SUMS is empty")
    return checksums


def verify_source_signature(manifest: bytes, signature: bytes, release_tag: str) -> None:
    if len(signature) != 64:
        raise RepositoryError(f"{release_tag}: expected a raw 64-byte Ed25519 signature")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise RepositoryError("Python dependency missing: cryptography") from exc

    for key_hex in TRUSTED_SOURCE_KEYS:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(signature, manifest)
            return
        except (InvalidSignature, ValueError):
            continue
    raise RepositoryError(f"{release_tag}: SHA256SUMS signature is not trusted")


def parse_control_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line:
            continue
        if line[0] in " \t":
            if current is not None:
                fields[current] += "\n" + line[1:]
            continue
        if ":" not in line:
            raise RepositoryError(f"Malformed Debian control line: {line!r}")
        key, value = line.split(":", 1)
        current = key
        fields[key] = value.lstrip()
    return fields


def deb_fields(path: Path) -> dict[str, str]:
    try:
        result = subprocess.run(
            ["dpkg-deb", "--field", str(path)],
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RepositoryError("dpkg-deb is missing; install dpkg-dev") from exc
    except subprocess.CalledProcessError as exc:
        raise RepositoryError(f"Cannot inspect {path.name}: {exc.stderr}") from exc
    return parse_control_fields(result.stdout)


def validate_asset_name(name: str) -> None:
    if Path(name).name != name or not re.fullmatch(r"[A-Za-z0-9.+_-]+\.deb", name):
        raise RepositoryError(f"Unsafe or unexpected .deb asset name: {name!r}")


def download_release_packages(release: dict, workspace: Path) -> list[tuple[dict[str, str], Path, str]]:
    tag = release.get("tag_name", "unknown tag")
    assets = release.get("assets", [])
    by_name: dict[str, dict] = {}
    for asset in assets:
        name = asset.get("name")
        if not name or name in by_name:
            raise RepositoryError(f"{tag}: missing or duplicate asset name {name!r}")
        by_name[name] = asset

    deb_assets = [asset for asset in assets if asset.get("name", "").endswith(".deb")]
    expected_packages = {"com.wilburt.oitcore", "com.wilburt.oiti", "com.wilburt.tellus"}
    if len(deb_assets) != 3:
        raise RepositoryError(f"{tag}: expected exactly three .deb assets, found {len(deb_assets)}")
    if "SHA256SUMS" not in by_name or "SHA256SUMS.sig" not in by_name:
        raise RepositoryError(f"{tag}: signed SHA256SUMS and SHA256SUMS.sig are required")

    manifest = http_bytes(by_name["SHA256SUMS"]["browser_download_url"])
    signature = http_bytes(by_name["SHA256SUMS.sig"]["browser_download_url"])
    verify_source_signature(manifest, signature, tag)
    checksums = parse_sha256sums(manifest)
    deb_names = {asset["name"] for asset in deb_assets}
    if set(checksums) != deb_names:
        raise RepositoryError(f"{tag}: SHA256SUMS entries do not exactly match the .deb assets")

    release_dir = workspace / tag
    release_dir.mkdir(parents=True, exist_ok=True)
    verified: list[tuple[dict[str, str], Path, str]] = []
    found_packages: set[str] = set()

    for asset in sorted(deb_assets, key=lambda item: item["name"]):
        filename = asset["name"]
        validate_asset_name(filename)
        package_path = release_dir / filename
        package_data = http_bytes(asset["browser_download_url"])
        if asset.get("size") is not None and len(package_data) != asset["size"]:
            raise RepositoryError(f"{tag}: downloaded size mismatch for {filename}")
        digest = hashlib.sha256(package_data).hexdigest()
        if digest != checksums[filename]:
            raise RepositoryError(f"{tag}: SHA-256 mismatch for {filename}")
        package_path.write_bytes(package_data)

        fields = deb_fields(package_path)
        package = fields.get("Package", "")
        version = fields.get("Version", "")
        architecture = fields.get("Architecture", "")
        if package not in ALLOWED_PACKAGES:
            raise RepositoryError(f"{tag}: unapproved package ID {package!r}")
        if package in found_packages:
            raise RepositoryError(f"{tag}: duplicate package ID {package}")
        found_packages.add(package)
        if architecture != ARCHITECTURE:
            raise RepositoryError(f"{tag}: {package} has unexpected architecture {architecture!r}")
        expected_filename = f"{package}_{version}_{architecture}.deb"
        if filename != expected_filename:
            raise RepositoryError(
                f"{tag}: asset name {filename!r} does not match package metadata {expected_filename!r}"
            )
        verified.append((fields, package_path, digest))

    if found_packages != expected_packages:
        raise RepositoryError(f"{tag}: package set mismatch: {sorted(found_packages)}")
    return verified


def write_release_metadata(site: Path) -> None:
    index_names = ["Packages", "Packages.gz", "Packages.bz2", "Packages.xz"]
    hash_algorithms = (
        ("MD5Sum", "md5"),
        ("SHA1", "sha1"),
        ("SHA256", "sha256"),
        ("SHA512", "sha512"),
    )
    now = dt.datetime.now(dt.timezone.utc)
    lines = [
        "Origin: Wilburtia",
        "Label: Wilburtia",
        "Suite: stable",
        "Codename: stable",
        "Version: 1",
        f"Date: {now.strftime('%a, %d %b %Y %H:%M:%S UTC')}",
        f"Valid-Until: {(now + dt.timedelta(days=7)).strftime('%a, %d %b %Y %H:%M:%S UTC')}",
        f"Architectures: {ARCHITECTURE}",
        "Description: Official Wilburtia APT repository",
        "Components:",  # Sileo requires this field even for flat repositories.
    ]
    for field, algorithm in hash_algorithms:
        lines.append(f"{field}:")
        for name in index_names:
            path = site / name
            digest = hashlib.new(algorithm, path.read_bytes()).hexdigest()
            lines.append(f" {digest} {path.stat().st_size:>12} {name}")
    (site / "Release").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_repo(output: Path, index_html: Path) -> dict[str, int | str]:
    try:
        import cryptography  # noqa: F401
    except ImportError as exc:
        raise RepositoryError("Install Python dependency: cryptography") from exc
    for command in ("dpkg-deb", "dpkg-scanpackages"):
        if shutil.which(command) is None:
            raise RepositoryError(f"{command} is missing; install dpkg-dev")

    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    (output / ".nojekyll").write_text("", encoding="utf-8")
    if not index_html.is_file():
        raise RepositoryError(f"Missing landing page: {index_html}")
    shutil.copy2(index_html, output / "index.html")
    pool = output / "pool"
    pool.mkdir()

    with tempfile.TemporaryDirectory(prefix="wilburtia-repo-") as temporary:
        workspace = Path(temporary)
        releases = github_releases()
        selected = []
        for release in releases:
            version = stable_tag_version(release.get("tag_name", ""))
            if (
                version is not None
                and version >= MINIMUM_TAG
                and not release.get("draft", False)
                and not release.get("prerelease", False)
            ):
                selected.append((version, release))
        selected.sort(key=lambda item: item[0])
        if not selected:
            raise RepositoryError("No signed stable OITUI releases found from v0.4.2 onward")

        package_versions: dict[tuple[str, str, str], str] = {}
        filename_hashes: dict[str, str] = {}
        for _, release in selected:
            tag = release.get("tag_name", "unknown")
            print(f"Verifying {tag}…", flush=True)
            for fields, package_path, digest in download_release_packages(release, workspace):
                key = (fields["Package"], fields["Version"], fields["Architecture"])
                filename = package_path.name
                if key in package_versions:
                    if package_versions[key] != digest:
                        raise RepositoryError(f"{tag}: {key[0]} {key[1]} changed bytes without a version bump")
                    continue
                if filename in filename_hashes and filename_hashes[filename] != digest:
                    raise RepositoryError(f"Conflicting package bytes for filename {filename}")
                filename_hashes[filename] = digest
                shutil.copy2(package_path, pool / filename)
                package_versions[key] = digest

    if not package_versions:
        raise RepositoryError("No verified packages were collected")

    packages_path = output / "Packages"
    command = [
        "dpkg-scanpackages",
        "--multiversion",
        "--arch",
        ARCHITECTURE,
        "pool",
        "/dev/null",
        "./",
    ]
    try:
        with packages_path.open("wb") as stream:
            subprocess.run(command, cwd=output, stdout=stream, stderr=subprocess.PIPE, check=True)
    except subprocess.CalledProcessError as exc:
        details = exc.stderr.decode("utf-8", errors="replace")
        raise RepositoryError(f"dpkg-scanpackages failed: {details}") from exc

    raw = packages_path.read_bytes()
    (output / "Packages.gz").write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    (output / "Packages.bz2").write_bytes(bz2.compress(raw, compresslevel=9))
    (output / "Packages.xz").write_bytes(lzma.compress(raw, preset=9, format=lzma.FORMAT_XZ))
    write_release_metadata(output)
    return {"releases": len(selected), "packages": len(package_versions), "site": str(output)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("_site"))
    parser.add_argument("--index", type=Path, default=Path("index.html"))
    args = parser.parse_args()
    try:
        result = build_repo(args.output.resolve(), args.index.resolve())
    except RepositoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Built {result['packages']} package versions from {result['releases']} signed releases into {result['site']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
