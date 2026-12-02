import importlib.util
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_repo.py"
SPEC = importlib.util.spec_from_file_location("build_repo", SCRIPT)
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class ManifestTests(unittest.TestCase):
    def test_parse_sha256sums(self):
        digest = "a" * 64
        self.assertEqual(
            BUILDER.parse_sha256sums(f"{digest}  package.deb\n".encode()),
            {"package.deb": digest},
        )

    def test_parse_sha256sums_accepts_binary_marker(self):
        digest = "b" * 64
        self.assertEqual(
            BUILDER.parse_sha256sums(f"{digest} *package.deb\n".encode()),
            {"package.deb": digest},
        )

    def test_parse_sha256sums_rejects_duplicate(self):
        digest = "c" * 64
        with self.assertRaises(BUILDER.RepositoryError):
            BUILDER.parse_sha256sums(f"{digest}  package.deb\n{digest}  package.deb\n".encode())

    def test_parse_sha256sums_rejects_path_traversal(self):
        digest = "d" * 64
        with self.assertRaises(BUILDER.RepositoryError):
            BUILDER.parse_sha256sums(f"{digest}  ../package.deb\n".encode())

    def test_parse_sha256sums_rejects_empty(self):
        with self.assertRaises(BUILDER.RepositoryError):
            BUILDER.parse_sha256sums(b"")


class MetadataTests(unittest.TestCase):
    def test_stable_tag_filter(self):
        self.assertEqual(BUILDER.stable_tag_version("v0.4.5"), (0, 4, 5))
        self.assertEqual(BUILDER.stable_tag_version("v1.2.3"), (1, 2, 3))
        self.assertIsNone(BUILDER.stable_tag_version("v0.4.5-rc.1"))
        self.assertIsNone(BUILDER.stable_tag_version("first_release"))

    def test_debian_control_continuation(self):
        fields = BUILDER.parse_control_fields("Package: test.package\nDescription: first line\n second line\n")
        self.assertEqual(fields["Description"], "first line\nsecond line")

    def test_release_metadata_uses_apt_field_names(self):
        with tempfile.TemporaryDirectory() as directory:
            site = Path(directory)
            for name in ("Packages", "Packages.gz", "Packages.bz2", "Packages.xz"):
                (site / name).write_bytes(name.encode())
            BUILDER.write_release_metadata(site)
            release = (site / "Release").read_text()
            self.assertIn("\nMD5Sum:\n", release)
            self.assertIn("\nSHA1:\n", release)
            self.assertIn("\nSHA256:\n", release)
            self.assertIn("\nSHA512:\n", release)
            self.assertIn("Architectures: iphoneos-arm64", release)
            self.assertNotIn("\nComponents:", release)


if __name__ == "__main__":
    unittest.main()
