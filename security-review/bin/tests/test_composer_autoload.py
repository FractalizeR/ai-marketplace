"""Tests for bin/recon/composer_autoload.py — class → file/package via Composer metadata."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_BIN = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_BIN))

from recon import composer_autoload  # noqa: E402
from recon.composer_autoload import ClassLocation, ComposerAutoload  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "composer_autoload"
COMPOSER2 = FIXTURES / "composer2"
COMPOSER1 = FIXTURES / "composer1"
CUSTOM_VENDOR_DIR = FIXTURES / "custom_vendor_dir"


class _TmpTestCase(unittest.TestCase):
    def _tmpdir(self) -> Path:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        return tmp

    def _copy_fixture(self, src: Path) -> Path:
        dst = self._tmpdir() / "project"
        shutil.copytree(src, dst, symlinks=True)
        return dst


class Composer2Tests(unittest.TestCase):
    def setUp(self):
        self.al = ComposerAutoload.load(COMPOSER2)

    def test_available(self):
        self.assertTrue(self.al.available)
        self.assertEqual(self.al.unavailable_reasons, ())

    def test_psr4_vendor_package(self):
        self.assertEqual(
            self.al.locate("Acme\\HealthBundle\\Controller\\HealthController"),
            ClassLocation(
                "vendor/acme/health-bundle/src/Controller/HealthController.php",
                "acme/health-bundle",
            ),
        )

    def test_psr4_directory_list_skips_missing_candidate(self):
        # `lib/` comes first in the package's psr-4 list but has no such file.
        loc = self.al.locate("Acme\\AuthKit\\ApiKeyAuthenticator")
        self.assertEqual(loc, ClassLocation("vendor/acme/auth-kit/src/ApiKeyAuthenticator.php", "acme/auth-kit"))

    def test_psr4_longest_prefix_wins(self):
        loc = self.al.locate("Acme\\AuthKit\\Extra\\Shadowed")
        self.assertEqual(loc, ClassLocation("vendor/acme/auth-kit-extra/src/Shadowed.php", "acme/auth-kit-extra"))

    def test_psr4_missing_file_falls_through_to_shorter_prefix(self):
        loc = self.al.locate("Acme\\AuthKit\\Extra\\OnlyInBase")
        self.assertEqual(loc, ClassLocation("vendor/acme/auth-kit/src/Extra/OnlyInBase.php", "acme/auth-kit"))

    def test_psr0_underscore_class(self):
        loc = self.al.locate("AcmeLegacy_Http_Controller")
        self.assertEqual(
            loc,
            ClassLocation("vendor/acme/legacy-lib/lib/AcmeLegacy/Http/Controller.php", "acme/legacy-lib"),
        )

    def test_psr0_namespaced_class(self):
        loc = self.al.locate("Acme\\Legacy\\Gate")
        self.assertEqual(loc, ClassLocation("vendor/acme/legacy-lib/lib/Acme/Legacy/Gate.php", "acme/legacy-lib"))

    def test_classmap_only_hit_carries_package(self):
        # Filename does not follow the FQN: only the optimized classmap finds it,
        # and the package must still come from the install root.
        loc = self.al.locate("Acme\\Optimized\\Controller\\StatusController")
        self.assertIsNotNone(loc)
        self.assertEqual(loc.file, "vendor/acme/optimized-only/src/Http/status-controller.php")
        self.assertEqual(loc.package, "acme/optimized-only")

    def test_classmap_vendor_file_outside_install_roots_has_no_package(self):
        self.assertEqual(self.al.locate("Acme\\Stray\\Orphan"), ClassLocation("vendor/stray/Orphan.php", None))

    def test_classmap_base_dir_entry_is_root_package(self):
        self.assertEqual(self.al.locate("App\\Kernel"), ClassLocation("src/Kernel.php", None))

    def test_classmap_entry_for_missing_file_is_not_returned(self):
        self.assertIsNone(self.al.locate("Acme\\Optimized\\Gone"))

    def test_root_autoload(self):
        self.assertEqual(
            self.al.locate("App\\Controller\\HomeController"),
            ClassLocation("src/Controller/HomeController.php", None),
        )

    def test_root_autoload_dev(self):
        self.assertEqual(
            self.al.locate("App\\Tests\\Support\\FakeAuthenticator"),
            ClassLocation("tests/Support/FakeAuthenticator.php", None),
        )

    def test_leading_backslash_and_method_suffix(self):
        loc = self.al.locate("\\Acme\\HealthBundle\\Controller\\HealthController::check")
        self.assertEqual(loc.file, "vendor/acme/health-bundle/src/Controller/HealthController.php")
        self.assertEqual(loc.package, "acme/health-bundle")

    def test_unknown_class_and_non_fqn_tokens(self):
        for token in ("Acme\\Nowhere\\Thing", "web_profiler.controller.profiler", "", "  ", "Acme\\", None):
            with self.subTest(token=token):
                self.assertIsNone(self.al.locate(token))

    def test_metapackage_has_no_install_root(self):
        self.assertIsNone(self.al.package_of("vendor/acme/meta/README.md"))

    def test_package_of(self):
        self.assertEqual(self.al.package_of("vendor/acme/auth-kit-extra/src/Shadowed.php"), "acme/auth-kit-extra")
        self.assertEqual(self.al.package_of("vendor/acme/auth-kit/src/Extra/Shadowed.php"), "acme/auth-kit")
        self.assertIsNone(self.al.package_of("vendor/acme/auth-kit-extras/x.php"))
        self.assertIsNone(self.al.package_of("vendor/stray/Orphan.php"))
        self.assertIsNone(self.al.package_of("src/Kernel.php"))


class Composer1Tests(unittest.TestCase):
    def test_install_root_defaults_to_vendor_name(self):
        al = ComposerAutoload.load(COMPOSER1)
        self.assertTrue(al.available)
        self.assertEqual(
            al.locate("Acme\\HealthBundle\\Controller\\HealthController"),
            ClassLocation("vendor/acme/health-bundle/src/Controller/HealthController.php", "acme/health-bundle"),
        )
        self.assertEqual(
            al.locate("AcmeLegacy_Http_Controller"),
            ClassLocation("vendor/acme/legacy-lib/lib/AcmeLegacy/Http/Controller.php", "acme/legacy-lib"),
        )
        self.assertEqual(al.package_of("vendor/acme/legacy-lib/lib/x.php"), "acme/legacy-lib")


class CustomVendorDirTests(unittest.TestCase):
    def test_config_vendor_dir(self):
        al = ComposerAutoload.load(CUSTOM_VENDOR_DIR)
        self.assertTrue(al.available)
        self.assertEqual(
            al.locate("Acme\\HealthBundle\\Controller\\HealthController"),
            ClassLocation("deps/acme/health-bundle/src/Controller/HealthController.php", "acme/health-bundle"),
        )
        self.assertEqual(
            al.locate("Acme\\Optimized\\Controller\\StatusController"),
            ClassLocation("deps/acme/optimized-only/src/Http/status-controller.php", "acme/optimized-only"),
        )


class DegradedMetadataTests(_TmpTestCase):
    def test_no_vendor_dir(self):
        root = self._copy_fixture(COMPOSER2)
        shutil.rmtree(root / "vendor")
        al = ComposerAutoload.load(root)
        self.assertFalse(al.available)
        self.assertIsNone(al.locate("Acme\\HealthBundle\\Controller\\HealthController"))
        # The root package's own autoload does not depend on vendor/composer.
        self.assertEqual(
            al.locate("App\\Controller\\HomeController"),
            ClassLocation("src/Controller/HomeController.php", None),
        )

    def test_empty_directory(self):
        al = ComposerAutoload.load(self._tmpdir())
        self.assertFalse(al.available)
        self.assertIsNone(al.locate("App\\Kernel"))

    def test_broken_installed_json(self):
        root = self._copy_fixture(COMPOSER2)
        (root / "vendor/composer/installed.json").write_text("{not json", encoding="utf-8")
        al = ComposerAutoload.load(root)
        # The classmap is still readable; without install roots its hits carry no package.
        self.assertTrue(al.available)
        self.assertTrue(any(r.startswith("vendor/composer/installed.json: invalid JSON") for r in al.unavailable_reasons))
        self.assertEqual(
            al.locate("Acme\\Optimized\\Controller\\StatusController"),
            ClassLocation("vendor/acme/optimized-only/src/Http/status-controller.php", None),
        )
        self.assertIsNone(al.locate("Acme\\HealthBundle\\Controller\\HealthController"))

    def test_broken_installed_json_without_classmap(self):
        root = self._copy_fixture(COMPOSER2)
        (root / "vendor/composer/installed.json").write_text("[1, 2", encoding="utf-8")
        (root / "vendor/composer/autoload_classmap.php").unlink()
        al = ComposerAutoload.load(root)
        self.assertFalse(al.available)
        self.assertIn("vendor/composer/autoload_classmap.php: missing", al.unavailable_reasons)

    def test_unexpected_installed_json_structure(self):
        root = self._copy_fixture(COMPOSER2)
        (root / "vendor/composer/installed.json").write_text(json.dumps({"packages": "x"}), encoding="utf-8")
        (root / "vendor/composer/autoload_classmap.php").unlink()
        al = ComposerAutoload.load(root)
        self.assertFalse(al.available)
        self.assertIn("vendor/composer/installed.json: unexpected structure", al.unavailable_reasons)

    def test_broken_root_composer_json(self):
        root = self._copy_fixture(COMPOSER2)
        (root / "composer.json").write_text("{", encoding="utf-8")
        al = ComposerAutoload.load(root)
        self.assertTrue(al.available)
        self.assertIsNone(al.locate("App\\Controller\\HomeController"))
        self.assertEqual(al.locate("Acme\\AuthKit\\ApiKeyAuthenticator").package, "acme/auth-kit")

    def test_installed_json_ceiling(self):
        with mock.patch.object(composer_autoload, "INSTALLED_JSON_MAX_BYTES", 10):
            al = ComposerAutoload.load(COMPOSER2)
        self.assertTrue(any(
            r.startswith("vendor/composer/installed.json: exceeds 10 bytes") for r in al.unavailable_reasons
        ))
        self.assertIsNone(al.locate("Acme\\HealthBundle\\Controller\\HealthController"))
        self.assertIsNone(al.locate("Acme\\Optimized\\Controller\\StatusController").package)

    def test_classmap_ceiling(self):
        with mock.patch.object(composer_autoload, "CLASSMAP_MAX_BYTES", 10):
            al = ComposerAutoload.load(COMPOSER2)
        self.assertTrue(al.available)
        self.assertTrue(any(
            r.startswith("vendor/composer/autoload_classmap.php: exceeds 10 bytes") for r in al.unavailable_reasons
        ))
        self.assertIsNone(al.locate("Acme\\Optimized\\Controller\\StatusController"))
        self.assertEqual(al.locate("Acme\\AuthKit\\ApiKeyAuthenticator").package, "acme/auth-kit")

    def test_both_ceilings_make_metadata_unavailable(self):
        with mock.patch.object(composer_autoload, "INSTALLED_JSON_MAX_BYTES", 10), \
                mock.patch.object(composer_autoload, "CLASSMAP_MAX_BYTES", 10):
            al = ComposerAutoload.load(COMPOSER2)
        self.assertFalse(al.available)


@unittest.skipIf(os.name == "nt", "symlinks")
class SymlinkContainmentTests(_TmpTestCase):
    def test_package_symlinked_outside_project_is_not_located(self):
        root = self._copy_fixture(COMPOSER2)
        outside = self._tmpdir() / "health-bundle"
        pkg = root / "vendor/acme/health-bundle"
        shutil.move(str(pkg), str(outside))
        pkg.symlink_to(outside, target_is_directory=True)
        al = ComposerAutoload.load(root)
        self.assertTrue((root / "vendor/acme/health-bundle/src/Controller/HealthController.php").is_file())
        self.assertIsNone(al.locate("Acme\\HealthBundle\\Controller\\HealthController"))

    def test_package_symlinked_inside_project_keeps_logical_path(self):
        root = self._copy_fixture(COMPOSER2)
        target = root / "packages/health-bundle"
        target.parent.mkdir()
        pkg = root / "vendor/acme/health-bundle"
        shutil.move(str(pkg), str(target))
        pkg.symlink_to(target, target_is_directory=True)
        loc = ComposerAutoload.load(root).locate("Acme\\HealthBundle\\Controller\\HealthController")
        self.assertEqual(
            loc,
            ClassLocation("vendor/acme/health-bundle/src/Controller/HealthController.php", "acme/health-bundle"),
        )

    def test_classmap_path_escaping_project_is_rejected(self):
        root = self._copy_fixture(COMPOSER2)
        outside = self._tmpdir()
        (outside / "Escape.php").write_text("<?php\n", encoding="utf-8")
        rel_escape = os.path.relpath(outside / "Escape.php", root / "vendor")
        classmap = root / "vendor/composer/autoload_classmap.php"
        text = classmap.read_text(encoding="utf-8").replace(
            "return array(\n",
            f"return array(\n    'Acme\\\\Escape' => $vendorDir . '/{rel_escape}',\n",
        )
        classmap.write_text(text, encoding="utf-8")
        self.assertIsNone(ComposerAutoload.load(root).locate("Acme\\Escape"))


class DeterminismTests(unittest.TestCase):
    def test_repeated_loads_agree(self):
        fqns = (
            "Acme\\HealthBundle\\Controller\\HealthController",
            "Acme\\AuthKit\\Extra\\Shadowed",
            "Acme\\Optimized\\Controller\\StatusController",
            "AcmeLegacy_Http_Controller",
        )
        first = [ComposerAutoload.load(COMPOSER2).locate(f) for f in fqns]
        second = [ComposerAutoload.load(COMPOSER2).locate(f) for f in fqns]
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
