import unittest

from locklens.versions import (
    compare_semver,
    compare_versions,
    integrity_is_weak,
    is_pinned_vcs_source,
    is_prerelease,
    is_vcs_source,
    normalise_ecosystem,
    parse_pep440,
    parse_semver,
)


class SemverTests(unittest.TestCase):
    def test_valid_versions(self):
        self.assertEqual(parse_semver("1.2.3"), (1, 2, 3, None))
        self.assertEqual(parse_semver("v1.2.3"), (1, 2, 3, None))
        self.assertEqual(parse_semver("0.0.4"), (0, 0, 4, None))
        self.assertEqual(parse_semver("10.20.30"), (10, 20, 30, None))
        self.assertEqual(parse_semver("1.0.0-alpha.1"), (1, 0, 0, "alpha.1"))
        self.assertEqual(parse_semver("1.0.0+build.5"), (1, 0, 0, None))
        self.assertEqual(parse_semver("1.0.0-rc.1+sha.abc"), (1, 0, 0, "rc.1"))
        self.assertEqual(parse_semver("v0.0.0-20260101000000-abcdef123456"), (0, 0, 0, "20260101000000-abcdef123456"))

    def test_invalid_versions(self):
        for value in ("1.2", "1", "latest", "", "1.2.3.4", "1.2.x", "1.2.3-", "1.2.3+", "a.b.c", None, 123):
            with self.subTest(value=value):
                self.assertIsNone(parse_semver(value))

    def test_compare_core(self):
        self.assertEqual(compare_semver("1.0.0", "1.0.0"), 0)
        self.assertEqual(compare_semver("1.0.0", "2.0.0"), -1)
        self.assertEqual(compare_semver("2.0.0", "1.9.9"), 1)
        self.assertEqual(compare_semver("1.2.3", "1.2.4"), -1)
        self.assertEqual(compare_semver("v1.2.3", "1.2.3"), 0)

    def test_compare_prerelease(self):
        self.assertEqual(compare_semver("1.0.0-alpha", "1.0.0"), -1)
        self.assertEqual(compare_semver("1.0.0", "1.0.0-rc.1"), 1)
        self.assertEqual(compare_semver("1.0.0-alpha.1", "1.0.0-alpha.2"), -1)
        self.assertEqual(compare_semver("1.0.0-alpha.2", "1.0.0-alpha.10"), -1)
        self.assertEqual(compare_semver("1.0.0-alpha", "1.0.0-beta"), -1)
        self.assertEqual(compare_semver("1.0.0-alpha", "1.0.0-alpha.1"), -1)
        self.assertEqual(compare_semver("1.0.0-1", "1.0.0-alpha"), -1)
        self.assertEqual(compare_semver("1.0.0-alpha", "1.0.0-alpha"), 0)

    def test_compare_build_metadata_is_ignored(self):
        self.assertEqual(compare_semver("1.0.0+a", "1.0.0+b"), 0)

    def test_compare_non_semver_returns_none(self):
        self.assertIsNone(compare_semver("1.0", "1.0.0"))
        self.assertIsNone(compare_semver(None, "1.0.0"))


class GeneralVersionTests(unittest.TestCase):
    def test_semver_is_preferred(self):
        self.assertEqual(compare_versions("1.0.0", "1.0.1"), -1)
        self.assertEqual(compare_versions("1.0.0-rc.1", "1.0.0"), -1)

    def test_natural_fallback(self):
        self.assertEqual(compare_versions("1.2", "1.10"), -1)
        self.assertEqual(compare_versions("1.0-1", "1.0-2"), -1)
        self.assertEqual(compare_versions("1.a", "1.b"), -1)

    def test_equal_and_string_tiebreak(self):
        self.assertEqual(compare_versions("abc", "abc"), 0)
        self.assertEqual(compare_versions("1.0", "1.0"), 0)
        self.assertEqual(compare_versions("1.0", "1.0.0"), 0)


class Pep440Tests(unittest.TestCase):
    def test_parse_pep440_valid(self):
        for value in ("1.0", "v1.0.0", "1!2.3.4", "1.0rc1", "1.0.dev3", "2.0.post1", "1.0+local.7", "1.0-alpha.1"):
            with self.subTest(value=value):
                self.assertIsNotNone(parse_pep440(value))

    def test_parse_pep440_invalid(self):
        for value in ("latest", "1.0-1", "1.2.x", "", None, 1, "1.0.0-20260101000000-abcdef123456"):
            with self.subTest(value=value):
                self.assertIsNone(parse_pep440(value))

    def test_ordering(self):
        ordered = [
            "1.0.dev1",
            "1.0a1",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0.post1.dev1",
            "1.0.post1.dev2",
            "1.0.post1",
            "1.0.post2",
            "1.0.1",
            "1.1",
        ]
        for left, right in zip(ordered, ordered[1:]):
            with self.subTest(left=left, right=right):
                self.assertEqual(compare_versions(left, right), -1)
                self.assertEqual(compare_versions(right, left), 1)

    def test_epoch_dominates(self):
        self.assertEqual(compare_versions("1!1.0", "2.0"), 1)
        self.assertEqual(compare_versions("2.0", "1!1.0"), -1)
        self.assertEqual(compare_versions("1!1.0", "2!1.0"), -1)

    def test_trailing_zeros_are_equal(self):
        self.assertEqual(compare_versions("1.0", "1.0.0"), 0)
        self.assertEqual(compare_versions("1.0.0", "1.0.0.0"), 0)
        self.assertEqual(compare_versions("1.0.0rc1", "1.0rc1"), 0)

    def test_aliases(self):
        self.assertEqual(compare_versions("1.0alpha1", "1.0a1"), 0)
        self.assertEqual(compare_versions("1.0beta1", "1.0b1"), 0)
        self.assertEqual(compare_versions("1.0c1", "1.0rc1"), 0)
        self.assertEqual(compare_versions("1.0preview1", "1.0rc1"), 0)
        self.assertEqual(compare_versions("1.0rev1", "1.0.post1"), 0)

    def test_release_beats_prerelease(self):
        self.assertEqual(compare_versions("1.0rc1", "1.0"), -1)
        self.assertEqual(compare_versions("1.0", "1.1rc1"), -1)
        self.assertEqual(compare_versions("1.0.post1", "1.0"), 1)

    def test_local_version_sorts_after_plain(self):
        self.assertEqual(compare_versions("1.0", "1.0+local"), -1)
        self.assertEqual(compare_versions("1.0+abc", "1.0+abd"), -1)
        self.assertEqual(compare_versions("1.0+1", "1.0+2"), -1)
        self.assertEqual(compare_versions("1.0+2", "1.0+10"), -1)

    def test_non_string_versions(self):
        self.assertEqual(compare_versions(None, "1.0"), 0)


class PrereleaseTests(unittest.TestCase):
    def test_semver_prereleases(self):
        self.assertTrue(is_prerelease("1.0.0-alpha"))
        self.assertTrue(is_prerelease("1.0.0-rc.1"))
        self.assertFalse(is_prerelease("1.0.0"))
        self.assertFalse(is_prerelease("1.0.0+build"))

    def test_pep440_prereleases(self):
        self.assertTrue(is_prerelease("1.0rc1"))
        self.assertTrue(is_prerelease("2.0.0.dev3"))
        self.assertTrue(is_prerelease("1.2.0-alpha.1"))
        self.assertTrue(is_prerelease("1.0-beta1"))
        self.assertFalse(is_prerelease("1.0.post1"))
        self.assertFalse(is_prerelease("1.0"))
        self.assertFalse(is_prerelease(None))


class VcsTests(unittest.TestCase):
    def test_vcs_sources(self):
        for source in (
            "git+https://github.com/acme/repo.git#abc",
            "git://github.com/acme/repo.git",
            "git@github.com:acme/repo.git",
            "ssh://git@github.com/acme/repo.git",
            "vcs:git+https://github.com/acme/repo",
            "hg+https://example.com/repo",
            "github:acme/repo",
        ):
            with self.subTest(source=source):
                self.assertTrue(is_vcs_source(source))

    def test_non_vcs_sources(self):
        for source in (
            "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
            "http://example.com/foo.tar.gz",
            None,
            "",
        ):
            with self.subTest(source=source):
                self.assertFalse(is_vcs_source(source))

    def test_pinned_vcs_source(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        self.assertTrue(is_pinned_vcs_source(f"git+https://github.com/acme/repo#{commit}"))
        self.assertTrue(is_pinned_vcs_source(f"vcs:git+https://github.com/acme/repo#{commit}"))
        self.assertTrue(is_pinned_vcs_source(f"vcs:commit:{commit}"))
        self.assertTrue(is_pinned_vcs_source(f"git+https://github.com/acme/repo?rev=1.0#{commit}"))

    def test_unpinned_vcs_source(self):
        self.assertFalse(is_pinned_vcs_source("git+https://github.com/acme/repo#main"))
        self.assertFalse(is_pinned_vcs_source("git+https://github.com/acme/repo#abc1234"))
        self.assertFalse(is_pinned_vcs_source("git+https://github.com/acme/repo"))
        self.assertFalse(is_pinned_vcs_source("https://registry.npmjs.org/foo.tgz"))

    def test_non_string_vcs_source(self):
        self.assertFalse(is_vcs_source(None))
        self.assertFalse(is_pinned_vcs_source(None))


class IntegrityTests(unittest.TestCase):
    def test_weak_algorithms(self):
        self.assertTrue(integrity_is_weak("sha1-abcdef"))
        self.assertTrue(integrity_is_weak("md5-abcdef"))
        self.assertTrue(integrity_is_weak("SHA1:abcdef"))
        self.assertTrue(integrity_is_weak("md5:abc"))

    def test_strong_algorithms(self):
        for value in ("sha512-abc", "sha256:abc", "sha384-abc", "sha3-256:abc", "blake2b-256:abc", "h1:abc"):
            with self.subTest(value=value):
                self.assertFalse(integrity_is_weak(value))

    def test_weak_token_ignored_when_strong_present(self):
        self.assertFalse(integrity_is_weak("sha1-abc;sha256-def"))
        self.assertFalse(integrity_is_weak("md5-abc sha512-def"))

    def test_empty_and_non_string(self):
        self.assertFalse(integrity_is_weak(None))
        self.assertFalse(integrity_is_weak(""))
        self.assertFalse(integrity_is_weak("   "))

    def test_normalise_ecosystem(self):
        self.assertEqual(normalise_ecosystem(" NPM "), "npm")


if __name__ == "__main__":
    unittest.main()
