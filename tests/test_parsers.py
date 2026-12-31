import json
import unittest

from locklens.parsers import (
    LockfileError,
    detect_ecosystem,
    normalize_pnpm_key,
    parse_cargo,
    parse_go,
    parse_lockfile,
    parse_npm,
    parse_pnpm,
    parse_pylock,
)


class NpmParserTests(unittest.TestCase):
    def test_v3_packages_map(self):
        data = {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "version": "1.0.0"},
                "node_modules/foo": {
                    "version": "1.2.3",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.3.tgz",
                    "integrity": "sha512-abc",
                    "dependencies": {"bar": "^2.0.0"},
                    "hasInstallScript": True,
                },
                "node_modules/bar": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/bar/-/bar-2.0.0.tgz",
                    "integrity": "sha512-def",
                    "dev": True,
                },
                "node_modules/@scope/pkg": {
                    "version": "3.0.0",
                    "integrity": "sha512-ghi",
                    "optional": True,
                    "peer": True,
                },
                "node_modules/linked": {"link": True, "resolved": "packages/linked"},
                "packages/workspace": {"name": "ws", "version": "1.0.0"},
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(lock.ecosystem, "npm")
        self.assertEqual(lock.format_version, "3")
        self.assertEqual(
            set(lock.packages),
            {"foo@1.2.3", "bar@2.0.0", "@scope/pkg@3.0.0", "ws@1.0.0"},
        )
        foo = lock.packages["foo@1.2.3"]
        self.assertEqual(foo["source"], "https://registry.npmjs.org/foo/-/foo-1.2.3.tgz")
        self.assertEqual(foo["integrity"], "sha512-abc")
        self.assertEqual(foo["deps"], ("bar",))
        self.assertTrue(foo["requires_build"])
        self.assertFalse(foo["dev"])
        bar = lock.packages["bar@2.0.0"]
        self.assertTrue(bar["dev"])
        scoped = lock.packages["@scope/pkg@3.0.0"]
        self.assertTrue(scoped["optional"])
        self.assertTrue(scoped["peer"])
        self.assertIsNone(scoped["source"])

    def test_v2_packages_name_field_preferred(self):
        data = {
            "lockfileVersion": 2,
            "packages": {
                "node_modules/alias": {"name": "real-name", "version": "1.0.0"},
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(set(lock.packages), {"real-name@1.0.0"})

    def test_dependencies_fallback_when_packages_missing(self):
        data = {
            "lockfileVersion": 2,
            "dependencies": {
                "foo": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
                    "integrity": "sha512-aaa",
                    "requiresBuild": "true",
                    "dependencies": {
                        "nested": {"version": "2.0.0", "optional": True},
                    },
                }
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(set(lock.packages), {"foo@1.0.0", "nested@2.0.0"})
        self.assertEqual(lock.packages["foo@1.0.0"]["deps"], ("nested",))
        self.assertTrue(lock.packages["foo@1.0.0"]["requires_build"])
        self.assertTrue(lock.packages["nested@2.0.0"]["optional"])
        self.assertIsNone(lock.packages["nested@2.0.0"]["deps"])

    def test_v1_nested_dependencies(self):
        data = {
            "lockfileVersion": 1,
            "dependencies": {
                "a": {
                    "version": "1.0.0",
                    "integrity": "sha1-weak",
                    "dev": True,
                    "dependencies": {
                        "b": {"version": "2.0.0", "resolved": "https://example.com/b.tgz"}
                    },
                }
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(set(lock.packages), {"a@1.0.0", "b@2.0.0"})
        self.assertEqual(lock.packages["a@1.0.0"]["deps"], ("b",))
        self.assertTrue(lock.packages["a@1.0.0"]["dev"])
        self.assertEqual(lock.packages["b@2.0.0"]["source"], "https://example.com/b.tgz")

    def test_duplicate_nested_version_merges(self):
        data = {
            "lockfileVersion": 1,
            "dependencies": {
                "a": {
                    "version": "1.0.0",
                    "dependencies": {
                        "a": {"version": "1.0.0", "dev": True},
                    },
                }
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(set(lock.packages), {"a@1.0.0"})
        self.assertTrue(lock.packages["a@1.0.0"]["dev"])

    def test_v3_empty_dependencies_maps(self):
        data = {
            "lockfileVersion": 3,
            "packages": {
                "node_modules/a": {"version": "1.0.0", "dependencies": {}},
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(lock.packages["a@1.0.0"]["deps"], ())

    def test_entries_without_version_skipped(self):
        data = {
            "lockfileVersion": 3,
            "packages": {
                "packages/root": {"name": "root"},
                "other/no-name": {"version": "1.0.0"},
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(lock.packages, {})

    def test_optional_dependencies_are_merged_into_names(self):
        data = {
            "lockfileVersion": 3,
            "packages": {
                "node_modules/a": {
                    "version": "1.0.0",
                    "dependencies": {"b": "1"},
                    "optionalDependencies": {"c": "1"},
                }
            },
        }
        lock = parse_npm(json.dumps(data))
        self.assertEqual(lock.packages["a@1.0.0"]["deps"], ("b", "c"))

    def test_npm_errors(self):
        cases = [
            ("{not json", "invalid JSON"),
            ("[]", "root must be a JSON object"),
            (json.dumps({"dependencies": {}}), "lockfileVersion"),
            (json.dumps({"lockfileVersion": 9, "packages": {}}), "unsupported"),
            (json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": []}}), "must be a JSON object"),
            (json.dumps({"lockfileVersion": 3}), "neither packages nor dependencies"),
            (json.dumps({"lockfileVersion": 1}), "missing the dependencies map"),
            (json.dumps({"lockfileVersion": 1, "dependencies": {"a": "1.0.0"}}), "must be a JSON object"),
        ]
        for text, fragment in cases:
            with self.subTest(fragment=fragment, text=text[:40]):
                with self.assertRaises(LockfileError) as ctx:
                    parse_npm(text)
                self.assertIn(fragment, str(ctx.exception))


class PnpmParserTests(unittest.TestCase):
    def test_v6_lockfile(self):
        text = """lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

dependencies:
  foo:
    specifier: ^1.2.0
    version: 1.2.3

packages:

  /foo@1.2.3:
    resolution: {integrity: sha512-abc}
    engines: {node: '>=14'}
    dev: false

  /@scope/pkg@2.0.0(react@18.2.0):
    resolution:
      integrity: sha512-def
      tarball: https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz
    requiresBuild: true
    dev: true

  /git-pkg@1.0.0:
    resolution: {repo: https://github.com/acme/git-pkg, commit: 0123456789abcdef0123456789abcdef01234567, type: git}
    optional: true

  /old/2.3.4:
    resolution: {integrity: 'sha1-weak'}
"""
        lock = parse_pnpm(text)
        self.assertEqual(lock.ecosystem, "pnpm")
        self.assertEqual(lock.format_version, "6.0")
        self.assertEqual(
            set(lock.packages),
            {"foo@1.2.3", "@scope/pkg@2.0.0", "git-pkg@1.0.0", "old@2.3.4"},
        )
        self.assertEqual(lock.packages["foo@1.2.3"]["integrity"], "sha512-abc")
        self.assertFalse(lock.packages["foo@1.2.3"]["dev"])
        scoped = lock.packages["@scope/pkg@2.0.0"]
        self.assertEqual(scoped["integrity"], "sha512-def")
        self.assertEqual(scoped["source"], "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz")
        self.assertTrue(scoped["requires_build"])
        self.assertTrue(scoped["dev"])
        gitpkg = lock.packages["git-pkg@1.0.0"]
        self.assertEqual(
            gitpkg["source"],
            "git+https://github.com/acme/git-pkg#0123456789abcdef0123456789abcdef01234567",
        )
        self.assertTrue(gitpkg["optional"])
        self.assertEqual(lock.packages["old@2.3.4"]["integrity"], "sha1-weak")

    def test_v9_quoted_keys_importers_and_snapshots(self):
        text = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      foo:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  '@scope/foo@1.0.0':
    resolution: {integrity: sha512-scope}

  bar@2.0.0:
    resolution: {integrity: sha512-bar}
    requiresBuild: true

snapshots:

  bar@2.0.0: {}
"""
        lock = parse_pnpm(text)
        self.assertEqual(lock.format_version, "9.0")
        self.assertEqual(set(lock.packages), {"@scope/foo@1.0.0", "bar@2.0.0"})
        self.assertEqual(lock.packages["@scope/foo@1.0.0"]["integrity"], "sha512-scope")
        self.assertTrue(lock.packages["bar@2.0.0"]["requires_build"])

    def test_comments_and_hash_inside_url(self):
        text = """---
lockfileVersion: 5.4 # old format
packages:
  /foo@1.0.0: # package comment
    resolution: {tarball: 'https://example.com/foo.tgz#frag', integrity: sha512-x} # trailing
...
lockfileVersion: '9.0'
"""
        lock = parse_pnpm(text)
        self.assertEqual(lock.format_version, "5.4")
        self.assertEqual(lock.packages["foo@1.0.0"]["source"], "https://example.com/foo.tgz#frag")
        self.assertEqual(lock.packages["foo@1.0.0"]["integrity"], "sha512-x")

    def test_second_document_is_ignored(self):
        text = """lockfileVersion: '6.0'
packages:
  /a@1.0.0:
    resolution: {integrity: sha512-a}
---
lockfileVersion: '9.0'
packages:
  /b@2.0.0:
    resolution: {integrity: sha512-b}
"""
        lock = parse_pnpm(text)
        self.assertEqual(lock.format_version, "6.0")
        self.assertEqual(set(lock.packages), {"a@1.0.0"})

    def test_empty_packages_inline(self):
        lock = parse_pnpm("lockfileVersion: '9.0'\npackages: {}\n")
        self.assertEqual(lock.packages, {})
        self.assertEqual(lock.format_version, "9.0")

    def test_no_packages_section(self):
        lock = parse_pnpm("lockfileVersion: '9.0'\n")
        self.assertEqual(lock.packages, {})

    def test_inline_package_entry(self):
        text = """lockfileVersion: '9.0'
packages:
  foo@1.0.0: {resolution: {integrity: sha512-inline}, dev: true, requiresBuild: true}
"""
        lock = parse_pnpm(text)
        rec = lock.packages["foo@1.0.0"]
        self.assertEqual(rec["integrity"], "sha512-inline")
        self.assertTrue(rec["dev"])
        self.assertTrue(rec["requires_build"])

    def test_duplicate_pnpm_entries_merge(self):
        text = """lockfileVersion: '9.0'
packages:
  foo@1.0.0:
    resolution: {integrity: sha512-a}
  foo@1.0.0(peer@2.0.0):
    resolution: {integrity: sha512-a}
    dev: true
"""
        lock = parse_pnpm(text)
        self.assertEqual(set(lock.packages), {"foo@1.0.0"})
        self.assertTrue(lock.packages["foo@1.0.0"]["dev"])

    def test_skip_unparseable_key(self):
        text = """lockfileVersion: '9.0'
packages:
  weird-key:
    resolution: {integrity: sha512-a}
  ok@1.0.0:
    resolution: {integrity: sha512-b}
"""
        lock = parse_pnpm(text)
        self.assertEqual(set(lock.packages), {"ok@1.0.0"})

    def test_missing_resolution(self):
        text = """lockfileVersion: '9.0'
packages:
  foo@1.0.0: {}
"""
        lock = parse_pnpm(text)
        self.assertIsNone(lock.packages["foo@1.0.0"]["integrity"])
        self.assertIsNone(lock.packages["foo@1.0.0"]["source"])

    def test_resolution_repo_without_commit(self):
        text = """lockfileVersion: '6.0'
packages:
  /foo@1.0.0:
    resolution: {repo: https://github.com/acme/foo.git, type: git}
"""
        lock = parse_pnpm(text)
        self.assertEqual(lock.packages["foo@1.0.0"]["source"], "git+https://github.com/acme/foo.git")

    def test_resolution_commit_only(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        text = f"""lockfileVersion: '6.0'
packages:
  /foo@1.0.0:
    resolution:
      commit: {commit}
"""
        lock = parse_pnpm(text)
        self.assertEqual(lock.packages["foo@1.0.0"]["source"], f"vcs:commit:{commit}")

    def test_pnpm_errors(self):
        cases = [
            ("", "empty"),
            ("settings:\n  x: 1\n", "lockfileVersion"),
            ("lockfileVersion: [1]\n", "invalid lockfileVersion"),
            ("lockfileVersion: '9.0'\npackages: inline\n", "block mapping"),
            ("lockfileVersion: '9.0'\npackages:\n\tfoo@1.0.0: {}\n", "tabs"),
            ("lockfileVersion: '9.0'\npackages:\n  foo@1.0.0: 5\n", "unsupported inline package entry"),
            ("lockfileVersion: '9.0'\npackages:\n    badline\n", "expected 'key: value'"),
            ("lockfileVersion: '9.0'\npackages:\n    child:\n      x: 1\n  foo@1.0.0: {}\n", "inconsistent indentation"),
        ]
        for text, fragment in cases:
            with self.subTest(fragment=fragment, text=text):
                with self.assertRaises(LockfileError) as ctx:
                    parse_pnpm(text)
                self.assertIn(fragment, str(ctx.exception))

    def test_normalize_pnpm_key_cases(self):
        cases = {
            "/foo@1.2.3": ("foo", "1.2.3"),
            "/@scope/foo@1.2.3": ("@scope/foo", "1.2.3"),
            "/foo@1.2.3(react@18.2.0)": ("foo", "1.2.3"),
            "/foo@1.2.3_react@18.2.0": ("foo", "1.2.3"),
            "foo@1.2.3": ("foo", "1.2.3"),
            "@scope/foo@1.2.3": ("@scope/foo", "1.2.3"),
            "/foo/1.2.3": ("foo", "1.2.3"),
            "/@scope/foo/1.2.3": ("@scope/foo", "1.2.3"),
            "": None,
            "/": None,
            "weird": None,
        }
        for key, expected in cases.items():
            with self.subTest(key=key):
                self.assertEqual(normalize_pnpm_key(key), expected)


class PylockParserTests(unittest.TestCase):
    def test_pylock_packages_wheels_vcs(self):
        text = """lock-version = "1.0"
created-by = "demo-lock"

[[packages]]
name = "attrs"
version = "25.3.0"
marker = "python_version >= '3.9'"

[packages.sdist]
url = "https://files.example/attrs-25.3.0.tar.gz"
hashes = {sha256 = "aaa"}

[[packages.wheels]]
url = "https://files.example/attrs-25.3.0-py3-none-any.whl"
hashes = {sha256 = "bbb"}

[[packages]]
name = "vcs-pkg"

[packages.vcs]
type = "git"
url = "https://github.com/acme/vcs-pkg"
commit-id = "0123456789abcdef0123456789abcdef01234567"
"""
        lock = parse_pylock(text)
        self.assertEqual(lock.ecosystem, "pylock")
        self.assertEqual(lock.format_version, "1.0")
        attrs = lock.packages["attrs@25.3.0"]
        self.assertEqual(attrs["source"], "https://files.example/attrs-25.3.0.tar.gz")
        self.assertEqual(attrs["integrity"], "sha256:aaa;sha256:bbb")
        self.assertEqual(attrs["marker"], "python_version >= '3.9'")
        vcs = lock.packages["vcs-pkg@unversioned"]
        self.assertEqual(
            vcs["source"],
            "vcs:git+https://github.com/acme/vcs-pkg#0123456789abcdef0123456789abcdef01234567",
        )
        self.assertIsNone(vcs["integrity"])

    def test_wheel_source_used_when_no_sdist(self):
        text = """lock-version = "1.0"

[[packages]]
name = "demo"
version = "1.0.0"

[[packages.wheels]]
name = "demo-1.0.0-py3-none-any.whl"
url = "https://files.example/demo-1.0.0.whl"
hashes = {sha256 = "ccc"}
"""
        lock = parse_pylock(text)
        record = lock.packages["demo@1.0.0"]
        self.assertEqual(record["source"], "https://files.example/demo-1.0.0.whl")
        self.assertEqual(record["integrity"], "sha256:ccc")

    def test_vcs_branch_without_commit_is_unpinned(self):
        text = """lock-version = "1.0"

[[packages]]
name = "branch-pkg"
version = "0.1.0"

[packages.vcs]
type = "git"
url = "https://github.com/acme/branch-pkg"
requested-revision = "main"
"""
        lock = parse_pylock(text)
        self.assertEqual(
            lock.packages["branch-pkg@0.1.0"]["source"],
            "vcs:git+https://github.com/acme/branch-pkg#main",
        )

    def test_vcs_string_and_commit_fallback(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        text = f"""lock-version = "1.0"

[[packages]]
name = "a"
version = "1.0.0"
commit-id = "{commit}"

[packages.vcs]
url = "https://github.com/acme/a"
"""
        lock = parse_pylock(text)
        self.assertEqual(lock.packages["a@1.0.0"]["source"], f"vcs:git+https://github.com/acme/a#{commit}")

    def test_empty_packages_is_allowed(self):
        lock = parse_pylock('lock-version = "1.0"\n')
        self.assertEqual(lock.packages, {})

    def test_pylock_errors(self):
        cases = [
            ("not toml", "invalid TOML"),
            ('lock-version = "2.0"\n', "unsupported"),
            ("", "missing lock-version"),
            ('lock-version = "1.0"\npackages = "x"\n', "array of tables"),
            ('lock-version = "1.0"\npackages = ["x"]\n', "must be a table"),
            ('lock-version = "1.0"\n[[packages]]\nversion = "1.0.0"\n', "missing name"),
        ]
        for text, fragment in cases:
            with self.subTest(fragment=fragment, text=text[:40]):
                with self.assertRaises(LockfileError) as ctx:
                    parse_pylock(text)
                self.assertIn(fragment, str(ctx.exception))


class CargoParserTests(unittest.TestCase):
    def test_cargo_lock(self):
        text = """version = 3

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ABCDEF"
dependencies = ["serde_derive 1.0.0", "libc"]

[[package]]
name = "local-pkg"
version = "0.1.0"
dependencies = []

[[package]]
name = "git-pkg"
version = "0.2.0"
source = "git+https://github.com/acme/gitpkg?branch=main#0123456789abcdef0123456789abcdef01234567"
"""
        lock = parse_cargo(text)
        self.assertEqual(lock.ecosystem, "cargo")
        self.assertEqual(lock.format_version, "3")
        serde = lock.packages["serde@1.0.0"]
        self.assertEqual(serde["integrity"], "sha256:abcdef")
        self.assertEqual(serde["deps"], ("libc", "serde_derive 1.0.0"))
        self.assertEqual(serde["source"], "registry+https://github.com/rust-lang/crates.io-index")
        local = lock.packages["local-pkg@0.1.0"]
        self.assertIsNone(local["integrity"])
        self.assertEqual(local["deps"], ())
        self.assertIsNone(local["source"])
        gitpkg = lock.packages["git-pkg@0.2.0"]
        self.assertIn("git+https://", gitpkg["source"])

    def test_cargo_version_missing_and_string(self):
        text = '[[package]]\nname = "a"\nversion = "1.0.0"\n'
        self.assertEqual(parse_cargo(text).format_version, "unknown")
        text = 'version = "4"\n[[package]]\nname = "a"\nversion = "1.0.0"\n'
        self.assertEqual(parse_cargo(text).format_version, "4")

    def test_empty_packages(self):
        self.assertEqual(parse_cargo("version = 3\n").packages, {})

    def test_cargo_errors(self):
        cases = [
            ("not toml", "invalid TOML"),
            ("version = true\n", "version must be"),
            ("version = 3\npackage = \"x\"\n", "array of tables"),
            ('version = 3\npackage = ["x"]\n', "must be a table"),
            ('version = 3\n[[package]]\nname = "a"\n', "missing name or version"),
        ]
        for text, fragment in cases:
            with self.subTest(fragment=fragment, text=text[:40]):
                with self.assertRaises(LockfileError) as ctx:
                    parse_cargo(text)
                self.assertIn(fragment, str(ctx.exception))


class GoParserTests(unittest.TestCase):
    def test_go_sum(self):
        text = """example.com/foo v1.2.3 h1:abc=
example.com/foo v1.2.3/go.mod h1:mod=
example.com/bar v0.1.0 h1:bar=
example.com/pseudo v0.0.0-20260101000000-abcdef123456 h1:pseudo=

"""
        lock = parse_go(text)
        self.assertEqual(lock.ecosystem, "go")
        self.assertEqual(lock.format_version, "go.sum")
        self.assertEqual(set(lock.packages), {"example.com/foo@v1.2.3", "example.com/bar@v0.1.0", "example.com/pseudo@v0.0.0-20260101000000-abcdef123456"})
        self.assertEqual(lock.packages["example.com/foo@v1.2.3"]["integrity"], "h1:abc=;h1:mod=")
        self.assertEqual(lock.packages["example.com/bar@v0.1.0"]["integrity"], "h1:bar=")

    def test_go_mod_only_entry(self):
        text = "example.com/foo v1.2.3/go.mod h1:mod=\n"
        lock = parse_go(text)
        self.assertEqual(lock.packages["example.com/foo@v1.2.3"]["integrity"], "h1:mod=")

    def test_empty_go_sum(self):
        self.assertEqual(parse_go("\n\n").packages, {})

    def test_go_errors(self):
        cases = [
            ("example.com/foo v1.2.3", "expected 3 fields"),
            ("example.com/foo 1.2.3 h1:abc=", "invalid module or version"),
            ("example.com/foo v1.2.3 nothash", "invalid h1 hash"),
            ("v1.2.3 h1:abc=", "expected 3 fields"),
            ("example.com/foo /go.mod h1:abc=", "invalid module or version"),
        ]
        for text, fragment in cases:
            with self.subTest(text=text):
                with self.assertRaises(LockfileError) as ctx:
                    parse_go(text)
                self.assertIn(fragment, str(ctx.exception))


class DetectionTests(unittest.TestCase):
    def test_detection_by_filename(self):
        cases = {
            "pnpm-lock.yaml": "pnpm",
            "pnpm-lock.yml": "pnpm",
            "package-lock.json": "npm",
            "npm-shrinkwrap.json": "npm",
            "Cargo.lock": "cargo",
            "go.sum": "go",
            "pylock.toml": "pylock",
            "pylock.dev.toml": "pylock",
            "foo.pylock.toml": "pylock",
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(detect_ecosystem(path, ""), expected)

    def test_detection_by_name_case_insensitive(self):
        self.assertEqual(detect_ecosystem("/tmp/Cargo.LOCK", ""), "cargo")

    def test_npm_content_detection(self):
        text = json.dumps({"lockfileVersion": 3, "packages": {}})
        self.assertEqual(detect_ecosystem("custom.lock", text), "npm")

    def test_cargo_content_detection(self):
        self.assertEqual(detect_ecosystem("custom.lock", 'version = 3\n[[package]]\nname="a"\n'), "cargo")

    def test_pylock_content_detection(self):
        text = 'lock-version = "1.0"\n[[packages]]\nname = "a"\n'
        self.assertEqual(detect_ecosystem("custom.lock", text), "pylock")

    def test_pnpm_content_detection(self):
        text = "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages:\n  a@1.0.0: {}\n"
        self.assertEqual(detect_ecosystem("custom.lock", text), "pnpm")

    def test_go_content_detection(self):
        text = "example.com/foo v1.0.0 h1:abc=\n"
        self.assertEqual(detect_ecosystem("custom.lock", text), "go")

    def test_detection_failure(self):
        with self.assertRaises(LockfileError) as ctx:
            detect_ecosystem("custom.lock", "hello world")
        self.assertIn("could not detect", str(ctx.exception))

    def test_invalid_json_custom_name_is_not_npm(self):
        with self.assertRaises(LockfileError):
            detect_ecosystem("custom.lock", "{not json")

    def test_parse_lockfile_dispatch(self):
        self.assertEqual(parse_lockfile("lock-version = \"1.0\"\n", "pylock").ecosystem, "pylock")
        with self.assertRaises(LockfileError) as ctx:
            parse_lockfile("", "unknown")
        self.assertIn("unsupported ecosystem", str(ctx.exception))

    def test_parse_lockfile_json_detection_failure(self):
        with self.assertRaises(LockfileError):
            detect_ecosystem("custom.lock", json.dumps({"hello": "world"}))


if __name__ == "__main__":
    unittest.main()
