import unittest

from locklens.config import Config
from locklens.diff import diff_lockfiles, fingerprint, severity_counts
from locklens.parsers import Lockfile, add_record, make_record

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def build_lock(records, ecosystem="npm", format_version="3"):
    packages = {}
    for record in records:
        add_record(packages, record)
    return Lockfile(ecosystem, format_version, packages)


def rec(name="foo", version="1.0.0", **overrides):
    values = {
        "integrity": f"sha512-{name}-{version}",
        "source": f"https://registry.example/{name}/-/{name}-{version}.tgz",
    }
    values.update(overrides)
    return make_record(name, version, **values)


def run_diff(base_records, cur_records, config=None, *, base_eco="npm", cur_eco="npm", base_fmt="3", cur_fmt="3"):
    return diff_lockfiles(
        build_lock(base_records, base_eco, base_fmt),
        build_lock(cur_records, cur_eco, cur_fmt),
        config or Config(),
        baseline_path="base.lock",
        current_path="cur.lock",
    )


def rule_ids(result):
    return {finding["rule"] for finding in result["findings"]}


class BasicDiffTests(unittest.TestCase):
    def test_identical_lockfiles(self):
        result = run_diff([rec()], [rec()])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["counts"], {"added": 0, "removed": 0, "upgraded": 0, "downgraded": 0, "changed": 0, "unchanged": 1})

    def test_empty_lockfiles(self):
        result = run_diff([], [])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["counts"]["unchanged"], 0)

    def test_added_clean_package(self):
        result = run_diff([], [rec()])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["counts"]["added"], 1)
        self.assertEqual(len(result["changes"]), 1)
        change = result["changes"][0]
        self.assertEqual(change["change"], "added")
        self.assertEqual(change["name"], "foo")
        self.assertIsNone(change["version_before"])
        self.assertEqual(change["version_after"], "1.0.0")
        self.assertEqual(change["reasons"], [])

    def test_removed_package(self):
        result = run_diff([rec()], [])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["counts"]["removed"], 1)
        change = result["changes"][0]
        self.assertEqual(change["change"], "removed")
        self.assertEqual(change["version_before"], "1.0.0")
        self.assertIsNone(change["version_after"])

    def test_independent_packages(self):
        result = run_diff([rec("a"), rec("b")], [rec("a"), rec("b", "2.0.0")])
        self.assertEqual(result["counts"]["unchanged"], 1)
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(rule_ids(result), {"major-upgrade"})
        self.assertEqual(result["findings"][0]["package"], "b")


class AddedPackageRuleTests(unittest.TestCase):
    def test_added_prerelease(self):
        result = run_diff([], [rec(version="1.0.0-rc.1")])
        self.assertEqual(rule_ids(result), {"prerelease-introduced"})

    def test_added_missing_integrity(self):
        result = run_diff([], [rec(integrity=None)])
        self.assertEqual(rule_ids(result), {"missing-integrity"})

    def test_added_insecure_source(self):
        result = run_diff([], [rec(source="http://registry.example/foo.tgz")])
        self.assertEqual(rule_ids(result), {"insecure-source"})

    def test_added_git_protocol_source(self):
        result = run_diff([], [rec(source="git://github.com/acme/foo.git")])
        self.assertIn("insecure-source", rule_ids(result))
        self.assertIn("unpinned-vcs-source", rule_ids(result))

    def test_added_unpinned_vcs_source(self):
        result = run_diff([], [rec(source="git+https://github.com/acme/foo.git#main")])
        self.assertEqual(rule_ids(result), {"unpinned-vcs-source"})

    def test_added_pinned_vcs_source_is_clean(self):
        result = run_diff([], [rec(source=f"git+https://github.com/acme/foo.git#{COMMIT}")])
        self.assertEqual(rule_ids(result), set())

    def test_added_pylock_vcs_source_unpinned(self):
        result = run_diff(
            [],
            [rec("vpkg", "0.1.0", source="vcs:git+https://github.com/acme/vpkg#main", integrity=None)],
            base_eco="pylock",
            cur_eco="pylock",
            base_fmt="1.0",
            cur_fmt="1.0",
        )
        self.assertEqual(rule_ids(result), {"unpinned-vcs-source", "missing-integrity"})

    def test_added_weak_integrity(self):
        result = run_diff([], [rec(integrity="sha1-abcdef")])
        self.assertEqual(rule_ids(result), {"weak-integrity"})

    def test_added_weak_and_strong_integrity_is_clean(self):
        result = run_diff([], [rec(integrity="sha1-abcdef;sha512-strong")])
        self.assertEqual(rule_ids(result), set())

    def test_added_install_script(self):
        result = run_diff([], [rec(requires_build=True)])
        self.assertEqual(rule_ids(result), {"install-script-added"})

    def test_added_non_semver(self):
        result = run_diff([], [rec(version="latest")])
        self.assertIn("non-semver-version", rule_ids(result))

    def test_added_non_semver_only_for_semver_ecosystems(self):
        result = run_diff(
            [],
            [rec("demo", "1.0.post1", integrity="sha256:abc")],
            base_eco="pylock",
            cur_eco="pylock",
            base_fmt="1.0",
            cur_fmt="1.0",
        )
        self.assertNotIn("non-semver-version", rule_ids(result))

    def test_added_pep440_prerelease(self):
        result = run_diff(
            [],
            [rec("demo", "1.0rc1", integrity="sha256:abc")],
            base_eco="pylock",
            cur_eco="pylock",
            base_fmt="1.0",
            cur_fmt="1.0",
        )
        self.assertEqual(rule_ids(result), {"prerelease-introduced"})

    def test_added_go_module(self):
        result = run_diff(
            [],
            [rec("example.com/foo", "v1.2.3", integrity="h1:abc=", source=None)],
            base_eco="go",
            cur_eco="go",
            base_fmt="go.sum",
            cur_fmt="go.sum",
        )
        self.assertEqual(rule_ids(result), set())

    def test_added_cargo_path_package_missing_integrity(self):
        result = run_diff(
            [],
            [rec("local", "0.1.0", integrity=None, source=None, deps=())],
            base_eco="cargo",
            cur_eco="cargo",
            base_fmt="3",
            cur_fmt="3",
        )
        self.assertEqual(rule_ids(result), {"missing-integrity"})


class UpgradeRuleTests(unittest.TestCase):
    def test_major_upgrade(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="2.0.0")])
        self.assertEqual(rule_ids(result), {"major-upgrade"})
        self.assertEqual(result["findings"][0]["severity"], "medium")
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(result["changes"][0]["change"], "upgraded")
        self.assertEqual(result["changes"][0]["reasons"], ["version_changed"])

    def test_minor_upgrade_is_clean(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="1.1.0")])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["counts"]["upgraded"], 1)

    def test_patch_upgrade_is_clean(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="1.0.1")])
        self.assertEqual(rule_ids(result), set())

    def test_zero_major_minor_change(self):
        result = run_diff([rec(version="0.2.0")], [rec(version="0.3.0")])
        self.assertEqual(rule_ids(result), {"zero-major-minor-change"})

    def test_zero_major_patch_change_is_clean(self):
        result = run_diff([rec(version="0.2.0")], [rec(version="0.2.1")])
        self.assertEqual(rule_ids(result), set())

    def test_zero_major_to_one_major(self):
        result = run_diff([rec(version="0.9.0")], [rec(version="1.0.0")])
        self.assertEqual(rule_ids(result), {"major-upgrade"})

    def test_major_prerelease_upgrade(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="2.0.0-rc.1")])
        self.assertEqual(rule_ids(result), {"major-upgrade", "prerelease-introduced"})

    def test_prerelease_to_stable(self):
        result = run_diff([rec(version="1.0.0-rc.1")], [rec(version="1.0.0")])
        self.assertEqual(rule_ids(result), set())

    def test_prerelease_to_prerelease(self):
        result = run_diff([rec(version="1.0.0-beta.1")], [rec(version="1.0.0-beta.2")])
        self.assertEqual(rule_ids(result), set())

    def test_prerelease_introduced_on_minor_upgrade(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="1.1.0-rc.1")])
        self.assertEqual(rule_ids(result), {"prerelease-introduced"})

    def test_pep440_prerelease_to_stable(self):
        result = run_diff(
            [rec("demo", "1.0rc1", integrity="sha256:old")],
            [rec("demo", "1.0", integrity="sha256:new")],
            base_eco="pylock",
            cur_eco="pylock",
            base_fmt="1.0",
            cur_fmt="1.0",
        )
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(rule_ids(result), set())

    def test_pep440_prerelease_introduced(self):
        result = run_diff(
            [rec("demo", "1.0", integrity="sha256:old")],
            [rec("demo", "1.1rc1", integrity="sha256:new")],
            base_eco="pylock",
            cur_eco="pylock",
            base_fmt="1.0",
            cur_fmt="1.0",
        )
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(rule_ids(result), {"prerelease-introduced"})

    def test_non_semver_after_upgrade(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="latest")])
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(rule_ids(result), {"non-semver-version"})

    def test_go_major_upgrade(self):
        result = run_diff(
            [rec("example.com/foo", "v1.2.3", integrity="h1:old=", source=None)],
            [rec("example.com/foo", "v2.0.0", integrity="h1:new=", source=None)],
            base_eco="go",
            cur_eco="go",
            base_fmt="go.sum",
            cur_fmt="go.sum",
        )
        self.assertEqual(rule_ids(result), {"major-upgrade"})

    def test_go_pseudo_version_upgrade_is_clean(self):
        result = run_diff(
            [rec("example.com/foo", "v0.0.0-20260101000000-abcdef123456", integrity="h1:old=", source=None)],
            [rec("example.com/foo", "v0.0.0-20260201000000-bcdef1234567", integrity="h1:new=", source=None)],
            base_eco="go",
            cur_eco="go",
            base_fmt="go.sum",
            cur_fmt="go.sum",
        )
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(rule_ids(result), set())


class DowngradeRuleTests(unittest.TestCase):
    def test_major_downgrade(self):
        result = run_diff([rec(version="2.0.0")], [rec(version="1.0.0")])
        self.assertEqual(rule_ids(result), {"package-downgraded"})
        self.assertEqual(result["findings"][0]["severity"], "high")
        self.assertEqual(result["counts"]["downgraded"], 1)
        self.assertEqual(result["changes"][0]["change"], "downgraded")

    def test_patch_downgrade(self):
        result = run_diff([rec(version="1.0.2")], [rec(version="1.0.1")])
        self.assertEqual(rule_ids(result), {"package-downgraded"})

    def test_zero_major_downgrade(self):
        result = run_diff([rec(version="0.3.0")], [rec(version="0.2.0")])
        self.assertEqual(rule_ids(result), {"package-downgraded"})

    def test_downgrade_to_prerelease(self):
        result = run_diff([rec(version="2.0.0")], [rec(version="2.0.0-rc.1")])
        self.assertEqual(rule_ids(result), {"package-downgraded", "prerelease-introduced"})

    def test_prerelease_downgrade(self):
        result = run_diff([rec(version="2.0.0-rc.1")], [rec(version="2.0.0-beta.1")])
        self.assertEqual(rule_ids(result), {"package-downgraded"})


class SameVersionChangeTests(unittest.TestCase):
    def test_integrity_changed(self):
        result = run_diff([rec(integrity="sha512-old")], [rec(integrity="sha512-new")])
        self.assertEqual(rule_ids(result), {"integrity-changed"})
        self.assertEqual(result["counts"]["changed"], 1)
        change = result["changes"][0]
        self.assertEqual(change["change"], "changed")
        self.assertEqual(change["version_before"], "1.0.0")
        self.assertEqual(change["version_after"], "1.0.0")
        self.assertEqual(change["reasons"], ["integrity_changed"])

    def test_integrity_dropped(self):
        result = run_diff([rec(integrity="sha512-old")], [rec(integrity=None)])
        self.assertEqual(rule_ids(result), {"integrity-dropped"})
        self.assertEqual(result["changes"][0]["reasons"], ["integrity_dropped"])

    def test_integrity_added_is_change_only(self):
        result = run_diff([rec(integrity=None)], [rec(integrity="sha512-new")])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["changes"][0]["reasons"], ["integrity_added"])

    def test_source_changed(self):
        result = run_diff(
            [rec(source="https://registry.example/foo-1.0.0.tgz")],
            [rec(source="https://mirror.example/foo-1.0.0.tgz")],
        )
        self.assertEqual(rule_ids(result), {"source-changed"})
        self.assertEqual(result["changes"][0]["reasons"], ["source_changed"])

    def test_source_dropped(self):
        result = run_diff([rec(source="https://registry.example/foo-1.0.0.tgz")], [rec(source=None)])
        self.assertEqual(rule_ids(result), {"source-dropped"})

    def test_source_added_is_change_only(self):
        result = run_diff([rec(source=None)], [rec(source="https://registry.example/foo-1.0.0.tgz")])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["changes"][0]["reasons"], ["source_added"])

    def test_install_script_added(self):
        result = run_diff([rec(requires_build=False)], [rec(requires_build=True)])
        self.assertEqual(rule_ids(result), {"install-script-added"})
        self.assertEqual(result["changes"][0]["reasons"], ["build_script_changed"])

    def test_install_script_removed_is_change_only(self):
        result = run_diff([rec(requires_build=True)], [rec(requires_build=False)])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["changes"][0]["reasons"], ["build_script_changed"])

    def test_dev_promoted(self):
        result = run_diff([rec(dev=True)], [rec(dev=False)])
        self.assertEqual(rule_ids(result), {"dev-dependency-promoted"})
        self.assertEqual(result["changes"][0]["reasons"], ["dev_changed"])

    def test_dev_demoted_is_change_only(self):
        result = run_diff([rec(dev=False)], [rec(dev=True)])
        self.assertEqual(rule_ids(result), set())

    def test_optional_became_required(self):
        result = run_diff([rec(optional=True)], [rec(optional=False)])
        self.assertEqual(rule_ids(result), {"optional-dependency-required"})

    def test_optional_became_optional_is_change_only(self):
        result = run_diff([rec(optional=False)], [rec(optional=True)])
        self.assertEqual(rule_ids(result), set())

    def test_peer_and_marker_changes_are_recorded(self):
        result = run_diff([rec(peer=False, marker="a")], [rec(peer=True, marker="b")])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["changes"][0]["reasons"], ["marker_changed", "peer_changed"])

    def test_dependency_edges_changed(self):
        result = run_diff([rec(deps=("a",))], [rec(deps=("a", "b"))])
        self.assertEqual(rule_ids(result), {"dependency-edges-changed"})
        self.assertEqual(result["changes"][0]["reasons"], ["dependencies_changed"])

    def test_dependencies_unknown_is_ignored(self):
        result = run_diff([rec(deps=None)], [rec(deps=("a",))])
        self.assertEqual(rule_ids(result), set())
        self.assertEqual(result["changes"], [])

    def test_multiple_same_version_reasons(self):
        result = run_diff(
            [rec(integrity="sha512-old", source="https://old.example/foo.tgz", dev=True)],
            [rec(integrity="sha512-new", source="https://new.example/foo.tgz", dev=False)],
        )
        self.assertEqual(rule_ids(result), {"integrity-changed", "source-changed", "dev-dependency-promoted"})
        self.assertEqual(
            result["changes"][0]["reasons"],
            ["dev_changed", "integrity_changed", "source_changed"],
        )

    def test_weak_integrity_and_insecure_source_on_changed_package(self):
        result = run_diff(
            [rec(integrity="sha1-old", source="https://example.com/foo.tgz")],
            [rec(integrity="sha1-new", source="http://example.com/foo.tgz")],
        )
        self.assertEqual(
            rule_ids(result),
            {"integrity-changed", "source-changed", "weak-integrity", "insecure-source"},
        )

    def test_unpinned_vcs_source_on_same_version_change(self):
        result = run_diff(
            [rec(source=f"git+https://github.com/acme/foo.git#{COMMIT}")],
            [rec(source="git+https://github.com/acme/foo.git#main")],
        )
        self.assertEqual(rule_ids(result), {"source-changed", "unpinned-vcs-source"})

    def test_disabling_rule_suppresses_finding_but_change_remains(self):
        result = run_diff(
            [rec(integrity="sha512-old")],
            [rec(integrity="sha512-new")],
            Config(disable_rules=["integrity-changed"]),
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(len(result["changes"]), 1)


class VersionChangeMetadataTests(unittest.TestCase):
    def test_integrity_reused_across_versions(self):
        result = run_diff(
            [rec(version="1.0.0", integrity="sha512-same")],
            [rec(version="1.1.0", integrity="sha512-same")],
        )
        self.assertEqual(rule_ids(result), {"integrity-reused-across-versions"})

    def test_integrity_changed_across_versions_is_normal(self):
        result = run_diff(
            [rec(version="1.0.0", integrity="sha512-old")],
            [rec(version="1.1.0", integrity="sha512-new")],
        )
        self.assertEqual(rule_ids(result), set())

    def test_source_changed_across_versions_is_normal(self):
        result = run_diff(
            [rec(version="1.0.0", source="https://registry.example/foo-1.0.0.tgz")],
            [rec(version="1.1.0", source="https://registry.example/foo-1.1.0.tgz")],
        )
        self.assertEqual(rule_ids(result), set())

    def test_same_source_kept_across_versions_is_clean(self):
        result = run_diff(
            [rec(version="1.0.0", source="https://registry.example/foo.tgz")],
            [rec(version="1.1.0", source="https://registry.example/foo.tgz")],
        )
        self.assertEqual(rule_ids(result), set())

    def test_install_script_added_across_upgrade(self):
        result = run_diff(
            [rec(version="1.0.0", requires_build=False)],
            [rec(version="1.1.0", requires_build=True)],
        )
        self.assertEqual(rule_ids(result), {"install-script-added"})

    def test_dev_promoted_across_upgrade(self):
        result = run_diff([rec(version="1.0.0", dev=True)], [rec(version="1.1.0", dev=False)])
        self.assertEqual(rule_ids(result), {"dev-dependency-promoted"})

    def test_optional_required_across_upgrade(self):
        result = run_diff([rec(version="1.0.0", optional=True)], [rec(version="1.1.0", optional=False)])
        self.assertEqual(rule_ids(result), {"optional-dependency-required"})

    def test_dependency_edges_changed_across_upgrade(self):
        result = run_diff([rec(version="1.0.0", deps=("a",))], [rec(version="1.1.0", deps=("a", "b"))])
        self.assertEqual(rule_ids(result), {"dependency-edges-changed"})

    def test_weak_integrity_across_upgrade(self):
        result = run_diff(
            [rec(version="1.0.0", integrity="sha512-old")],
            [rec(version="1.1.0", integrity="sha1-new")],
        )
        self.assertEqual(rule_ids(result), {"weak-integrity"})

    def test_insecure_source_across_upgrade(self):
        result = run_diff(
            [rec(version="1.0.0", source="https://example.com/foo-1.0.tgz")],
            [rec(version="1.1.0", source="http://example.com/foo-1.1.tgz")],
        )
        self.assertEqual(rule_ids(result), {"insecure-source"})

    def test_unpinned_vcs_source_across_upgrade(self):
        result = run_diff(
            [rec(version="1.0.0", source=f"git+https://github.com/acme/foo#{COMMIT}")],
            [rec(version="1.1.0", source="git+https://github.com/acme/foo#main")],
        )
        self.assertEqual(rule_ids(result), {"unpinned-vcs-source"})

    def test_missing_integrity_across_upgrade(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="1.1.0", integrity=None)])
        self.assertEqual(rule_ids(result), {"missing-integrity"})

    def test_multiple_version_change_risks(self):
        result = run_diff(
            [rec(version="1.0.0", dev=True, optional=True, deps=("a",), requires_build=False)],
            [rec(version="2.0.0-rc.1", dev=False, optional=False, deps=("b",), requires_build=True, integrity="sha1-new", source="http://example.com/foo.tgz")],
        )
        self.assertEqual(
            rule_ids(result),
            {
                "major-upgrade",
                "prerelease-introduced",
                "install-script-added",
                "dev-dependency-promoted",
                "optional-dependency-required",
                "dependency-edges-changed",
                "weak-integrity",
                "insecure-source",
            },
        )


class MatchingTests(unittest.TestCase):
    def test_multiple_versions_match_by_major(self):
        base = [rec("foo", "1.0.0"), rec("foo", "2.0.0")]
        cur = [rec("foo", "1.1.0"), rec("foo", "2.0.0")]
        result = run_diff(base, cur)
        self.assertEqual(result["counts"], {"added": 0, "removed": 0, "upgraded": 1, "downgraded": 0, "changed": 0, "unchanged": 1})
        self.assertEqual(result["changes"][0]["version_before"], "1.0.0")
        self.assertEqual(result["changes"][0]["version_after"], "1.1.0")
        self.assertEqual(rule_ids(result), set())

    def test_multiple_old_one_new_matches_same_major(self):
        base = [rec("foo", "1.0.0"), rec("foo", "2.0.0")]
        cur = [rec("foo", "1.5.0")]
        result = run_diff(base, cur)
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(result["counts"]["removed"], 1)
        self.assertEqual(result["counts"]["added"], 0)
        self.assertEqual(rule_ids(result), set())

    def test_ambiguous_multiple_versions_are_added_and_removed(self):
        base = [rec("foo", "1.0.0"), rec("foo", "2.0.0")]
        cur = [rec("foo", "3.0.0")]
        result = run_diff(base, cur)
        self.assertEqual(result["counts"]["added"], 1)
        self.assertEqual(result["counts"]["removed"], 2)
        self.assertEqual(result["counts"]["upgraded"], 0)

    def test_single_remaining_versions_are_paired_across_majors(self):
        base = [rec("foo", "1.0.0"), rec("foo", "2.0.0")]
        cur = [rec("foo", "2.0.0"), rec("foo", "3.0.0")]
        result = run_diff(base, cur)
        self.assertEqual(result["counts"]["unchanged"], 1)
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(result["counts"]["removed"], 0)
        self.assertEqual(result["counts"]["added"], 0)
        self.assertEqual(rule_ids(result), {"major-upgrade"})

    def test_same_major_counts_differ_falls_back_to_add_remove(self):
        base = [rec("foo", "1.0.0"), rec("foo", "1.1.0")]
        cur = [rec("foo", "1.2.0")]
        result = run_diff(base, cur)
        self.assertEqual(result["counts"]["removed"], 2)
        self.assertEqual(result["counts"]["added"], 1)


class FanoutAndFormatTests(unittest.TestCase):
    def test_version_fanout_increased(self):
        base = [rec("foo", "1.0.0")]
        cur = [rec("foo", "1.0.0"), rec("foo", "2.0.0")]
        result = run_diff(base, cur)
        self.assertEqual(rule_ids(result), {"version-fanout-increased"})
        finding = result["findings"][0]
        self.assertEqual(finding["package"], "foo")
        self.assertEqual(finding["version_before"], "1")
        self.assertEqual(finding["version_after"], "2")
        self.assertEqual(finding["change"], "version-fanout")

    def test_new_package_does_not_trigger_fanout(self):
        result = run_diff([], [rec("foo", "1.0.0")])
        self.assertNotIn("version-fanout-increased", rule_ids(result))

    def test_fanout_decrease_is_not_flagged(self):
        base = [rec("foo", "1.0.0"), rec("foo", "2.0.0")]
        cur = [rec("foo", "1.0.0")]
        result = run_diff(base, cur)
        self.assertNotIn("version-fanout-increased", rule_ids(result))
        self.assertEqual(result["counts"]["removed"], 1)

    def test_lockfile_format_changed(self):
        result = run_diff([rec()], [rec()], base_fmt="2", cur_fmt="3")
        self.assertEqual(rule_ids(result), {"lockfile-format-changed"})
        finding = result["findings"][0]
        self.assertEqual(finding["package"], "")
        self.assertEqual(finding["change"], "lockfile-format")
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["counts"]["unchanged"], 1)

    def test_lockfile_format_same_no_finding(self):
        result = run_diff([rec()], [rec()], base_fmt="3", cur_fmt="3")
        self.assertEqual(result["findings"], [])

    def test_ecosystem_mismatch(self):
        result = run_diff([rec()], [rec(integrity="sha256:abc", source=None)], cur_eco="cargo", cur_fmt="3")
        self.assertEqual(rule_ids(result), {"ecosystem-mismatch"})
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["counts"]["unchanged"], 0)
        finding = result["findings"][0]
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["change"], "ecosystem")

    def test_ecosystem_mismatch_can_be_disabled(self):
        result = run_diff(
            [rec()],
            [rec(integrity="sha256:abc", source=None)],
            Config(disable_rules=["ecosystem-mismatch"]),
            cur_eco="cargo",
            cur_fmt="3",
        )
        self.assertEqual(result["findings"], [])


class FindingMetadataTests(unittest.TestCase):
    def test_finding_fields_and_fingerprint(self):
        result = run_diff([rec(version="1.0.0")], [rec(version="2.0.0")])
        finding = result["findings"][0]
        self.assertEqual(finding["path"], "cur.lock")
        self.assertEqual(finding["ecosystem"], "npm")
        self.assertEqual(finding["package"], "foo")
        self.assertEqual(finding["change"], "upgraded")
        self.assertEqual(finding["version_before"], "1.0.0")
        self.assertEqual(finding["version_after"], "2.0.0")
        expected = fingerprint("major-upgrade", "npm", "foo", "1.0.0", "2.0.0", "upgraded")
        self.assertEqual(finding["fingerprint"], expected)
        self.assertEqual(len(expected), 16)

    def test_fingerprint_sensitivity(self):
        base = fingerprint("major-upgrade", "npm", "foo", "1.0.0", "2.0.0", "upgraded")
        self.assertNotEqual(base, fingerprint("major-upgrade", "cargo", "foo", "1.0.0", "2.0.0", "upgraded"))
        self.assertNotEqual(base, fingerprint("major-upgrade", "npm", "bar", "1.0.0", "2.0.0", "upgraded"))
        self.assertNotEqual(base, fingerprint("major-upgrade", "npm", "foo", "1.0.0", "3.0.0", "upgraded"))
        self.assertNotEqual(base, fingerprint("major-upgrade", "npm", "foo", "1.0.0", "2.0.0", "changed"))

    def test_findings_sorted_by_severity(self):
        base = [rec("a", "1.0.0", integrity="sha512-old"), rec("b", "1.0.0")]
        cur = [rec("a", "1.0.0", integrity="sha512-new"), rec("b", "2.0.0")]
        result = run_diff(base, cur)
        severities = [finding["severity"] for finding in result["findings"]]
        self.assertEqual(severities, ["high", "medium"])
        self.assertEqual(rule_ids(result), {"integrity-changed", "major-upgrade"})

    def test_severity_counts(self):
        self.assertEqual(
            severity_counts([{"severity": "high"}, {"severity": "low"}, {"severity": "high"}]),
            {"critical": 0, "high": 2, "medium": 0, "low": 1},
        )

    def test_disabled_rules(self):
        result = run_diff(
            [rec(version="1.0.0")],
            [rec(version="2.0.0")],
            Config(disable_rules=["major-upgrade"]),
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["counts"]["upgraded"], 1)

    def test_pylock_diff(self):
        base = [rec("demo", "1.0.0", integrity="sha256:old", source="https://files.example/demo-1.0.0.tar.gz")]
        cur = [rec("demo", "1.1.0", integrity="sha256:new", source="https://files.example/demo-1.1.0.tar.gz")]
        result = run_diff(base, cur, base_eco="pylock", cur_eco="pylock", base_fmt="1.0", cur_fmt="1.0")
        self.assertEqual(result["counts"]["upgraded"], 1)
        self.assertEqual(rule_ids(result), set())

    def test_cargo_checksum_change_same_version(self):
        base = [rec("serde", "1.0.0", integrity="sha256:aaa", source="registry+https://crates.io", deps=("a",))]
        cur = [rec("serde", "1.0.0", integrity="sha256:bbb", source="registry+https://crates.io", deps=("a",))]
        result = run_diff(base, cur, base_eco="cargo", cur_eco="cargo", base_fmt="3", cur_fmt="3")
        self.assertEqual(rule_ids(result), {"integrity-changed"})

    def test_go_hash_change_same_version(self):
        base = [rec("example.com/foo", "v1.2.3", integrity="h1:old=", source=None)]
        cur = [rec("example.com/foo", "v1.2.3", integrity="h1:new=", source=None)]
        result = run_diff(base, cur, base_eco="go", cur_eco="go", base_fmt="go.sum", cur_fmt="go.sum")
        self.assertEqual(rule_ids(result), {"integrity-changed"})


if __name__ == "__main__":
    unittest.main()
