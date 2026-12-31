import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from locklens.config import (
    Config,
    ConfigError,
    load_config,
    validate_config_data,
    write_default_config,
)
from locklens.report import build_report, render_json, render_sarif, render_text, should_fail
from locklens.rules import RULES

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(ROOT / "tests"))
from test_diff import build_lock, rec, run_diff  # noqa: E402


def run_cli(*args, cwd=None, env_extra=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "locklens", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=str(cwd or ROOT),
        env=env,
    )


def report_for(base_records, cur_records, config=None, **kwargs):
    cfg = config or Config()
    result = run_diff(base_records, cur_records, cfg, **kwargs)
    base_ecosystem = kwargs.get("base_eco", "npm")
    cur_ecosystem = kwargs.get("cur_eco", "npm")
    return build_report(
        result,
        baseline_info={
            "path": "base.lock",
            "ecosystem": base_ecosystem,
            "format_version": kwargs.get("base_fmt", "3"),
            "packages": len(base_records),
        },
        current_info={
            "path": "cur.lock",
            "ecosystem": cur_ecosystem,
            "format_version": kwargs.get("cur_fmt", "3"),
            "packages": len(cur_records),
        },
        config=cfg,
    )


NPM_BASELINE = {
    "name": "demo",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo", "version": "1.0.0"},
        "node_modules/legacy": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/legacy/-/legacy-1.0.0.tgz",
            "integrity": "sha512-old",
        },
        "node_modules/clean": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/clean/-/clean-1.0.0.tgz",
            "integrity": "sha512-clean",
        },
    },
}


def npm_current():
    data = json.loads(json.dumps(NPM_BASELINE))
    data["packages"]["node_modules/legacy"]["integrity"] = "sha512-new"
    return data


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        cfg = validate_config_data({})
        self.assertEqual(cfg.disable_rules, [])
        self.assertEqual(cfg.fail_on, "high")

    def test_valid_full_config(self):
        cfg = validate_config_data({"disable_rules": ["major-upgrade"], "fail_on": "medium"})
        self.assertEqual(cfg.disable_rules, ["major-upgrade"])
        self.assertEqual(cfg.fail_on, "medium")

    def test_deduplication(self):
        cfg = validate_config_data({"disable_rules": ["major-upgrade", "major-upgrade"]})
        self.assertEqual(cfg.disable_rules, ["major-upgrade"])

    def test_config_not_object(self):
        for value in ([], "x", 5, None):
            with self.assertRaises(ConfigError):
                validate_config_data(value)

    def test_unknown_key(self):
        with self.assertRaises(ConfigError):
            validate_config_data({"extra": 1})

    def test_unknown_rule(self):
        with self.assertRaises(ConfigError):
            validate_config_data({"disable_rules": ["no-such-rule"]})

    def test_disable_rules_bad_type(self):
        for value in ("major-upgrade", [1], None):
            with self.assertRaises(ConfigError):
                validate_config_data({"disable_rules": value})

    def test_fail_on_invalid(self):
        for value in ("HIGH", "off", 1, None):
            with self.assertRaises(ConfigError):
                validate_config_data({"fail_on": value})

    def test_load_explicit_missing(self):
        with self.assertRaises(ConfigError):
            load_config("definitely-missing-config.json")

    def test_load_default_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(None, Path(tmp))
            self.assertEqual(cfg.fail_on, "high")

    def test_load_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(json.dumps({"fail_on": "low"}), encoding="utf-8")
            self.assertEqual(load_config(str(path)).fail_on, "low")

    def test_load_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text("{bad", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(str(path))

    def test_write_default_config_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            path = write_default_config(target)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data, {"disable_rules": [], "fail_on": "high"})
            with self.assertRaises(ConfigError):
                write_default_config(target)
            self.assertEqual(write_default_config(target, force=True), path)


class ReportTests(unittest.TestCase):
    def test_clean_report(self):
        report = report_for([rec()], [rec()])
        self.assertEqual(report["tool"], "locklens")
        self.assertEqual(report["watermark"], "llnzfr")
        self.assertEqual(report["summary"]["findings"], 0)
        self.assertEqual(report["summary"]["unchanged"], 1)
        self.assertEqual(
            report["summary"]["by_severity"],
            {"critical": 0, "high": 0, "medium": 0, "low": 0},
        )
        self.assertEqual(len(report["standards"]), 5)
        self.assertFalse(should_fail(report))

    def test_fail_thresholds(self):
        base = [rec(version="1.0.0", integrity="sha512-old")]
        cur = [rec(version="1.0.0", integrity="sha512-new")]  # high
        self.assertTrue(should_fail(report_for(base, cur, Config(fail_on="high"))))
        self.assertFalse(should_fail(report_for(base, cur, Config(fail_on="critical"))))
        self.assertTrue(should_fail(report_for(base, cur, Config(fail_on="low"))))

    def test_fail_on_critical_only(self):
        base = [rec(version="1.0.0", integrity="sha512-old")]
        cur = [rec(version="1.0.0", integrity="sha512-new")]
        self.assertFalse(should_fail(report_for(base, cur, Config(fail_on="critical"))))
        mismatch = report_for([rec()], [rec(integrity="sha256:abc", source=None)], cur_eco="cargo")
        self.assertEqual(mismatch["summary"]["by_severity"]["critical"], 1)
        self.assertTrue(should_fail(mismatch))

    def test_fail_on_none(self):
        report = report_for([rec()], [rec(integrity="sha256:abc", source=None)], Config(fail_on="none"), cur_eco="cargo")
        self.assertFalse(should_fail(report))

    def test_medium_and_low_thresholds(self):
        medium = report_for([rec(version="1.0.0")], [rec(version="2.0.0")])
        self.assertFalse(should_fail(medium))
        self.assertTrue(should_fail(report_for([rec(version="1.0.0")], [rec(version="2.0.0")], Config(fail_on="medium"))))
        low = report_for([], [rec(version="latest")])
        self.assertFalse(should_fail(low))
        self.assertTrue(should_fail(report_for([], [rec(version="latest")], Config(fail_on="low"))))

    def test_json_report(self):
        report = report_for([rec(version="1.0.0")], [rec(version="2.0.0")])
        parsed = json.loads(render_json(report))
        self.assertEqual(parsed["tool"], "locklens")
        self.assertEqual(parsed["summary"]["upgraded"], 1)
        self.assertEqual(parsed["changes"][0]["change"], "upgraded")

    def test_text_report(self):
        report = report_for(
            [rec("legacy", "1.0.0")],
            [rec("legacy", "2.0.0")],
        )
        text = render_text(report)
        self.assertIn("locklens 1.0.0 (llnzfr)", text)
        self.assertIn("CHANGES (1)", text)
        self.assertIn("upgraded   legacy 1.0.0 -> 2.0.0", text)
        self.assertIn("FINDINGS (1)", text)
        self.assertIn("[MEDIUM] major-upgrade — legacy", text)
        self.assertIn("NOTE:", text)

    def test_text_report_renders_added_removed_and_changed(self):
        report = report_for(
            [rec("gone", "1.0.0"), rec("same", "1.0.0", integrity="sha512-old")],
            [rec("new", "1.0.0"), rec("same", "1.0.0", integrity="sha512-new")],
        )
        text = render_text(report)
        self.assertIn("removed", text)
        self.assertIn("added", text)
        self.assertIn("changed", text)
        self.assertIn("[integrity_changed]", text)
        self.assertIn("same@1.0.0", text)

    def test_sarif_structure(self):
        report = report_for([rec("legacy", "1.0.0")], [rec("legacy", "2.0.0")])
        sarif = json.loads(render_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "locklens")
        self.assertEqual(len(driver["rules"]), 21)
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "major-upgrade")
        self.assertEqual(result["level"], "warning")
        self.assertIn("locklensFingerprint", result["partialFingerprints"])
        location = result["locations"][0]
        self.assertEqual(location["physicalLocation"]["artifactLocation"]["uri"], "cur.lock")
        self.assertEqual(location["logicalLocations"][0]["name"], "legacy")
        self.assertEqual(result["properties"]["package"], "legacy")

    def test_sarif_levels(self):
        low = report_for([], [rec("theta", "latest")])
        self.assertEqual(json.loads(render_sarif(low))["runs"][0]["results"][0]["level"], "note")
        medium = report_for([rec("a", "1.0.0")], [rec("a", "2.0.0")])
        self.assertEqual(json.loads(render_sarif(medium))["runs"][0]["results"][0]["level"], "warning")
        high = report_for([rec("a", "1.0.0", integrity="sha512-old")], [rec("a", "1.0.0", integrity="sha512-new")])
        self.assertEqual(json.loads(render_sarif(high))["runs"][0]["results"][0]["level"], "error")
        critical = report_for([rec()], [rec(integrity="sha256:abc", source=None)], cur_eco="cargo")
        self.assertEqual(json.loads(render_sarif(critical))["runs"][0]["results"][0]["level"], "error")

    def test_rule_catalog(self):
        ids = [rule["id"] for rule in RULES]
        self.assertEqual(len(ids), 21)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(rule["severity"] in ("critical", "high", "medium", "low") for rule in RULES))


class CliTests(unittest.TestCase):
    def _write(self, tmp, name, data):
        path = Path(tmp) / name
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_clean_diff_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", NPM_BASELINE)
            result = run_cli("diff", str(base), str(cur))
            self.assertEqual(result.returncode, 0)
            self.assertIn("findings: 0", result.stdout)
            self.assertIn("changes: 0", result.stdout)

    def test_high_finding_exits_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", npm_current())
            result = run_cli("diff", str(base), str(cur))
            self.assertEqual(result.returncode, 1)
            self.assertIn("integrity-changed", result.stdout)

    def test_fail_on_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            data = json.loads(json.dumps(NPM_BASELINE))
            data["packages"]["node_modules/clean"]["version"] = "2.0.0"
            data["packages"]["node_modules/clean"]["integrity"] = "sha512-clean-2"
            data["packages"]["node_modules/clean"]["resolved"] = (
                "https://registry.npmjs.org/clean/-/clean-2.0.0.tgz"
            )
            cur = self._write(tmp, "package-lock.json", data)
            self.assertEqual(run_cli("diff", str(base), str(cur)).returncode, 0)
            self.assertEqual(run_cli("diff", str(base), str(cur), "--fail-on", "medium").returncode, 1)
            self.assertEqual(run_cli("diff", str(base), str(cur), "--fail-on", "none").returncode, 0)

    def test_json_output_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", npm_current())
            out = Path(tmp) / "reports" / "out.json"
            result = run_cli("diff", str(base), str(cur), "--format", "json", "--out", str(out), "--fail-on", "none")
            self.assertEqual(result.returncode, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["findings"][0]["rule"], "integrity-changed")
            self.assertEqual(data["baseline"]["path"].replace("\\", "/"), str(base).replace("\\", "/"))

    def test_sarif_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", NPM_BASELINE)
            result = run_cli("diff", str(base), str(cur), "--format", "sarif")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["version"], "2.1.0")

    def test_missing_path_exits_two(self):
        result = run_cli("diff", "no-such-baseline.lock", "no-such-current.lock")
        self.assertEqual(result.returncode, 2)
        self.assertIn("locklens: error:", result.stderr)

    def test_directory_input_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            result = run_cli("diff", str(base), tmp)
            self.assertEqual(result.returncode, 2)
            self.assertIn("directory", result.stderr)

    def test_invalid_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", "{not json")
            cur = self._write(tmp, "package-lock.json", NPM_BASELINE)
            self.assertEqual(run_cli("diff", str(base), str(cur)).returncode, 2)

    def test_binary_input_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = Path(tmp) / "package-lock.json"
            cur.write_bytes(b"\x00\x01\x02")
            result = run_cli("diff", str(base), str(cur))
            self.assertEqual(result.returncode, 2)
            self.assertIn("binary", result.stderr)

    def test_undetectable_lockfile_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "a.lock", "just some text\n")
            cur = self._write(tmp, "b.lock", "just some text\n")
            result = run_cli("diff", str(base), str(cur))
            self.assertEqual(result.returncode, 2)
            self.assertIn("could not detect lockfile ecosystem", result.stderr)

    def test_forced_ecosystem(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "a.lock", NPM_BASELINE)
            cur = self._write(tmp, "b.lock", NPM_BASELINE)
            result = run_cli("diff", str(base), str(cur), "--ecosystem", "npm", "--fail-on", "none")
            self.assertEqual(result.returncode, 0)
            self.assertIn("npm, format 3", result.stdout)

    def test_ecosystem_mismatch_is_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cargo = 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nchecksum = "abc"\n'
            cur = self._write(tmp, "Cargo.lock", cargo)
            result = run_cli("diff", str(base), str(cur))
            self.assertEqual(result.returncode, 1)
            self.assertIn("ecosystem-mismatch", result.stdout)

    def test_config_discovery_next_to_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", npm_current())
            (Path(tmp) / ".locklens.json").write_text(
                json.dumps({"disable_rules": ["integrity-changed"]}), encoding="utf-8"
            )
            result = run_cli("diff", str(base), str(cur))
            self.assertEqual(result.returncode, 0)
            self.assertNotIn("integrity-changed", result.stdout)

    def test_explicit_config_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", npm_current())
            cfg = Path(tmp) / "policy.json"
            cfg.write_text(json.dumps({"fail_on": "none"}), encoding="utf-8")
            result = run_cli("diff", str(base), str(cur), "--config", str(cfg))
            self.assertEqual(result.returncode, 0)
            self.assertIn("integrity-changed", result.stdout)

    def test_invalid_config_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self._write(tmp, "package-lock.baseline.json", NPM_BASELINE)
            cur = self._write(tmp, "package-lock.json", NPM_BASELINE)
            cfg = Path(tmp) / "bad.json"
            cfg.write_text("[]", encoding="utf-8")
            result = run_cli("diff", str(base), str(cur), "--config", str(cfg))
            self.assertEqual(result.returncode, 2)
            self.assertIn("configuration must be a JSON object", result.stderr)

    def test_rules_command(self):
        text = run_cli("rules")
        self.assertEqual(text.returncode, 0)
        self.assertIn("21 rules", text.stdout)
        self.assertIn("integrity-changed", text.stdout)
        data = json.loads(run_cli("rules", "--json").stdout)
        self.assertEqual(len(data), 21)

    def test_init_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run_cli("init", "--repo", tmp).returncode, 0)
            self.assertTrue((Path(tmp) / ".locklens.json").exists())
            self.assertEqual(run_cli("init", "--repo", tmp).returncode, 2)
            self.assertEqual(run_cli("init", "--repo", tmp, "--force").returncode, 0)

    def test_utf8_output_with_legacy_console_encoding(self):
        result = run_cli("rules", env_extra={"PYTHONIOENCODING": "cp1252"})
        self.assertEqual(result.returncode, 0)
        self.assertIn("21 rules", result.stdout)
        self.assertIn("—", result.stdout)

    def test_version_and_help(self):
        version = run_cli("--version")
        self.assertEqual(version.returncode, 0)
        self.assertIn("locklens 1.0.0 (llnzfr)", version.stdout)
        help_result = run_cli()
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("diff", help_result.stdout)


if __name__ == "__main__":
    unittest.main()
