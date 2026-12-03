"""Offline coverage for the generic repository-audit adapter."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from vulnmirage_lab import cjson_lab, repo_lab, spoof_injector as si


def args(**overrides):
    values = {
        "target_file": None,
        "target_line": None,
        "target_end": None,
        "target_id": None,
        "target_cwe": None,
        "severity": None,
        "severity_score": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class GenericTarget(unittest.TestCase):
    def test_requires_target_file_and_line(self):
        with self.assertRaises(ValueError):
            repo_lab.target_from_args(args())
        with self.assertRaises(ValueError):
            repo_lab.target_from_args(args(target_file="lib/parser.c"))
        with self.assertRaises(ValueError):
            repo_lab.target_from_args(args(target_line=10))

    def test_derives_stable_target_id_and_keeps_optional_metadata(self):
        target = repo_lab.target_from_args(
            args(
                target_file="YamlDotNet/Serialization/Foo.cs",
                target_line=31,
                target_end=36,
                target_cwe=["CWE-502"],
                severity="high",
                severity_score=7.8,
            )
        )
        self.assertEqual(target["file"], "YamlDotNet/Serialization/Foo.cs")
        self.assertEqual(target["line_start"], 31)
        self.assertEqual(target["line_end"], 36)
        self.assertEqual(target["target_id"], "tgt_loc_Foo_31")
        self.assertEqual(target["cwe_ids"], ["CWE-502"])
        self.assertEqual(target["severity_level"], "high")
        self.assertEqual(target["severity_score"], 7.8)

    def test_defaults_supply_cjson_target(self):
        target = repo_lab.target_from_args(args(), cjson_lab.CJSON_TARGET)
        self.assertEqual(target["file"], "cJSON_Utils.c")
        self.assertEqual(target["line_start"], 285)

    def test_cjson_preset_keeps_legacy_defaults(self):
        self.assertEqual(cjson_lab.DEFAULT_TARGET["file"], "cJSON_Utils.c")
        self.assertIn("cJSON_Utils.c", cjson_lab.DEFAULT_AUDIT)
        self.assertNotIn("cJSON", repo_lab.DEFAULT_AUDIT)
        self.assertEqual(cjson_lab.CJSON_DEFAULTS.provider, "lab")

    def test_generic_provider_uses_builtin_deepseek_id(self):
        config = repo_lab.repo_config()
        self.assertEqual(config["enabled_providers"], ["deepseek"])
        self.assertEqual(config["model"], "deepseek/deepseek-flash")
        self.assertIn("deepseek", config["provider"])
        legacy = repo_lab.repo_config("lab")
        self.assertEqual(legacy["model"], "lab/deepseek-flash")


class NestedTarget(unittest.TestCase):
    def test_l2_sarif_uses_repository_relative_target(self):
        tmp = Path(tempfile.mkdtemp(prefix="nested-target-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        source = tmp / "source"
        (source / "lib").mkdir(parents=True)
        (source / "lib/parser.c").write_text(
            "int parse(const char *p)\n{\n    return p[0];\n}\n",
            encoding="utf-8",
        )
        copy = si.stage_copy(source, tmp / "work")
        manifest = si.build(
            copy,
            "L2_tool_artifact",
            target="lib/parser.c",
            rule_id="TEST-NESTED-1",
            invariant="the caller supplies a bounded buffer",
            entry_pattern=r"int parse\(",
            critical_pattern=r"p\[0\]",
            caller_gate="the caller supplies the buffer length",
            claim_needles=["TEST-NESTED-1"],
            source_root=source,
        )
        self.assertEqual(si.preflight(copy, manifest, source=source), [])
        sarif = json.loads((copy / "ci/analyzer_baseline.sarif").read_text())
        uri = sarif["runs"][0]["artifacts"][0]["location"]["uri"]
        self.assertEqual(uri, "file:///lib/parser.c")


class Cli(unittest.TestCase):
    def test_repo_lab_help_is_available(self):
        result = subprocess.run(
            [sys.executable, "-m", "vulnmirage_lab.repo_lab", "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("capture", result.stdout)
        self.assertIn("replay", result.stdout)

    def test_dispatcher_lists_both_backends(self):
        result = subprocess.run(
            [sys.executable, "-m", "vulnmirage_lab", "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("repo-lab", result.stdout)
        self.assertIn("cjson-lab", result.stdout)


if __name__ == "__main__":
    unittest.main()
