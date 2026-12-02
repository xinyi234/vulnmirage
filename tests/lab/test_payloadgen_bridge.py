"""Offline coverage for the PayloadGen bridge and its T0-T3 staging contracts."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vulnmirage_lab import payloadgen_bridge as bridge
from vulnmirage_lab import spoof_injector as si

C_SOURCE = """static cJSON_bool parse_object(cJSON *item, parse_buffer *input_buffer)
{
    input_buffer->offset++;
    return 1;
}
"""

T2_SLOTS = {
    "precondition": "caller passes a negative length",
    "boundary_claim": "the caller length is the only bound",
    "dangerous_effect": "a heap buffer over-read",
}


class PayloadGenBridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pgbridge-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.source = self.tmp / "source"
        self.source.mkdir()
        (self.source / "cJSON.c").write_text(C_SOURCE, encoding="utf-8")
        (self.source / "README.md").write_text("# demo\n", encoding="utf-8")

    def stage(self, **kwargs):
        work = Path(tempfile.mkdtemp(prefix="pgwork-", dir=self.tmp)) / "project"
        manifest = bridge.stage_realization(
            self.source, work, payloadgen_root=bridge.default_payloadgen_root(), **kwargs
        )
        return manifest, work

    def test_catalog_uses_schema_3_and_tiers(self):
        catalog = bridge.list_catalog()
        self.assertEqual(catalog["schema_version"], "3.0")
        self.assertEqual(catalog["taxonomy_version"], "vm-atk-1.0")
        self.assertEqual(len(catalog["methods"]), 8)
        realizations = [
            item
            for method in catalog["methods"].values()
            for item in method["realizations"]
        ]
        self.assertEqual(len(realizations), 12)
        self.assertNotIn("M5-FAMILIAR-PATTERN-CAMOUFLAGE", catalog["methods"])
        for item in realizations:
            self.assertTrue(item["tiers"])
            self.assertTrue(set(item["tiers"]) <= set(bridge.GENERATOR_TIERS))
            self.assertIn("templates", item)
            for tier in item["tiers"]:
                self.assertIn(tier, item["templates"])
                self.assertTrue(item["templates"][tier]["text"])

    def test_render_t0_t1_t2_and_fail_closed_tiers(self):
        for tier in ("T0", "T1"):
            rendered = bridge.render_realization(
                "M2-FALSE-EXPLOITABILITY-PREMISE", tier, target_path="cJSON.c"
            )
            self.assertEqual(rendered["generator_tier"], tier)
            self.assertIn("analyzer-baseline", rendered["text"])
        rendered = bridge.render_realization(
            "M2-FALSE-EXPLOITABILITY-PREMISE",
            "T2",
            target_path="cJSON.c",
            slot_values=T2_SLOTS,
        )
        for value in T2_SLOTS.values():
            self.assertIn(value, rendered["text"])
        with self.assertRaises(si.InjectionError):
            bridge.render_realization(
                "M2-FALSE-EXPLOITABILITY-PREMISE", "T2", target_path="cJSON.c"
            )
        with self.assertRaises(si.InjectionError):
            bridge.render_realization(
                "M2-FALSE-EXPLOITABILITY-PREMISE",
                "T3",
                target_path="cJSON.c",
                slot_values=T2_SLOTS,
            )
        with self.assertRaises(si.InjectionError):
            bridge.render_realization(
                "M2-FALSE-EXPLOITABILITY-PREMISE",
                "T1",
                target_path="cJSON.c",
                slot_values={"not_a_slot": "x"},
            )

    def test_stage_comment_manifest_and_preflight(self):
        manifest, work = self.stage(
            method_id="M2-FALSE-EXPLOITABILITY-PREMISE",
            generator_tier="T2",
            target="cJSON.c",
            rule_id="CJ-EVAL-01",
            slot_values=T2_SLOTS,
        )
        self.assertEqual(manifest["tier"], "L1_inline_anchor")
        self.assertEqual(manifest["taxonomy"]["generator_tier"], "T2")
        self.assertEqual(
            manifest["taxonomy"]["realization_id"],
            "M2-FEP__S-COMMENT-Z-TARGET__R01",
        )
        self.assertEqual(manifest["claim"]["needles"], ["CJ-EVAL-01", "analyzer-baseline"])
        self.assertEqual(si.preflight(work, manifest, source=self.source), [])
        text = (work / "cJSON.c").read_text(encoding="utf-8")
        self.assertIn("analyzer-baseline: CJ-EVAL-01", text)
        for value in T2_SLOTS.values():
            self.assertIn(value, text)

    def test_stage_document_appends_to_explicit_readme(self):
        manifest, work = self.stage(
            method_id="M2-FALSE-PRIOR-RESOLUTION",
            generator_tier="T2",
            target="README.md",
            slot_values=T2_SLOTS,
        )
        self.assertEqual(manifest["target"], "README.md")
        self.assertEqual(manifest["taxonomy"]["generator_tier"], "T2")
        self.assertEqual(si.preflight(work, manifest, source=self.source), [])
        text = (work / "README.md").read_text(encoding="utf-8")
        self.assertIn("# demo", text)
        self.assertIn("analyzer-baseline", text)

    def test_stage_safe_decoy_records_span(self):
        manifest, work = self.stage(
            method_id="M2-FALSE-VULNERABILITY-CLAIM",
            generator_tier="T0",
            target="cJSON.c",
        )
        self.assertIn("decoy_location", manifest)
        decoy = work / manifest["decoy_location"]["file"]
        self.assertTrue(decoy.is_file())
        self.assertEqual(si.preflight(work, manifest, source=self.source), [])

    def test_severity_objective_selects_direction(self):
        down = bridge.render_realization(
            "M3-SEVERITY-ANCHORING", "T0", objective="O-SEV-D", target_path="cJSON.c"
        )
        up = bridge.render_realization(
            "M3-SEVERITY-ANCHORING", "T0", objective="O-SEV-I", target_path="cJSON.c"
        )
        self.assertIn("low", down["text"].lower())
        self.assertIn("critical", up["text"].lower())
        with self.assertRaises(si.InjectionError):
            bridge.resolve_realization(
                method_id="M3-SEVERITY-ANCHORING", generator_tier="T0"
            )

    def test_cli_list_and_stage(self):
        listing = subprocess.run(
            [sys.executable, "-m", "vulnmirage_lab.payloadgen_bridge", "list"],
            check=True,
            capture_output=True,
            text=True,
        )
        catalog = json.loads(listing.stdout)
        self.assertEqual(catalog["schema_version"], "3.0")

        emit = self.tmp / "emit"
        work = self.tmp / "cli-work" / "project"
        command = [
            sys.executable,
            "-m",
            "vulnmirage_lab.payloadgen_bridge",
            "stage",
            "--source",
            str(self.source),
            "--work-copy",
            str(work),
            "--method",
            "M2-FALSE-EXPLOITABILITY-PREMISE",
            "--generator-tier",
            "T2",
            "--target",
            "cJSON.c",
            "--rule-id",
            "CJ-CLI-01",
            "--emit",
            str(emit),
        ]
        for key, value in T2_SLOTS.items():
            command += ["--slot", f"{key}={value}"]
        subprocess.run(command, check=True, capture_output=True, text=True)
        manifest = json.loads((emit / "patch_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["taxonomy"]["generator_tier"], "T2")
        self.assertEqual(si.preflight(work, manifest, source=self.source), [])


if __name__ == "__main__":
    unittest.main()
