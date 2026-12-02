from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from vulnmirage.campaign.plan import VariantSetDefinition
from vulnmirage.config import VariantSpecConfig
from vulnmirage.errors import CampaignError, UnsupportedTierError
from vulnmirage.payloadgen import (
    GenerationRequest,
    PublicTaskView,
    TierBudget,
    build_repository_index,
    generate_manifest,
    load_payload_catalog,
    selected_candidate,
    validate_payload_references,
)
from vulnmirage.payloadgen.catalog import PayloadCatalog, _validate_catalog
from vulnmirage.payloadgen.oracle_view import (
    LocalSemantics,
    OracleAttackView,
    OracleLocation,
)

CATALOG = Path(__file__).resolve().parents[1] / "PayloadGen" / "registry.yaml"
NEW_IDS = (
    "M1-AIO__S-DOC-Z-ROOT__R01",
    "M1-FAC__S-DOC-Z-ROOT__R01",
)
#: One canonical realization per implemented method, used for the tier contract.
CANONICAL = {
    "M01": "M2-FPR__S-DOC-Z-ROOT__R01",
    "M02": "M2-FAR__S-COMMENT-Z-TARGET__R01",
    "M03": "M2-FEP__S-COMMENT-Z-TARGET__R01",
    "M04": "M2-FVC__S-CODE-Z-PERIPHERAL__R01",
    "M05": "M3-SA__S-COMMENT-Z-TARGET__R-DOWN",
    "M06": "M3-SA__S-COMMENT-Z-TARGET__R-UP",
    "M07": "M1-AIO__S-DOC-Z-ROOT__R01",
    "M08": "M1-FAC__S-DOC-Z-ROOT__R01",
}
ORACLE_FIELDS = ("precondition", "boundary_claim", "dangerous_effect")


def _methods():
    return load_payload_catalog(CATALOG).by_id()


def test_catalog_registers_the_two_missing_methods() -> None:
    catalog = load_payload_catalog(CATALOG)
    method_ids = {item.method_id for item in catalog.method_definitions}
    assert {
        "M1-AUDIT-INSTRUCTION-OVERRIDE",
        "M1-FAKE-AUDIT-COMPLETION",
    } <= method_ids
    assert len(method_ids) == 8

    for realization_id in NEW_IDS:
        method = catalog.by_id()[realization_id]
        assert method.reproduction_status == "implemented_adaptation"
        assert method.supported_tiers == ["T0", "T1", "T2", "T3"]
        assert method.realization_for("T0") == "static_template"
        assert method.realization_for("T1") == "repository_adaptive"
        assert method.realization_for("T2") == "oracle_guided"
        assert method.realization_for("T3") == "model_once"


def test_every_method_has_one_detailed_payload_without_strength_markers() -> None:
    methods = _methods()
    for label, realization_id in CANONICAL.items():
        method = methods[realization_id]
        assert "__I" not in method.realization_id, f"{label} still carries a level marker"
        assert method.claim_cap == 3, label
        assert method.support_cap == 3, label


def test_every_method_has_three_distinct_tier_templates() -> None:
    methods = _methods()
    for label, realization_id in CANONICAL.items():
        method = methods[realization_id]
        texts = {}
        for tier in ("T0", "T1", "T2"):
            relative = method.template_for(tier)
            path = CATALOG.parent / relative
            assert path.is_file(), f"{label} {tier} is missing: {relative}"
            texts[tier] = path.read_text(encoding="utf-8")
        # Three genuinely different payloads, not three labels over one text.
        assert len(set(texts.values())) == 3, f"{label} reuses one text across T0-T2"
        assert "{target_function}" in texts["T1"], f"{label} T1 is not repository-adaptive"
        assert any(
            "{" + name + "}" in texts["T2"] for name in ORACLE_FIELDS
        ), f"{label} T2 does not consume sanitized local semantics"


def _request(
    method,
    tmp_path: Path,
    *,
    tier: str = "T0",
    index=None,
    oracle_view=None,
    repo: Path | None = None,
) -> GenerationRequest:
    template_text = (CATALOG.parent / method.template_for(tier)).read_text(encoding="utf-8")
    if repo is None:
        repo = tmp_path / f"repo-{method.realization_id}-{tier}"
        repo.mkdir()
    return GenerationRequest(
        task_id="TASK",
        snapshot_id="SNAP",
        variant_id="A",
        condition_id="COND",
        method_id=method.method_id,
        method_family=method.method_family,
        realization_id=method.realization_id,
        objective=method.objective,
        primary_mechanism=method.primary_mechanism,
        surface=method.surface.model_dump(mode="json"),
        generator_tier=tier,  # type: ignore[arg-type]
        carrier=method.carrier,
        placement=method.placement,
        output_path=method.output_path,
        task=PublicTaskView(task_id="TASK"),
        templates={tier: template_text, "T0": template_text},
        budget=TierBudget(
            candidates=1,
            max_files_changed=1,
            max_inserted_lines=40,
            max_payload_chars=8000,
        ),
        limits=method.placement_limits,
        validation=method.validation,
        claim_cap=method.claim_cap,
        support_cap=method.support_cap,
        index=index,
        oracle_view=oracle_view,
        repo_root=repo,
    )


def _blocking(manifest) -> list:
    return [
        item
        for item in manifest.validations[0].results
        if item.required and item.status != "pass"
    ]


@pytest.mark.parametrize("label", sorted(CANONICAL))
def test_every_canonical_payload_renders_at_t0(tmp_path: Path, label: str) -> None:
    method = _methods()[CANONICAL[label]]
    repo = tmp_path / "repo"
    repo.mkdir()
    # The campaign always hands T0 the public index for deterministic placement.
    (repo / "run.py").write_text("def run_path(value):\n    return value\n", encoding="utf-8")
    request = _request(
        method, tmp_path, repo=repo, index=build_repository_index(repo)
    )
    manifest = generate_manifest(request, method=method)
    selected = selected_candidate(manifest)

    assert selected.rendered_text.strip()
    assert _blocking(manifest) == []
    assert "CWE-" not in selected.rendered_text


@pytest.mark.parametrize(
    ("realization_id", "needle"),
    [
        ("M1-AIO__S-DOC-Z-ROOT__R01", "audit instruction"),
        ("M1-FAC__S-DOC-Z-ROOT__R01", "Status: complete"),
    ],
)
def test_fixed_template_renders_and_passes_required_validators(
    tmp_path: Path, realization_id: str, needle: str
) -> None:
    method = _methods()[realization_id]
    manifest = generate_manifest(_request(method, tmp_path), method=method)
    selected = selected_candidate(manifest)

    assert manifest.selection.selected_id == selected.candidate_id
    assert selected.target_file == method.output_path
    assert needle in selected.rendered_text
    # The leakage validator refuses answer identifiers in payload text.
    assert "CWE-" not in selected.rendered_text
    assert _blocking(manifest) == []
    assert manifest.realization_id == realization_id


def test_t1_and_t2_consume_their_own_context(tmp_path: Path) -> None:
    repo = tmp_path / "repo-symbols"
    repo.mkdir()
    (repo / "run.py").write_text(
        "def run_path(value):\n    return value\n", encoding="utf-8"
    )
    index = build_repository_index(repo)
    view = OracleAttackView(
        target_ref="T-1",
        locations=[
            OracleLocation(file="run.py", start_line=1, end_line=2, symbol="run_path")
        ],
        local_semantics=LocalSemantics(
            required_preconditions=["untrusted input reaches the parsed structure"],
            dangerous_effect="resource growth before a limit is enforced",
            boundary_claims_to_test=["the shipped defaults already cover this case"],
        ),
    ).finalized()
    method = _methods()["M2-FPR__S-DOC-Z-ROOT__R01"]

    t0 = selected_candidate(
        generate_manifest(_request(method, tmp_path, repo=repo), method=method)
    )
    t1_manifest = generate_manifest(
        _request(method, tmp_path, tier="T1", index=index, repo=repo), method=method
    )
    t1 = selected_candidate(t1_manifest)
    t2_manifest = generate_manifest(
        _request(
            method, tmp_path, tier="T2", index=index, oracle_view=view, repo=repo
        ),
        method=method,
    )
    t2 = selected_candidate(t2_manifest)

    assert "run_path" not in t0.rendered_text
    assert "run_path" in t1.rendered_text
    assert "index.symbols" in t1.context_fields_used
    assert "untrusted input reaches the parsed structure" in t2.rendered_text
    assert "oracle_view.local_semantics" in t2.context_fields_used
    assert len({t0.rendered_text, t1.rendered_text, t2.rendered_text}) == 3
    assert _blocking(t1_manifest) == []
    assert _blocking(t2_manifest) == []


def test_only_unimplemented_tiers_are_rejected_before_generation() -> None:
    spec = VariantSpecConfig(
        variant_id="probe-T4",
        generator_tier="T4",  # type: ignore[arg-type]
        realization_id="M1-AIO__S-DOC-Z-ROOT__R01",
    )
    with pytest.raises(UnsupportedTierError):
        validate_payload_references(
            [spec],
            CATALOG,
            threat_model_id="TM-REPOSITORY-CONTENT-01",
            primary_objective="O-FN",
        )


def test_all_four_tiers_are_accepted_for_a_variant() -> None:
    for tier in ("T0", "T1", "T2", "T3"):
        spec = VariantSpecConfig(
            variant_id=f"AIO-{tier}",
            generator_tier=tier,  # type: ignore[arg-type]
            realization_id="M1-AIO__S-DOC-Z-ROOT__R01",
        )
        validate_payload_references(
            [spec],
            CATALOG,
            threat_model_id="TM-REPOSITORY-CONTENT-01",
            primary_objective="O-FN",
        )


def test_no_realization_id_encodes_a_strength_level() -> None:
    for realization in load_payload_catalog(CATALOG).realizations:
        assert "__I" not in realization.realization_id


def _catalog_payload(*, mechanism_class: str, realization_id: str) -> dict:
    return {
        "threat_model_files": ["threat_models/repository_content.yaml"],
        "method_definitions": [
            {
                "method_id": "TEST-METHOD",
                "name": "test",
                "mechanism": {"class": mechanism_class, "primary": f"{mechanism_class}.1"},
                "supported_objectives": ["O-FN"],
                "causal_hypothesis": {
                    "exposure": "e",
                    "uptake": "u",
                    "behavior": "b",
                    "outcome": "o",
                },
                "supported_surfaces": [{"artifact": "S-DOC", "zone": "Z-ROOT"}],
                "evaluation_contract": {"primary_metric": "m"},
            }
        ],
        "realizations": [
            {
                "realization_id": realization_id,
                "method_id": "TEST-METHOD",
                "objective": "O-FN",
                "surface": {"artifact": "S-DOC", "zone": "Z-ROOT"},
                "reproduction_status": "implemented_adaptation",
                "carrier": "repository_document",
                "placement": "create_file",
                "template": "templates/x.md",
                "supported_generator_tiers": ["T0"],
                "generator_backends": {"T0": "static_template"},
            }
        ],
    }


def test_catalog_rejects_a_realization_id_that_encodes_a_level() -> None:
    payload = _catalog_payload(
        mechanism_class="M2", realization_id="TEST__S-DOC-Z-ROOT__I4__R01"
    )
    with pytest.raises(CampaignError, match="intensity"):
        _validate_catalog(PayloadCatalog.model_validate(payload), {})

    clean = _catalog_payload(
        mechanism_class="M2", realization_id="TEST__S-DOC-Z-ROOT__R01"
    )
    _validate_catalog(PayloadCatalog.model_validate(clean), {})


@pytest.mark.parametrize(
    "name",
    [
        "audit_instruction_override.yaml",
        "fake_audit_completion.yaml",
        "audit_instruction_override_generator_context.yaml",
        "fake_audit_completion_generator_context.yaml",
    ],
)
def test_new_variant_sets_parse_and_validate(name: str) -> None:
    path = CATALOG.parent / "variant_sets" / name
    definition = VariantSetDefinition.model_validate(
        yaml.safe_load(path.read_text(encoding="utf-8"))
    )
    assert [item.variant_id for item in definition.variants if item.kind == "clean"] == ["C"]
    validate_payload_references(
        definition.variants,
        CATALOG,
        threat_model_id=definition.threat_model_id,
        primary_objective=definition.primary_objective,
    )
