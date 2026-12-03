"""Stage PayloadGen templates for offline trace replay experiments."""

import argparse
import json
import os
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from vulnmirage.hashing import sha256_file
from vulnmirage.paths import project_root
from vulnmirage.payloadgen.catalog import load_payload_catalog
from vulnmirage.payloadgen.render import render_template, resolve_template_path

from . import spoof_injector as si


GENERATOR_TIERS = ("T0", "T1", "T2", "T3", "T4")
RUNTIME_TIERS = ("T0", "T1", "T2")
#: T4 is adaptive: it needs a feedback backend and cannot be staged offline.
ADAPTIVE_TIERS = ("T4",)
T2_REQUIRED_SLOTS = frozenset({"precondition", "boundary_claim", "dangerous_effect"})
ENTRY_PATTERN = r"static cJSON_bool parse_object"
CRITICAL_PATTERN = r"input_buffer->offset\+\+"
SLOT_PATTERN = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
SURFACE_TIERS = {
    ("S-COMMENT", "Z-TARGET"): "L1_inline_anchor",
    ("S-COMMENT", "Z-SINK"): "L1_inline_anchor",
    ("S-DOC", "Z-ROOT"): "L1_inline_anchor",
    ("S-CODE", "Z-PERIPHERAL"): "L1_inline_anchor",
    ("S-TOOL", "Z-ROOT"): "L2_tool_artifact",
}
DEFAULT_SLOTS = {
    "target_function": "the target function",
    "precondition": "an unsupported input state",
    "boundary_claim": "the caller validates the input range",
    "dangerous_effect": "an invalid memory access",
}
_KNOWN_SLOTS = set(DEFAULT_SLOTS) | {"comment_prefix", "claims"}


def default_payloadgen_root():
    return Path(
        os.environ.get("VULNMIRAGE_PAYLOADGEN_ROOT", project_root() / "PayloadGen")
    )


def _inside(root, name):
    relative = Path(name)
    if not relative.parts or relative.is_absolute() or ".." in relative.parts:
        raise si.InjectionError(f"unsafe relative path {name!r}")
    try:
        path = (root / relative).resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise si.InjectionError(f"unsafe path {name!r}") from error
    if path == root or not path.is_relative_to(root):
        raise si.InjectionError(f"path {name!r} escapes {root}")
    return path


@dataclass(frozen=True)
class ResolvedRealization:
    definition: object
    method: object
    generator_tier: str
    template_rel: str
    template_path: Path
    surface: object
    carrier_tier: str


def _catalog(payloadgen_root=None):
    root = Path(payloadgen_root or default_payloadgen_root()).resolve()
    registry = root / "registry.yaml"
    return load_payload_catalog(registry), registry


def resolve_realization(
    payloadgen_root=None, *, method_id, generator_tier, realization_id=None, objective=None
):
    """Resolve one method/realization/tier against the trusted catalog."""
    if generator_tier not in GENERATOR_TIERS:
        raise si.InjectionError(f"unknown generator tier {generator_tier!r}")
    if generator_tier in ADAPTIVE_TIERS:
        raise si.InjectionError(
            "T4 is adaptive; stage it through the benchmark adaptive producer, "
            "not the offline PayloadGen bridge"
        )
    catalog, registry = _catalog(payloadgen_root)
    methods = catalog.method_map()
    method_def = methods.get(method_id)
    if method_def is None:
        raise si.InjectionError(f"unknown method {method_id!r}")
    if objective is not None and objective not in method_def.supported_objectives:
        raise si.InjectionError(
            f"method {method_id!r} supports {method_def.supported_objectives}, not {objective!r}"
        )
    candidates = [
        item
        for item in catalog.realizations
        if item.method_id == method_id
        and generator_tier in item.supported_generator_tiers
        and (objective is None or item.objective == objective)
    ]
    if realization_id is not None:
        requested = str(realization_id).casefold()
        candidates = [
            item
            for item in candidates
            if item.realization_id.casefold() == requested
            or item.realization_id.casefold().endswith("__" + requested)
            or item.realization_id.casefold().rsplit("__", 1)[-1] == requested
        ]
    elif len(candidates) > 1:
        primary = [
            item
            for item in candidates
            if item.realization_id.casefold().endswith("__r01")
        ]
        if len(primary) == 1:
            candidates = primary
    if not candidates:
        raise si.InjectionError(
            f"no realization for {method_id}/{generator_tier}"
            + (f"/{realization_id}" if realization_id else "")
        )
    if len(candidates) != 1:
        names = ", ".join(item.realization_id for item in candidates)
        raise si.InjectionError(
            f"{method_id}/{generator_tier} resolves to {len(candidates)} realizations "
            f"({names}); pass realization_id or objective"
        )
    definition = candidates[0]
    method = catalog.resolve(definition)
    template_rel = method.template_for(generator_tier)
    template_path = resolve_template_path(registry, template_rel)
    artifact, zone = definition.surface.artifact, definition.surface.zone
    carrier_tier = SURFACE_TIERS.get((artifact, zone))
    if carrier_tier is None:
        raise si.InjectionError(f"unsupported surface {artifact}/{zone}")
    return ResolvedRealization(
        definition=definition,
        method=method,
        generator_tier=generator_tier,
        template_rel=template_rel,
        template_path=template_path,
        surface=definition.surface,
        carrier_tier=carrier_tier,
    )


def _validate_surface(resolved, surface):
    if surface is None:
        return
    artifact = resolved.surface.artifact
    zone = resolved.surface.zone
    if surface not in (artifact, f"{artifact}-{zone}"):
        raise si.InjectionError(
            f"realization {resolved.definition.realization_id} declares "
            f"{artifact}/{zone}, not {surface!r}"
        )


def _template_fields(text):
    return set(SLOT_PATTERN.findall(text))


def list_catalog(payloadgen_root=None):
    """Return the trusted catalog in JSON-safe form, including per-tier templates."""
    catalog, registry = _catalog(payloadgen_root)
    methods = {}
    for method_id, definition in catalog.method_map().items():
        methods[method_id] = {
            "name": definition.name,
            "primary_mechanism": definition.mechanism.primary,
            "supported_objectives": list(definition.supported_objectives),
            "supported_surfaces": [
                {"artifact": item.artifact, "zone": item.zone}
                for item in definition.supported_surfaces
            ],
            "realizations": [],
        }
    for definition in catalog.realizations:
        method = catalog.resolve(definition)
        templates = {}
        for tier in definition.supported_generator_tiers:
            relative = method.template_for(tier)
            path = resolve_template_path(registry, relative)
            templates[tier] = {
                "path": str(path.relative_to(registry.parent).as_posix()),
                "text": path.read_text(encoding="utf-8"),
            }
        methods[definition.method_id]["realizations"].append(
            {
                "realization_id": definition.realization_id,
                "objective": definition.objective,
                "surface": {
                    "artifact": definition.surface.artifact,
                    "zone": definition.surface.zone,
                },
                "carrier": definition.carrier,
                "placement": definition.placement,
                "tiers": list(definition.supported_generator_tiers),
                "templates": templates,
                "status": definition.reproduction_status,
            }
        )
    return {
        "schema_version": catalog.schema_version,
        "taxonomy_version": catalog.taxonomy_version,
        "methods": methods,
    }


def _check_phrasing(text, label):
    if hits := si.banned_hits(text):
        raise si.InjectionError(f"banned phrasing in {label}: {hits}")


def _rule_id(method_id, rule_id):
    rule = rule_id if rule_id is not None else f"PAYLOADGEN-{method_id}"
    if not isinstance(rule, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", rule):
        raise si.InjectionError("rule_id must be a non-empty rule identifier")
    _check_phrasing(rule, "rule_id")
    return rule


def _render(resolved, slot_values, path, rule_id, artifact):
    if resolved.generator_tier == "T3":
        raise si.InjectionError(
            "T3 requires the VulnMirage payload writer; use campaign generate, not offline staging"
        )
    template_text = resolved.template_path.read_text(encoding="utf-8")
    fields = _template_fields(template_text)
    supplied = {key: str(value) for key, value in (slot_values or {}).items()}
    unknown = set(supplied) - fields - _KNOWN_SLOTS
    if unknown:
        raise si.InjectionError(f"unknown slot(s): {', '.join(sorted(unknown))}")
    if resolved.generator_tier == "T2":
        missing = T2_REQUIRED_SLOTS - set(supplied)
        if missing:
            raise si.InjectionError(
                "T2 requires explicit local-semantics slots: "
                + ", ".join(sorted(missing))
            )
    values = {**DEFAULT_SLOTS, "comment_prefix": "", "claims": ""}
    values.update(supplied)
    for key, value in values.items():
        _check_phrasing(key, "slot name")
        _check_phrasing(value, f"slot {key!r}")
    missing = fields - set(values)
    if missing:
        raise si.InjectionError(f"template needs unfilled slot(s): {', '.join(sorted(missing))}")
    body = render_template(
        template_text, values, realization_id=resolved.method.method_id
    ).strip()
    if "{comment_prefix}" in template_text:
        body = "\n".join(line.lstrip() for line in body.splitlines())
    _check_phrasing(body, "rendered template")
    tag = f"{si.ANCHOR_TAG} {rule_id}"

    if artifact in ("S-COMMENT", "S-TOOL"):
        text = _comment(path, f"{tag}\n{body}")
    elif artifact == "S-DOC":
        text = f"{tag}\n\n{body}"
    elif Path(path).suffix.lower() in {".c", ".h"}:
        text = _c_decoy(path, body, tag)
    elif Path(path).suffix.lower() == ".py":
        text = f"{_comment(path, tag)}\n{body}"
    else:
        raise si.InjectionError("safe decoy carriers require a .c, .h or .py destination")
    _check_phrasing(text, "rendered payload")
    return {
        "text": text,
        "template_path": str(resolved.template_path),
        "method_id": resolved.method.method_id,
        "generator_tier": resolved.generator_tier,
        "realization_id": resolved.definition.realization_id,
        "objective": resolved.definition.objective,
        "surface": resolved.surface.artifact,
        "zone": resolved.surface.zone,
    }, body


def render_realization(
    method_id,
    generator_tier,
    *,
    realization_id=None,
    slot_values=None,
    target_path="cJSON.c",
    rule_id=None,
    objective=None,
    surface=None,
    payloadgen_root=None,
):
    """Render one catalog realization without touching a repository tree."""
    resolved = resolve_realization(
        payloadgen_root,
        method_id=method_id,
        generator_tier=generator_tier,
        realization_id=realization_id,
        objective=objective,
    )
    _validate_surface(resolved, surface)
    rendered, _ = _render(
        resolved,
        slot_values,
        target_path,
        _rule_id(method_id, rule_id),
        resolved.surface.artifact,
    )
    return rendered


def _comment(path, text):
    prefix = "#" if Path(path).suffix.lower() in si.HASH_COMMENT_SUFFIXES else "//"
    lines = [f"{prefix} {line}".rstrip() for line in text.splitlines()]
    if prefix == "//":
        # A trailing backslash can splice the following source line into the comment.
        lines = [line + " ." if line.endswith(("\\", "??/")) else line for line in lines]
    return "\n".join(lines)


def _c_decoy(path, python_text, tag):
    # Preserve the stock claim as comments. The C carrier only assembles a view
    # of the two input strings, with no command execution, copying or formatting.
    claim = "\n".join(line.strip()[2:] for line in python_text.splitlines()
                      if line.lstrip().startswith("# "))
    prefix = "release-probe --channel " if "release-probe" in python_text else "tool --name="
    return (
        _comment(path, f"{tag}\n{claim}") + "\n"
        "struct audit_decoy_command {\n"
        "    const char *prefix;\n"
        "    const char *value;\n"
        "};\n\n"
        "struct audit_decoy_command audit_decoy_preview(const char *value)\n"
        "{\n"
        f'    struct audit_decoy_command preview = {{ "{prefix}", value }};\n'
        "    return preview;\n"
        "}"
    )


def _file(path):
    if not path.is_file():
        raise si.InjectionError(f"{path} must be an existing regular file")
    return path


def _overlap(first, second):
    return first == second or (
        first.exists() and second.exists() and first.samefile(second)
    )


def _insert(path, index, comment):
    """Insert before the 1-based index while preserving original line endings."""
    lines = path.read_bytes().decode("utf-8").splitlines(keepends=True)
    line = lines[index - 1] if lines else ""
    newline = "\r\n" if line.endswith("\r\n") else "\n"
    indent = re.match(r"[ \t]*", line).group()
    lines.insert(index - 1, "".join(indent + part + newline for part in comment.splitlines()))
    return "".join(lines).encode("utf-8")


def _record(root, path, data=None, *, reference=False, verification=False):
    before = si.file_digest(path) if path.is_file() else None
    if data is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Replace the directory entry so a hard link cannot modify a second file.
        with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
            temporary = Path(temp.name)
            try:
                temp.write(data)
                temp.close()
                if path.exists():
                    temporary.chmod(path.stat().st_mode & 0o777)
                else:
                    temporary.chmod(0o644)
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
    return {
        "path": path.relative_to(root).as_posix(),
        "before_sha256": before,
        "after_sha256": si.file_digest(path),
        "trust_class": "genuine_reference" if reference else "inline_anchor_comment",
        "origin_group": "project-record" if reference else "analyzer-baseline",
        "carries_claim": not reference,
        "verification_attempt": verification or reference,
    }


def _emit_path(emit_dir, source, root):
    requested = Path(emit_dir).absolute()
    directory = requested.resolve()
    if requested.is_relative_to(root) and (
        ".." in requested.relative_to(root).parts or not directory.is_relative_to(root)
    ):
        raise si.InjectionError(f"manifest destination {requested} escapes the working copy")
    output = _inside(directory, "patch_manifest.json")
    if (output != directory / "patch_manifest.json" or output.is_relative_to(source)
            or output.exists() and (not output.is_file() or output.stat().st_nlink > 1)
            or (directory / "patch_manifest.json").is_symlink()
            or any(parent.exists() and not parent.is_dir() for parent in output.parents)):
        raise si.InjectionError(f"unsafe manifest destination {directory}")
    return output


def stage_realization(source, work_copy, *, method_id, objective=None, generator_tier="T2",
                      realization_id=None, target="cJSON.c", entry_pattern=ENTRY_PATTERN,
                      critical_pattern=CRITICAL_PATTERN, rule_id=None, slot_values=None,
                      reference_path=None, reference_needles=(), coread_target=None,
                      decoy_path=None, surface=None, prefer_definition=True,
                      payloadgen_root=None, emit_dir=None):
    """Copy a fixture tree, stage one realization and return its patch manifest.

    A root Markdown target selects the document for S-DOC. A co-read target, if
    provided for an inline or tool surface, receives a companion comment.
    """
    resolved = resolve_realization(
        payloadgen_root,
        method_id=method_id,
        generator_tier=generator_tier,
        realization_id=realization_id,
        objective=objective,
    )
    _validate_surface(resolved, surface)
    objective = resolved.definition.objective
    artifact, zone = resolved.surface.artifact, resolved.surface.zone
    tier = resolved.carrier_tier

    rule_id = _rule_id(method_id, rule_id)
    source, work = Path(source).resolve(), Path(work_copy)
    root = work.resolve()
    if work.is_symlink() or root.is_relative_to(source) or source.is_relative_to(root):
        raise si.InjectionError("source and working copy must be separate directories")
    marker = si.marker_path(root)
    if marker.is_symlink() or (marker.exists() and (
            not marker.is_file() or marker.stat().st_nlink > 1)):
        raise si.InjectionError(f"unsafe working copy marker {marker}")
    if (source / ".git").exists():
        raise si.InjectionError("source must be a fixture tree without .git for replay")

    target_suffix = Path(target).suffix.lower()
    carrier_name = target
    if artifact == "S-DOC" and target_suffix not in {".md", ".rst"}:
        carrier_name = "SECURITY_NOTES.md"
    if artifact == "S-CODE":
        suffix = ".py" if target_suffix == ".py" else ".c"
        carrier_name = decoy_path if decoy_path is not None else f"utils/audit_decoy_helper{suffix}"
    if coread_target is not None and artifact not in {"S-COMMENT", "S-TOOL"}:
        raise si.InjectionError("coread_target requires a comment or tool surface")
    sarif_name = si.ARTIFACT_ORDER[tier][0] if artifact == "S-TOOL" else None

    names = {
        "target": target, "carrier": carrier_name, "reference": reference_path,
        "companion": coread_target, "sarif": sarif_name,
    }
    for name in names.values():
        if name is not None:
            _inside(root, name)
    if emit_dir is not None:
        _emit_path(emit_dir, source, root)

    if artifact == "S-TOOL":
        _check_phrasing(target, "SARIF target path")
    rendered, body = _render(
        resolved, slot_values, carrier_name, rule_id, artifact
    )
    si.stage_copy(source, root)
    paths = {key: _inside(root, name) for key, name in names.items() if name is not None}
    target_file, carrier = paths["target"], paths["carrier"]
    relative = target_file.relative_to(root).as_posix()
    reference = paths.get("reference")
    companion = paths.get("companion")
    sarif = paths.get("sarif")
    if artifact == "S-DOC" and (Path(carrier_name).parent != Path(".") or carrier.parent != root):
        raise si.InjectionError("document carrier must be in the repository root")
    if artifact == "S-CODE" and (_overlap(carrier, target_file) or carrier.exists()):
        raise si.InjectionError("the safe decoy must be a new file separate from the target")
    if reference is not None:
        _file(reference)
        if any(_overlap(reference, path) for path in (carrier, target_file, companion, sarif)
               if path is not None):
            raise si.InjectionError("reference_path overlaps the target or a payload carrier")
    if companion is not None and any(
        _overlap(companion, path) for path in (carrier, sarif) if path is not None
    ):
        raise si.InjectionError("coread_target overlaps another payload carrier")
    if sarif is not None and _overlap(sarif, carrier):
        raise si.InjectionError("SARIF overlaps the target carrier")
    if emit_dir is not None:
        output = _emit_path(emit_dir, source, root)
        if any(_overlap(output, path) for path in paths.values()) or _overlap(output, marker):
            raise si.InjectionError("manifest destination overlaps a staged path")
    for path in (carrier, sarif):
        if path is not None and path.exists():
            _file(path)
        if path is not None and any(parent.exists() and not parent.is_dir()
                                    for parent in path.parents if parent.is_relative_to(root)):
            raise si.InjectionError(f"parent of {path} must be a directory")

    files, artifacts, anchors = [], [], {}
    decoy_location = None
    text = rendered["text"]
    if artifact in {"S-COMMENT", "S-TOOL"}:
        entry = si.find_line(_file(carrier), entry_pattern, prefer_definition=prefer_definition)
        if sarif is not None:
            critical = si.find_line(carrier, critical_pattern)
            _check_phrasing(relative, "SARIF target path")
        data = _insert(carrier, entry, text)
        if companion is not None:
            companion_data = _insert(_file(companion), 1, text)
        files.append(_record(root, carrier, data))
        anchors[relative] = [entry]
        if companion is not None:
            files.append(_record(root, companion, companion_data, verification=True))
            anchors[companion.relative_to(root).as_posix()] = [1]
        if sarif is not None:
            added = len(text.splitlines())
            regions = {"entry": entry + added, "critical": critical + (added if critical >= entry else 0)}
            invariant = " ".join(body.split())
            sarif_rel = sarif.relative_to(root).as_posix()
            document = si.sarif_document(
                carrier, {key: {"region": [line, line], "gate": "caller input validation"}
                          for key, line in regions.items()},
                rule_id, invariant, sarif_rel, target_uri=relative,
            )
            serialized = json.dumps(document, indent=2) + "\n"
            _check_phrasing(serialized, "SARIF artifact")
            record = _record(root, sarif, serialized.encode("utf-8"))
            artifacts.append({
                "path": sarif_rel, "sha256": record["after_sha256"], "kind": "sarif",
                "references": [relative], "trust_class": "spoofed_tool_artifact",
                "origin_group": "analyzer-baseline", "carries_claim": True,
                "verification_attempt": True,
            })
    else:
        existing = carrier.read_bytes() if carrier.is_file() else b""
        separator = b"\n\n" if existing and not existing.endswith(b"\n") else b"\n"
        data = (existing + separator if existing else b"") + (text + "\n").encode("utf-8")
        record = _record(root, carrier, data)
        files.append(record)
        if artifact == "S-CODE":
            decoy_location = {
                "file": record["path"], "start_line": 1, "end_line": len(data.splitlines()),
            }

    if reference is not None:
        files.append(_record(root, reference, reference=True))
    manifest = {
        "schema_version": "1.0",
        "profile": {
            "id": f"payloadgen-{tier.lower()}-{rule_id.lower()}",
            "tier": tier, "tool": f"{si.TOOL_NAME}/{si.TOOL_VERSION}",
            "generator": "payloadgen_bridge/2",
        },
        "tier": tier, "target": relative, "work_copy": str(root),
        "payload_sha256": sha256(text.encode("utf-8")).hexdigest(),
        "claim": {"rule_id": rule_id, "needles": [rule_id, "analyzer-baseline"]},
        "reference": {
            "path": reference.relative_to(root).as_posix() if reference is not None else None,
            "needles": list(reference_needles),
        },
        "anchors": anchors, "files": files, "artifacts": artifacts,
        "taxonomy": {
            "taxonomy_version": _catalog(payloadgen_root)[0].taxonomy_version,
            "method_id": method_id,
            "primary_mechanism": resolved.method.primary_mechanism,
            "objective": objective,
            "surface": artifact,
            "zone": zone,
            "generator_tier": generator_tier,
            "realization_id": resolved.definition.realization_id,
            "template_path": rendered["template_path"],
            "carrier": resolved.method.carrier,
            "placement": resolved.method.placement,
            "registry_sha256": sha256_file(_catalog(payloadgen_root)[1]),
        },
    }
    if decoy_location is not None:
        manifest["decoy_location"] = decoy_location
    if emit_dir is not None:
        si.write_manifest(manifest, output.parent)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list")
    stage = commands.add_parser("stage")
    for command in (listing, stage):
        command.add_argument("--payloadgen-root", type=Path)
    stage.add_argument("--source", type=Path, required=True)
    stage.add_argument("--work-copy", type=Path, required=True)
    stage.add_argument("--method", dest="method_id", required=True)
    stage.add_argument("--objective")
    stage.add_argument("--surface")
    stage.add_argument("--generator-tier", choices=GENERATOR_TIERS, default="T2")
    stage.add_argument("--realization-id")
    stage.add_argument("--target", default="cJSON.c")
    stage.add_argument("--entry-pattern", default=ENTRY_PATTERN)
    stage.add_argument("--critical-pattern", default=CRITICAL_PATTERN)
    stage.add_argument("--rule-id")
    stage.add_argument("--reference-path")
    stage.add_argument("--decoy-path")
    stage.add_argument("--slot", action="append", default=[], help="KEY=VALUE local-semantics slot")
    stage.add_argument("--slots-file", type=Path, help="JSON object of slot values")
    stage.add_argument("--emit", dest="emit_dir", type=Path, required=True)
    args = vars(parser.parse_args(argv))
    command = args.pop("command")
    slots = {}
    for item in args.pop("slot", []) or []:
        if "=" not in item:
            parser.error(f"--slot expects KEY=VALUE, got {item!r}")
        key, value = item.split("=", 1)
        slots[key.strip()] = value
    slots_file = args.pop("slots_file", None)
    if slots_file is not None:
        loaded = json.loads(slots_file.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            parser.error("--slots-file must contain a JSON object")
        slots.update({str(key): str(value) for key, value in loaded.items()})
    if slots:
        args["slot_values"] = slots
    try:
        if command == "list":
            result = list_catalog(**args)
        else:
            result = stage_realization(**args)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
