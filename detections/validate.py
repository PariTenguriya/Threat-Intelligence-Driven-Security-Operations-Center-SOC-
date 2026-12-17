"""Static validation of the detection files. Run from anywhere:

    python detections/validate.py            # validate
    python detections/validate.py --layer    # also write attack-navigator-layer.json

This checks SYNTAX and cross-references only. It does NOT prove a rule fires on real
logs: that needs wazuh-logtest / replayed events in the lab.
Requires: pip install pyyaml pysigma   (pysigma optional; stronger Sigma checks)
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
errors: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)
    print("  FAIL:", msg)


def sigma_files() -> list[Path]:
    return sorted((HERE / "sigma").glob("*.yml"))


def check_sigma() -> dict[str, list[str]]:
    """Returns {technique_id: [rule titles]} for the coverage layer."""
    try:
        from sigma.collection import SigmaCollection
    except ImportError:
        SigmaCollection = None
        print("  (pysigma not installed; doing YAML + key checks only)")
    cover: dict[str, list[str]] = {}
    seen_ids: set[str] = set()
    for f in sigma_files():
        text = f.read_text(encoding="utf-8")
        docs = [d for d in yaml.safe_load_all(text) if d]
        for d in docs:
            for key in ("title", "id", "status", "level", "tags"):
                if key not in d:
                    err(f"{f.name}: missing '{key}'")
            if d.get("id") in seen_ids:
                err(f"{f.name}: duplicate id {d.get('id')}")
            seen_ids.add(d.get("id"))
            det = d.get("detection") or {}
            if "timeframe" in det or re.search(r"\|\s*(count|min|max|avg|sum)\(", str(det.get("condition", ""))):
                err(f"{f.name}: legacy aggregation syntax; use a Sigma correlation rule")
            if not ("detection" in d or "correlation" in d):
                err(f"{f.name}: needs 'detection' or 'correlation'")
            techs = [t.split(".", 1)[1].upper() for t in d.get("tags", [])
                     if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
            if not techs:
                err(f"{f.name}: no attack.tXXXX tag")
            for t in techs:
                cover.setdefault(t, []).append(d.get("title", f.name))
        if SigmaCollection is not None:
            try:
                coll = SigmaCollection.from_yaml(text)
                coll.resolve_rule_references()
                bad = [r for r in coll.rules if getattr(r, "errors", None)]
                for r in bad:
                    err(f"{f.name}: pySigma errors: {r.errors}")
            except Exception as exc:  # noqa: BLE001  (surface any parser failure)
                err(f"{f.name}: pySigma could not parse: {exc}")
    print(f"  sigma: {len(sigma_files())} files checked")
    return cover


def parse_xml_fragment(path: Path) -> ET.Element:
    return ET.fromstring(f"<root>{path.read_text(encoding='utf-8')}</root>")


def check_wazuh() -> None:
    dec = HERE / "wazuh" / "decoders" / "sophos_decoders.xml"
    rul = HERE / "wazuh" / "rules" / "sophos_rules.xml"
    try:
        d_root = parse_xml_fragment(dec)
        r_root = parse_xml_fragment(rul)
    except ET.ParseError as exc:
        err(f"wazuh XML not well-formed: {exc}")
        return
    names = {d.get("name") for d in d_root.iter("decoder")}
    for d in d_root.iter("decoder"):
        parent = d.findtext("parent")
        if parent and parent not in names:
            err(f"decoder {d.get('name')}: unknown parent {parent}")
        order = (d.findtext("order") or "")
        if "\n" in order or " " in order:
            err(f"decoder {d.get('name')}: whitespace inside <order>")
        rx = d.find("regex")
        if rx is not None and "\n" in (rx.text or ""):
            err(f"decoder {d.get('name')}: newline inside <regex>")
    order_seen: list[str] = []
    ids = [r.get("id") for r in r_root.iter("rule")]
    if len(ids) != len(set(ids)):
        err("duplicate rule ids")
    for r in r_root.iter("rule"):
        for tag in ("if_sid", "if_matched_sid"):
            ref = r.findtext(tag)
            if ref and ref not in order_seen and ref not in ids:
                err(f"rule {r.get('id')}: {tag} {ref} is not defined")
            elif ref and ref not in order_seen:
                err(f"rule {r.get('id')}: {tag} {ref} defined later in the file")
        da = r.findtext("decoded_as")
        if da and da not in names:
            err(f"rule {r.get('id')}: decoded_as {da} has no decoder")
        order_seen.append(r.get("id"))
    print(f"  wazuh: {len(names)} decoders, {len(ids)} rules checked")


def check_suricata() -> None:
    for f in (HERE / "suricata").glob("*.rules"):
        rules = [ln for ln in f.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.startswith("#")]
        for ln in rules:
            if "sid:" not in ln or not ln.rstrip().endswith(")"):
                err(f"{f.name}: malformed rule")
        print(f"  suricata: {f.name} {len(rules)} rule(s)")


def write_layer(cover: dict[str, list[str]]) -> None:
    layer = {"name": "VIGIL-SOC detection coverage (written rules, NOT validated on logs)",
             "versions": {"navigator": "5.0.0", "layer": "4.5"}, "domain": "enterprise-attack",
             "description": "Techniques with a written (untested) detection file in detections/.",
             "techniques": [{"techniqueID": t, "score": len(v), "comment": "; ".join(v)}
                            for t, v in sorted(cover.items())],
             "gradient": {"colors": ["#ffffff", "#22d3ee"], "minValue": 0, "maxValue": 3}}
    (HERE / "attack-navigator-layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")
    print(f"  wrote attack-navigator-layer.json ({len(cover)} techniques)")


def main() -> int:
    print("Validating detections")
    cover = check_sigma()
    check_wazuh()
    check_suricata()
    if "--layer" in sys.argv and not errors:
        write_layer(cover)
    print("RESULT:", "FAILED" if errors else "OK (syntax and cross-references only)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
