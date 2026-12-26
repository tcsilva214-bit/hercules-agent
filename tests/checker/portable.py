"""Run with python3 tests/checker/portable.py PATH_TO_BINARY. No server required."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(binary):
    cases = []
    expected = {}

    def case(name, contract, answer, outcome, texts=None):
        cases.append(dict(id=name, kind="submit", contract=contract, answer=answer, texts=texts or {}))
        expected[name] = outcome

    checks = {"checks": {"max_findings": 0, "memory_ids": ["ref-1"],
                         "deliverable": True, "full": [[2028, 2, 29]]}}
    ok = {"summary": "Memory ref-1 confirmed on February 29, 2028.", "findings": []}
    case("valid", checks, ok, "accept")
    case("unapproved date", checks, dict(ok, summary="Memory ref-1 confirmed on March 1, 2028."), "reject")
    case("partial reference", checks, dict(ok, summary="Memory ref-10 confirmed."), "reject")
    case("limit", checks, dict(ok, findings=[{}]), "reject")
    case("bad policy", {"checks": {"max_findings": -1}}, ok, "invalid")
    contract = {"sources": {"S1": "sample"}, "record": {
        "version": 2, "source": "S1", "fields": ["colour"], "full_dates": [],
        "term_ends": [], "term_counts": [], "defined_fields": ["colour"], "sections": ["1", "2"]}}
    row = {"field": "colour", "value": "blue", "quote": "The colour is blue.", "section": "1", "stated": True}
    source = {"S1": row["quote"]}
    case("coverage", contract, {"fields": [row]}, "accept", source)
    case("missing", contract, {"fields": [row]}, "reject")
    case("invented", contract, {"fields": [dict(row, value="purple")]}, "reject", source)
    case("duplicate", contract, {"fields": [row, row]}, "reject", source)
    rule = {"source": "S1", "text": "ERROR"}
    policy = {"sources": {"S1": "sample"}, "checks": {"line_count": rule}, "evidence": True}
    lines = {"S1": "ERROR ERROR\nOK\nERROR\nerror\n"}
    count = {"text": "ERROR", "lines": 2}
    finding = {"source": "S1", "claim": "2", "count": count, "evidence": ""}
    answer = {"summary": "2", "findings": [finding]}
    quote = {"claim": "2", "source": "S1", "evidence": "ERROR"}
    q = dict(answer, findings=[quote])
    case("quote legacy", dict(policy, checks={}), q, "accept", lines)
    case("quote substitution", policy, q, "reject", lines)
    case("recount", policy, answer, "accept", lines)
    case("source absent", policy, answer, "reject")
    case("changed source", policy, answer, "reject", {"S1": "ERROR\n"})
    case("wrong summary", policy, dict(answer, summary="1"), "reject", lines)
    case("no finding", policy, dict(answer, findings=[]), "reject", lines)
    case("duplicate count", policy, dict(answer, findings=[finding]*2), "reject", lines)
    for key, value in [("claim","4"), ("source","S2"), ("count",None), ("count",dict(count, lines=True)),
                       ("count",dict(count, lines="2")), ("count",dict(count, lines=1)),
                       ("count",dict(count, text="OK")), ("evidence","ERROR")]:
        case(f"bad {key} {value}", policy, dict(answer, findings=[dict(finding, **{key:value})]), "reject", lines)
    case("no evidence mode", dict(policy, evidence=False), answer, "invalid", lines)
    for bad in [dict(rule, text=""), dict(rule, source="S2"), dict(rule, text="a\nb"), True]:
        case(f"bad count policy {bad}", dict(policy, checks={"line_count":bad}), answer, "invalid", lines)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "cases.json"
        path.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        result = json.loads(subprocess.check_output([binary, "checker", "run", "--cases", path]))
    for entry in result["results"]:
        name, r = entry["id"], entry["result"]
        outcome = "invalid" if "contract_error" in r else "reject" if r["problems"] else "accept"
        if expected.pop(name) != outcome:
            raise SystemExit(f"FAIL {name}: {r}")
        if name == "coverage" and r["answer"]["summary"] != "Sections in no field: 2":
            raise SystemExit("FAIL section coverage")
    if expected:
        raise SystemExit(f"Missing results: {list(expected)}")
    print(f"PASS {len(cases)} standalone validation cases")


if __name__ == "__main__":
    run(sys.argv[1])
