"""Run five synthetic submission checks with the installed CLI and no model."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def submit(name, text, answer, **rules):
    digest = hashlib.sha256(text.encode()).hexdigest()
    contract = {"sources": {"S1": f"staged/{digest}.snapshot"}, **rules}
    return dict(id=name, kind="submit", texts={"S1": text}, contract=contract, answer=answer)


def examples():
    log = "ERROR ERROR\nOK\nERROR\nerror\n"
    policy = dict(evidence=True, checks={"line_count": {"source": "S1", "text": "ERROR"}})
    finding = {"source": "S1", "claim": "2", "evidence": "",
               "count": {"text": "ERROR", "lines": 2}}
    answer = {"summary": "2", "findings": [finding]}
    quote = {"source": "S1", "claim": "2", "evidence": "ERROR ERROR"}
    quoted = dict(answer, findings=[quote])
    yield "accept", submit("counted lines", log, answer, **policy)
    yield "accept", submit("quotation alone", log, quoted, evidence=True)
    yield "reject", submit("quotation under count rule", log, quoted, **policy)

    contact = "1. Contact: front desk\n"
    record = {"version": 1, "source": "S1", "fields": ["email"],
              "full_dates": [], "term_counts": [], "term_ends": []}
    row = {"field": "email", "stated": False, "value": "", "section": "", "quote": ""}
    for label, outcome, fields in [("missing email", "accept", [row]),
                                   ("string instead of boolean", "reject", [dict(row, stated="false")])]:
        yield outcome, submit(label, contact, {"summary": "missing", "fields": fields}, record=record)


def main(binary):
    expected, cases = zip(*examples())
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "cases.json"
        path.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        raw = subprocess.check_output([binary, "checker", "run", "--cases", str(path)])
    results = json.loads(raw)["results"]
    if len(results) != len(cases):
        raise SystemExit("Unexpected result count")
    for case, want, entry in zip(cases, expected, results):
        result = entry["result"]
        if entry["id"] != case["id"] or not isinstance(result.get("problems"), list):
            raise SystemExit(f"Invalid case or response: {entry}")
        outcome = "reject" if result["problems"] else "accept"
        if outcome != want:
            raise SystemExit(f"Unexpected outcome: {entry}")
        print(outcome, case["id"])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 examples/answer_checks.py PATH_TO_HERCULES")
    main(sys.argv[1])
