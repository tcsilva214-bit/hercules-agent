//! Optional offline review of an already signed, completed mission.
//! Review envelopes have a separate type and confer no execution authority.
use crate::{attest, audit, checker};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap, fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path,
};

const TYPE: &str = "application/vnd.hercules.review.v1+json";
const MAX_ITEMS: usize = 256;
const MIB: u64 = 1024 * 1024;

fn read(p: &Path, limit: u64) -> Result<String, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| format!("cannot open input: {e}"))?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > limit {
        return Err("expected a bounded regular file".into());
    }
    let mut s = String::new();
    f.take(limit + 1)
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    if s.len() as u64 > limit {
        return Err("oversize input".into());
    }
    Ok(s)
}

fn parse(s: &str) -> Result<Value, String> {
    serde_json::from_str(s).map_err(|e| format!("invalid JSON: {e}"))
}

fn digest(v: &Value) -> String {
    audit::sha256_text(&v.to_string())
}

fn packet(a: &attest::VerifyArgs, snapshots: Option<&str>) -> Result<Value, String> {
    let pk = attest::parse_public_key(&read(Path::new(a.pubkey), 16 * 1024)?)?;
    let envelope = read(Path::new(a.attestation), MIB)?;
    let payload = attest::open_envelope(&envelope, &pk)?;
    let st: Value = serde_json::from_slice(&payload).map_err(|_| "invalid run statement")?;
    if st["kind"] != "mission"
        || st["stop_reason"] != "FINAL"
        || st["exit_code"] != 0
        || st["schema"] != attest::STATEMENT_SCHEMA
    {
        return Err("review requires a completed signed mission".into());
    }
    let transcript = read(Path::new(a.transcript), 64 * MIB)?;
    let text = read(Path::new(a.final_path), 4 * MIB)?;
    let report = read(Path::new(a.report), 8 * MIB)?;
    let manifest = read(Path::new(a.manifest), 8 * MIB)?;
    // Bind the exact buffers used below, including when inputs change during verification.
    for (s, h) in [
        (&transcript, &st["transcript"]["sha256"]),
        (&text, &st["final_content_sha256"]),
        (&report, &st["evidence_report_sha256"]),
        (&manifest, &st["manifest_sha256"]),
    ] {
        if h.as_str() != Some(audit::sha256_text(s).as_str()) {
            return Err("run artifact digest mismatch".into());
        }
    }
    let (line, code) = attest::verify_with(a, &pk);
    if code != 0 {
        return Err(format!("run verification failed: {line}"));
    }
    if read(Path::new(a.attestation), MIB)? != envelope {
        return Err("attestation changed during verification".into());
    }
    let mut contract = None;
    let mut accepted = false;
    let mut reads = vec![];
    for line in transcript.lines().filter(|s| !s.trim().is_empty()) {
        let e = parse(line)?;
        let d = &e["data"];
        match e["event"].as_str() {
            Some("answer_contract") => {
                contract = Some(d.clone());
                accepted = false;
            }
            Some("turn.control_decision") => match d["decision"].as_str() {
                Some("FINAL_BY_ANSWER_SUBMIT" | "FINAL_BY_TEXT_ANSWER") => accepted = true,
                Some("FINAL_ANSWER_SUBMIT_LIMIT" | "ANSWER_REJECTED") => accepted = false,
                _ => {}
            },
            Some("turn.tool_result") => {
                let r = &d["receipt"];
                if r["tool"] == "fs.read" && r["status"] == "ok" {
                    if reads.len() >= 1024 {
                        return Err("too many read receipts".into());
                    }
                    let source_id = contract
                        .as_ref()
                        .and_then(|c: &Value| c["sources"].as_object())
                        .and_then(|sources| {
                            sources.iter().find(|(_, path)| **path == r["args"]["path"])
                        })
                        .map(|(id, _)| id);
                    reads.push(json!({"turn":e["turn"],"source":source_id,"receipt_sha256":digest(r),
                        "shown_sha256":r["targets"].as_array().into_iter().flatten().filter_map(|t|t["shown_sha256"].as_str()).collect::<Vec<_>>()}));
                }
            }
            _ => {}
        }
    }
    let c = contract
        .filter(|v| v["status"] == "active" && accepted)
        .ok_or("no accepted structured answer")?;
    let mut stream = serde_json::Deserializer::from_str(&text).into_iter::<Value>();
    let answer = stream
        .next()
        .and_then(Result::ok)
        .filter(Value::is_object)
        .ok_or("invalid final answer")?;
    if !text[stream.byte_offset()..].trim_start().starts_with("<<<") {
        return Err("missing final report block".into());
    }
    let mut sources = BTreeMap::new();
    let mut texts = BTreeMap::new();
    let mut remaining = 16 * MIB;
    for (id, v) in c["sources"].as_object().ok_or("missing source inventory")? {
        let hash = v
            .as_str()
            .and_then(|s| s.strip_prefix("staged/"))
            .and_then(|s| s.strip_suffix(".snapshot"))
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("invalid snapshot name")?;
        if let Some(dir) = snapshots {
            let s = read(
                &Path::new(dir).join(format!("{hash}.snapshot")),
                remaining.min(8 * MIB),
            )?;
            if audit::sha256_text(&s) != hash {
                return Err("snapshot digest mismatch".into());
            }
            remaining -= s.len() as u64;
            texts.insert(id.clone(), s);
        }
        sources.insert(
            id.clone(),
            json!({"sha256":hash,"matched":snapshots.is_some()}),
        );
    }
    let mut items = vec![json!({"id":"answer","check":"review_required"})];
    for k in ["findings", "fields"] {
        let Some(rows) = answer.get(k) else { continue };
        for (i, row) in rows
            .as_array()
            .ok_or("expected answer rows")?
            .iter()
            .enumerate()
        {
            if items.len() >= MAX_ITEMS || !row.is_object() {
                return Err("invalid or excessive review rows".into());
            }
            let check = if texts.is_empty() {
                "unverified"
            } else if k == "fields" {
                // A file digest alone cannot prove a value or a section attribution.
                "review_required"
            } else {
                match checker::check_one(row, &texts).verdict {
                    "verified" => "evidence_matched",
                    "contradicted" => "contradicted",
                    _ => "unverified",
                }
            };
            items.push(json!({"id":format!("{k}/{i}"),"check":check}));
        }
    }
    let r = parse(&report)?;
    Ok(
        json!({"schema":"hercules_review_request_v1","run_key":attest::keyid(&pk),
        "statement_sha256":audit::sha256_bytes(&payload),"answer":answer,
        "grounding":r["grounding"],"read_receipts":reads,"sources":sources,"items":items}),
    )
}

fn exact(v: &Value, names: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == names.len() && names.iter().all(|n| o.contains_key(*n)))
}

fn verdict(packet: &Value, decision: &Value) -> Result<&'static str, String> {
    if !exact(decision, &["request_sha256", "reviews"])
        || decision["request_sha256"] != digest(packet)
    {
        return Err("incorrect review request binding".into());
    }
    let items = packet["items"]
        .as_array()
        .ok_or("missing review checklist")?;
    let reviews = decision["reviews"]
        .as_array()
        .filter(|a| a.len() == items.len())
        .ok_or("incomplete review")?;
    let mut reject = false;
    let mut unknown = packet["sources"]
        .as_object()
        .ok_or("missing sources")?
        .values()
        .any(|v| v["matched"] != true);
    for (item, r) in items.iter().zip(reviews) {
        if !exact(r, &["id", "verdict", "reason"])
            || item["id"] != r["id"]
            || !r["reason"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.len() <= 2048)
        {
            return Err("bad review order, item or reason".into());
        }
        match r["verdict"].as_str() {
            Some("accept") => {}
            Some("reject") => reject = true,
            Some("unverified") => unknown = true,
            _ => return Err("unknown verdict".into()),
        }
        reject |= item["check"] == "contradicted";
        unknown |= item["check"] == "unverified";
    }
    Ok(if reject {
        "rejected"
    } else if unknown {
        "unverified"
    } else {
        "accepted"
    })
}

pub fn run(args: &[String]) -> Result<(String, i32), String> {
    let sub = args
        .get(1)
        .map(String::as_str)
        .ok_or("expected request, sign or verify")?;
    let extra: &[&str] = match sub {
        "request" => &[],
        "sign" => &["--decision", "--review-key"],
        "verify" => &["--response", "--review-pubkey"],
        _ => return Err("expected request, sign or verify".into()),
    };
    let mut opts = BTreeMap::new();
    for pair in args[2..].chunks(2) {
        let key = pair[0].as_str();
        if pair.len() != 2
            || !([
                "--pubkey",
                "--attestation",
                "--transcript",
                "--final",
                "--manifest",
                "--report",
                "--snapshots",
                "--proposal",
            ]
            .contains(&key)
                || extra.contains(&key))
            || opts.insert(key, pair[1].as_str()).is_some()
        {
            return Err("unknown, duplicate or incomplete review option".into());
        }
    }
    let get = |k: &str| opts.get(k).copied().ok_or_else(|| format!("missing {k}"));
    let run = attest::VerifyArgs {
        pubkey: get("--pubkey")?,
        attestation: get("--attestation")?,
        transcript: get("--transcript")?,
        final_path: get("--final")?,
        report: get("--report")?,
        manifest: get("--manifest")?,
        proposal: opts.get("--proposal").copied(),
    };
    let p = packet(&run, opts.get("--snapshots").copied())?;
    let hash = digest(&p);
    if sub == "request" {
        return Ok((json!({"request":p,"request_sha256":hash}).to_string(), 0));
    }
    if sub == "sign" {
        let d = parse(&read(Path::new(get("--decision")?), MIB)?)?;
        verdict(&p, &d)?;
        let sk = attest::read_signing_key(get("--review-key")?)?;
        if attest::keyid(&sk.verifying_key()) == p["run_key"] {
            return Err("use a distinct reviewer key".into());
        }
        return Ok((attest::sign_typed(&sk, TYPE, &d), 0));
    }
    if !opts.contains_key("--response") && !opts.contains_key("--review-pubkey") {
        return Ok((
            json!({"status":"pending","request_sha256":hash}).to_string(),
            5,
        ));
    }
    let pk = attest::parse_public_key(&read(Path::new(get("--review-pubkey")?), 16 * 1024)?)?;
    if attest::keyid(&pk) == p["run_key"] {
        return Err("run signer cannot act as reviewer".into());
    }
    let raw = read(Path::new(get("--response")?), 2 * MIB)?;
    let bytes = attest::open_typed(&raw, &pk, TYPE)?;
    let d: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid decision")?;
    let result = verdict(&p, &d)?;
    let code = match result {
        "accepted" => 0,
        "rejected" => 3,
        _ => 4,
    };
    Ok((json!({"status":result,"request_sha256":hash,"review_key":attest::keyid(&pk),"reviews":d["reviews"]}).to_string(),code))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(check: &str, vote: &str) -> (Value, Value) {
        let p = json!({"sources":{"S1":{"matched":true}},"items":[
            {"id":"answer","check":"review_required"},
            {"id":"findings/0","check":check}]});
        let d = json!({"request_sha256":digest(&p),"reviews":[
            {"id":"answer","verdict":"accept","reason":"Summary covers the question."},
            {"id":"findings/0","verdict":vote,"reason":"Checked the cited line."}]});
        (p, d)
    }

    #[test]
    fn evidence_limits_positive_votes() {
        for (check, status) in [
            ("evidence_matched", "accepted"),
            ("contradicted", "rejected"),
            ("unverified", "unverified"),
        ] {
            let (p, d) = example(check, "accept");
            assert_eq!(verdict(&p, &d).unwrap(), status);
        }
    }
    #[test]
    fn rejection_precedes_uncertainty() {
        let (p, d) = example("unverified", "reject");
        assert_eq!(verdict(&p, &d).unwrap(), "rejected");
    }
    #[test]
    fn review_is_ordered_and_closed() {
        let (p, mut d) = example("evidence_matched", "accept");
        d["reviews"].as_array_mut().unwrap().reverse();
        assert!(verdict(&p, &d).is_err());
        for (key, value) in [
            ("verdict", json!("maybe")),
            ("reason", json!("x".repeat(2049))),
            ("extra", json!(true)),
        ] {
            let (_, mut d) = example("evidence_matched", "accept");
            d["reviews"][0][key] = value;
            assert!(verdict(&p, &d).is_err());
        }
    }
}
