use crate::{record_checks::RecordContract, recovery::*, submit_checks::*};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[test]
fn bounded_recovery() {
    for status in [200, 400, 422] {
        for code in ["invalid_tool_call", "incomplete_tool_call"] {
            let body = json!({"error":{"code":code,"message":"untrusted"}});
            assert!(dropped(status, &body));
        }
    }
    assert_eq!(retry_count(0, 3), Some(1));
    assert_eq!(retry_count(1, 2), Some(2));
    for (n, left) in [(2, 1), (0, 0), (u64::MAX, 1)] {
        assert_eq!(retry_count(n, left), None);
    }
}
#[test]
fn ambiguous_or_unrelated_errors_stop() {
    for body in [
        json!({"error":{"code":"invalid_tool_call"},"choices":[{}]}),
        json!({"error":{"code":"invalid_tool_call"},"tool_calls":[]}),
        json!({"error":{"code":"other","message":"invalid_tool_call"}}),
        json!({"error":"invalid_tool_call"}),
        json!({"choices":[{}]}),
        Value::Null,
    ] {
        assert!(!dropped(200, &body));
    }
    for status in [401, 403, 429, 500] {
        assert!(!dropped(
            status,
            &json!({"error":{"code":"invalid_tool_call"}})
        ));
    }
}
#[test]
fn integrated_policy() {
    use crate::checker::{contract_from, submit_problems};
    for bad in [
        Value::Null,
        json!({"max_findings":-1}),
        json!({"unknown":0}),
    ] {
        assert!(contract_from(&json!({"checks":bad})).is_err());
    }
    let c = contract_from(&json!({"checks":{"max_findings":0,"memory_ids":["ref_1"]}})).unwrap();
    let mut a = json!({"summary":"memory ref_1: confirmed","findings":[]});
    assert!(submit_problems(&mut a, &c, &BTreeMap::new()).is_empty());
    a["findings"] = json!([{}]);
    assert!(!submit_problems(&mut a, &c, &BTreeMap::new()).is_empty());
}
#[test]
fn output_limit() {
    for (native, name) in [(true, "answer_submit"), (false, "answer.submit")] {
        assert!(is_cut_submit(name, "length"));
        assert!(!is_cut_submit(name, "stop"));
        let msg = cut_submit_observation(native, 6000, answer_budget_bytes(2048, 6000));
        assert!(msg.contains(name) && msg.contains("4096"));
    }
    assert!(!is_cut_submit("fs.read", "length"));
    assert_eq!(answer_budget_bytes(-1, 8000), 4000);
}
#[test]
fn limits_and_references() {
    let a = json!({"summary":"Memory ref-10: confirmed","findings":[{}]});
    for rule in [
        json!({"max_findings":0}),
        json!({"max_findings":-1}),
        json!({"memory_ids":["ref-1"]}),
        json!({"memory_ids":"ref-10"}),
        Value::Null,
    ] {
        assert!(!submit_problems(&a, &rule).is_empty(), "{rule}");
    }
    assert!(submit_problems(&a, &json!({"max_findings":1,"memory_ids":["ref-10"]})).is_empty());
}
#[test]
fn dates_and_deadlines() {
    let rules = json!({"deliverable":true,"full":[[2028,2,29]],"deadlines":[{"source":"S1","end":[2028,2,29],"open":[[2028,2,28]],"fact":"still open"}]});
    assert!(submit_problems(&json!({"summary":"Due February 29, 2028."}), &rules).is_empty());
    for s in [
        "Due February 29, 2027.",
        "Due March 3, 2028.",
        "The deadline of February 29, 2028 has passed.",
    ] {
        assert!(
            !submit_problems(&json!({"summary":s}), &rules).is_empty(),
            "{s}"
        );
    }
}
fn fixture() -> (Value, BTreeMap<String, String>, Value) {
    (
        json!({"version":1,"source":"S1","fields":["colour"],"full_dates":[],"term_ends":[],"term_counts":[]}),
        BTreeMap::from([("S1".into(), "sample.txt".into())]),
        json!({"fields":[{"field":"colour","value":"blue","section":"1","quote":"The colour is blue.","stated":true}]}),
    )
}
const TEXT: &str = "The colour is blue.";
#[test]
fn exact_source() {
    let (c, s, a) = fixture();
    let r = RecordContract::parse(&c, &s).unwrap();
    assert!(r.problems(&mut a.clone(), Some(TEXT)).is_empty());
    for source in [None, Some("The colour is red.")] {
        assert!(!r.problems(&mut a.clone(), source).is_empty());
    }
    for (k, v) in [
        ("stated", json!(false)),
        ("value", json!("red")),
        ("quote", json!("invented")),
        ("field", json!("other")),
        ("section", json!("")),
    ] {
        let mut b = a.clone();
        b["fields"][0][k] = v;
        assert!(!r.problems(&mut b, Some(TEXT)).is_empty(), "{k}");
    }
}
#[test]
fn reject_invalid_contracts() {
    let (c, s, _) = fixture();
    for (k, v) in [
        ("source", json!("S2")),
        ("version", json!(3)),
        ("fields", json!(["x", "x"])),
        ("fields", json!([])),
    ] {
        let mut b = c.clone();
        b[k] = v;
        assert!(RecordContract::parse(&b, &s).is_err());
    }
}
#[test]
fn defined_fields_and_coverage() {
    let (mut c, s, mut a) = fixture();
    c["version"] = json!(2);
    c["defined_fields"] = json!(["colour"]);
    c["sections"] = json!(["1", "2"]);
    let r = RecordContract::parse(&c, &s).unwrap();
    assert!(r.problems(&mut a, Some(TEXT)).is_empty());
    assert_eq!(a["summary"], "Sections in no field: 2");
    a["fields"][0]["value"] = json!("red");
    assert!(!r.problems(&mut a, Some(TEXT)).is_empty());
}
#[test]
fn malformed_policy_is_rejected() {
    let a = json!({"summary":"[[days until March 5, 2028]]"});
    for v in [
        json!({"as_of":[2028,13,1]}),
        json!({"full":[[2027,2,29]]}),
        json!({"deadlines":[{}]}),
        json!({"max_finding":1}),
        json!({"deliverable":"false"}),
    ] {
        assert!(!submit_problems(&a, &v).is_empty(), "{v}");
    }
    let (mut c, s, _) = fixture();
    c["full_dates"] = json!([[2027, 2, 29]]);
    assert!(RecordContract::parse(&c, &s).is_err());
}
