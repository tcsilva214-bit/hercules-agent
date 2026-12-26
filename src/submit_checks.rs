//! Check an answer against host-supplied rules without reading files.
use crate::py;
use crate::py::re::{Match, Regex, I, NONE};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MW: &str = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)";
const COUNT_SKIP: [&str; 2] = ["evidence", "quote"];

pub(crate) type Ymd = (i64, i64, i64);

struct Pats {
    /// (kind, pattern, [group of the month name, of the month number, of the day, of the year]); 0 = none.
    dates: Vec<(&'static str, Regex, [usize; 4])>,
    range_gap: Regex,
    count_token: Regex,
    until_token: Regex,
    before_after: Regex,
    counted: Regex,
    closed: Regex,
    open: Regex,
    sentence_end: Regex,
}

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| Pats {
        dates: vec![
            ("mdy", Regex::must(&format!(r"\b{MW}\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?\b(?![\d:%.]\d)(?:,?\s+((?:19|20)\d{{2}})\b)?"), I), [1, 0, 2, 3]),
            ("dmy", Regex::must(&format!(r"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+{MW}\.?,?\s+((?:19|20)\d{{2}})\b"), I), [2, 0, 1, 3]),
            ("num", Regex::must(r"(?<![\w/.])(\d{1,2})/(\d{1,2})/((?:19|20)\d{2}|\d{2})(?![\d/])", NONE), [0, 1, 2, 3]),
            ("iso", Regex::must(r"(?<!\d)((?:19|20)\d{2})-(\d{2})-(\d{2})(?!\d)", NONE), [0, 2, 3, 1]),
        ],
        range_gap: Regex::must("^\\s*(?:and|to|through|thru|until|-|\u{2013}|\u{2014})\\s*$", I),
        count_token: Regex::must(r"\[\[\s*(\d{1,4})\s+(?:calendar\s+)?days?\s+(before|after)\s+([^\[\]\n]{4,40}?)\s*\]\]", I),
        until_token: Regex::must(r"\[\[\s*days?\s+(?:left\s+|remaining\s+)?(?:until|to)\s+([^\[\]\n]{4,60}?)\s*\]\]", I),
        before_after: Regex::must(r"^\s*(\d{1,4})\s+(?:calendar\s+)?days?\s+(before|after)\s+([^\n]+?)\s*$", I),
        counted: Regex::must(
            &format!(r"\b((?:{}) \d{{1,2}}, (?:19|20)\d{{2}}) \((\d{{1,4}}) days (before|after) ([^()\n]{{4,40}})\)", MONTH_NAMES.join("|")),
            NONE,
        ),
        closed: Regex::must(r"\b(?:closed|passed|expired|lapsed|elapsed|too late)\b", I),
        open: Regex::must(r"\b(?:by|until|through|before|closes|close|open|opens|due|remains?)\b", I),
        sentence_end: Regex::must(r"(?<=[.;!?])\s+|\n", NONE),
    })
}

fn month_of(abbr: &str) -> Option<i64> {
    Some(match abbr {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    })
}

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn group(m: &Match, t: &[char], i: usize) -> Option<String> {
    if i == 0 {
        None
    } else {
        m.group(t, i)
    }
}

/// `[(year or None, month, day, raw)]` in text order.
pub fn find_dates(text: &str) -> Vec<(Option<i64>, i64, i64, String)> {
    let t = chars(text);
    let mut hits: Vec<(Option<i64>, i64, i64, String, usize, usize)> = Vec::new();
    for (kind, rx, g) in &pats().dates {
        for m in rx.find_iter(&t) {
            let mon = group(&m, &t, g[0]);
            if let Some(mn) = &mon {
                if !mn.chars().next().map(char::is_uppercase).unwrap_or(false) {
                    continue; // "may 12 people" is not a date
                }
            }
            let y = group(&m, &t, g[3]);
            if *kind == "num" {
                if let Some(ys) = &y {
                    if py::len(ys) == 2 && m.start > 0 && t[m.start - 1] == '-' {
                        continue; // "08-07/08/09" is a run of days
                    }
                }
            }
            let month = match &mon {
                Some(mn) => match month_of(&py::lower(mn).chars().take(3).collect::<String>()) {
                    Some(v) => v,
                    None => continue,
                },
                None => py::int_of_digits(&group(&m, &t, g[1]).unwrap_or_default()) as i64,
            };
            let year = y.map(|ys| {
                let v = py::int_of_digits(&ys) as i64;
                if py::len(&ys) == 2 {
                    2000 + v
                } else {
                    v
                }
            });
            let day = py::int_of_digits(&group(&m, &t, g[2]).unwrap_or_default()) as i64;
            hits.push((
                year,
                month,
                day,
                m.group(&t, 0).unwrap_or_default(),
                m.start,
                m.end,
            ));
        }
    }
    hits.sort_by(|a, b| a.4.cmp(&b.4).then(b.5.cmp(&a.5)));
    let mut out: Vec<(Option<i64>, i64, i64, String, usize, usize)> = Vec::new();
    let mut last_end: i64 = -1;
    for h in hits {
        if h.4 as i64 >= last_end {
            last_end = h.5 as i64;
            out.push(h);
        }
    }
    for i in 0..out.len() {
        if out[i].0.is_none() && i + 1 < out.len() && out[i + 1].0.is_some() {
            let gap: String = t[out[i].5..out[i + 1].4].iter().collect();
            if pats().range_gap.is_match(&gap) {
                out[i].0 = out[i + 1].0;
            }
        }
    }
    out.into_iter()
        .filter(|h| (1..=12).contains(&h.1) && (1..=31).contains(&h.2))
        .map(|h| (h.0, h.1, h.2, h.3))
        .collect()
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_days(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
    }
}

pub fn date_exists(y: Option<i64>, m: i64, d: i64) -> bool {
    d <= month_days(y.unwrap_or(2024), m)
}

fn strip_chars<'a>(s: &'a str, set: &[char]) -> &'a str {
    s.trim_matches(|c| set.contains(&c))
}

/// (y, m, d) when text is exactly one real date written with its year, else None.
pub fn one_date(text: &str) -> Option<Ymd> {
    let hits = find_dates(text);
    if hits.len() != 1 {
        return None;
    }
    let (y, m, d, raw) = &hits[0];
    let y = (*y)?;
    if !date_exists(Some(y), *m, *d)
        || strip_chars(raw, &[' ', '.', ',']) != strip_chars(text, &[' ', '.', ','])
    {
        return None;
    }
    Some((y, *m, *d))
}

/// A whole counted-date token and its written basis.
pub(crate) fn single_count_token(text: &str) -> Option<(i64, String, Ymd)> {
    let (chars, m) = pats().count_token.match_start(text)?;
    if m.end != chars.len() {
        return None;
    }
    let n = py::int_of_digits(&m.group(&chars, 1)?) as i64;
    let way = py::lower(&m.group(&chars, 2)?);
    let start = one_date(&m.group(&chars, 3)?)?;
    Some((n, way, start))
}

/// Days since 1970-01-01 (proleptic Gregorian), as Python's date arithmetic counts them.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> Ymd {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

fn valid(day: Ymd) -> bool {
    (1..=9999).contains(&day.0)
        && (1..=12).contains(&day.1)
        && day.2 >= 1
        && day.2 <= month_days(day.0, day.1)
}

/// The date n days before/after anchor, or None (Python's ValueError / OverflowError).
pub fn counted(n: i64, way: &str, anchor: Option<Ymd>) -> Option<Ymd> {
    let a = anchor?;
    if !(0 < n && n <= 3660) || !valid(a) {
        return None;
    }
    let delta = if py::lower(way) == "after" { n } else { -n };
    let got = civil_from_days(days_from_civil(a.0, a.1, a.2) + delta);
    valid(got).then_some(got)
}

pub fn date_words(day: Ymd) -> String {
    format!("{} {}, {}", MONTH_NAMES[(day.1 - 1) as usize], day.2, day.0)
}

fn diff_days(a: Ymd, b: Ymd) -> i64 {
    days_from_civil(a.0, a.1, a.2) - days_from_civil(b.0, b.1, b.2)
}

/// How far target is from the as-of date, in words (BRIDGE_DATES_V2).
pub fn days_from(target: Ymd, as_of: Ymd) -> String {
    let n = diff_days(target, as_of);
    let base = date_words(as_of);
    if n > 0 {
        format!("{} day{} from {}", n, if n == 1 { "" } else { "s" }, base)
    } else if n < 0 {
        format!(
            "{} day{} before {}",
            -n,
            if n == -1 { "" } else { "s" },
            base
        )
    } else {
        format!("the as-of date, {base}")
    }
}

fn until_target(inner: &str) -> Option<Ymd> {
    if let Some(one) = one_date(inner) {
        return Some(one);
    }
    let (t, m) = pats().before_after.match_start(inner)?;
    let n = py::int_of_digits(&m.group(&t, 1)?) as i64;
    counted(n, &m.group(&t, 2)?, one_date(&m.group(&t, 3)?))
}

/// `rx.sub(f, s)`: every non-overlapping match, left to right, replaced by f's text.
fn sub_all(rx: &Regex, s: &str, f: &dyn Fn(&Match, &[char]) -> String) -> String {
    let t = chars(s);
    let mut out = String::new();
    let mut last = 0;
    for m in rx.find_iter(&t) {
        out.extend(&t[last..m.start]);
        out.push_str(&f(&m, &t));
        last = m.end;
    }
    out.extend(&t[last..]);
    out
}

/// The answer with every countable [[...]] replaced as the bridge's count_dates replaces it.
pub fn count_tokens(answer: &Value, as_of: Option<Ymd>) -> Value {
    fn sub(m: &Match, t: &[char]) -> String {
        let n = py::int_of_digits(&m.group(t, 1).unwrap_or_default()) as i64;
        let way = m.group(t, 2).unwrap_or_default();
        let anchor = m.group(t, 3).unwrap_or_default();
        match counted(n, &way, one_date(&anchor)) {
            None => m.group(t, 0).unwrap_or_default(),
            Some(got) => format!(
                "{} ({} days {} {})",
                date_words(got),
                n,
                py::lower(&way),
                py::strip(&anchor)
            ),
        }
    }
    fn walk(o: &Value, key: Option<&str>, as_of: Option<Ymd>) -> Value {
        match o {
            Value::String(s) => {
                if key.map(|k| COUNT_SKIP.contains(&k)).unwrap_or(false) {
                    return o.clone();
                }
                let until = |m: &Match, t: &[char]| -> String {
                    let target = match as_of {
                        Some(_) => until_target(py::strip(&m.group(t, 1).unwrap_or_default())),
                        None => None,
                    };
                    match (target, as_of) {
                        (Some(tg), Some(a)) => days_from(tg, a),
                        _ => m.group(t, 0).unwrap_or_default(),
                    }
                };
                let first = sub_all(&pats().until_token, s, &until);
                Value::String(sub_all(&pats().count_token, &first, &sub))
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), walk(v, Some(k), as_of)))
                    .collect::<Map<String, Value>>(),
            ),
            Value::Array(a) => Value::Array(a.iter().map(|v| walk(v, key, as_of)).collect()),
            _ => o.clone(),
        }
    }
    walk(answer, None, as_of)
}

pub fn strings(obj: &Value, skip: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    fn go(o: &Value, skip: &[&str], out: &mut Vec<String>) {
        match o {
            Value::String(s) => out.push(s.clone()),
            Value::Object(m) => {
                for (k, v) in m {
                    if !skip.contains(&k.as_str()) {
                        go(v, skip, out);
                    }
                }
            }
            Value::Array(a) => {
                for v in a {
                    go(v, skip, out);
                }
            }
            _ => {}
        }
    }
    go(obj, skip, &mut out);
    out
}

fn int(v: &Value) -> i64 {
    v.as_i64()
        .unwrap_or_else(|| v.as_f64().map(|f| f.trunc() as i64).unwrap_or(0))
}

pub(crate) fn triple(v: &Value) -> Option<Ymd> {
    match v.as_array().map(Vec::as_slice) {
        Some([a, b, c]) => Some((a.as_i64()?, b.as_i64()?, c.as_i64()?)).filter(|d| valid(*d)),
        _ => None,
    }
}

fn pair(v: &Value) -> Option<(i64, i64)> {
    match v.as_array().map(Vec::as_slice) {
        Some([a, b]) => Some((int(a), int(b))),
        _ => None,
    }
}

fn list<'a>(rules: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    rules
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Date checks for this one answer, after the bridge's own counting.
pub fn date_problems(answer: &Value, rules: &Map<String, Value>) -> Vec<String> {
    let as_of = match rules.get("as_of") {
        Some(v) if py::truthy(v) => triple(v),
        _ => None,
    };
    let resolved = count_tokens(answer, as_of);
    let text = strings(&resolved, &["uncertainties"]).join("\n");
    let t = chars(&text);
    let mut problems = Vec::new();
    for m in pats().count_token.find_iter(&t) {
        problems.push(format!(
            "the bridge could not count {}; write [[N days before <date>]] or [[N days after <date>]] with one date and its year",
            m.group(&t, 0).unwrap_or_default()
        ));
    }
    for m in pats().until_token.find_iter(&t) {
        problems.push(format!(
            "the bridge could not count {}; it needs one date with its year and an as-of date in the request (\"as of <date>\" or \"today is <date>\")",
            m.group(&t, 0).unwrap_or_default()
        ));
    }
    let full: HashSet<Ymd> = list(rules, "full").iter().filter_map(triple).collect();
    let md: HashSet<(i64, i64)> = list(rules, "md").iter().filter_map(pair).collect();
    let md_noyear: HashSet<(i64, i64)> = list(rules, "md_noyear").iter().filter_map(pair).collect();
    let counts: HashSet<i64> = list(rules, "counts").iter().map(int).collect();
    let mut clause: HashMap<(i64, Ymd), String> = HashMap::new();
    for c in list(rules, "clause") {
        if let Some([n, s, why]) = c.as_array().map(Vec::as_slice) {
            if let Some(s) = triple(s) {
                clause.insert((int(n), s), py::str_of(why)); // a dict comprehension keeps the last
            }
        }
    }
    let mut done: HashSet<Ymd> = list(rules, "counted").iter().filter_map(triple).collect();
    let mut refused: HashMap<Ymd, String> = HashMap::new();
    for s in strings(&resolved, &[]) {
        let st = chars(&s);
        for m in pats().counted.find_iter(&st) {
            let n = py::int_of_digits(&m.group(&st, 2).unwrap_or_default()) as i64;
            let start = one_date(&m.group(&st, 4).unwrap_or_default());
            let Some(start) = start else { continue };
            if !counts.contains(&n) || !full.contains(&start) {
                continue;
            }
            let way = m.group(&st, 3).unwrap_or_default();
            let got = counted(n, &way, Some(start));
            let shown = one_date(&m.group(&st, 1).unwrap_or_default());
            match (got, shown) {
                (Some(g), Some(sh)) if g == sh => {
                    let why = if py::lower(&way) == "before" {
                        clause.get(&(n, start)).cloned()
                    } else {
                        None
                    };
                    match why {
                        Some(w) if !w.is_empty() => {
                            refused.entry(sh).or_insert(w);
                        }
                        _ => {
                            done.insert(sh);
                        }
                    }
                }
                _ => continue,
            }
        }
    }
    refused.retain(|k, _| !done.contains(k));
    let done_md: HashSet<(i64, i64)> = done.iter().map(|d| (d.1, d.2)).collect();
    let deliverable = rules.get("deliverable").map(py::truthy).unwrap_or(false);
    let mut reported: HashSet<String> = HashSet::new();
    for (y, m, d, raw) in find_dates(&text) {
        if reported.contains(&raw) {
            continue;
        }
        if !date_exists(y, m, d) {
            reported.insert(raw.clone());
            problems.push(format!("date '{raw}' does not exist"));
            continue;
        }
        let allowed = match y {
            Some(yy) => full.contains(&(yy, m, d)) || md_noyear.contains(&(m, d)),
            None => md.contains(&(m, d)),
        };
        let by_bridge = match y {
            Some(yy) => done.contains(&(yy, m, d)),
            None => done_md.contains(&(m, d)),
        };
        if deliverable && !allowed && !by_bridge {
            reported.insert(raw.clone());
            let why = y.and_then(|yy| refused.get(&(yy, m, d)).cloned());
            problems.push(match why {
                Some(w) => format!("date '{raw}' is {w}"),
                None => format!("date '{raw}' is not in an approved source or the request, and the bridge did not count it"),
            });
        }
    }
    problems
}

/// A-Z to a-z and nothing else (submit_checks.ascii_lower).
pub fn ascii_lower(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

pub fn memory_problems(answer: &Value, memory_ids: &[String]) -> Vec<String> {
    let Some(o) = answer.as_object() else {
        return Vec::new();
    };
    if memory_ids.is_empty() {
        return Vec::new();
    }
    let place = if o.contains_key("uncertainties") {
        "uncertainties"
    } else {
        "summary"
    };
    let texts: Vec<String> = strings(o.get(place).unwrap_or(&Value::Null), &[])
        .iter()
        .map(|t| ascii_lower(t))
        .collect();
    let missing: Vec<&String> = memory_ids
        .iter()
        .filter(|i| {
            !texts.iter().any(|t| {
                t.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
                    .filter(|w| !w.is_empty())
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|w| w[0] == "memory" && w[1] == ascii_lower(i))
            })
        })
        .collect();
    if missing.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "\"{place}\" has no entry for memory {}: give every memory you were shown its own entry, \"memory <memory_id>: confirmed by <S# line N> | contradicted by <S# line N> | not checkable from the approved files\", with a few words why (an unrelated memory: \"not checkable from the approved files: unrelated\")",
        missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
    )]
}

pub fn findings_problems(answer: &Value, max_findings: Option<&Value>) -> Vec<String> {
    let Some(limit) = max_findings else {
        return Vec::new();
    };
    let Some(o) = answer.as_object() else {
        return Vec::new();
    };
    let Some(limit) = limit.as_i64().filter(|n| *n >= 0) else {
        return vec!["invalid findings limit".into()];
    };
    let n = o
        .get("findings")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0) as i64;
    if n <= limit {
        return Vec::new();
    }
    vec![format!(
        "the answer has {n} findings; the approved plan allows at most {limit} per task: keep the {limit} the task most needs"
    )]
}

pub fn sentences(text: &str) -> Vec<String> {
    let t = chars(text);
    let mut out = Vec::new();
    let mut start = 0;
    for m in pats().sentence_end.find_iter(&t) {
        out.push(t[start..m.start].iter().collect::<String>());
        start = m.end;
    }
    out.push(t[start..].iter().collect::<String>());
    out.into_iter()
        .filter(|s| !py::strip(s).is_empty())
        .collect()
}

pub fn deadline_problems(answer: &Value, deadlines: Option<&Value>) -> Vec<String> {
    let rows: Vec<&Map<String, Value>> = deadlines
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_object)
                .filter(|d| d.get("open").map(py::truthy).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default();
    if rows.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for t in strings(answer, &["uncertainties", "evidence", "quote"]) {
        for s in sentences(&t) {
            if !pats().closed.is_match(&s) {
                continue;
            }
            let hits = find_dates(&s);
            let full: HashSet<Ymd> = hits
                .iter()
                .filter_map(|(y, m, d, _)| y.map(|yy| (yy, *m, *d)))
                .collect();
            let md: HashSet<(i64, i64)> = hits
                .iter()
                .filter(|h| h.0.is_none())
                .map(|(_, m, d, _)| (*m, *d))
                .collect();
            let named = |day: Ymd| full.contains(&day) || md.contains(&(day.1, day.2));
            for row in &rows {
                let Some(end) = row.get("end").and_then(triple) else {
                    continue;
                };
                let opened: Vec<Ymd> = row
                    .get("open")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(triple).collect())
                    .unwrap_or_default();
                if !(named(end) || opened.iter().any(|o| named(*o))) {
                    continue;
                }
                if opened.iter().any(|o| named(*o)) && pats().open.is_match(&s) {
                    continue;
                }
                let msg = format!(
                    "a sentence says a deadline has closed or passed, but the supplied date facts say {}'s {}: \"{}\"",
                    py::str_of(row.get("source").unwrap_or(&Value::Null)),
                    py::str_of(row.get("fact").unwrap_or(&Value::Null)),
                    py::head(&py::ws(&s), 200)
                );
                if !out.contains(&msg) {
                    out.push(msg);
                }
            }
        }
    }
    out
}

fn date_list(v: &Value) -> bool {
    v.as_array()
        .is_some_and(|a| a.iter().all(|d| triple(d).is_some()))
}

pub fn validate_rules(rules: &Value) -> Result<Vec<String>, String> {
    let r = rules.as_object().ok_or("expected a checks object")?;
    for (key, value) in r {
        let valid_rule = match key.as_str() {
            "line_count" => value.as_object().is_some_and(|o| o.len() == 2
                && value["source"].is_string()
                && value["text"].as_str().is_some_and(|s| !s.is_empty() && !s.contains(['\r', '\n']))),
            "deliverable" => value.is_boolean(),
            "as_of" => triple(value).is_some(),
            "full" | "counted" => date_list(value),
            "md" | "md_noyear" => value.as_array().is_some_and(|a| {
                a.iter().all(|v| {
                    pair(v)
                        .is_some_and(|(m, d)| v[0].is_i64() && v[1].is_i64() && valid((2000, m, d)))
                })
            }),
            "counts" => value
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_i64)),
            "clause" => value.as_array().is_some_and(|a| {
                a.iter().all(|v| {
                    v.as_array().is_some_and(|row| {
                        row.len() == 3
                            && row[0].is_i64()
                            && triple(&row[1]).is_some()
                            && row[2].is_string()
                    })
                })
            }),
            "deadlines" => value.as_array().is_some_and(|a| {
                a.iter().all(|v| {
                    triple(&v["end"]).is_some()
                        && date_list(&v["open"])
                        && v["source"].is_string()
                        && v["fact"].is_string()
                })
            }),
            "memory_ids" => true,
            "max_findings" => value.as_i64().is_some_and(|n| n >= 0),
            _ => false,
        };
        if !valid_rule {
            return Err(format!("invalid submission rule {key}"));
        }
    }
    let ids = match r.get("memory_ids") {
        None => vec![],
        Some(Value::Array(a))
            if a.iter().all(|v| {
                v.as_str().is_some_and(|s| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                })
            }) =>
        {
            a.iter().map(py::str_of).collect()
        }
        _ => return Err("invalid reference list".into()),
    };
    Ok(ids)
}

/// Submission checks: every reason these checks reject the answer, in order.
pub fn submit_problems(answer: &Value, rules: &Value) -> Vec<String> {
    let (Some(_), Some(r)) = (answer.as_object(), rules.as_object()) else {
        return vec!["expected answer and rules objects".into()];
    };
    if answer.get("findings").is_some_and(|v| !v.is_array()) {
        return vec!["expected a findings array".into()];
    }
    let ids = match validate_rules(rules) {
        Ok(ids) => ids,
        Err(e) => return vec![e],
    };
    let mut out = date_problems(answer, r);
    out.extend(memory_problems(answer, &ids));
    out.extend(findings_problems(answer, r.get("max_findings")));
    out.extend(deadline_problems(answer, r.get("deadlines")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_pattern_compiles() {
        let _ = pats();
    }

    #[test]
    fn civil_round_trip() {
        for (y, m, d) in [
            (2026, 11, 30),
            (2028, 2, 29),
            (2000, 3, 1),
            (1970, 1, 1),
            (9999, 12, 31),
            (1, 1, 1),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(
            counted(90, "before", Some((2027, 2, 28))),
            Some((2026, 11, 30))
        );
        assert_eq!(
            counted(180, "before", Some((2027, 2, 28))),
            Some((2026, 9, 1))
        );
        assert_eq!(
            counted(1, "after", Some((2028, 2, 28))),
            Some((2028, 2, 29))
        );
        assert_eq!(counted(0, "after", Some((2028, 2, 28))), None);
        assert_eq!(
            days_from((2026, 11, 30), (2026, 11, 22)),
            "8 days from November 22, 2026"
        );
    }

    #[test]
    fn tokens() {
        let a = json!({"summary": "Example notice by [[90 days before February 28, 2027]], [[days until 90 days before February 28, 2027]].",
                       "findings": [{"evidence": "[[days until November 30, 2026]]"}]});
        let got = count_tokens(&a, Some((2026, 11, 22)));
        assert_eq!(got["summary"], "Example notice by November 30, 2026 (90 days before February 28, 2027), 8 days from November 22, 2026.");
        assert_eq!(
            got["findings"][0]["evidence"],
            "[[days until November 30, 2026]]"
        );
    }
}
