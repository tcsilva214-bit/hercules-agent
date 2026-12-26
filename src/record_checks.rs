//! Validate one structured record against its staged source.
use crate::checker::{quote_in, Indexed};
use crate::py::{
    self,
    re::{Regex, I, NONE},
};
use crate::submit_checks::{counted, find_dates, single_count_token, Ymd};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub(crate) struct RecordContract {
    pub source: String,
    fields: Vec<String>,
    full_dates: HashSet<Ymd>,
    term_ends: HashSet<Ymd>,
    term_counts: HashSet<i64>,
    defined_fields: HashSet<String>,
    sections: Vec<String>,
}

const NO_FIELD_PREFIX: &str = "Sections in no field:";
const CASEFOLD_OVERRIDES: &[(u32, &str)] = include!("record_casefold.rs");

fn clause_separator(c: char) -> bool {
    matches!(c, ' ' | '.' | ';' | ',' | ':')
}

fn clause_key(text: &str) -> String {
    let normalized = py::ws(text);
    let text = normalized.trim_matches(clause_separator);
    let mut result = String::with_capacity(text.len());
    let mut utf8 = [0; 4];
    for c in text.chars() {
        match CASEFOLD_OVERRIDES.binary_search_by_key(&(c as u32), |&(cp, _)| cp) {
            Ok(i) => result.push_str(CASEFOLD_OVERRIDES[i].1),
            Err(_) if c.is_ascii() => result.push(c.to_ascii_lowercase()),
            Err(_) => result.push_str(&py::lower(c.encode_utf8(&mut utf8))),
        }
    }
    result
}

// Match the bridge's greedy search for quote-backed pieces of a defined value.
fn uncovered(value: &str, quote: &str) -> Option<String> {
    let value = clause_key(value);
    let quote = clause_key(quote);
    let offsets: Vec<usize> = value
        .char_indices()
        .map(|(offset, _)| offset)
        .chain(std::iter::once(value.len()))
        .collect();
    let end = offsets.len() - 1;
    let mut at = 0;
    while at < end {
        if value[offsets[at]..offsets[at + 1]].starts_with(clause_separator) {
            at += 1;
            continue;
        }
        let mut matched = 0;
        let mut remaining = end - at;
        while matched < remaining {
            let middle = matched + (remaining - matched).div_ceil(2);
            if quote.contains(&value[offsets[at]..offsets[at + middle]]) {
                matched = middle;
            } else {
                remaining = middle - 1;
            }
        }
        if matched < 12.min(end - at) {
            return Some(py::head(&value[offsets[at]..], 100).to_string());
        }
        at += matched;
    }
    None
}

fn clause_reused(a: &str, b: &str) -> bool {
    let (a_len, b_len) = (py::len(a), py::len(b));
    let (short, long, short_len, long_len) = if a_len <= b_len {
        (a, b, a_len, b_len)
    } else {
        (b, a, b_len, a_len)
    };
    short_len > 0 && short_len * 5 >= long_len * 4 && long.contains(short)
}

fn section_number() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::must(r"(?<![\d.])(\d{1,2}(?:\.\d{1,2})?)(?!\d)", NONE))
}

fn plain_footer() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::must(
            r"\s*(?:none|\d{1,2}(?:\.\d{1,2})?(?:\s*[,;]\s*\d{1,2}(?:\.\d{1,2})?)*)\.?\s*",
            I,
        )
    })
}

struct DatePatterns {
    sentence: Regex,
    end_of_term: Regex,
    day_count: Regex,
}

fn date_patterns() -> &'static DatePatterns {
    static PATTERNS: OnceLock<DatePatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| DatePatterns {
        sentence: Regex::must(r"(?<=[.;])\s+(?=[A-Z0-9(])|\n", NONE),
        end_of_term: Regex::must(
            r"\bbefore\s+the\s+end\s+of\s+the\s+(?:(?:then[- ]current|initial|renewal)\s+)*term\b",
            I,
        ),
        day_count: Regex::must(
            r"(?:\((\d{1,4})\)|\b(\d{1,4}))\s*(?:calendar\s+|business\s+)?days?\b",
            I,
        ),
    })
}

fn dates(value: &Value) -> Option<HashSet<Ymd>> {
    value
        .as_array()?
        .iter()
        .map(crate::submit_checks::triple)
        .collect()
}

fn literal_in(value: &str, quote: &str) -> bool {
    let value = py::ws(value);
    let quote = py::ws(quote);
    quote.char_indices().any(|(at, _)| {
        let Some(tail) = quote[at..].strip_prefix(&value) else {
            return false;
        };
        if quote[..at]
            .chars()
            .next_back()
            .is_some_and(|c| py::is_word(c) || matches!(c, '.' | ',' | '-'))
        {
            return false;
        }
        let mut next = tail.chars();
        !next.next().is_some_and(|c| {
            py::is_word(c) || (matches!(c, '.' | ',') && next.next().is_some_and(py::is_digit))
        })
    })
}

impl RecordContract {
    pub(crate) fn parse(value: &Value, sources: &BTreeMap<String, String>) -> Result<Self, String> {
        let version = value["version"]
            .as_u64()
            .filter(|v| matches!(v, 1 | 2))
            .ok_or("unsupported structured record contract version")?;
        let source = value["source"]
            .as_str()
            .filter(|sid| sources.len() == 1 && sources.contains_key(*sid))
            .ok_or("a structured record must identify its one staged source")?;
        let mut fields = value["fields"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|s| !py::strip(s).is_empty())
                            .map(String::from)
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .filter(|rows| !rows.is_empty())
            .ok_or("a structured record must have its approved field labels")?;
        fields.sort_unstable();
        if fields.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("a structured record's approved field labels must be unique".into());
        }
        let mut defined_fields = HashSet::new();
        let mut sections = Vec::new();
        if version == 2 {
            let labels = value["defined_fields"]
                .as_array()
                .filter(|labels| !labels.is_empty())
                .ok_or("a version 2 record needs operator-defined fields")?;
            for label in labels {
                let label = label
                    .as_str()
                    .filter(|label| fields.iter().any(|field| field == label))
                    .ok_or("a defined field must be an approved field label")?;
                if !defined_fields.insert(label.to_string()) {
                    return Err("defined field labels must be unique".into());
                }
            }
            let numbered = value["sections"]
                .as_array()
                .ok_or("invalid structured record sections")?;
            for section in numbered {
                let section = section
                    .as_str()
                    .filter(|s| section_number().fullmatch(s))
                    .ok_or("invalid structured record section number")?;
                if sections.iter().any(|s| s == section) {
                    return Err("structured record section numbers must be unique".into());
                }
                sections.push(section.to_string());
            }
        }
        Ok(Self {
            source: source.into(),
            fields,
            full_dates: dates(&value["full_dates"]).ok_or("invalid structured record dates")?,
            term_ends: dates(&value["term_ends"]).ok_or("invalid structured record term ends")?,
            term_counts: value["term_counts"]
                .as_array()
                .and_then(|rows| rows.iter().map(Value::as_i64).collect())
                .ok_or("invalid structured record term counts")?,
            defined_fields,
            sections,
        })
    }

    pub(crate) fn has_defined_fields(&self) -> bool {
        !self.defined_fields.is_empty()
    }

    fn date_value(&self, value: &str, quote: &str) -> bool {
        let Some((n, way, start)) = single_count_token(value) else {
            return false;
        };
        if !self.full_dates.contains(&start) || counted(n, &way, Some(start)).is_none() {
            return false;
        }
        let linked = way == "before" && self.term_counts.contains(&n);
        if linked && !self.term_ends.is_empty() && !self.term_ends.contains(&start) {
            return false;
        }
        let count_rule = Regex::must(
            &format!(r"(?<!\d)(?:\({n}\)|\b{n})\s+(?:calendar\s+)?days?\s+{way}\s+"),
            I,
        );
        let p = date_patterns();
        for sentence in p.sentence.split(quote) {
            let chars: Vec<char> = sentence.chars().collect();
            if linked {
                if let Some(end) = p.end_of_term.search_from(&chars, 0) {
                    let prefix = &chars[..end.start];
                    if p.day_count.find_iter(prefix).iter().any(|m| {
                        let digits = m
                            .group(prefix, 1)
                            .or_else(|| m.group(prefix, 2))
                            .unwrap_or_default();
                        py::int_of_digits(&digits) as i64 == n
                            && !py::lower(&m.group(prefix, 0).unwrap_or_default())
                                .contains("business")
                    }) {
                        return true;
                    }
                }
            }
            for rule in count_rule.find_iter(&chars) {
                let tail: String = chars[rule.end..].iter().collect();
                if find_dates(&tail).first().is_some_and(|(y, m, d, raw)| {
                    (Some(start.0), start.1, start.2) == (*y, *m, *d) && tail.starts_with(raw)
                }) {
                    return true;
                }
                if linked && self.term_ends.contains(&start) {
                    let clause: String = chars[rule.start..].iter().collect();
                    if p.end_of_term.is_match(&clause) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(crate) fn problems(&self, answer: &mut Value, source: Option<&str>) -> Vec<String> {
        let Some(source) = source else {
            return vec![format!(
                "approved source {} is unavailable for the structured record",
                self.source
            )];
        };
        let Some(rows) = answer["fields"].as_array() else {
            return vec!["answer does not match the approved structured record".into()];
        };
        let mut actual: Vec<&str> = rows.iter().filter_map(|r| r["field"].as_str()).collect();
        actual.sort_unstable();
        if actual.len() != rows.len()
            || actual
                .iter()
                .copied()
                .ne(self.fields.iter().map(String::as_str))
        {
            return vec![
                "return every approved field exactly once with its label unchanged".into(),
            ];
        }

        let index = Indexed::new(source);
        let mut problems = Vec::new();
        for row in rows {
            let field = row["field"].as_str().unwrap();
            let (Some(value), Some(section), Some(quote), Some(stated)) = (
                row["value"].as_str(),
                row["section"].as_str(),
                row["quote"].as_str(),
                row["stated"].as_bool(),
            ) else {
                return vec!["answer does not match the approved structured record".into()];
            };
            let (value, section, quote) = (py::strip(value), py::strip(section), py::strip(quote));
            if !stated {
                if !value.is_empty() || !section.is_empty() || !quote.is_empty() {
                    problems.push(format!(
                        "{field}: absent fields must have empty value, section and quote"
                    ));
                }
            } else if value.is_empty()
                || section.is_empty()
                || quote.is_empty()
                || !py::splitlines(quote)
                    .iter()
                    .filter(|line| !py::strip(line).is_empty())
                    .all(|line| quote_in(line, &index))
            {
                problems.push(format!(
                    "{field}: provide a value, section and exact quote from {}",
                    self.source
                ));
            } else if !self.defined_fields.contains(field)
                && !literal_in(value, quote)
                && !self.date_value(value, quote)
            {
                problems.push(format!(
                    "{field}: the value must appear in its quote or follow its source's date rule"
                ));
            }
        }
        if self.has_defined_fields() && problems.is_empty() {
            problems = self.defined_problems(rows);
            if problems.is_empty() {
                let summary =
                    self.coverage_summary(rows, answer["summary"].as_str().unwrap_or_default());
                answer["summary"] = Value::String(summary);
            }
        }
        problems
    }

    fn defined_problems(&self, rows: &[Value]) -> Vec<String> {
        let stated: Vec<_> = rows
            .iter()
            .filter(|row| row["stated"] == true)
            .map(|row| {
                let quote = row["quote"].as_str().unwrap();
                let lines: Vec<_> = py::splitlines(quote)
                    .into_iter()
                    .filter(|line| !py::strip(line).is_empty())
                    .map(clause_key)
                    .collect();
                let field = row["field"].as_str().unwrap();
                (field, row["value"].as_str().unwrap(), quote, lines)
            })
            .collect();
        let mut problems = Vec::new();
        for (index, (field, value, quote, lines)) in stated.iter().enumerate() {
            if !self.defined_fields.contains(*field) {
                continue;
            }
            if let Some(missing) = uncovered(value, quote) {
                problems.push(format!("{field}: copy each clause of value word for word from its quote; not in the quote: \"{missing}\""));
            }
            for (other_index, (other, _, _, other_lines)) in stated.iter().enumerate() {
                if other_index == index
                    || (other_index < index && self.defined_fields.contains(*other))
                {
                    continue;
                }
                for line in lines.iter().filter(|line| {
                    other_lines
                        .iter()
                        .any(|other_line| clause_reused(line, other_line))
                }) {
                    problems.push(format!("{field}: the clause \"{}\" is also in {other}; a clause goes in one field only",
                        py::head(line, 100)));
                }
            }
        }
        problems
    }

    fn coverage_summary(&self, rows: &[Value], summary: &str) -> String {
        if self.sections.is_empty() {
            return summary.to_string();
        }
        let cited: HashSet<_> = rows
            .iter()
            .filter(|row| row["stated"] == true)
            .flat_map(|row| section_number().findall(row["section"].as_str().unwrap()))
            .collect();
        let missing: Vec<&str> = self
            .sections
            .iter()
            .filter(|section| !cited.contains(*section))
            .map(String::as_str)
            .collect();
        let mut result = match summary.rsplit_once(NO_FIELD_PREFIX) {
            Some((body, footer)) if plain_footer().fullmatch(footer) => {
                body.trim_end_matches(py::is_space).to_string()
            }
            Some((body, notes)) => format!("{body}Section notes:{notes}"),
            None => summary.trim_end_matches(py::is_space).to_string(),
        };
        if !missing.is_empty() {
            if !result.is_empty() {
                result.push('\n');
            }
            result.push_str(NO_FIELD_PREFIX);
            result.push(' ');
            result.push_str(&missing.join(", "));
        }
        result
    }
}
