//! Pure recovery decisions. The caller owns turn accounting and execution.
use crate::agent_loop::MAX_CONSECUTIVE_MALFORMED;
use serde_json::Value;

pub fn dropped(status: u16, body: &Value) -> bool {
    matches!(status, 200 | 400 | 422)
        && body.get("choices").is_none()
        && body.get("tool_calls").is_none()
        && matches!(
            body["error"]["code"].as_str(),
            Some("invalid_tool_call" | "incomplete_tool_call")
        )
}

pub fn retry_count(previous: u64, turns_left: u64) -> Option<u64> {
    let n = previous.saturating_add(1);
    (turns_left > 0 && n < MAX_CONSECUTIVE_MALFORMED).then_some(n)
}

pub fn answer_budget_bytes(num_predict: i64, cut_bytes: usize) -> u64 {
    if num_predict > 0 {
        (num_predict as u64) * 2
    } else {
        (cut_bytes as u64 / 2).max(1000)
    }
}
pub fn is_cut_submit(content: &str, done_reason: &str) -> bool {
    done_reason == "length"
        && (content.contains("answer_submit") || content.contains("answer.submit"))
}

pub fn cut_submit_observation(native: bool, cut_bytes: usize, budget: u64) -> String {
    let tool = if native {
        "answer_submit"
    } else {
        "answer.submit"
    };
    format!(
        "[SYNTHETIC_OBSERVATION] ANSWER_CUT_OFF: your {tool} was cut off at the output limit after {cut_bytes} bytes, so it could not be read or checked. Submit again now with {tool}, shorter: keep the answer object under {budget} bytes: one sentence per finding, one-line evidence quotes, no working shown, nothing repeated from the files."
    )
}

/// Ignore surrounding prose and a trailing envelope ID when comparing failed record calls.
pub fn repeated_record(previous: &mut Option<String>, bad: Option<&String>) -> bool {
    let current = bad.and_then(|s| s.lines().find_map(|l| l.trim().strip_prefix("TOOL_REQUEST:")))
        .map(|line| line.rsplit_once(",\"request_id\":").map_or(line, |(body, _)| body).trim().to_owned());
    let repeated = current.is_some() && *previous == current;
    *previous = current;
    repeated
}
