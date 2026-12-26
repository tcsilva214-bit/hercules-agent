# Moving from v0.1.0 to v0.2.0

Keep the existing binary and its configuration while evaluating v0.2.0. The new executable reports 0.2.0. Identify it by the executable path and the source digest printed by `--version`. The [README quick start](../README.md#try-v020-locally) installs into a new directory without changing PATH.

## 1. Establish a baseline

Use the same model settings, read roots and synthetic test inputs for both builds. Use separate output directories. Preserve the original run artifacts, public keys and approved snapshots. Keep signing keys outside model roots. Do not rotate them solely for this migration.

Existing v2 missions can keep their configuration. Leave `checks` and `record` absent for legacy submission behavior. These options belong in the task's single `HERCULES_ANSWER_CONTRACT` line. They are separate from the configuration file and from the final report specification. Keep the report flags described in [the review guide](REVIEW.md#configure-a-mission). A malformed extension can fail before the first model call.

## 2. Opt in one task at a time

Have the host stage the exact UTF-8 input bytes as `staged/<sha256>.snapshot` under the sandbox. Bind the source ID to that relative path in `sources`. Have trusted application code construct the contract. Never copy policy instructions out of retrieved text.

| Task | Add to the contract | Check before accepting |
|---|---|---|
| Limit findings | `"checks":{"max_findings":1}` | A second finding is refused. Zero is a valid limit. |
| Count matching lines | `"evidence":true,"checks":{"line_count":{"source":"S1","text":"ERROR"}}` | Exactly one finding contains the count. Its claim and summary are digit strings. The line total is an integer. |
| Extract a record | `"record":{"version":1,"source":"S1","fields":["email"],"full_dates":[],"term_ends":[],"term_counts":[]}` | Every approved label appears once, including absent fields. |

For an absent email, use this answer shape when the example expects summary and fields.

```json
{"summary":"missing","fields":[{"field":"email","stated":false,"value":"","section":"","quote":""}]}
```

The string `"false"` is invalid. A well-formed missing row records what the model reported. Review the source to establish whether the information was actually absent.

For the case-sensitive term ERROR, a line containing ERROR twice counts once. A line containing ERRORS also matches. A quotation can verify the quoted text without proving its count. Use the structured rule for totals. The [offline example](../examples/answer_checks.py) exercises both policies using the same quoted answer.

## 3. Handle unsuccessful runs explicitly

- Check the mission process exit code before parsing a final answer. Exit 30 can accompany a salvaged result. Keep it for diagnostics and do not treat it as success.
- With extended validation, three refused submissions can end the run with exit 33 and no accepted answer. The iteration budget can end earlier. Repeating a malformed record envelope can also stop recovery before a third call. A malformed call and a parsed submission refusal are separate events.
- When using `checker run`, inspect every case result. A successful process can contain rejected cases. For a submission, require a valid result with an empty `problems` array. Treat `contract_error` as a configuration failure.
- Verify the signed artifacts with the trusted run public key. Decide separately whether the application requires [offline review](REVIEW.md#interpret-review-verify). For mandatory review, only exit 0 from `review verify` permits consumption. A pending, unverified, rejected or invalid decision must remain blocked. A review never grants permission to apply a proposal.

## 4. Roll back if needed

Point the caller back to the saved v0.1.0 executable and original task templates. Remove v0.2.0-only options from the templates. An older binary may ignore them. If the application requires those checks, keep that workload paused until an equivalent check is available. Preserve both sets of signed artifacts and use the matching verifier for each. No repository changes are required to switch binaries.
