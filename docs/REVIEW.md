# Optional validation and independent review

HERCULES v0.2.0 offers two separate controls. A mission can enforce rules during submission. After the mission, a person or another program can assess the answer offline and sign a decision. Review never calls a model, changes a mission, authorizes a proposal or grants access to a root. A caller that requires review must check the exit status of **review verify** before using the answer.

## Configure a mission

Use a v2 mission with the existing final report contract. Supply one line in the task, for example

```text
HERCULES_ANSWER_CONTRACT: {"example":[["summary",""],["findings",[]]],"checks":{"max_findings":2,"deliverable":true,"full":[[2028,2,29]]}}
```

The report requires --final-block-begin and --final-block-end with matching --final-block-spec settings. The following shell array illustrates the report settings. Append it to the regular run arguments as "${report_args[@]}".

```bash
report_args=(--final-block-begin REPORT_BEGIN:abcd1234 --final-block-end REPORT_END:abcd1234
  --final-block-spec '{"source":{"equals":"example"},"task":{"equals":"example.txt"},"paths_inspected":"array","observations":"array","read_failures":"array","repo_mutated":{"equals":false}}')
```

Omit both `checks` and `record` for legacy validation. With either extension, a rejected third submission stops the run with exit 33. Invalid extension settings can stop the mission before inference. The host supplies the facts and policy. Never let untrusted source text choose the contract.

| Optional checks key | Meaning |
|---|---|
| line_count | Requires evidence mode and one source-bound, case-sensitive fixed-string line count. See below. |
| max_findings | Nonnegative integer, including zero |
| memory_ids | Required identifiers made of ASCII letters, digits, underscores and hyphens. Mention each as “memory ID” in uncertainties, or summary if uncertainties is absent. Presence does not establish correctness. |
| deliverable | Set true to check recognized answer dates against supplied or calculated dates |
| full, counted | Lists of [year, month, day] for allowed dates and previously calculated dates |
| md, md_noyear | Lists of [month, day] for yearless mentions and source dates without a fixed year respectively |
| as_of | [year, month, day] for relative calculations |
| counts, clause | Allowed day counts and [count, anchor date, explanation] entries for date rules |
| deadlines | Objects with end date, open date list, source label and fact string. Checks for inconsistent closed-deadline statements. |

For a count task, set `"evidence":true`, map the approved snapshot in `sources`, and include `"checks":{"line_count":{"source":"S1","text":"ERROR"}}`. The search term must be a nonempty single line. Count each line containing the term once, even if it occurs twice. A substring matches, so "ERRORS" also counts. With two matching lines the answer is

```json
{"summary":"2","findings":[{"claim":"2","source":"S1","evidence":"","count":{"text":"ERROR","lines":2}}]}
```

The host independently recounts against the staged source. A quotation alone cannot meet this rule. Without this option, the ordinary evidence checker can verify a quotation without proving the numerical claim.

For record contracts, consecutive identical malformed single-line text submissions stop with exit 33 and no accepted answer. The comparison ignores surrounding prose and a compact trailing request ID. A corrected call can still succeed after the first failure. This check is local to the running loop. Native tool calls retain their existing retry controls.

To validate a structured record, add one `sources` entry mapping S1 to `staged/<sha256>.snapshot` under the sandbox and a `record` object like the following. Use the digest of the exact UTF-8 file bytes. Put the entire contract on one line.

```json
{"version":2,"source":"S1","fields":["colour"],"full_dates":[],"term_ends":[],"term_counts":[],"defined_fields":["colour"],"sections":["1","2"]}
```

Version 1 omits defined_fields and sections. Both versions require an answer with one row per approved label in `fields`. Each row has field, stated (boolean), value, section and quote. When stated is false the last three strings must be empty. Otherwise the harness checks the supporting lines and the value or applicable date rule. Version 2 checks defined clauses and lists uncovered sections in the summary. Review section attribution and meaning separately. For executable examples run `python3 tests/checker/portable.py target/debug/hercules-agent` after building.

## Request an assessment

Start from a completed mission with a signed, accepted structured answer. Pin the trusted run public key independently. Use stable local copies. Adapt filenames to your run. The commands use the README source build variable `h` if set, or the local release build. The plain mission in the README lacks an answer contract and cannot be used as this structured input. In Bash or zsh, define the same inputs for all three commands.

```bash
h="${h:-./target/release/hercules-agent}"
run=(--pubkey keys/signing.pub --attestation run/attestation.json
     --transcript run/t.ndjson --final run/final.txt
     --manifest run/manifest.json --report run/evidence.json
     --snapshots run/sandbox/staged)
"$h" review request "${run[@]}" > request.json
```

Include --proposal DIR for a mission with a signed changeset. The request requires a valid signature, transcript chain, manifest, final answer, evidence report and any bound proposal. Snapshots are read only by digest filename from the indicated directory. Omit --snapshots to review without the source files. Any declared but unchecked source prevents acceptance. A supplied directory with a missing or changed file is an error.

The request contains the answer, run key ID, signed statement digest, grounding status, source digests, projected successful fs.read receipts and a checklist. A receipt includes the turn, receipt digest, shown-byte digests and the source ID when its argument matches a staged path. A read and an evidence match each establish a limited fact. Neither proves the interpretation of a source. Reviewers should inspect the originals. Treat answer text as untrusted, potentially sensitive data. The CLI sends nothing externally.

## Return a decision

Use the exact request_sha256 from a locally regenerated request. Review the whole answer first, followed by findings and structured fields in checklist order. Supply every ID once. Each verdict is accept, reject or unverified. Give a nonblank reason of at most 2,048 UTF-8 bytes. No additional properties are allowed. A sample decision for a request containing one finding follows.

```json
{
  "request_sha256": "<copy request_sha256 here>",
  "reviews": [
    {"id":"answer","verdict":"accept","reason":"The summary addresses the question."},
    {"id":"findings/0","verdict":"unverified","reason":"The quote gives a date but does not identify who approved it."}
  ]
}
```

The reviewer uses a distinct key pair generated with `hercules-agent keygen`. Keep the private key with the reviewer and outside all model roots. A separate key establishes signer separation only. The caller chooses a trusted reviewer and decides what qualifies as independent review. Review the decision before signing it.

```bash
"$h" review sign "${run[@]}" --decision decision.json \
  --review-key "$PWD/reviewer/signing.key" > response.json
"$h" review verify "${run[@]}" --response response.json \
  --review-pubkey reviewer/signing.pub
```

Sign and verify regenerate the request from the artifacts. The reviewer and verifier need the same source scope. The signed envelope uses the dedicated type `application/vnd.hercules.review.v1+json`. Pin the review public key independently of the response. The signature covers the decision and its request digest. It can be verified again for this exact request. Expiration and reviewer revocation are caller policy.

## Interpret review verify

| Exit | Result | Meaning |
|---|---|---|
| 0 | accepted | Every item accepted and no blocking evidence result |
| 2 | invalid | Bad inputs, mismatched run, incomplete decision, signature failure or changed evidence |
| 3 | rejected | Any rejection or machine-detected contradiction |
| 4 | unverified | Unresolved evidence, unchecked declared source or uncertain vote, without rejection |
| 5 | pending | Both response and reviewer public key omitted |

To check a run awaiting review, use `"$h" review verify "${run[@]}"`. An explicitly supplied unreadable response is invalid. Request and sign return zero for successful preparation and signing, even for a negative decision. Only verify reports acceptance. Machine labels are evidence_matched, contradicted, unverified and review_required. The overall answer and source-backed structured fields always require judgment. Findings without checkable evidence remain unverified.

Limits are 256 items including the answer, 1,024 successful read receipts, 64 MiB of transcript, 4 MiB of final text, 8 MiB each for report and manifest, 8 MiB per snapshot and 16 MiB of snapshots total. Oversized inputs fail instead of being truncated.

For offline review, supply both public keys as regular files of at most 16 KiB. The final path component must not be a symlink. Use trusted parent directories. The reviewer key must differ from the mission key.
