# Sample missions for HERCULES v0.2.0

A good first mission has a small set of files, a specific question and an answer you can check. Try the [log example](#1-count-errors-in-a-log) without a model, or [run a signed mission](#run-a-signed-mission) against a folder you choose.

## 1. Count errors in a log

How many lines contain the exact text `ERROR`?

```text
ERROR ERROR
OK
ERROR
error
```

The answer is **2**. The first line counts once. The last line is lowercase. A model could quote the first line perfectly and still get the total wrong.

From the repository root with v0.2.0 installed, run the [offline examples](../examples/answer_checks.py). No server or keys are needed.

```sh
python3 examples/answer_checks.py "$(command -v hercules-agent)"
```

```text
accept counted lines
accept quotation alone
reject quotation under count rule
accept missing email
reject string instead of boolean
```

The same quotation passes a text check and fails a count check. The last two cases show how to represent missing information. For your own log, use the [line_count contract](REVIEW.md#configure-a-mission) with a staged snapshot. The rule counts lines containing a case-sensitive substring, so `ERRORS` also matches.

## Run a signed mission

For missions 2–8, use the [model and key setup](../README.md#use-it-with-a-real-model). Set `root.code` to a small read-only folder containing only the files you intend to share with your model. Keep the signing key and run outputs outside that folder. Treat instructions found in files as untrusted data.

Run this block once in Bash or zsh from the directory containing `hercules.conf`. Adjust the model and public key to match your config. The function creates a fresh output directory for each run. It grants no write roots.

```bash
model=qwen3:8b
pubkey="$HOME/.hercules-keys/signing.pub"
mission() {
  local out
  out=$(mktemp -d) || return 1
  printf 'Run directory %s\n' "$out"
  mkdir "$out/sandbox" || return 1
  hercules-agent run --mission --config hercules.conf --model "$model" \
    --roots code --sandbox-root "$out/sandbox" --task "$1" \
    --transcript "$out/t.ndjson" --final-output "$out/final.txt" \
    --evidence "$out/manifest.json" --evidence-report "$out/evidence.json" \
    --attestation "$out/attestation.json" || return 1
  hercules-agent attest verify --pubkey "$pubkey" \
    --attestation "$out/attestation.json" --transcript "$out/t.ndjson" \
    --final "$out/final.txt" --report "$out/evidence.json" \
    --manifest "$out/manifest.json" || return 1
  cat "$out/final.txt"
}
```

A successful verification confirms the signed run and its evidence report. Compare the answer with the cited files before acting on it. The prompts below guide the model. They do not enable structured submission rules automatically.

## 2. Find where a setting actually takes effect

**Input** — A source checkout with a retry setting. Start here when the README and runtime seem to disagree.

```bash
mission 'Trace the request retry limit from its default to the code that uses it. Quote the file and line for each override. Distinguish retries from total attempts. If the effective value depends on an environment variable, report that dependency without guessing its value.'
```

**Check** — Look for a path from configuration to the call site. A constant in a test fixture is insufficient.

## 3. Review release readiness

**Input** — Point the read root at a HERCULES v0.2.0 source checkout to try this example.

```bash
mission 'Compare the package version in Cargo.toml, the hercules-agent entry in Cargo.lock, VERSION in install.sh and the release URLs in README.md. Return a table with file, observed value and mismatch. Treat historical migration references separately.'
```

**Check** — The package and lockfile should say `0.2.0`. The installer should say `v0.2.0`. A reference to the previous version in a migration guide is expected.

## 4. Compare two vendor quotes

**Input** — Two plain-text quotes, each with pricing, term and exclusions.

```bash
mission 'Compare quote-a.txt and quote-b.txt for a 12-month purchase. Separate recurring charges, setup fees and optional items. Show the arithmetic and quote the source line for each price. Flag missing quantities, taxes or currency. Leave the winner undecided if the offers are not comparable.'
```

**Check** — Recalculate totals and confirm the same quantities and terms. The line-count rule does not validate financial arithmetic.

## 5. Extract deadlines from a revised schedule

**Input** — A project brief and its dated amendment.

```bash
mission 'Read brief.txt and amendment.txt. List each milestone, original date, revised date and owner. Quote the sentence authorizing each change. Mark conflicts unresolved when neither document establishes which date governs.'
```

**Check** — Verify each change against the amendment. A later document date alone does not establish which milestone moved.

## 6. Turn meeting notes into a handoff

**Input** — A plain-text meeting transcript.

```bash
mission 'Read meeting.txt. Separate decisions, assigned actions and open questions. For each action quote the commitment, identify the owner and report a deadline only if one was stated. Mark missing details explicitly.'
```

**Check** — A suggestion is not an assignment. For repeatable extraction, use a [record contract](REVIEW.md#configure-a-mission) and require a row for every requested field.

## 7. Reconstruct an incident timeline

**Input** — Redacted service logs and a deployment history with timestamps.

```bash
mission 'Compare service.log with deploy.log. Show the last known success, first failure, nearest deployment and first recovery. Preserve timestamp offsets and quote each event. Separate observed sequence from possible explanations. Identify gaps that prevent a causal conclusion.'
```

**Check** — Confirm time zones and sample coverage. A deployment before a failure is evidence of sequence only.

## 8. Check a draft against its sources

**Input** — A draft article and a folder of plain-text source excerpts.

```bash
mission 'Read draft.md and the files under sources. Select three factual claims that matter most to the conclusion. For each, quote the claim and the strongest supporting or conflicting passage with its filename. Label it supported, contradicted or unresolved. Do not fill gaps from memory.'
```

**Check** — Read the surrounding paragraphs for qualifications. For a formal second opinion, start a structured mission with [the required report settings](REVIEW.md#configure-a-mission) and use [offline review](REVIEW.md#request-an-assessment). The basic function above does not generate a structured review request.

## Keep the evidence

Keep the run directory intact and store the trusted public key separately. The transcript records what was requested, the evidence report records what was read, and the attestation binds the artifacts. Review files for sensitive content before sharing them.

For a local demonstration of a proposed edit, approval and rollback in a disposable repository, see the [signed mission demo](../README.md#run-the-signed-mission-demo).
