# Changelog

## v0.2.0

See the [migration guide](docs/MIGRATION.md) for configuration examples and exit codes.

### Answer validation

- A host can specify a finding limit, approved dates, required memory references and other optional checks on the answer contract.
- Record contracts check the expected labels and their supporting text against a staged snapshot. Missing fields require an explicit Boolean and empty supporting strings.
- The optional `line_count` rule independently counts matching lines and requires the summary, claim and structured total to agree. Ordinary quotation verification remains available.
- Extended contracts can refuse invalid answers at exhaustion or during salvage. A repeated malformed text submission for a record can end the run early. Callers must check the exit code before consuming an answer.

### Recovery and review

- The runtime recognizes supported provider errors for dropped tool calls, records that no tool ran and offers bounded retries when turns remain. Truncated submissions receive size guidance.
- `review request`, `review sign` and `review verify` support an optional, offline assessment of a signed mission. Review and write approval are separate operations.
- Offline review bounds public-key inputs and requires regular files. A reviewer must use a key distinct from the run signer.

### Distribution

- Release builds canonicalize the Cargo cache path before compiling. Release packages include [third-party notices](THIRD_PARTY.txt).
- Parser fixtures use synthetic task identifiers, report markers and snapshot names. CI checkouts no longer retain checkout credentials.

## [v0.1.0](https://github.com/tcsilva214-bit/hercules-agent/releases/tag/v0.1.0)

First tagged developer release with bounded local missions, signed evidence, read-only MCP access and an approval-gated write lane.
