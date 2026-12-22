# Sigma-to-Elasticsearch captured-process review

Executed 2026-12-22T11:17:03.884910+00:00 using Elasticsearch 9.6.0, pySigma 2.4.0 and its Elasticsearch backend 2.3.0. This is an authenticated local search-API exercise, not an enabled detection rule, live EDR collection or production monitoring.

The pinned OTRF host capture contributes 16 Sysmon process starts. Eight clearly labelled synthetic controls test switch spelling, executable case, account case and approved maintenance. Commands are reconstructed switch shapes with payloads omitted. Before indexing, the script compares both rules' outcomes against the original source commands in memory. That preserves these two rules' outcomes for these rows; it does not preserve full command semantics.

The unchanged baseline rule and the existing unpromoted `-enc ` candidate are converted with SigmaHQ's `ecs_windows` pipeline and `LuceneBackend`. Both queries are executed against two separately created indices containing the same 24 documents: plain keyword fields and keyword fields with a lowercase normalizer. The complete `_source` set from each index is compared with the safe projection before query results are accepted.

| Variant | Plain keyword hits | Normalised keyword hits | Expected case-insensitive Sigma hits |
| --- | --- | --- | --- |
| baseline | C04, C07, C08 | C04, C05, C08 | C04, C05, C08 |
| candidate | C04, C07, C08, L01478 | C04, C05, C06, C08, L01478 | C04, C05, C06, C08, L01478 |

## What the backend check establishes

On captured rows, the baseline returns zero hits and the candidate returns L01478, the abbreviated-switch process already linked to Security 4688 in the earlier captured review. The other captured process starts are not labelled benign; this is not a measured precision or recall result.

The raw keyword mapping misses C05's uppercase executable and C06's uppercase abbreviated switch, while C07's case-varied inventory account slips past the name filter. Normalisation recovers the two syntax matches and excludes C07. Parsing Sigma and passing a case-insensitive toy matcher therefore do not establish backend equivalence. A normalizer applies both to stored keyword terms and relevant query terms, so the configured local fields need explicit review. This lab mapping is not a claim about the mappings of Winlogbeat, Elastic Defend or an employer's indices.

| Synthetic control | Label | Baseline match after normalisation | Candidate match after normalisation |
| --- | --- | --- | --- |
| C01 | fictional approved inventory; filter negative | no | no |
| C02 | no encoded switch; syntax negative | no | no |
| C03 | different executable; syntax negative | no | no |
| C04 | long switch; syntax positive, intent unclassified | yes | yes |
| C05 | uppercase executable; syntax positive, intent unclassified | yes | yes |
| C06 | uppercase abbreviated switch; candidate syntax positive | no | yes |
| C07 | case-varied fictional approved inventory; filter negative | no | no |
| C08 | fictional authorised maintenance outside inventory filter; known benign context | yes | yes |

C08 is deliberately a known-benign, fictional maintenance activity by an account outside the inventory-name filter. Both rules still match it. A syntactic hit does not prove malicious activity, and a name-based exception is not an approval system. This remaining false-positive example is a reason to keep the candidate unpromoted and review maintained approvals, script context and change records before operational use.

## Reproduce

Install the pinned requirements, then run from this folder:

```powershell
python elastic_backend_review.py --archive C:\path\to\pinned-host.zip --credentials-file C:\private\elastic-credentials.json
python -m unittest discover -s tests -v
```

The pinned host ZIP is the same source used by `captured_rule_review.py`. The credentials JSON stays outside this repository. The script accepts only a credential-free HTTP authority at 127.0.0.1 and uses the shared redirect/proxy restrictions from the local Elastic lab. It creates two new indices and refuses to overwrite existing names. A fresh `--index-prefix` allows a repeat without altering the earlier session-detection index or rule. No processes, credential-access tools, encoded commands, response actions or third-party connectors are executed.

The [machine result](validation.json), [exact converted queries](queries.json) and [safe indexed projection](documents.json) make the claim reviewable. The search result must be complete, not truncated or shard-failed. The commands and user names in these files are captured public-lab context or explicitly fictional controls, not Rafael's local endpoint data. The saved result records execution time; no recent timestamp rebasing is needed for these search-only queries.

**Interview explanation:** A parser check tells me a rule is structurally valid. I must also check field mapping and actual backend matching. This review recovered one abbreviated-switch capture, found case-sensitive field differences, and retained a known-benign maintenance hit instead of claiming the candidate was production-ready.

Execution was performed by the assistant in Rafael's authorised local lab. Rafael's independent replay and explanation remain pending; the resume was not changed.

Sources: [SigmaHQ Elasticsearch backend](https://github.com/SigmaHQ/pySigma-backend-elasticsearch), [Elastic keyword normalizers](https://www.elastic.co/docs/reference/elasticsearch/mapping-reference/normalizer), [earlier captured review](../captured_rule_review.md).
