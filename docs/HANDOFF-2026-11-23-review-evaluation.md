# Review evaluation handoff

Snapshot taken November 23, 2026 local time (UTC+07:00). The six latest run records include two initialization failures and one run that ended at HTTP observation. Run IDs, target names, raw evidence, and review text stay in the local database and logs. Finding numbers below are local lookup keys. The application checkout was at `2c04771` when this handoff began.

## Baseline

| Run, newest first | Recorded end state | Selected URLs / with query | Stored findings / saved reviews |
|---|---|---:|---:|
| 1 | Completed through Nuclei | 26 / 4 | 8 / 5 |
| 2 | Failed at init, proxy egress check failed | — | 0 / 0 |
| 3 | Completed at HTTP observation, all observed URLs challenged | — | 0 / 0 |
| 4 | Failed at init, proxy egress check timed out | — | 0 / 0 |
| 5 | Completed through Nuclei | 1 / 0 | 0 / 0 |
| 6 | Completed through Nuclei | 9 / 0 | 3 / 2 |

The 11 stored findings include five refuted claims, two confirmed informational observations, and four automated closures with no saved analyst review (#71, #74, #75, #78). There were zero reportable findings. Run 1's library log counted 13 persistence operations while the database contains eight distinct finding rows associated with the run. Verify how insert, update, and deduplication contribute to those counters before treating the difference as data loss.

The existing `ranking.labels()` and `eligible()` functions, fed the same projection as `learningCorpus()` from a read-only snapshot, returned 19 labels across 12 classes, nine hosts, and one context. Six labels came from this batch (#69, #70, #72, #76, #77, #79). #73 has a saved refutation and no experiment link. The gate requires 21 additional eligible labels and one additional context. Keep the existing thresholds. The two informational observations currently map to `proven` in the label reader. Audit whether that reflects the metric being shown before using it to measure vulnerability precision.

## Tomorrow's evaluation

1. **Check label provenance and reportability first.** Reconcile `findings`, `finding_reviews`, and `experiments` by finding ID. Verify which original attempt, if any, belongs to #73. Preserve the review even if the attempt cannot be recovered. Use the seven saved reviews as an offline evaluation set. Count confirmed informational observations, refuted claims, and unreviewed closures separately in the evaluation. Verify that automated closures create no analyst labels and that confirmed informational observations remain outside the reportable export. Compare the precision and corpus readers against the same snapshot.
2. **Replay the recurring false positives using sanitized stored responses and synthetic fixtures.** In #69 and #76 the two sides returned HTTP 200 with matching lengths and `accountFields: false`. The reviews identify public HTML and public locator data, respectively. Evaluate whether the reader distinguishes public content from independent evidence of protected data exposure. In #70, the review identifies unrelated sink and listener strings in a bundled dependency. Evaluate whether the displayed claim reflects what was actually observed. In #72 and #73, evaluate whether token context distinguishes ordinary public-page content from a credential candidate. Use synthetic comparison cases and keep raw token values out of the fixture and logs. In #77, the only observed file was public `robots.txt` and the control returned 410. Verify that the observation stays informational and is described as a public file. In #79, preserve the Cloudflare observation as informational and check that the stored sample is redacted.
3. **Check coverage and counters in the report.** Replay the saved run states with no external traffic. Verify that the failed preflight cases, all-challenged case, root-only case, and completed runs with actual observations are distinguishable. Run 5 marked all 19 families untested. Across the three runs that reached Nuclei, matches were zero and the recorded error counters were 13,467, 1,679, and 884. Keep errors visible alongside any zero-match summary. Reconcile Run 1's 13 library persistence operations with its eight distinct rows and trace any duplicate or updated IDs where the logs allow it.
4. **Verify two claims from the previous handoff against real input shapes.** All three runs that reached Nuclei still logged `ERR_INVALID_URL` in JS mining. In `server.js`, the candidate list stores URL strings and the page loop reads `entry.url`. Confirm the executed path with a stubbed fetch and verify the requested URL before selecting a fix. The earlier JSON-denial test exercises a body preview, but the saved HTTP observation inspected in the previous round lacked a body field. Replay the actual artifact schema with data present and absent and check the classification and coverage message in each case.

## Acceptance criteria

- Publish a before-and-after tally for the seven reviewed cases, with the evidence used, review verdict, export disposition, and number of missing attempt links.
- Record expected and actual behavior on each paired fixture before recommending a code change. Keep any unresolved evidence in the evaluation with an explicit reason.
- Reconcile reported counts with distinct database rows, and verify the blocked and failed runs render as coverage gaps in the report.
- Run the focused offline report, provenance, and coverage tests for any touched code. Keep this handoff's baseline separate from any later measurements.

Start with `lib/ranking.js`, `database/db.js`, and the report/export tests. The existing data and review records remain in the local store.
