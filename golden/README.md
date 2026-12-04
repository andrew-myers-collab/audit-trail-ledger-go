# Golden files

The original project `audit-trail-ledger` is written in Rust. The build machine has no Rust toolchain,
so the original could not run there. The golden files come only from files and values that are
committed in the original repository. No expected value was invented.

| File | Source in the original |
|---|---|
| `good.jsonl`, `users.json` | Copies of `samples/good.jsonl` and `samples/users.json` (the demo builds the same `good.jsonl` byte for byte; the original tests assert this). |
| `edited.jsonl` | `good.jsonl` with the first `"qty":"200"` changed to `"qty":"900"` (the same change as the original demo and its `verify_json_shape` test). |
| `deleted_line.jsonl` | `good.jsonl` without line 4 (the same change as the original demo). |
| `truncated.jsonl` | `good.jsonl` without its last 20 bytes (the same change as the original demo). |
| `demo-output.txt` | The "Sample output" block of the original README, verbatim. It is the real demo output of the original from its GitHub Actions run. |
| `good.verify.txt` | The status line that the original test `sample_verifies_clean_with_key_and_users` asserts, with the head hash of line 8 of `good.jsonl`. |
| `edited.verify.json` | The JSON report that the original test `verify_json_shape` asserts (prefix, counts, and findings), with the file name `edited.jsonl` and the head hash of line 8. |

The three tampered inputs were made with plain byte operations, not with the port.

Cases:

- Clean case: `good.jsonl` (with the key `demo-key-not-secret` and `users.json`).
- Planted defects: `edited.jsonl` (LED004) and `deleted_line.jsonl` (LED002 + LED003).
- Edge case: `truncated.jsonl` (LED001 for the cut line, plus a LED012 warning because the lost line was a signature).
- Full demo: `demo-output.txt` covers all eight demo files, including the four that the demo reseals.

All data is synthetic.
