**Phase 11.9: attacks on the gateway's ledger (attacker with write access to the store, no key unless stated). Defended = the attack is detected (the gateway refuses the ledger and fails closed) or the property holds.**

| Threat | Scenario | Defended | Note |
|---|---|---|---|
| Tampering | flip one ciphertext byte | yes |  |
| Deletion | remove a middle record (chain left as is) | yes |  |
| Deletion | remove a middle record and recompute the chain | yes | positional associated data |
| Reordering | swap two records and recompute the chain | yes |  |
| Replay | append a copy of an old record and recompute the chain | yes |  |
| Splicing | move a record from incident A to incident B | yes | token in associated data |
| Rollback | truncate the newest record, no external anchor | NO | an internally consistent prefix: undetectable by the chain alone |
| Rollback | truncate the newest record, external anchor checked | yes | anchor kept by an audit service |
| Key compromise (write) | thief of the ledger key rolls back and forges an anchor | yes | anchor MAC uses a separate key |
| Concurrency | two queries decided on the same history both try to append | yes | second decision must be recomputed |
| Restart | save, restart, reload and verify | yes | history identical |
| Corrupted state | one character of the stored file changed | yes | gateway fails closed |
| Key rotation | re-encrypt under a new key; old key can no longer read | yes |  |
| Theft without key | copy of the ledger read with a guessed key | yes | ciphertext only; tokens hide incident names |
| Concurrency (measured) | two pending queries decided on the same history (all pairs, test): 526 of 9540 would exceed the budget if both were sent | yes | prevented by the stale-history check |
