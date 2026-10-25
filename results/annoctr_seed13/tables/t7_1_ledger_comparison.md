**Experiment 3: ledger designs. Agreement with the full-history reference, storage, latency, leakage from the releases and from the ledger alone (decrypted), and raw identifiers found in stored bytes.**

| Ledger | Decision agreement | Bytes / release | Latency (ms) | Victim P@1 (releases) | Ledger-only P@1 | Raw identifiers stored |
|---|---|---|---|---|---|---|
| Full-history (B7) | 1.00 | 174.8 | 0.37 | 0.08 | 0.08 | 0 |
| Compact | 1.00 | 128.1 | 0.41 | 0.08 | 0.08 | 0 |
| Protected compact (B8) | 1.00 | 224.1 | 0.45 | 0.08 | 0.08 | 0 |
| Compact without industry | 0.86 | 122.8 | 0.33 | 0.25 | 0.04 | 0 |
| Compact without region | 0.93 | 128.2 | 0.31 | 0.21 | 0.05 | 0 |
| Compact without size | 1.00 | 128.1 | 0.35 | 0.08 | 0.06 | 0 |
| Compact without business unit | 0.99 | 128.1 | 0.27 | 0.10 | 0.07 | 0 |
| Compact without incident time | 1.00 | 128.1 | 0.32 | 0.08 | 0.08 | 0 |
