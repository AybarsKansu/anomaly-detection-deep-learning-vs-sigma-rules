# Random Forest chronological evaluation

All runs use the same 100-tree classifier per log source and the same features. The rolling 60-second features use the current row and preceding rows in time order. Preprocessing is fitted on the training rows.

The chronological test set runs from **2022-01-23 17:56:04 UTC** through **2022-01-24 23:58:27 UTC**. The full early period starts at **2022-01-21 00:00:09 UTC** and ends before the test cutoff. Rows sharing a timestamp stay together. The matched training run uses rows before **2022-01-23 07:31:35 UTC**, leaving the intervening rows unused to match the random training size as closely as timestamp grouping permits.

## Overall test metrics

| Split                                |   Train rows |   Test rows |   Precision |   Recall |     F1 |    TP |   FP |   FN |
|:-------------------------------------|-------------:|------------:|------------:|---------:|-------:|------:|-----:|-----:|
| Random stratified                    |       161087 |       86298 |      0.9965 |   0.9951 | 0.9958 | 18431 |   64 |   91 |
| Chronological, matched training size |       161080 |       86298 |      1.0000 |   0.5856 | 0.7387 | 12282 |    0 | 8690 |
| Chronological, full early period     |       201360 |       86298 |      1.0000 |   0.5856 | 0.7387 | 12282 |    0 | 8690 |

## Results by log source

For a source with a single class in training, the existing detector predicts that class.

| Split                                | Source   |   Train attacks |   Test attacks |   Precision |   Recall |     F1 |    TP |   FP |   FN |
|:-------------------------------------|:---------|----------------:|---------------:|------------:|---------:|-------:|------:|-----:|-----:|
| Random stratified                    | apache   |            4308 |           2310 |      1.0000 |   0.9996 | 0.9998 |  2309 |    0 |    1 |
| Random stratified                    | auth     |               5 |              2 |      0.5000 |   0.5000 | 0.5000 |     1 |    1 |    1 |
| Random stratified                    | dns      |           30259 |          16210 |      0.9961 |   0.9945 | 0.9953 | 16121 |   63 |   89 |
| Chronological, matched training size | apache   |               0 |           7695 |      0.0000 |   0.0000 | 0.0000 |     0 |    0 | 7695 |
| Chronological, matched training size | auth     |               0 |              8 |      0.0000 |   0.0000 | 0.0000 |     0 |    0 |    8 |
| Chronological, matched training size | dns      |           34358 |          13269 |      1.0000 |   0.9256 | 0.9614 | 12282 |    0 |  987 |
| Chronological, full early period     | apache   |               0 |           7695 |      0.0000 |   0.0000 | 0.0000 |     0 |    0 | 7695 |
| Chronological, full early period     | auth     |               0 |              8 |      0.0000 |   0.0000 | 0.0000 |     0 |    0 |    8 |
| Chronological, full early period     | dns      |           40766 |          13269 |      1.0000 |   0.9256 | 0.9614 | 12282 |    0 |  987 |

## Recall by attack type using the full early period

| Attack type          |   Train rows |   Test rows |   Detected test rows |   Recall |
|:---------------------|-------------:|------------:|---------------------:|---------:|
| dirb                 |            0 |        4470 |                    0 |   0.0000 |
| dns_scan             |            0 |         414 |                    0 |   0.0000 |
| dnsteal              |        40766 |       12288 |                12282 |   0.9995 |
| network_scan         |            0 |          92 |                    0 |   0.0000 |
| privilege_escalation |            0 |           8 |                    0 |   0.0000 |
| service_scan         |            0 |         455 |                    0 |   0.0000 |
| traceroute           |            0 |           4 |                    0 |   0.0000 |
| webshell_cmd         |            0 |          44 |                    0 |   0.0000 |
| webshell_upload      |            0 |           3 |                    0 |   0.0000 |
| wpscan               |            0 |        3194 |                    0 |   0.0000 |
