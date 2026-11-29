# Shuffled variable-duration packet evaluation

96 contiguous packets; simultaneous records stay together. Each source/class gets equal weight in constructing packet boundaries. Three-timestamp classes have each timestamp isolated. The heaviest splittable interval is repeatedly bisected by weight.

Using seed 42, choose among 30,000 shuffled assignments of 54/13/29 packets. Require both classes in every source and split; minimize relative squared deviations from target class shares and the overall attack rate. Labels determine stratification; test predictions never select the split.

Per-packet 60-second histories start empty. Short web scans and the same auth session can span multiple packets. This measures same-scenario detection and uses one test split. Daily false alerts are omitted for these variable-duration groups.

Hyperparameters use labeled validation only; default and tuned models both fit training rows only. SigmaHQ rules are fixed.

## Overall class distribution

| split      |   size |   sum |   mean |
|:-----------|-------:|------:|-------:|
| test       |  87601 | 19467 | 0.2222 |
| train      | 162677 | 34533 | 0.2123 |
| validation |  37380 |  7738 | 0.2070 |

## Per-source class support

| task           | split      |   rows |   positive |   negative |
|:---------------|:-----------|-------:|-----------:|-----------:|
| packets/auth   | train      |    346 |          4 |        342 |
| packets/auth   | validation |     82 |          1 |         81 |
| packets/auth   | test       |    200 |          3 |        197 |
| packets/dns    | train      | 155867 |      30011 |     125856 |
| packets/dns    | validation |  35869 |       6823 |      29046 |
| packets/dns    | test       |  84164 |      17201 |      66963 |
| packets/apache | train      |   6464 |       4518 |       1946 |
| packets/apache | validation |   1429 |        914 |        515 |
| packets/apache | test       |   3237 |       2263 |        974 |

## Test scores

| model               | version   |   precision |   recall |     f1 |    fpr |    TP |    FP |    FN |    TN |
|:--------------------|:----------|------------:|---------:|-------:|-------:|------:|------:|------:|------:|
| Autoencoder         | default   |      0.9604 |   0.9998 | 0.9797 | 0.0118 | 19464 |   802 |     3 | 67332 |
| Autoencoder         | tuned     |      0.9938 |   0.9995 | 0.9966 | 0.0018 | 19457 |   122 |    10 | 68012 |
| Isolation Forest    | default   |      0.0052 |   0.0010 | 0.0017 | 0.0559 |    20 |  3809 | 19447 | 64325 |
| Isolation Forest    | tuned     |      0.5806 |   0.7999 | 0.6728 | 0.1651 | 15572 | 11250 |  3895 | 56884 |
| Logistic Regression | default   |      0.9942 |   0.9994 | 0.9968 | 0.0017 | 19456 |   113 |    11 | 68021 |
| Logistic Regression | tuned     |      0.9993 |   0.9992 | 0.9993 | 0.0002 | 19452 |    13 |    15 | 68121 |
| Random Forest       | default   |      0.9987 |   0.9998 | 0.9993 | 0.0004 | 19464 |    25 |     3 | 68109 |
| Random Forest       | tuned     |      0.9971 |   0.9998 | 0.9985 | 0.0008 | 19464 |    56 |     3 | 68078 |
| SigmaHQ             | unchanged |      1.0000 |   0.0425 | 0.0816 | 0.0000 |   828 |     0 | 18639 | 68134 |

## By source

| task           | source   | model               | version   | split   |   precision |   recall |     f1 |    fpr |    TP |    FP |    FN |    TN |   false_alerts_per_day |
|:---------------|:---------|:--------------------|:----------|:--------|------------:|---------:|-------:|-------:|------:|------:|------:|------:|-----------------------:|
| packets/auth   | auth     | Isolation Forest    | default   | test    |      0.0000 |   0.0000 | 0.0000 | 0.0457 |     0 |     9 |     3 |   188 |                    nan |
| packets/auth   | auth     | Isolation Forest    | tuned     | test    |      0.1667 |   1.0000 | 0.2857 | 0.0761 |     3 |    15 |     0 |   182 |                    nan |
| packets/auth   | auth     | Logistic Regression | default   | test    |      0.0000 |   0.0000 | 0.0000 | 0.0051 |     0 |     1 |     3 |   196 |                    nan |
| packets/auth   | auth     | Logistic Regression | tuned     | test    |      1.0000 |   0.3333 | 0.5000 | 0.0000 |     1 |     0 |     2 |   197 |                    nan |
| packets/auth   | auth     | Random Forest       | default   | test    |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     3 |   197 |                    nan |
| packets/auth   | auth     | Random Forest       | tuned     | test    |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     3 |   197 |                    nan |
| packets/auth   | auth     | Autoencoder         | default   | test    |      0.0000 |   0.0000 | 0.0000 | 0.0051 |     0 |     1 |     3 |   196 |                    nan |
| packets/auth   | auth     | Autoencoder         | tuned     | test    |      0.3333 |   1.0000 | 0.5000 | 0.0305 |     3 |     6 |     0 |   191 |                    nan |
| packets/auth   | auth     | SigmaHQ             | unchanged | test    |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     3 |   197 |                    nan |
| packets/dns    | dns      | Isolation Forest    | default   | test    |      0.0035 |   0.0008 | 0.0012 | 0.0555 |    13 |  3714 | 17188 | 63249 |                    nan |
| packets/dns    | dns      | Isolation Forest    | tuned     | test    |      0.5957 |   0.8984 | 0.7164 | 0.1567 | 15454 | 10490 |  1747 | 56473 |                    nan |
| packets/dns    | dns      | Logistic Regression | default   | test    |      0.9935 |   0.9995 | 0.9965 | 0.0017 | 17193 |   112 |     8 | 66851 |                    nan |
| packets/dns    | dns      | Logistic Regression | tuned     | test    |      0.9992 |   0.9992 | 0.9992 | 0.0002 | 17188 |    13 |    13 | 66950 |                    nan |
| packets/dns    | dns      | Random Forest       | default   | test    |      0.9985 |   1.0000 | 0.9993 | 0.0004 | 17201 |    25 |     0 | 66938 |                    nan |
| packets/dns    | dns      | Random Forest       | tuned     | test    |      0.9968 |   1.0000 | 0.9984 | 0.0008 | 17201 |    56 |     0 | 66907 |                    nan |
| packets/dns    | dns      | Autoencoder         | default   | test    |      0.9558 |   1.0000 | 0.9774 | 0.0119 | 17201 |   796 |     0 | 66167 |                    nan |
| packets/dns    | dns      | Autoencoder         | tuned     | test    |      0.9936 |   0.9994 | 0.9965 | 0.0017 | 17191 |   111 |    10 | 66852 |                    nan |
| packets/dns    | dns      | SigmaHQ             | unchanged | test    |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 | 17201 | 66963 |                    nan |
| packets/apache | apache   | Isolation Forest    | default   | test    |      0.0753 |   0.0031 | 0.0059 | 0.0883 |     7 |    86 |  2256 |   888 |                    nan |
| packets/apache | apache   | Isolation Forest    | tuned     | test    |      0.1337 |   0.0508 | 0.0736 | 0.7649 |   115 |   745 |  2148 |   229 |                    nan |
| packets/apache | apache   | Logistic Regression | default   | test    |      1.0000 |   1.0000 | 1.0000 | 0.0000 |  2263 |     0 |     0 |   974 |                    nan |
| packets/apache | apache   | Logistic Regression | tuned     | test    |      1.0000 |   1.0000 | 1.0000 | 0.0000 |  2263 |     0 |     0 |   974 |                    nan |
| packets/apache | apache   | Random Forest       | default   | test    |      1.0000 |   1.0000 | 1.0000 | 0.0000 |  2263 |     0 |     0 |   974 |                    nan |
| packets/apache | apache   | Random Forest       | tuned     | test    |      1.0000 |   1.0000 | 1.0000 | 0.0000 |  2263 |     0 |     0 |   974 |                    nan |
| packets/apache | apache   | Autoencoder         | default   | test    |      0.9978 |   1.0000 | 0.9989 | 0.0051 |  2263 |     5 |     0 |   969 |                    nan |
| packets/apache | apache   | Autoencoder         | tuned     | test    |      0.9978 |   1.0000 | 0.9989 | 0.0051 |  2263 |     5 |     0 |   969 |                    nan |
| packets/apache | apache   | SigmaHQ             | unchanged | test    |      1.0000 |   0.3659 | 0.5357 | 0.0000 |   828 |     0 |  1435 |   974 |                    nan |

## Historical row split comparison

| model               |   old_random_F1 |   packets_default_F1 |   packets_tuned_F1 |
|:--------------------|----------------:|---------------------:|-------------------:|
| Isolation Forest    |          0.0137 |               0.0017 |             0.6728 |
| Logistic Regression |          0.9895 |               0.9968 |             0.9993 |
| Random Forest       |          0.9958 |               0.9993 |             0.9985 |
| Autoencoder         |          0.9741 |               0.9797 |             0.9966 |

Reproduce with: `python run_temporal.py --split packets --trials 8 --device cpu`

## Earlier LLM comparison on matched lines

The original evaluation compared Qwen2.5 14B and the earlier detectors on the same 41 windows of 20 lines (820 lines, including 210 attack lines). Qwen found 201 attack lines, raised 28 false alarms and missed nine. F1 scores on those windows were 1.000 for Random Forest, 0.993 for Logistic Regression, 0.974 for Autoencoder, 0.916 for Qwen, 0.641 for SigmaHQ alone and 0.165 for Isolation Forest. The 87,601-line packet test has no recorded Qwen score.

[Original same-window comparison](../../report/report.md#45-llm) · [Saved window summaries](../llm_examples.csv)
