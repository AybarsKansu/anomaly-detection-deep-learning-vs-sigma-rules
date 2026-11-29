# Hourly chronological evaluation


## Data format


Raw Apache combined-access, Linux auth syslog, and dnsmasq text logs; parallel AIT JSON-lines labels keyed by 1-based file line number. Parsed records contain UTC time, source, raw, fields, attack. Feature counts: apache 23, auth 16, dns 20.


## Protocol


287,658 rows from 2022-01-21 00:00:09+00:00 to 2022-01-24 23:58:27+00:00; 96 UTC calendar-hour blocks. First 53 hours train, next hour purged, next 13 validate, next hour purged, final 28 test (56/14/30% cuts before purge). Cuts depend only on calendar time. Entire equal-timestamp groups stay together. Features are causal (previous 60 seconds); purged hours separate contexts. No scalers or models fit on validation/test. Training batches and internal normal-only AE calibration can be shuffled within training.


## Hyperparameter search


Seed 42; default plus 8 sampled configurations per task/model. AE also tests 95/97/99/99.5/99.9 training-calibration percentiles without retraining. Choose validation F1, tie-break lower FPR; without positive validation choose minimum FPR. No refit on validation, so default/tuned use exactly the same training rows. With one training class, LR/RF return a documented constant; parameter search is skipped because no setting can learn an absent class. IF/AE fitting is unsupervised/normal-only, but hyperparameter selection uses labels where available.


## Counts and class availability


| task               | split      |   rows |   positive |   negative |
|:-------------------|:-----------|-------:|-----------:|-----------:|
| hourly/apache      | train      |   2014 |          0 |       2014 |
| hourly/apache      | validation |    667 |          0 |        667 |
| hourly/apache      | test       |   8378 |       7695 |        683 |
| hourly/apache      | gap        |     71 |          0 |         71 |
| hourly/auth        | train      |    345 |          0 |        345 |
| hourly/auth        | validation |     90 |          0 |         90 |
| hourly/auth        | test       |    181 |          8 |        173 |
| hourly/auth        | gap        |     12 |          0 |         12 |
| hourly/dns         | train      | 149132 |      32819 |     116313 |
| hourly/dns         | validation |  49776 |       7983 |      41793 |
| hourly/dns         | test       |  70020 |      12003 |      58017 |
| hourly/dns         | gap        |   6972 |       1230 |       5742 |


## Historical random vs hourly chronological test


| model               |   old_random_F1 |   hourly_default_F1 |   hourly_tuned_F1 |
|:--------------------|----------------:|--------------------:|------------------:|
| Isolation Forest    |          0.0137 |              0.5009 |            0.6560 |
| Logistic Regression |          0.9895 |              0.7171 |            0.7171 |
| Random Forest       |          0.9958 |              0.7171 |            0.7171 |
| Autoencoder         |          0.9741 |              0.9524 |            0.9759 |


Historical random scores use different test rows and the earlier recorded software/hardware run. This is a protocol comparison, not a paired estimate of leakage magnitude. Default vs tuned hourly scores do share exactly the same rows.


## Hourly aggregate test results


| model               | version   |   precision |   recall |     f1 |    fpr |    TP |    FP |    FN |    TN |
|:--------------------|:----------|------------:|---------:|-------:|-------:|------:|------:|------:|------:|
| Autoencoder         | default   |      0.9433 |   0.9616 | 0.9524 | 0.0194 | 18950 |  1140 |   756 | 57733 |
| Autoencoder         | tuned     |      0.9984 |   0.9545 | 0.9759 | 0.0005 | 18809 |    31 |   897 | 58842 |
| Isolation Forest    | default   |      0.6646 |   0.4019 | 0.5009 | 0.0679 |  7920 |  3997 | 11786 | 54876 |
| Isolation Forest    | tuned     |      0.5900 |   0.7386 | 0.6560 | 0.1718 | 14555 | 10116 |  5151 | 48757 |
| Logistic Regression | default   |      1.0000 |   0.5590 | 0.7171 | 0.0000 | 11016 |     0 |  8690 | 58873 |
| Logistic Regression | tuned     |      1.0000 |   0.5590 | 0.7171 | 0.0000 | 11016 |     0 |  8690 | 58873 |
| Random Forest       | default   |      1.0000 |   0.5590 | 0.7171 | 0.0000 | 11016 |     0 |  8690 | 58873 |
| Random Forest       | tuned     |      1.0000 |   0.5590 | 0.7171 | 0.0000 | 11016 |     0 |  8690 | 58873 |
| SigmaHQ             | unchanged |      1.0000 |   0.1620 | 0.2789 | 0.0000 |  3193 |     0 | 16513 | 58873 |


## Per-source test results


| task               | source   | model               | version   |   precision |   recall |     f1 |    fpr |    TP |    FP |    FN |    TN |   false_alerts_per_day |
|:-------------------|:---------|:--------------------|:----------|------------:|---------:|-------:|-------:|------:|------:|------:|------:|-----------------------:|
| hourly/apache      | apache   | Isolation Forest    | default   |      0.9943 |   0.9997 | 0.9970 | 0.0644 |  7693 |    44 |     2 |   639 |                42.2630 |
| hourly/apache      | apache   | Isolation Forest    | tuned     |      0.9991 |   0.4248 | 0.5962 | 0.0044 |  3269 |     3 |  4426 |   680 |                 2.8816 |
| hourly/apache      | apache   | Logistic Regression | default   |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |  7695 |   683 |                 0.0000 |
| hourly/apache      | apache   | Logistic Regression | tuned     |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |  7695 |   683 |                 0.0000 |
| hourly/apache      | apache   | Random Forest       | default   |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |  7695 |   683 |                 0.0000 |
| hourly/apache      | apache   | Random Forest       | tuned     |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |  7695 |   683 |                 0.0000 |
| hourly/apache      | apache   | Autoencoder         | default   |      0.9994 |   1.0000 | 0.9997 | 0.0073 |  7695 |     5 |     0 |   678 |                 4.8026 |
| hourly/apache      | apache   | Autoencoder         | tuned     |      1.0000 |   0.9981 | 0.9990 | 0.0000 |  7680 |     0 |    15 |   683 |                 0.0000 |
| hourly/apache      | apache   | SigmaHQ             | unchanged |      1.0000 |   0.4149 | 0.5865 | 0.0000 |  3193 |     0 |  4502 |   683 |                 0.0000 |
| hourly/auth        | auth     | Isolation Forest    | default   |      0.8889 |   1.0000 | 0.9412 | 0.0058 |     8 |     1 |     0 |   172 |                 0.8680 |
| hourly/auth        | auth     | Isolation Forest    | tuned     |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     8 |   173 |                 0.0000 |
| hourly/auth        | auth     | Logistic Regression | default   |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     8 |   173 |                 0.0000 |
| hourly/auth        | auth     | Logistic Regression | tuned     |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     8 |   173 |                 0.0000 |
| hourly/auth        | auth     | Random Forest       | default   |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     8 |   173 |                 0.0000 |
| hourly/auth        | auth     | Random Forest       | tuned     |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     8 |   173 |                 0.0000 |
| hourly/auth        | auth     | Autoencoder         | default   |      1.0000 |   0.2500 | 0.4000 | 0.0000 |     2 |     0 |     6 |   173 |                 0.0000 |
| hourly/auth        | auth     | Autoencoder         | tuned     |      0.8750 |   0.8750 | 0.8750 | 0.0058 |     7 |     1 |     1 |   172 |                 0.8680 |
| hourly/auth        | auth     | SigmaHQ             | unchanged |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 |     8 |   173 |                 0.0000 |
| hourly/dns         | dns      | Isolation Forest    | default   |      0.0525 |   0.0182 | 0.0271 | 0.0681 |   219 |  3952 | 11784 | 54065 |              3390.5231 |
| hourly/dns         | dns      | Isolation Forest    | tuned     |      0.5274 |   0.9403 | 0.6758 | 0.1743 | 11286 | 10113 |   717 | 47904 |              8676.2045 |
| hourly/dns         | dns      | Logistic Regression | default   |      1.0000 |   0.9178 | 0.9571 | 0.0000 | 11016 |     0 |   987 | 58017 |                 0.0000 |
| hourly/dns         | dns      | Logistic Regression | tuned     |      1.0000 |   0.9178 | 0.9571 | 0.0000 | 11016 |     0 |   987 | 58017 |                 0.0000 |
| hourly/dns         | dns      | Random Forest       | default   |      1.0000 |   0.9178 | 0.9571 | 0.0000 | 11016 |     0 |   987 | 58017 |                 0.0000 |
| hourly/dns         | dns      | Random Forest       | tuned     |      1.0000 |   0.9178 | 0.9571 | 0.0000 | 11016 |     0 |   987 | 58017 |                 0.0000 |
| hourly/dns         | dns      | Autoencoder         | default   |      0.9084 |   0.9375 | 0.9227 | 0.0196 | 11253 |  1135 |   750 | 56882 |               973.7459 |
| hourly/dns         | dns      | Autoencoder         | tuned     |      0.9973 |   0.9266 | 0.9607 | 0.0005 | 11122 |    30 |   881 | 57987 |                25.7378 |
| hourly/dns         | dns      | SigmaHQ             | unchanged |      0.0000 |   0.0000 | 0.0000 | 0.0000 |     0 |     0 | 12003 | 58017 |                 0.0000 |


## Limitations and reproducibility


High aggregate scores can hide failure on web/auth because dnsteal dominates. See recall_per_attack.csv. Repeated DNS exfiltration spans multiple days; chronological holdout still tests the same network/campaign. Hourly validation uses labels for tuning, not independent reporting of final generalization. SigmaHQ is unchanged and is not trained. LLM is not retrained or re-evaluated in this training experiment. Daily false alerts use actual test calendar exposure, not the old random 30% multiplier. Full trials, selected parameters, counts, cutoffs, versions, seed and raw-data hash are in search_trials.csv and manifest.json. Historical files remain untouched.


Reproduce: `python run_temporal.py --split chronological --trials 8 --device cpu`
