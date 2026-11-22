# Results

## Data

161,087 training rows, 40,273 validation rows, and 86,298 test rows. Validation is sampled from the original training split.

|                          |   False |   True |
|:-------------------------|--------:|-------:|
| ('apache', 'test')       |    1030 |   2310 |
| ('apache', 'train')      |    1924 |   4308 |
| ('apache', 'validation') |     481 |   1077 |
| ('auth', 'test')         |     186 |      2 |
| ('auth', 'train')        |     347 |      5 |
| ('auth', 'validation')   |      87 |      1 |
| ('dns', 'test')          |   66560 |  16210 |
| ('dns', 'train')         |  124244 |  30259 |
| ('dns', 'validation')    |   31061 |   7566 |


| row_0                |   apache |   auth |    dns |
|:---------------------|---------:|-------:|-------:|
| dirb                 |     4462 |      0 |      8 |
| dns_scan             |        0 |      0 |    414 |
| dnsteal              |        0 |      0 |  53054 |
| network_scan         |        0 |      0 |     92 |
| normal               |     3435 |    620 | 221865 |
| privilege_escalation |        0 |      8 |      0 |
| service_scan         |       12 |      0 |    443 |
| traceroute           |        0 |      0 |      4 |
| webshell_cmd         |       32 |      0 |     12 |
| webshell_upload      |        3 |      0 |      0 |
| wpscan               |     3186 |      0 |      8 |


## Training and validation comparison

A positive F1 gap means the model scored higher on training rows. The validation rows were held out from model fitting and Autoencoder threshold calibration.

|                     |   Train precision |   Validation precision |   Train recall |   Validation recall |   Train f1 |   Validation f1 |   Train fpr |   Validation fpr |   F1 gap (train - validation) |
|:--------------------|------------------:|-----------------------:|---------------:|--------------------:|-----------:|----------------:|------------:|-----------------:|------------------------------:|
| Isolation Forest    |            0.0365 |                 0.0377 |         0.0085 |              0.0084 |     0.0138 |          0.0138 |      0.0613 |           0.0589 |                       -0      |
| Logistic Regression |            0.9931 |                 0.9934 |         0.987  |              0.986  |     0.99   |          0.9897 |      0.0019 |           0.0018 |                        0.0004 |
| Random Forest       |            0.9985 |                 0.9972 |         0.9984 |              0.996  |     0.9984 |          0.9966 |      0.0004 |           0.0008 |                        0.0018 |
| Autoencoder         |            0.9607 |                 0.9599 |         0.9868 |              0.9857 |     0.9736 |          0.9726 |      0.011  |           0.0113 |                        0.001  |


### F1 by log source

| Source   | Model               |   Train f1 |   Validation f1 |   F1 gap (train - validation) |
|:---------|:--------------------|-----------:|----------------:|------------------------------:|
| apache   | Isolation Forest    |     0.0377 |          0.0361 |                        0.0016 |
| apache   | Logistic Regression |     1.0000 |          0.9995 |                        0.0005 |
| apache   | Random Forest       |     1.0000 |          0.9995 |                        0.0005 |
| apache   | Autoencoder         |     0.9935 |          0.9935 |                        0.0000 |
| auth     | Isolation Forest    |     0.4348 |          0.3333 |                        0.1014 |
| auth     | Logistic Regression |     0.8333 |          0.6667 |                        0.1667 |
| auth     | Random Forest       |     1.0000 |          0.0000 |                        1.0000 |
| auth     | Autoencoder         |     0.4167 |          0.3333 |                        0.0833 |
| dns      | Isolation Forest    |     0.0106 |          0.0108 |                       -0.0002 |
| dns      | Logistic Regression |     0.9886 |          0.9883 |                        0.0003 |
| dns      | Random Forest       |     0.9982 |          0.9962 |                        0.0020 |
| dns      | Autoencoder         |     0.9710 |          0.9699 |                        0.0011 |


## Overall results (test set, line level)

Per log source, Autoencoder trained on CUDA for 20 epochs with hidden dimensions 64, 32, 8, 32, and 64. Isolation Forest used 200 trees and Random Forest used 100. Logistic Regression had a limit of 2000 iterations.

|                               |   precision |   recall |    f1 |   fpr |    TP |   FP |    FN |   false_alerts_per_day |   lines_per_second |   train_s |
|:------------------------------|------------:|---------:|------:|------:|------:|-----:|------:|-----------------------:|-------------------:|----------:|
| Rules (SigmaHQ only)          |       1     |    0.052 | 0.098 | 0     |   958 |    0 | 17564 |                  0     |    59661.3         |     0     |
| Isolation Forest              |       0.036 |    0.008 | 0.014 | 0.061 |   156 | 4152 | 18366 |               3461.02  |   315012           |     1.214 |
| Logistic Regression           |       0.992 |    0.987 | 0.989 | 0.002 | 18276 |  142 |   246 |                118.368 |        1.20489e+07 |     0.187 |
| Random Forest                 |       0.997 |    0.995 | 0.996 | 0.001 | 18431 |   64 |    91 |                 53.349 |        1.97152e+06 |     0.954 |
| Autoencoder                   |       0.962 |    0.987 | 0.974 | 0.011 | 18280 |  730 |   242 |                608.513 |   726267           |    26.085 |
| Rules + Autoencoder (OR)      |       0.962 |    0.987 | 0.974 | 0.011 | 18280 |  730 |   242 |                608.513 |      nan           |     0     |
| Rules + Isolation Forest (OR) |       0.206 |    0.058 | 0.091 | 0.061 |  1079 | 4152 | 17443 |               3461.02  |      nan           |     0     |


## F1 per log source

|                               |   apache |   auth |   dns |
|:------------------------------|---------:|-------:|------:|
| Rules (SigmaHQ only)          |    0.586 |  0     | 0     |
| Isolation Forest              |    0.039 |  0.4   | 0.01  |
| Logistic Regression           |    1     |  0.667 | 0.988 |
| Random Forest                 |    1     |  0.5   | 0.995 |
| Autoencoder                   |    0.995 |  0.4   | 0.971 |
| Rules + Autoencoder (OR)      |    0.995 |  0.4   | 0.971 |
| Rules + Isolation Forest (OR) |    0.571 |  0.4   | 0.01  |


## Estimated false alerts per day per log source

|                               |   apache |   auth |    dns |
|:------------------------------|---------:|-------:|-------:|
| Rules (SigmaHQ only)          |      0   |    0   |    0   |
| Isolation Forest              |    103.4 |    5   | 3352.7 |
| Logistic Regression           |      0   |    1.7 |  116.7 |
| Random Forest                 |      0   |    0.8 |   52.5 |
| Autoencoder                   |     19.2 |    5   |  584.3 |
| Rules + Autoencoder (OR)      |     19.2 |    5   |  584.3 |
| Rules + Isolation Forest (OR) |    103.4 |    5   | 3352.7 |


## Recall per attack type

|                               |   dnsteal |   traceroute |   dns_scan |   network_scan |   service_scan |   dirb |   wpscan |   webshell_upload |   webshell_cmd |   privilege_escalation |
|:------------------------------|----------:|-------------:|-----------:|---------------:|---------------:|-------:|---------:|------------------:|---------------:|-----------------------:|
| Rules (SigmaHQ only)          |         0 |            0 |       0    |           0    |           0.01 |      0 |     1    |                 0 |           0    |                    0   |
| Isolation Forest              |         0 |            1 |       0.02 |           0.68 |           0.47 |      0 |     0.04 |                 1 |           0.71 |                    1   |
| Logistic Regression           |         1 |            0 |       0.33 |           0.04 |           0.15 |      1 |     1    |                 1 |           0.71 |                    1   |
| Random Forest                 |         1 |            1 |       0.82 |           0.43 |           0.67 |      1 |     1    |                 1 |           0.79 |                    0.5 |
| Autoencoder                   |         1 |            0 |       0.33 |           0.14 |           0.08 |      1 |     1    |                 1 |           0.79 |                    1   |
| Rules + Autoencoder (OR)      |         1 |            0 |       0.33 |           0.14 |           0.08 |      1 |     1    |                 1 |           0.79 |                    1   |
| Rules + Isolation Forest (OR) |         0 |            1 |       0.02 |           0.68 |           0.47 |      0 |     1    |                 1 |           0.71 |                    1   |
| (test lines)                  |     15916 |            1 |     124    |          28    |         137    |   1341 |   958    |                 1 |          14    |                    2   |


## Rules that fired (test set)

|                                                                                       |   alerts |   TP |   FP |
|:--------------------------------------------------------------------------------------|---------:|-----:|-----:|
| sigmahq/web_susp_useragents.yml: Suspicious User-Agents Related To Recon Tools        |      957 |  957 |    0 |
| sigmahq/web_source_code_enumeration.yml: Source Code Enumeration Detection by Keyword |        1 |    1 |    0 |


21 rules loaded, 2 fired at least once.

## Evasion: recall on the attacked lines before -> after

|                                           | Rules (SigmaHQ only)   | Isolation Forest   | Logistic Regression   | Random Forest   | Autoencoder   |
|:------------------------------------------|:-----------------------|:-------------------|:----------------------|:----------------|:--------------|
| Spoofed browser User-Agent (web attacks)  | 0.41 -> 0.00           | 0.02 -> 0.02       | 1.00 -> 1.00          | 1.00 -> 1.00    | 1.00 -> 1.00  |
| Low-and-slow web attack (1 request / 5 s) | 0.41 -> 0.41           | 0.02 -> 0.03       | 1.00 -> 1.00          | 1.00 -> 1.00    | 1.00 -> 1.00  |
| Short DNS labels (exfiltration)           | 0.00 -> 0.00           | 0.01 -> 0.01       | 0.98 -> 0.98          | 0.99 -> 0.99    | 0.99 -> 0.99  |

