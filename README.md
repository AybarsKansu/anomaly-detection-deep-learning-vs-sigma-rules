# ML vs. Rule-Based vs. LLM Log Attack Detection

BIL 420 term project, Aybars Kansu Han (231401022), Fall 2026.

This project compares four ways of finding attack traces in system logs, all on
the same labelled data:

1. **Sigma rules** use the unchanged SigmaHQ community rules for these log types.
2. **Classical ML**: Isolation Forest (unsupervised), Logistic Regression and
   Random Forest (supervised).
3. **Deep learning**: an autoencoder trained only on normal lines (PyTorch).
4. **LLM**: windows of 20 log lines are sent to a local LLM (`qwen2.5:14b` via
   Ollama) with the question *"is there an attack trace here, and why?"*.

## Dataset

[AIT Log Data Set V2.0](https://zenodo.org/records/5789064), scenario
`russellmitchell`. It is a simulated company network where a scripted attacker
runs a multi-step attack: DNS and service scans, `dirb` and `wpscan`, a web
shell upload, privilege escalation with su/sudo, and data exfiltration over
DNS (`dnsteal`). Each log line has a ground-truth label.

The project uses three log sources (287,658 lines over 4 days):

| source | file | lines | attack lines |
|---|---|---|---|
| apache | intranet web server access log | 11,130 | 7,695 |
| auth | intranet server auth.log | 628 | 8 |
| dns | firewall dnsmasq log | 275,900 | 54,035 |

Detection is evaluated **per log line**. Time windows did not work here: DNS
exfiltration is running in 93% of all minutes, so almost every window would be
labelled "attack".

## How to run

### Shuffled packet evaluation

Run `python run_temporal.py --split packets --trials 8 --device cpu`.
The 96 variable-duration packets keep equal UTC timestamps together. The split uses
source and class counts to distribute whole packets across training (54),
validation (13) and test (29). Each partition contains normal and attack rows
for all three sources. Only one auth attack row is available for validation.
Features using recent history restart at each packet boundary. The same attack
can span several packets. See [packet results](results/packets/results.md) and
[packet assignments](results/packets/packet_assignment.csv).

### Chronological evaluation and hyperparameter optimization

```bash
python run_temporal.py --split chronological --trials 8 --device cpu
```

This new experiment writes `results/temporal/` and `models/temporal/`, keeping
the historical random-split outputs intact. It partitions all data into 96
whole UTC hours: 53 training hours, one excluded hour, 13 validation hours,
one excluded hour, and 28 test hours. Cuts are based on calendar time, not
labels. Hyperparameters are selected on validation only; the test period is
not used for tuning. Each model uses the same training rows for its default
and tuned versions. `search_trials.csv` and `manifest.json` record the search.

### Historical random-split experiment

```bash
pip install -r requirements.txt
python scripts/download_data.py        # ~50 MB, only the needed files from the 7 GB zip
python run_experiment.py --skip-llm    # rules + ML, about 2 minutes
```

To change the training settings in one run:

```bash
python run_experiment.py --skip-llm --ae-device cuda --ae-epochs 40 --if-trees 400 --rf-trees 200 --lr-max-iter 2000
```

The Autoencoder uses CUDA when available. Select `--ae-device cpu` to run it on
the CPU. The experiment keeps the original test set and reserves about 20% of
the remaining rows for validation. The results report compares training and
validation scores by model and log source.

To reproduce the Random Forest comparison between random and chronological
splits, run `python run_rf_time_split.py`. The comparison includes overall
scores, per-source results and recall by attack type. [Chronological evaluation](results/rf_time_split.md)

The LLM part needs [Ollama](https://ollama.com) running locally with the model
installed (it is skipped automatically otherwise):

```bash
ollama pull qwen2.5:14b
python run_experiment.py               # ~10 more minutes for the LLM sample
```

Demo:

```bash
python demo.py                                   # summary + web shell example
python demo.py --attack dirb -n 10
python demo.py --source auth --start "2022-01-24 04:37" --minutes 2
python demo.py --attack privilege_escalation --llm
```

## Project layout

```
src/load_ait.py      log parsing (apache / auth / dnsmasq) + AIT labels
src/features.py      per-line features, train/test split
src/rules.py         small Sigma engine (selections, keywords, modifiers,
                     conditions, event_count correlation)
src/models.py        Isolation Forest, Logistic Regression, Random Forest, Autoencoder
src/llm.py           LLM detector (local Ollama, cached answers)
rules/sigmahq/       community rules from SigmaHQ (DRL 1.1 license, unchanged)
run_experiment.py    runs everything, writes results/
demo.py              terminal demo
report/report.md     written report
```

## Results

The [chronological results](results/temporal/results.md) compare hourly future
holdout and hyperparameter search.
The [historical results](results/results.md) use random line splitting. The
[one-page progress report](report/progress_report.docx) and [final report](report/report.md)
document the original experiment, which included custom rules.
