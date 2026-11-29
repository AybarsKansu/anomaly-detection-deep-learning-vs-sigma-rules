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

The [saved results](results/results.md) show the latest experiment run. The
[one-page progress report](report/progress_report.docx) and [final report](report/report.md)
document the original experiment, which included custom rules.
