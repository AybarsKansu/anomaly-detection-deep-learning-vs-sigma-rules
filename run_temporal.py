"""Compare shuffled packets or chronological hours with validation-based model selection."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import pickle
from pathlib import Path
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import torch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from features import attack_type, extract_features
from load_ait import load_all
from models import resolve_ae_device
from rules import load_rules, run_rules
from packets import make_packets, assign_packets
from temporal import NAMES, SPACES, partition, scores, tune


def table(frame):
    return frame.to_markdown(index=False, floatfmt=".4f")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=8, help="Random configurations plus default, per task/model")
    parser.add_argument("--device", choices=["auto", "cpu", "cuda"], default="auto")
    parser.add_argument("--split", choices=["packets", "chronological"], default="packets")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be positive")
    import os
    os.chdir(ROOT)
    shuffled = args.split == "packets"
    experiment = "packets" if shuffled else "temporal"
    out = (args.output or ROOT / "results" / experiment).resolve()
    out.mkdir(parents=True, exist_ok=True)
    model_dir = ROOT / "models" / experiment
    model_dir.mkdir(parents=True, exist_ok=True)
    torch.set_num_threads(2)
    device = resolve_ae_device(args.device)
    print("Loading and extracting causal features", flush=True)
    records = load_all()
    frame = pd.DataFrame(dict(time=[r["time"] for r in records],
                              source=[r["source"] for r in records],
                              attack_type=[attack_type(r["attack"]) for r in records],
                              raw=[r["raw"] for r in records]))
    frame["attack"] = frame.attack_type != "normal"
    frame["hour"] = frame.time.dt.floor("h")
    times = np.array([r["time"].timestamp() for r in records])
    origin = frame.hour.min().timestamp()
    n_hours = int((frame.hour.max().timestamp() - origin) // 3600) + 1
    hour = ((times - origin) // 3600).astype(int)
    # 56/14/30% elapsed calendar hours, two complete purged hours for 60s features.
    cuts = (int(n_hours * .56), int(n_hours * .70))
    if shuffled:
        packet = make_packets(times, frame.source.to_numpy(), frame.attack.to_numpy())
        masks = assign_packets(packet, frame.source.to_numpy(), frame.attack.to_numpy())
        frame["packet"] = packet
        # Each packet starts with an empty 60-second history. This keeps even
        # adjacent train/test packets from sharing feature inputs.
        parts = {}
        for idx in np.split(np.arange(len(records)), np.flatnonzero(np.diff(packet)) + 1):
            for src, (local, values) in extract_features([records[i] for i in idx]).items():
                if len(local):
                    parts.setdefault(src, []).append((idx[local], values))
        features = {src: (np.concatenate([i for i, _ in pieces]),
                          np.concatenate([x for _, x in pieces])) for src, pieces in parts.items()}
    else:
        masks = partition(hour, *cuts, gap=1)
        features = extract_features(records)
    frame["split"] = "gap"
    for split, mask in masks.items():
        frame.loc[mask, "split"] = split
    if shuffled:
        frame.groupby(["packet", "split"]).agg(start_utc=("time", "min"), end_utc=("time", "max"),
            rows=("attack", "size"), attacks=("attack", "sum")).to_csv(out / "packet_assignment.csv")
    hourly = frame.groupby(["hour", "source", "attack_type", "split"]).size().rename("rows").reset_index()
    hourly.to_csv(out / "hourly_counts.csv", index=False)
    summary = frame.groupby(["source", "split", "attack"]).size().rename("rows").reset_index()
    summary.to_csv(out / "split_counts.csv", index=False)
    print(summary.to_string(index=False), flush=True)
    rule_list = load_rules()
    rule_flags, _ = run_rules(rule_list, records)
    rule_flags = np.asarray(rule_flags, bool)
    manifest = dict(created_utc=datetime.now(timezone.utc).isoformat(), seed=42,
                    device=device, torch=torch.__version__, sklearn=sklearn.__version__,
                    pandas=pd.__version__, numpy=np.__version__, trials=args.trials,
                    split_method=args.split, search_spaces=SPACES,
                    data_sha256=hashlib.sha256("\n".join(r["raw"] for r in records).encode()).hexdigest(),
                    selection="validation F1, then lower FPR; without positive validation: minimum FPR",
                    refit_on_validation=False, tasks=[])
    if shuffled:
        manifest.update(packets=96, candidates=30000, target_fractions=[.56,.14,.30],
                        context="reset at each packet boundary", assignment="packet_assignment.csv")
    else:
        manifest.update(hourly_cut_indices=cuts, gap_hours=1)
    results, trials, saved_models, prediction_frames = [], [], {}, []

    def run_task(task, source, indices, values, target, split_masks, cut_times, protocol):
        if any(not split_masks[s].any() for s in ("train", "validation", "test")):
            raise ValueError(f"{task}: empty source partition")
        task_times = times[indices]
        if not shuffled:
            assert task_times[split_masks["train"]].max() < task_times[split_masks["validation"]].min()
            assert task_times[split_masks["validation"]].max() < task_times[split_masks["test"]].min()
        stats = {}
        for split in split_masks:
            m = split_masks.get(split, np.zeros(len(indices), bool))
            stats[split] = dict(rows=int(m.sum()), positive=int(target[m].sum()),
                                negative=int((~target[m]).sum()))
        task_meta = dict(task=task, source=source, protocol=protocol, counts=stats,
                         selected={})
        if not shuffled:
            task_meta.update(validation_start_utc=pd.to_datetime(cut_times[0], unit="s", utc=True).isoformat(),
                             test_start_utc=pd.to_datetime(cut_times[1], unit="s", utc=True).isoformat())
        manifest["tasks"].append(task_meta)
        pred_frame = frame.iloc[indices][["time", "source", "attack_type", "raw"]].copy()
        if shuffled:
            pred_frame["packet"] = packet[indices]
        pred_frame["target"] = target
        pred_frame["split"] = "gap"
        for split, mask in split_masks.items():
            pred_frame.loc[pred_frame.index[mask], "split"] = split
        # Calendar test exposure, not random-split scaling; end is last observed second + 1.
        test_days = 0 if shuffled else (task_times.max() + 1 - cut_times[1]) / 86400
        for name in NAMES:
            print(f"{task} | {name}: selecting hyperparameters", flush=True)
            start = time.perf_counter()
            baseline, selected, params, log = tune(
                name, values[split_masks["train"]], target[split_masks["train"]],
                values[split_masks["validation"]], target[split_masks["validation"]],
                trials=args.trials, device=device)
            elapsed = time.perf_counter() - start
            trials.extend(dict(task=task, model=name, **row) for row in log)
            task_meta["selected"][name] = dict(params=params, search_s=elapsed,
                                                 fitted_candidates=len({r["trial"] for r in log}))
            for version, model in (("default", baseline), ("tuned", selected)):
                pred = model.predict(values)
                pred_frame[f"{name} [{version}]"] = pred
                for split in ("train", "validation", "test"):
                    mask = split_masks[split]
                    results.append(dict(task=task, source=source, model=name, version=version,
                                        split=split, **scores(pred[mask], target[mask], test_days if split == "test" else 0)))
                if version == "tuned":
                    if name == "Autoencoder":
                        model.model.cpu()
                    saved_models[task, name] = model
            print(f"  complete in {elapsed:.1f}s; selected {params}", flush=True)
            pd.DataFrame(trials).to_csv(out / "search_trials.csv", index=False)
            (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        pred_frame["SigmaHQ"] = rule_flags[indices]
        for split in ("train", "validation", "test"):
            mask = split_masks[split]
            results.append(dict(task=task, source=source, model="SigmaHQ", version="unchanged",
                                split=split, **scores(rule_flags[indices][mask], target[mask], test_days if split == "test" else 0)))
        prediction_frames.append((task, pred_frame))
        pd.DataFrame(results).to_csv(out / "metrics.csv", index=False)

    for source, (idx, values) in features.items():
        local_masks = {s: mask[idx] for s, mask in masks.items()}
        run_task(f"{'packets' if shuffled else 'hourly'}/{source}", source, idx, values, frame.attack.to_numpy()[idx], local_masks,
                 (origin + (cuts[0] + 1)*3600, origin + (cuts[1] + 1)*3600), args.split)

    metrics = pd.DataFrame(results)
    tests = metrics[metrics.split == "test"].copy()
    tests.to_csv(out / "test_metrics.csv", index=False)
    for task, pred in prediction_frames:
        pred.to_pickle(model_dir / (task.replace("/", "_") + "_predictions.pkl"))
    with (model_dir / "models.pkl").open("wb") as f:
        pickle.dump(saved_models, f)
    # Aggregate the mutually exclusive hourly sources.
    aggregate = []
    for (model, version), rows in tests.groupby(["model", "version"]):
        tp, fp, fn, tn = (int(rows[c].sum()) for c in ("TP", "FP", "FN", "TN"))
        precision = tp/(tp+fp) if tp+fp else 0.
        recall = tp/(tp+fn) if tp+fn else 0.
        aggregate.append(dict(model=model, version=version, precision=precision, recall=recall,
                              f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0.,
                              fpr=fp/(fp+tn) if fp+tn else 0., TP=tp, FP=fp, FN=fn, TN=tn))
    overall = pd.DataFrame(aggregate)
    overall.to_csv(out / "overall.csv", index=False)
    old = pd.read_csv(ROOT / "results/overall.csv", index_col=0)
    comparison = []
    for name in NAMES:
        a = overall[(overall.model == name) & (overall.version == "default")].iloc[0]
        b = overall[(overall.model == name) & (overall.version == "tuned")].iloc[0]
        comparison.append(dict(model=name, old_random_F1=old.loc[name, "f1"],
                               **{f"{experiment}_default_F1": a.f1, f"{experiment}_tuned_F1": b.f1}))
    comparison = pd.DataFrame(comparison)
    comparison.to_csv(out / "comparison.csv", index=False)
    # Plot no additional dependencies; save a standalone report artifact.
    fig, ax = plt.subplots(figsize=(10, 5))
    comparison.set_index("model").plot.bar(ax=ax, ylim=(0, 1), rot=15)
    ax.set_ylabel("Test F1")
    ax.set_title(f"Historical random split vs {args.split} holdout")
    fig.tight_layout()
    fig.savefig(out / "comparison.png", dpi=150)
    plt.close(fig)
    coverage = []
    for task, pred in prediction_frames:
        for attack, group in pred[(pred.split == "test") & pred.target].groupby("attack_type"):
            for name in NAMES:
                for version in ("default", "tuned"):
                    coverage.append(dict(source=task.split("/")[1], attack=attack, model=name,
                                         version=version, lines=len(group),
                                         recall=group[f"{name} [{version}]"] .mean()))
    coverage = pd.DataFrame(coverage)
    coverage.to_csv(out / "recall_per_attack.csv", index=False)
    counts = pd.DataFrame([dict(task=t["task"], split=s, **v) for t in manifest["tasks"] for s,v in t["counts"].items()])
    if not shuffled:
        report = ["# Hourly chronological evaluation\n",
              "## Data format\n",
              "Raw Apache combined-access, Linux auth syslog, and dnsmasq text logs; parallel AIT JSON-lines labels keyed by 1-based file line number. Parsed records contain UTC time, source, raw, fields, attack. Feature counts: apache 23, auth 16, dns 20.\n",
              "## Protocol\n",
              f"{len(frame):,} rows from {frame.time.min()} to {frame.time.max()}; {n_hours} UTC calendar-hour blocks. "
              "First 53 hours train, next hour purged, next 13 validate, next hour purged, final 28 test (56/14/30% cuts before purge). "
              "Cuts depend only on calendar time. Entire equal-timestamp groups stay together. "
              "Features are causal (previous 60 seconds); purged hours separate contexts. No scalers or models fit on validation/test. "
              "Training batches and internal normal-only AE calibration can be shuffled within training.\n",
              "## Hyperparameter search\n",
              f"Seed 42; default plus {args.trials} sampled configurations per task/model. AE also tests 95/97/99/99.5/99.9 training-calibration percentiles without retraining. "
              "Choose validation F1, tie-break lower FPR; without positive validation choose minimum FPR. "
              "No refit on validation, so default/tuned use exactly the same training rows. "
              "With one training class, LR/RF return a documented constant; parameter search is skipped because no setting can learn an absent class. "
              "IF/AE fitting is unsupervised/normal-only, but hyperparameter selection uses labels where available.\n",
              "## Counts and class availability\n", table(counts),
              "\n## Historical random vs hourly chronological test\n", table(comparison),
              "\nHistorical random scores use different test rows and the earlier recorded software/hardware run. "
              "This is a protocol comparison, not a paired estimate of leakage magnitude. "
              "Default vs tuned hourly scores do share exactly the same rows.\n",
              "## Hourly aggregate test results\n", table(overall),
              "\n## Per-source test results\n", table(tests.drop(columns="split")),
              "## Limitations and reproducibility\n",
              "High aggregate scores can hide failure on web/auth because dnsteal dominates. See recall_per_attack.csv. "
              "Repeated DNS exfiltration spans multiple days; chronological holdout still tests the same network/campaign. "
              "Hourly validation uses labels for tuning, not independent reporting of final generalization. "
              "SigmaHQ is unchanged and is not trained. LLM is not retrained or re-evaluated in this training experiment. "
              "Daily false alerts use actual test calendar exposure, not the old random 30% multiplier. "
              "Full trials, selected parameters, counts, cutoffs, versions, seed and raw-data hash are in search_trials.csv and manifest.json. "
              "Historical files remain untouched.\n",
              "Reproduce: `python run_temporal.py --split chronological --trials 8 --device cpu`\n"]
    else:
        distribution = frame.groupby("split").attack.agg(["size", "sum", "mean"]).reset_index()
        report = ["# Shuffled variable-duration packet evaluation",
                  "96 contiguous packets; simultaneous records stay together. Each source/class gets equal weight in constructing packet boundaries. Three-timestamp classes have each timestamp isolated. The heaviest splittable interval is repeatedly bisected by weight.",
                  "Using seed 42, choose among 30,000 shuffled assignments of 54/13/29 packets. Require both classes in every source and split; minimize relative squared deviations from target class shares and the overall attack rate. Labels determine stratification; test predictions never select the split.",
                  "Per-packet 60-second histories start empty. Short web scans and the same auth session can span multiple packets. This measures same-scenario detection and uses one test split. Daily false alerts are omitted for these variable-duration groups.",
                  "Hyperparameters use labeled validation only; default and tuned models both fit training rows only. SigmaHQ rules are fixed.",
                  "## Overall class distribution", table(distribution),
                  "## Per-source class support", table(counts),
                  "## Test scores", table(overall), "## By source", table(tests),
                  "## Historical row split comparison", table(comparison),
                  "Reproduce with: `python run_temporal.py --split packets --trials 8 --device cpu`"]
    if shuffled:
        report.append('## Earlier LLM comparison on matched lines\n\nThe original evaluation compared Qwen2.5 14B and the earlier detectors on the same 41 windows of 20 lines (820 lines, including 210 attack lines). Qwen found 201 attack lines, raised 28 false alarms and missed nine. F1 scores on those windows were 1.000 for Random Forest, 0.993 for Logistic Regression, 0.974 for Autoencoder, 0.916 for Qwen, 0.641 for SigmaHQ alone and 0.165 for Isolation Forest. The 87,601-line packet test has no recorded Qwen score.\n\n[Original same-window comparison](../../report/report.md#45-llm) · [Saved window summaries](../llm_examples.csv)')
    (out / "results.md").write_text("\n\n".join(report), encoding="utf-8")
    print(comparison.to_string(index=False), flush=True)
    print(f"Done: {out / 'results.md'}", flush=True)


if __name__ == "__main__":
    main()
