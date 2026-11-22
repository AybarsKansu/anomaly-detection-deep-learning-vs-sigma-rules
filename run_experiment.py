"""Compare log detectors and save the results, charts and demo predictions."""
import argparse
import copy
import pickle
import sys
import time
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, "src")
from features import SOURCES, attack_type, extract_features, make_split, make_validation_split  # noqa: E402
from llm import DEFAULT_MODEL, LLMDetector, make_windows  # noqa: E402
from load_ait import load_all  # noqa: E402
from models import (  # noqa: E402
    DEFAULT_AE_EPOCHS,
    DEFAULT_IF_TREES,
    DEFAULT_LR_MAX_ITER,
    DEFAULT_RF_TREES,
    make_models,
    resolve_ae_device,
)
from rules import load_rules, run_rules  # noqa: E402

RESULTS = Path("results")
TEST_SIZE = 0.3
VALIDATION_SIZE = 0.2  # Share of the rows outside the test split.
SIGMA_DETECTOR = "Rules (SigmaHQ only)"


def metrics(pred, y, n_days):
    true_alerts = int((pred & y).sum())
    false_alerts = int((pred & ~y).sum())
    missed_attacks = int((~pred & y).sum())
    normal_without_alert = int((~pred & ~y).sum())
    alert_count = true_alerts + false_alerts
    attack_count = true_alerts + missed_attacks
    normal_count = false_alerts + normal_without_alert

    precision = true_alerts / alert_count if alert_count else 0.0
    recall = true_alerts / attack_count if attack_count else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": false_alerts / normal_count if normal_count else 0.0,
        "TP": true_alerts,
        "FP": false_alerts,
        "FN": missed_attacks,
        # Scale the test set's false alerts to the whole dataset.
        "false_alerts_per_day": false_alerts / TEST_SIZE / n_days if n_days else 0.0,
    }


def fmt_table(df, floats=3):
    table = df.copy()
    for column in table.columns:
        if table[column].dtype.kind == "f":
            table[column] = table[column].map(lambda value: f"{value:.{floats}f}")
    return table.to_markdown(index=True)


def compare_train_validation(predictions, y, is_train, is_validation, n_days):
    rows = {}
    for name, pred in predictions.items():
        train = metrics(pred[is_train], y[is_train], n_days)
        val = metrics(pred[is_validation], y[is_validation], n_days)
        rows[name] = {f"{split} {metric}": scores[metric]
                      for metric in ("precision", "recall", "f1", "fpr")
                      for split, scores in (("Train", train), ("Validation", val))}
        rows[name]["F1 gap (train - validation)"] = train["f1"] - val["f1"]
    return pd.DataFrame.from_dict(rows, orient="index")


def run_ml(records, y, is_test, models=None, *, ae_epochs=DEFAULT_AE_EPOCHS,
           if_trees=DEFAULT_IF_TREES, rf_trees=DEFAULT_RF_TREES,
           lr_max_iter=DEFAULT_LR_MAX_ITER, ae_device="auto", is_train=None):
    """Train models when needed and put predictions back in log order."""
    if is_train is None:
        is_train = ~is_test
    features = extract_features(records)
    factories = make_models(ae_epochs=ae_epochs, if_trees=if_trees, rf_trees=rf_trees,
                            lr_max_iter=lr_max_iter, ae_device=ae_device)
    preds = {name: np.zeros(len(records), dtype=bool) for name in factories}
    timing = {name: {"train_s": 0.0, "predict_s": 0.0} for name in factories}
    trained = models or {}
    for source, (indices, values) in features.items():
        train = is_train[indices]
        for name, factory in factories.items():
            key = (source, name)
            if models is None:
                start = time.perf_counter()
                trained[key] = factory().fit(values[train], y[indices][train])
                timing[name]["train_s"] += time.perf_counter() - start
            start = time.perf_counter()
            preds[name][indices] = trained[key].predict(values)
            timing[name]["predict_s"] += time.perf_counter() - start
    return preds, trained, timing


def run_all_rules(rules, records):
    start = time.perf_counter()
    combined, per_rule = run_rules(rules, records)
    elapsed = time.perf_counter() - start
    per_rule = {name: np.array(hits) for name, hits in per_rule.items()}
    predictions = {SIGMA_DETECTOR: np.asarray(combined, dtype=bool)}
    return predictions, per_rule, elapsed


# ------------------------------------------------------------------ evasion
FIREFOX_UA = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0"


def evade_user_agent(records):
    for r in records:
        if r["source"] == "apache" and r["attack"]:
            old = r["fields"]["cs-user-agent"]
            r["fields"]["cs-user-agent"] = r["fields"]["c-useragent"] = FIREFOX_UA
            r["raw"] = r["raw"][: len(r["raw"]) - len(old) - 1] + FIREFOX_UA + '"'
    return records


def evade_slow_down(records, interval=5):
    """Low-and-slow: the attacker sends one web request every 5 seconds
    (12 per minute) instead of hundreds per second."""
    from datetime import timedelta
    attack = [r for r in records if r["source"] == "apache" and r["attack"]]
    t0 = attack[0]["time"]
    for k, r in enumerate(attack):
        r["time"] = t0 + timedelta(seconds=k * interval)
    return records


def evade_short_dns_labels(records, size=25):
    """The exfiltration tool is configured to use short DNS labels."""
    def split(q):
        return ".".join(p[i:i + size] for p in q.split(".") for i in range(0, max(len(p), 1), size))
    for r in records:
        if r["source"] == "dns" and r["attack"] and r["fields"]["query"]:
            old = r["fields"]["query"]
            new = split(old)
            r["fields"]["query"] = new
            r["fields"]["message"] = r["fields"]["message"].replace(old, new)
            r["raw"] = r["raw"].replace(old, new)
    return records


EVASIONS = {
    "Spoofed browser User-Agent (web attacks)": ("apache", evade_user_agent),
    "Low-and-slow web attack (1 request / 5 s)": ("apache", evade_slow_down),
    "Short DNS labels (exfiltration)": ("dns", evade_short_dns_labels),
}


def run_evasion(records, y, is_test, rules, models):
    rows = {}
    for scenario, (src, func) in EVASIONS.items():
        recs = func(copy.deepcopy(records))
        order = sorted(range(len(recs)), key=lambda i: recs[i]["time"])
        recs = [recs[i] for i in order]
        y2, test2 = y[order], is_test[order]
        preds, _, _ = run_ml(recs, y2, test2, models=models)
        rule_preds, _, _ = run_all_rules(rules, recs)
        preds = {**rule_preds, **preds}
        target = test2 & y2 & np.array([r["source"] == src for r in recs])
        rows[scenario] = {name: p[target].mean() for name, p in preds.items()}
    return pd.DataFrame(rows).T


# ------------------------------------------------------------------ LLM
def run_llm(records, y, is_test, all_preds, model, per_class, window, seed=42):
    llm = LLMDetector(model=model)
    if not llm.available:
        print(f"  Ollama is not running or model {model} is missing -> skipping the LLM part")
        return None
    rng = np.random.default_rng(seed)
    test_idx = np.where(is_test)[0]                      # already sorted by time
    windows = make_windows(records, test_idx, size=window)
    chosen = []
    for src in SOURCES:
        attack = [w for s, w in windows if s == src and y[w].any()]
        normal = [w for s, w in windows if s == src and not y[w].any()]
        for group in (attack, normal):
            pick = rng.choice(len(group), size=min(per_class, len(group)), replace=False)
            chosen += [(src, group[i]) for i in sorted(pick)]

    llm_pred = np.zeros(len(records), dtype=bool)
    sample = np.zeros(len(records), dtype=bool)
    latency = tokens = 0.0
    examples = []
    for k, (src, w) in enumerate(chosen):
        res = llm.analyse_window(src, [records[i]["raw"] for i in w])
        print(f"  window {k + 1}/{len(chosen)} ({src}): {sum(res['flags'])} flagged, "
              f"{res['latency']:.1f}s")
        llm_pred[w] = res["flags"]
        sample[w] = True
        latency += res["latency"]
        tokens += res["tokens"]
        examples.append({"source": src, "attack_lines": int(y[w].sum()),
                         "flagged": int(sum(res["flags"])), "reason": res["reason"]})

    n_lines = int(sample.sum())
    rows = {name: metrics(p[sample], y[sample], 0) for name, p in all_preds.items()}
    rows[f"LLM ({model})"] = metrics(llm_pred[sample], y[sample], 0)
    table = pd.DataFrame(rows).T[["precision", "recall", "f1", "fpr", "TP", "FP", "FN"]]
    speed = {
        "windows": len(chosen), "lines": n_lines, "total_tokens": int(tokens),
        "total_time_s": latency, "seconds_per_window": latency / max(len(chosen), 1),
        "lines_per_minute": n_lines / latency * 60 if latency else 0,
    }
    speed["days_for_full_dataset"] = len(records) / max(speed["lines_per_minute"], 1e-9) / 1440
    return table, speed, pd.DataFrame(examples), llm_pred, sample


def save_charts(overall, recall_type):
    shown = overall.loc[~overall.index.str.contains("(OR)", regex=False)]
    positions = np.arange(len(shown))
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.bar(positions - 0.2, shown["f1"], 0.4, label="F1", color="#3b6fb6")
    ax.bar(positions + 0.2, shown["fpr"], 0.4, label="False positive rate", color="#d9822b")
    ax.set_xticks(positions, shown.index, rotation=20, ha="right")
    ax.set_ylim(0, 1)
    ax.legend()
    ax.set_title("Test set, all log sources")
    fig.tight_layout()
    fig.savefig(RESULTS / "f1_fpr.png", dpi=150)
    plt.close(fig)

    heatmap = recall_type.loc[shown.index].astype(float)
    fig, ax = plt.subplots(figsize=(10, 4.5))
    image = ax.imshow(heatmap.values, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(heatmap.columns)), heatmap.columns, rotation=30, ha="right")
    ax.set_yticks(range(len(heatmap.index)), heatmap.index)
    for row_index, row in enumerate(heatmap.to_numpy()):
        for column_index, value in enumerate(row):
            color = "white" if value > 0.6 else "black"
            ax.text(column_index, row_index, f"{value:.2f}", ha="center", va="center",
                    color=color, fontsize=8)
    fig.colorbar(image)
    ax.set_title("Recall per attack type (test set)")
    fig.tight_layout()
    fig.savefig(RESULTS / "recall_per_attack_type.png", dpi=150)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-llm", action="store_true")
    parser.add_argument("--ae-epochs", type=int, default=DEFAULT_AE_EPOCHS,
                        help="Autoencoder training epochs per log source (default: %(default)s)")
    parser.add_argument("--ae-device", choices=("auto", "cuda", "cpu"), default="auto",
                        help="Autoencoder device (auto selects CUDA when available)")
    parser.add_argument("--if-trees", type=int, default=DEFAULT_IF_TREES,
                        help="Isolation Forest trees per log source (default: %(default)s)")
    parser.add_argument("--rf-trees", type=int, default=DEFAULT_RF_TREES,
                        help="Random Forest trees per log source (default: %(default)s)")
    parser.add_argument("--lr-max-iter", type=int, default=DEFAULT_LR_MAX_ITER,
                        help="Logistic Regression iteration limit (default: %(default)s)")
    parser.add_argument("--llm-model", default=DEFAULT_MODEL)
    parser.add_argument("--llm-windows", type=int, default=8,
                        help="windows per source and class (attack / normal)")
    parser.add_argument("--window-size", type=int, default=20)
    args = parser.parse_args()
    training_options = {name: getattr(args, name) for name in
                        ("ae_epochs", "if_trees", "rf_trees", "lr_max_iter")}
    for name, value in training_options.items():
        if value < 1:
            parser.error(f"--{name.replace('_', '-')} must be at least 1")
    try:
        ae_device = resolve_ae_device(args.ae_device)
    except ValueError as error:
        parser.error(str(error))
    RESULTS.mkdir(exist_ok=True)
    Path("models").mkdir(exist_ok=True)
    out = []  # markdown report parts

    print("1) loading logs")
    records = load_all()
    y = np.array([bool(r["attack"]) for r in records])
    atype = np.array([attack_type(r["attack"]) for r in records])
    source = np.array([r["source"] for r in records])
    is_test = make_split(records, TEST_SIZE)
    is_validation = make_validation_split(records, is_test, validation_size=VALIDATION_SIZE)
    if not is_validation.any():
        raise ValueError("The dataset has too few rows to create a validation split")
    is_train = ~(is_test | is_validation)
    split = np.select((is_test, is_validation), ("test", "validation"), default="train")
    n_days = (records[-1]["time"] - records[0]["time"]).total_seconds() / 86400
    data_summary = pd.crosstab([source, split], y, rownames=["source", "split"],
                               colnames=["attack"])
    out += ["## Data\n",
            f"{is_train.sum():,} training rows, {is_validation.sum():,} validation rows, "
            f"and {is_test.sum():,} test rows. Validation is sampled from the original training split.\n",
            fmt_table(data_summary), "\n",
            fmt_table(pd.crosstab(atype, source)), "\n"]
    print(data_summary)

    print("2) rules")
    rules = load_rules()
    rule_preds, per_rule, rule_time = run_all_rules(rules, records)

    print(f"3) machine learning models (Autoencoder on {ae_device}, {args.ae_epochs} epochs per log source)")
    ml_preds, models, timing = run_ml(records, y, is_test, is_train=is_train, ae_device=ae_device,
                                      **training_options)
    preds = {**rule_preds, **ml_preds}

    # combinations: can rules and ML complement each other?
    sigma_alerts = rule_preds[SIGMA_DETECTOR]
    preds["Rules + Autoencoder (OR)"] = sigma_alerts | ml_preds["Autoencoder"]
    preds["Rules + Isolation Forest (OR)"] = sigma_alerts | ml_preds["Isolation Forest"]

    print("4) evaluation")
    validation = compare_train_validation(ml_preds, y, is_train, is_validation, n_days)
    f1_columns = ["Train f1", "Validation f1", "F1 gap (train - validation)"]
    validation_by_source = pd.concat({
        src: compare_train_validation(ml_preds, y, is_train & (source == src),
                                      is_validation & (source == src), n_days)[f1_columns]
        for src in SOURCES
    }, names=["Source", "Model"]).reset_index()
    out += ["## Training and validation comparison\n",
            "A positive F1 gap means the model scored higher on training rows. The validation rows "
            "were held out from model fitting and Autoencoder threshold calibration.\n",
            fmt_table(validation, 4), "\n", "### F1 by log source\n",
            validation_by_source.round(4).to_markdown(index=False, floatfmt=".4f"), "\n"]
    print(validation[f1_columns].round(4))

    t = is_test
    overall = pd.DataFrame({n: metrics(p[t], y[t], n_days) for n, p in preds.items()}).T
    speed = {SIGMA_DETECTOR: rule_time}
    speed.update({n: v["predict_s"] for n, v in timing.items()})
    overall["lines_per_second"] = [len(records) / speed[n] if n in speed else np.nan
                                   for n in overall.index]
    overall["train_s"] = [timing[n]["train_s"] if n in timing else 0.0 for n in overall.index]
    out += ["## Overall results (test set, line level)\n",
            f"Per log source, Autoencoder trained on {ae_device.upper()} for {args.ae_epochs} epochs "
            "with hidden dimensions 64, 32, 8, 32, and 64. "
            f"Isolation Forest used {args.if_trees} trees and Random Forest used {args.rf_trees}. "
            f"Logistic Regression had a limit of {args.lr_max_iter} iterations.\n",
            fmt_table(overall), "\n"]
    print(overall[["precision", "recall", "f1", "fpr", "false_alerts_per_day"]].round(3))

    per_source = {}
    for src in SOURCES:
        m = t & (source == src)
        per_source[src] = pd.DataFrame({n: metrics(p[m], y[m], n_days) for n, p in preds.items()}).T
    f1_src = pd.DataFrame({s: d["f1"] for s, d in per_source.items()})
    fpd_src = pd.DataFrame({s: d["false_alerts_per_day"] for s, d in per_source.items()})
    out += ["## F1 per log source\n", fmt_table(f1_src), "\n",
            "## Estimated false alerts per day per log source\n", fmt_table(fpd_src, 1), "\n"]

    types = [attack for attack in pd.unique(atype[t]) if attack != "normal"]
    recall_by_attack = {}
    test_line_counts = []
    for attack in types:
        attack_lines = t & (atype == attack)
        recall_by_attack[attack] = {name: hits[attack_lines].mean() for name, hits in preds.items()}
        test_line_counts.append(int(attack_lines.sum()))
    recall_type = pd.DataFrame(recall_by_attack)
    recall_type.loc["(test lines)"] = test_line_counts
    out += ["## Recall per attack type\n", fmt_table(recall_type, 2), "\n"]
    print(recall_type.round(2).T)

    rule_rows = {}
    for name, hits in per_rule.items():
        if hits[t].any():
            rule_rows[name] = {"alerts": int(hits[t].sum()), "TP": int((hits & y)[t].sum()),
                               "FP": int((hits & ~y)[t].sum())}
    rule_table = pd.DataFrame.from_dict(rule_rows, orient="index", columns=["alerts", "TP", "FP"])
    rule_table = rule_table.sort_values("alerts", ascending=False)
    out += ["## Rules that fired (test set)\n", fmt_table(rule_table),
            f"\n\n{len(rules)} rules loaded, {len(rule_rows)} fired at least once.\n"]

    print("5) evasion experiment")
    evasion = run_evasion(records, y, is_test, rules, models)
    base = {s: {n: p[t & y & (source == src)].mean() for n, p in preds.items()
                if n in evasion.columns} for s, (src, _) in EVASIONS.items()}
    out += ["## Evasion: recall on the attacked lines before -> after\n"]
    rows = {}
    for s in evasion.index:
        rows[s] = {n: f"{base[s][n]:.2f} -> {evasion.loc[s, n]:.2f}" for n in evasion.columns}
    out += [pd.DataFrame(rows).T.to_markdown(), "\n"]
    print(pd.DataFrame(rows).T)

    llm_pred = llm_sample = None
    if not args.skip_llm:
        print("6) LLM detector on a small sample of test windows")
        res = run_llm(records, y, is_test, preds, args.llm_model, args.llm_windows,
                      args.window_size)
        if res:
            table, llm_speed, examples, llm_pred, llm_sample = res
            out += [f"## LLM comparison on a sample ({llm_speed['lines']} test lines)\n",
                    "The sample contains as many attack windows as normal ones, so precision "
                    "here is higher than it would be on real traffic.\n\n",
                    fmt_table(table), "\n\n### LLM speed\n",
                    pd.Series(llm_speed).to_frame("value").to_markdown(), "\n\n",
                    "### Example LLM explanations\n", examples.head(12).to_markdown(), "\n"]
            examples.to_csv(RESULTS / "llm_examples.csv", index=False)
            print(table.round(3))
            print(llm_speed)

    (RESULTS / "results.md").write_text("# Results\n\n" + "\n".join(out), encoding="utf-8")
    overall.to_csv(RESULTS / "overall.csv")
    recall_type.to_csv(RESULTS / "recall_per_attack_type.csv")
    save_charts(overall, recall_type)

    df = pd.DataFrame({"time": [r["time"] for r in records], "source": source,
                       "raw": [r["raw"] for r in records], "attack_type": atype,
                       "is_test": is_test, "is_validation": is_validation})
    for n, p in preds.items():
        df[n] = p
    rule_titles = [(name.split(": ", 1)[1], hits) for name, hits in per_rule.items()]
    matched_rules = [""] * len(records)
    for index in np.flatnonzero(sigma_alerts):
        matched_rules[index] = "; ".join(title for title, hits in rule_titles if hits[index])
    df["rules_matched"] = matched_rules
    if llm_pred is not None:
        df["LLM"] = np.where(llm_sample, llm_pred, None)
    with open("models/predictions.pkl", "wb") as f:
        pickle.dump(df, f)
    for (_, name), detector in models.items():
        if name == "Autoencoder":
            detector.model.cpu()
    with open("models/models.pkl", "wb") as f:
        pickle.dump(models, f)
    print(f"done -> {RESULTS / 'results.md'}")


if __name__ == "__main__":
    main()
