"""Compare the original Random Forest with chronological holdouts."""

import math
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_fscore_support

from src.features import SOURCES, attack_type, extract_features, make_split, make_validation_split
from src.load_ait import load_all
from src.models import DEFAULT_RF_TREES, SupervisedDetector

TEST_SIZE = 0.30
VALIDATION_SIZE = 0.20
RESULTS = Path("results/rf_time_split.md")


def evaluate(features, labels, train, test):
    predictions = np.zeros(len(labels), dtype=bool)
    for indices, values in features.values():
        train_rows = train[indices]
        test_rows = test[indices]
        if test_rows.any():
            detector = SupervisedDetector("rf").fit(values[train_rows], labels[indices[train_rows]])
            predictions[indices[test_rows]] = detector.predict(values[test_rows])
    return predictions


def scores(predictions, labels):
    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predictions, average="binary", zero_division=0
    )
    return {
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "TP": int((predictions & labels).sum()),
        "FP": int((predictions & ~labels).sum()),
        "FN": int((~predictions & labels).sum()),
    }


def main():
    records = load_all()
    timestamps = np.array([record["time"] for record in records])
    sources = np.array([record["source"] for record in records])
    types = np.array([attack_type(record["attack"]) for record in records])
    labels = np.array([bool(record["attack"]) for record in records])
    features = extract_features(records)

    random_test = make_split(records, TEST_SIZE)
    random_validation = make_validation_split(records, random_test, validation_size=VALIDATION_SIZE)
    random_train = ~(random_test | random_validation)

    # Put every row with the cutoff timestamp in the later partition.
    cutoff = timestamps[len(records) - math.ceil(len(records) * TEST_SIZE)]
    time_test = timestamps >= cutoff
    train_cutoff = timestamps[random_train.sum()]
    matched_train = (timestamps < train_cutoff) & ~time_test
    full_train = ~time_test
    full_predictions = evaluate(features, labels, full_train, time_test)
    splits = [
        ("Random stratified", random_train, random_test,
         evaluate(features, labels, random_train, random_test)),
        ("Chronological, matched training size", matched_train, time_test,
         evaluate(features, labels, matched_train, time_test)),
        ("Chronological, full early period", full_train, time_test, full_predictions),
    ]

    overall = []
    by_source = []
    for name, train, test, predictions in splits:
        overall.append({"Split": name, "Train rows": int(train.sum()), "Test rows": int(test.sum()),
                        **scores(predictions[test], labels[test])})
        for source in SOURCES:
            source_rows = sources == source
            source_test = test & source_rows
            by_source.append({"Split": name, "Source": source,
                              "Train attacks": int((train & source_rows & labels).sum()),
                              "Test attacks": int(labels[source_test].sum()),
                              **scores(predictions[source_test], labels[source_test])})

    by_attack = []
    for kind in sorted(set(types[time_test]) - {"normal"}):
        attack_rows = types == kind
        test_attacks = time_test & attack_rows
        by_attack.append({"Attack type": kind,
                          "Train rows": int((full_train & attack_rows).sum()),
                          "Test rows": int(test_attacks.sum()),
                          "Detected test rows": int(full_predictions[test_attacks].sum()),
                          "Recall": full_predictions[test_attacks].mean()})

    report = "\n\n".join([
        "# Random Forest chronological evaluation",
        f"All runs use the same {DEFAULT_RF_TREES}-tree classifier per log source and the "
        "same features. The rolling 60-second features use the current row and preceding "
        "rows in time order. Preprocessing is fitted on the training rows.",
        f"The chronological test set runs from **{cutoff:%Y-%m-%d %H:%M:%S} UTC** through "
        f"**{timestamps[-1]:%Y-%m-%d %H:%M:%S} UTC**. The full early period starts at "
        f"**{timestamps[0]:%Y-%m-%d %H:%M:%S} UTC** and ends before the test cutoff. "
        "Rows sharing a timestamp stay together. The matched training run uses rows before "
        f"**{train_cutoff:%Y-%m-%d %H:%M:%S} UTC**, leaving the intervening rows unused to "
        "match the random training size as closely as timestamp grouping permits.",
        "## Overall test metrics",
        pd.DataFrame(overall).to_markdown(index=False, floatfmt=".4f"),
        "## Results by log source",
        "For a source with a single class in training, the existing detector predicts that class.",
        pd.DataFrame(by_source).to_markdown(index=False, floatfmt=".4f"),
        "## Recall by attack type using the full early period",
        pd.DataFrame(by_attack).to_markdown(index=False, floatfmt=".4f"),
    ])
    RESULTS.parent.mkdir(exist_ok=True)
    RESULTS.write_text(report + "\n", encoding="utf-8")
    print(pd.DataFrame(overall).to_string(index=False))
    print(RESULTS)


if __name__ == "__main__":
    main()
