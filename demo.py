"""Show saved predictions. X means alert, and a dot means no alert."""
import argparse
import pickle

import pandas as pd

DETECTORS = {
    "Rules": "Rules (SigmaHQ only)",
    "IF": "Isolation Forest",
    "LR": "Logistic Regression",
    "RF": "Random Forest",
    "AE": "Autoencoder",
}


def show(df, width=90):
    detector_names = " ".join(f"{name:>5}" for name in DETECTORS)
    header = f"{'time':8} {'src':6} {'truth':20} {detector_names}"
    print(header + "  line")
    print("-" * (len(header) + width))
    for _, line in df.iterrows():
        marks = " ".join(f"{'X' if line[column] else '.':>5}" for column in DETECTORS.values())
        print(f"{line['time']:%H:%M:%S} {line['source']:6} {line['attack_type']:20} {marks}  "
              f"{line['raw'][:width]}")
        if line["rules_matched"]:
            print(f"{'':37}rule: {line['rules_matched']}")


def summary(df):
    test = df[df.is_test]
    print(f"\n{len(df):,} log lines, {len(test):,} in the test set\n")
    attack = test.attack_type != "normal"
    rows = {}
    for short_name, column in DETECTORS.items():
        alerts = test[column]
        rows[short_name] = {
            "alerts": int(alerts.sum()),
            "true alerts": int((alerts & attack).sum()),
            "false alerts": int((alerts & ~attack).sum()),
            "missed attacks": int((~alerts & attack).sum()),
        }
    print(pd.DataFrame(rows).T.to_string())
    print("\nWhat each detector catches per attack type (share of test lines):")
    by_attack = test[attack].groupby("attack_type")[list(DETECTORS.values())].mean()
    short_names = {column: name for name, column in DETECTORS.items()}
    print(by_attack.rename(columns=short_names).round(2).to_string())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", help="attack type, e.g. dirb, wpscan, webshell_cmd, "
                                         "privilege_escalation, dnsteal, dns_scan")
    parser.add_argument("--source", choices=["apache", "auth", "dns"])
    parser.add_argument("--start", help='e.g. "2022-01-24 03:58"')
    parser.add_argument("--minutes", type=float, default=1)
    parser.add_argument("-n", type=int, default=15, help="lines to show")
    parser.add_argument("--llm", action="store_true", help="send the shown lines to the LLM")
    args = parser.parse_args()

    with open("models/predictions.pkl", "rb") as file:
        predictions = pickle.load(file)

    if not (args.attack or args.start):
        summary(predictions)
        print("\nExample: the web shell part of the attack")
        args.attack = "webshell_cmd"
        args.n = 8

    selected = predictions[predictions.is_test]
    if args.source:
        selected = selected[selected.source == args.source]
    if args.attack:
        selected = selected[selected.attack_type == args.attack]
    if args.start:
        start = pd.Timestamp(args.start, tz="UTC")
        end = start + pd.Timedelta(minutes=args.minutes)
        selected = selected[(selected.time >= start) & (selected.time < end)]
    selected = selected.head(args.n)
    if selected.empty:
        print("no lines match")
        return
    print()
    show(selected)

    if args.llm:
        from src.llm import LLMDetector

        llm = LLMDetector()
        if not llm.available:
            print(f"\nstart Ollama and run `ollama pull {llm.model}` to use the LLM")
            return
        for source, lines in selected.groupby("source"):
            result = llm.analyse_window(source, list(lines.raw))
            flagged = [index for index, flag in enumerate(result["flags"], start=1) if flag]
            print(f"\nLLM ({llm.model}) on {len(lines)} {source} lines, {result['latency']:.1f}s: "
                  f"flagged lines {flagged}")
            print(f"reason: {result['reason']}")


if __name__ == "__main__":
    main()
