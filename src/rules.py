"""
Step 3a: A small Sigma rule engine.

It supports the following parts of the Sigma format:

  * a selection can be
        - a dict: every field must match (AND)
        - a list of dicts: one of them must match (OR)
        - a list of strings: "keywords", searched in the whole raw line
  * a list of values for one field means OR
  * modifiers: contains, startswith, endswith, re, all
  * wildcards * and ? in values
  * conditions with and / or / not / ( ), "1 of x*", "all of x*", "1 of them"
  * a minimal version of Sigma correlation rules (type: event_count) with
    group-by and timespan, e.g. "20 or more 404 errors from one IP in 1 minute"

String matching is case-insensitive, like in Sigma.

Log source mapping (what a SIEM "backend" would do):
    category webserver / proxy      -> apache
    product linux (any service)     -> auth
    category dns                    -> dns
"""
import fnmatch
import re
from collections import Counter
from pathlib import Path

import yaml


def logsource_to_source(logsource):
    if logsource.get("category") in ("webserver", "proxy"):
        return "apache"
    if logsource.get("category") == "dns":
        return "dns"
    if logsource.get("product") == "linux":
        return "auth"
    return None


# ------------------------------------------------------------ matching
def match_value(text, value, modifiers):
    """Does one field value (text) match one rule value?"""
    if "re" in modifiers:
        return re.search(str(value), text, re.IGNORECASE) is not None

    text = text.lower()
    value = "" if value is None else str(value).lower()
    has_wildcard = "*" in value or "?" in value

    if not has_wildcard:
        if "contains" in modifiers:
            return value in text
        if "startswith" in modifiers:
            return text.startswith(value)
        if "endswith" in modifiers:
            return text.endswith(value)
        return text == value

    # values with * or ? are matched like file name patterns
    if "contains" in modifiers:
        value = "*" + value.strip("*") + "*"
    elif "startswith" in modifiers:
        value = value + "*"
    elif "endswith" in modifiers:
        value = "*" + value
    return fnmatch.fnmatchcase(text, value)


def is_keyword_list(selection):
    return isinstance(selection, list) and all(isinstance(x, str) for x in selection)


def selection_matches(selection, record):
    """Does one named selection match the log record?"""
    if is_keyword_list(selection):
        return any(match_value(record["raw"], word, ["contains"]) for word in selection)

    if isinstance(selection, list):
        return any(selection_matches(part, record) for part in selection)

    for key, values in selection.items():
        field, *modifiers = key.split("|")
        if field not in record["fields"]:
            return False
        if not isinstance(values, list):
            values = [values]
        results = [match_value(record["fields"][field], v, modifiers) for v in values]
        if "all" in modifiers:
            ok = all(results)
        else:
            ok = any(results)
        if not ok:
            return False
    return True


# ------------------------------------------------------------ conditions
def expand_condition(condition, names):
    """Rewrites "1 of selection_*" as "(selection_a or selection_b)" and
    "all of x*" as "(x1 and x2)", so only and / or / not remain."""
    def replace(match):
        quantifier, pattern = match.group(1), match.group(2)
        if pattern == "them":
            pattern = "*"
        matching = [n for n in names if fnmatch.fnmatch(n, pattern)]
        joiner = " or " if quantifier == "1" else " and "
        return "(" + joiner.join(matching) + ")"
    return re.sub(r"\b(1|all) of ([\w*]+)", replace, condition)


class Rule:
    def __init__(self, spec, filename):
        self.title = spec["title"]
        self.name = spec.get("name")
        self.level = spec.get("level", "medium")
        self.filename = filename
        self.source = logsource_to_source(spec.get("logsource", {}))
        self.generate = True

        self.selections = dict(spec["detection"])
        condition = self.selections.pop("condition")
        if isinstance(condition, list):
            condition = " or ".join(f"({c})" for c in condition)
        # Sigma uses the same and / or / not words as Python, so after
        # expanding "1 of ..." the condition is a valid Python expression.
        # It is compiled once here and evaluated for every log line.
        # (eval is fine because the rule files are our own trusted files.)
        self.condition = expand_condition(condition, list(self.selections))
        self.condition_code = compile(self.condition, filename, "eval")

    def match(self, record):
        if record["source"] != self.source:
            return False
        results = {name: selection_matches(sel, record)
                   for name, sel in self.selections.items()}
        return eval(self.condition_code, {"__builtins__": {}}, results)


class CorrelationRule:
    """event_count correlation: flags every event of the base rule that falls
    in a (group-by value, time bucket) with at least `gte` events."""

    def __init__(self, spec, filename, base_rules):
        c = spec["correlation"]
        self.title = spec["title"]
        self.level = spec.get("level", "medium")
        self.filename = filename
        self.base = [base_rules[name] for name in c["rules"]]
        self.source = self.base[0].source
        self.group_by = c.get("group-by", [])
        self.seconds = parse_timespan(c["timespan"])
        self.gte = c["condition"]["gte"]
        for b in self.base:
            b.generate = c.get("generate", False)

    def bucket(self, record):
        group = tuple(record["fields"].get(g, "") for g in self.group_by)
        time_slot = int(record["time"].timestamp()) // self.seconds
        return group, time_slot

    def run(self, records):
        hits = [any(b.match(r) for b in self.base) for r in records]
        counts = Counter(self.bucket(r) for r, h in zip(records, hits) if h)
        return [h and counts[self.bucket(r)] >= self.gte for r, h in zip(records, hits)]


def parse_timespan(text):
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return int(text[:-1]) * units[text[-1]]

# extract rules from yaml files.
def load_rules(rule_dirs=("rules/sigmahq",)):
    """Returns a list of Rule / CorrelationRule objects (only those that map
    to one of our log sources)."""
    rules, named, correlations = [], {}, []
    for d in rule_dirs:
        for path in sorted(Path(d).glob("*.yml")):
            filename = f"{Path(d).name}/{path.name}"
            with open(path, encoding="utf-8") as f:
                for spec in yaml.safe_load_all(f):   # a file can hold several rules
                    if not spec:
                        continue
                    if "correlation" in spec:
                        correlations.append((spec, filename))
                        continue
                    rule = Rule(spec, filename)
                    if rule.source is None:
                        continue
                    rules.append(rule)
                    if rule.name:
                        named[rule.name] = rule
    corr = [CorrelationRule(spec, filename, named) for spec, filename in correlations]
    return [r for r in rules if r.generate] + corr


def run_rules(rules, records):
    """Returns (alert list, dict rule title -> list of bool)."""
    per_rule = {}
    for rule in rules:
        positions = [i for i, r in enumerate(records) if r["source"] == rule.source]
        subset = [records[i] for i in positions]
        if isinstance(rule, CorrelationRule):
            result = rule.run(subset)
        else:
            result = [rule.match(r) for r in subset]
        hits = [False] * len(records)
        for i, h in zip(positions, result):
            hits[i] = h
        per_rule[f"{rule.filename}: {rule.title}"] = hits

    combined = [False] * len(records)
    for hits in per_rule.values():
        combined = [a or b for a, b in zip(combined, hits)]
    return combined, per_rule
