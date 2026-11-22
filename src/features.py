"""Turn each log line into numbers the models can use."""
import math
import re
from collections import Counter, defaultdict, deque

import numpy as np
from sklearn.model_selection import train_test_split

SOURCES = ["apache", "auth", "dns"]
WINDOW = 60  # seconds for the context features

ATTACK_TYPES = [  # (attack type, AIT labels that map to it), checked in order
    ("dnsteal", {"dnsteal"}),
    ("privilege_escalation", {"attacker_change_user", "escalated_command",
                              "escalated_sudo_command", "escalated_sudo_session"}),
    ("webshell_upload", {"webshell_upload"}),
    ("webshell_cmd", {"webshell_cmd"}),
    ("dirb", {"dirb"}),
    ("wpscan", {"wpscan"}),
    ("service_scan", {"service_scan"}),
    ("dns_scan", {"dns_scan"}),
    ("network_scan", {"network_scan"}),
    ("traceroute", {"traceroute"}),
]


def attack_type(labels):
    if not labels:
        return "normal"
    label_set = set(labels)
    for name, attack_labels in ATTACK_TYPES:
        if label_set & attack_labels:
            return name
    return "other_attack"


class RateCounter:
    """Counts events per key within the last WINDOW seconds."""

    def __init__(self):
        self.events = defaultdict(deque)

    def _remove_old_events(self, events, timestamp):
        while events and events[0][0] <= timestamp - WINDOW:
            events.popleft()

    def add(self, key, t, value=None):
        events = self.events[key]
        events.append((t, value))
        self._remove_old_events(events, t)
        return events

    def count(self, key, t, value=None):
        return len(self.add(key, t, value))

    def peek(self, key, t):
        """Number of events in the window without adding a new one."""
        events = self.events[key]
        self._remove_old_events(events, t)
        return len(events)


def entropy(text):
    if not text:
        return 0.0
    probabilities = (count / len(text) for count in Counter(text).values())
    return -sum(probability * math.log2(probability) for probability in probabilities)


STATIC_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2")


APACHE_FEATURES = ["url_len", "query_len", "n_params", "path_depth", "n_pct", "n_special",
                   "has_dotdot", "get", "post", "other_method", "s2xx", "s3xx", "s4xx", "s5xx",
                   "log_bytes", "ua_len", "ua_browser", "ua_empty", "ext_php", "ext_static",
                   "ip_req_60s", "ip_404_60s", "ip_paths_60s"]


def apache_features(records):
    requests = RateCounter()
    missing_pages = RateCounter()
    visited_paths = RateCounter()
    rows = []
    for record in records:
        fields = record["fields"]
        timestamp = record["time"].timestamp()
        url = fields["cs-uri"]
        path = fields["cs-uri-stem"].lower()
        query = fields["cs-uri-query"]
        user_agent = fields["cs-user-agent"]
        method = fields["cs-method"]
        status = int(fields["sc-status"])
        size = int(fields["sc-bytes"]) if fields["sc-bytes"].isdigit() else 0
        ip = fields["c-ip"]

        path_history = visited_paths.add(ip, timestamp, path)
        if status == 404:
            recent_404s = missing_pages.count(ip, timestamp)
        else:
            recent_404s = missing_pages.peek(ip, timestamp)

        rows.append([
            len(url), len(query), query.count("&") + 1 if query else 0, path.count("/"),
            url.count("%"), sum(url.count(c) for c in "<>'\";(){}$|`"), int(".." in url),
            int(method == "GET"), int(method == "POST"), int(method not in ("GET", "POST")),
            int(200 <= status < 300), int(300 <= status < 400), int(400 <= status < 500),
            int(status >= 500), math.log1p(size), len(user_agent), int("mozilla" in user_agent.lower()),
            int(user_agent in ("", "-")), int(path.endswith(".php")), int(path.endswith(STATIC_EXT)),
            requests.count(ip, timestamp), recent_404s,
            len({value for _, value in path_history}),
        ])
    return rows


AUTH_PROGRAMS = ["CRON", "sshd", "su", "sudo", "systemd-logind", "systemd"]
AUTH_FEATURES = ([f"prog_{p}" for p in AUTH_PROGRAMS] + ["prog_other", "msg_len", "kw_fail",
                 "kw_opened", "kw_closed", "kw_root", "kw_command", "hour", "lines_60s",
                 "non_cron_60s"])


def auth_features(records):
    rate = RateCounter()
    non_cron = RateCounter()
    rows = []
    for record in records:
        fields = record["fields"]
        timestamp = record["time"].timestamp()
        message = fields["message"].lower()
        program = fields["program"]
        if program == "CRON":
            recent_non_cron = non_cron.peek("x", timestamp)
        else:
            recent_non_cron = non_cron.count("x", timestamp)

        program_flags = [int(program == name) for name in AUTH_PROGRAMS]
        rows.append(program_flags + [
            int(program not in AUTH_PROGRAMS),
            len(message), int("fail" in message), int("session opened" in message),
            int("session closed" in message), int("root" in message), int("command=" in message),
            record["time"].hour, rate.count("all", timestamp), recent_non_cron,
        ])
    return rows


DNS_FEATURES = ["query_len", "n_labels", "max_label_len", "digit_ratio", "entropy",
                "n_odd_chars", "act_query", "act_forwarded", "act_reply", "act_cached",
                "act_other", "rt_A", "rt_AAAA", "rt_PTR", "rt_TXT", "rt_other", "is_reverse",
                "nxdomain", "src_60s", "all_60s"]
ODD_CHARS = re.compile(r"[^a-z0-9.\-]")


def dns_features(records):
    rate = RateCounter()
    rows = []
    for record in records:
        fields = record["fields"]
        timestamp = record["time"].timestamp()
        query = fields["query"].lower()
        labels = query.split(".") if query else []
        action = fields["action"]
        record_type = fields["record_type"]
        source_ip = fields["src_ip"]
        rows.append([
            len(query), len(labels), max((len(label) for label in labels), default=0),
            sum(char.isdigit() for char in query) / max(len(query), 1),
            entropy(query), len(ODD_CHARS.findall(query)),
            int(action == "query"), int(action == "forwarded"), int(action == "reply"),
            int(action == "cached"), int(action not in ("query", "forwarded", "reply", "cached")),
            int(record_type == "A"), int(record_type == "AAAA"),
            int(record_type == "PTR"), int(record_type == "TXT"),
            int(action == "query" and record_type not in ("A", "AAAA", "PTR", "TXT")),
            int(query.endswith("in-addr.arpa")), int("nxdomain" in fields["message"].lower()),
            rate.count(source_ip, timestamp) if source_ip else 0, rate.count("*all*", timestamp),
        ])
    return rows


EXTRACTORS = {"apache": (apache_features, APACHE_FEATURES),
              "auth": (auth_features, AUTH_FEATURES),
              "dns": (dns_features, DNS_FEATURES)}


def extract_features(records):
    """Returns dict source -> (row indices into records, feature matrix).
    Records must be sorted by time."""
    features = {}
    for source, (extract, _) in EXTRACTORS.items():
        indices = [i for i, record in enumerate(records) if record["source"] == source]
        rows = extract([records[i] for i in indices])
        features[source] = (np.array(indices), np.array(rows, dtype=np.float32))
    return features


def make_split(records, test_size=0.3, seed=42):
    """Random stratified split of the lines (by source and attack type)."""
    strata = [f"{record['source']}:{attack_type(record['attack'])}" for record in records]
    indices = np.arange(len(records))
    _, test = train_test_split(indices, test_size=test_size, random_state=seed, stratify=strata)
    is_test = np.zeros(len(records), dtype=bool)
    is_test[test] = True
    return is_test


def make_validation_split(records, is_test, *, validation_size, seed=42):
    """Sample within each source and attack type, keeping rare rows in training."""
    strata = defaultdict(list)
    for index in np.flatnonzero(~is_test):
        record = records[index]
        strata[record["source"], attack_type(record["attack"])].append(index)

    rng = np.random.default_rng(seed)
    is_validation = np.zeros(len(records), dtype=bool)
    for indices in strata.values():
        count = min(round(len(indices) * validation_size), len(indices) - 1)
        is_validation[rng.choice(indices, size=count, replace=False)] = True
    return is_validation
