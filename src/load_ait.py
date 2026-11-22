"""Read the Apache, auth and DNS logs and attach their AIT labels."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("data/ait")
YEAR = 2022

APACHE_FILES = [f"gather/intranet_server/logs/apache2/intranet.smith.russellmitchell.com-access.log.{i}"
                for i in (4, 3, 2, 1)]  # oldest first
AUTH_FILES = ["gather/intranet_server/logs/auth.log.1", "gather/intranet_server/logs/auth.log"]
DNS_FILES = ["gather/inet-firewall/logs/dnsmasq.log"]

APACHE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)(?: (\S+))?" (\d{3}) (\S+) "([^"]*)" "([^"]*)"')
SYSLOG_RE = re.compile(r"^(\w{3} +\d+ \d\d:\d\d:\d\d) (\S+) ([^\[:]+)(?:\[(\d+)\])?: (.*)$")
DNSMASQ_RE = re.compile(r"^(\w{3} +\d+ \d\d:\d\d:\d\d) dnsmasq\[\d+\]: (.*)$")
DNS_QUERY_RE = re.compile(r"^query\[(\w+)\] (\S+) from (\S+)$")
DNS_OTHER_RE = re.compile(r"^(forwarded|reply|cached|config|/etc/hosts) (\S+)(?: (?:is|to) (\S+))?")


def syslog_time(text):
    return datetime.strptime(f"{YEAR} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)


def parse_apache(line):
    match = APACHE_RE.match(line)
    if not match:
        return None
    ip, timestamp, method, url, version, status, size, referer, agent = match.groups()
    # Sigma web rules look at the original URL encoding.
    path, _, query = url.partition("?")
    fields = {
        "c-ip": ip, "cs-method": method, "cs-uri-stem": path,
        "cs-uri-query": query, "cs-uri": url, "cs-version": version or "",
        "sc-status": status, "sc-bytes": size, "cs-referer": referer,
        "cs-user-agent": agent,
    }
    fields["c-useragent"] = agent          # alias used in Sigma proxy rules
    fields["c-uri"] = fields["cs-uri"]
    log_time = datetime.strptime(timestamp, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    return log_time, fields


def parse_auth(line):
    match = SYSLOG_RE.match(line)
    if not match:
        return None
    timestamp, host, program, pid, message = match.groups()
    fields = {"host": host, "program": program.strip(), "pid": pid or "", "message": message}
    return syslog_time(timestamp), fields


def parse_dns(line):
    match = DNSMASQ_RE.match(line)
    if not match:
        return None
    timestamp, message = match.groups()
    fields = {"message": message, "action": "", "query": "", "record_type": "", "src_ip": "",
              "answer": ""}
    query_match = DNS_QUERY_RE.match(message)
    if query_match:
        record_type, query, source_ip = query_match.groups()
        fields.update(action="query", record_type=record_type, query=query, src_ip=source_ip)
    else:
        other_match = DNS_OTHER_RE.match(message)
        if other_match:
            action, query, answer = other_match.groups()
            fields.update(action=action, query=query, answer=answer or "")
    return syslog_time(timestamp), fields


def load_labels(log_file):
    label_file = ROOT / log_file.replace("gather/", "labels/", 1)
    labels = {}
    if label_file.exists():
        with label_file.open(encoding="utf-8") as file:
            for line in file:
                entry = json.loads(line)
                labels[entry["line"]] = entry["labels"]
    return labels


def load_source(source, files, parse):
    records = []
    for name in files:
        labels = load_labels(name)
        with (ROOT / name).open(encoding="utf-8", errors="replace") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.rstrip("\n")
                parsed = parse(line)
                if parsed is None:
                    continue
                log_time, fields = parsed
                records.append({
                    "time": log_time,
                    "source": source,
                    "raw": line,
                    "fields": fields,
                    "attack": labels.get(line_number, []),
                })
    return records


def load_all():
    records = load_source("apache", APACHE_FILES, parse_apache)
    records.extend(load_source("auth", AUTH_FILES, parse_auth))
    records.extend(load_source("dns", DNS_FILES, parse_dns))
    records.sort(key=lambda record: record["time"])
    return records


if __name__ == "__main__":
    from collections import Counter
    recs = load_all()
    print(f"{len(recs):,} lines, {recs[0]['time']} -> {recs[-1]['time']}")
    print(Counter((r["source"], bool(r["attack"])) for r in recs))
