"""
Step 3c: LLM-based detector (4th approach).

A window of consecutive log lines (same source) is sent to a local LLM
(Ollama, default model qwen2.5:14b) with the question "is there an attack
trace in this window, and why?". The model answers in JSON with the numbers
of the suspicious lines, so the result can be compared line by line with the
other detectors.

Requirements: Ollama running locally (http://localhost:11434) and the model
pulled once with `ollama pull qwen2.5:14b`. Answers are cached in
results/llm_cache.json, so re-running the experiment is fast.
"""
import json
import time
from pathlib import Path

import requests

OLLAMA_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:14b"
MAX_LINE_CHARS = 300          # very long lines (DNS exfiltration) are cut

SOURCE_DESCRIPTION = {
    "apache": "Apache access log of an internal company WordPress web server",
    "auth": "/var/log/auth.log of an internal Linux server",
    "dns": "dnsmasq DNS resolver log of the company firewall",
}

SYSTEM_PROMPT = (
    "You are a security analyst in a SOC. You review windows of log lines and "
    "decide which lines show traces of an attack (for example reconnaissance, "
    "scanning, brute forcing, exploitation, web shells, privilege escalation, "
    "data exfiltration). Normal user, cron and system activity is not an attack. "
    'Answer only with JSON: {"suspicious_lines": [line numbers], "reason": "short explanation"}. '
    "Use an empty list if nothing is suspicious."
)


class LLMDetector:
    def __init__(self, model=DEFAULT_MODEL, cache_path="results/llm_cache.json"):
        self.model = model
        self.cache_path = Path(cache_path)
        self.cache = json.loads(self.cache_path.read_text()) if self.cache_path.exists() else {}

    @property
    def available(self):
        """True if Ollama is running and the model is installed."""
        try:
            tags = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5).json()
        except requests.RequestException:
            return False
        return any(m["name"] == self.model for m in tags.get("models", []))

    def _prompt(self, source, lines):
        numbered = "\n".join(f"{i + 1}: {l[:MAX_LINE_CHARS]}" for i, l in enumerate(lines))
        return (f"Log source: {SOURCE_DESCRIPTION[source]}.\n"
                f"Here are {len(lines)} consecutive log lines:\n\n{numbered}\n\n"
                "Is there an attack trace in this window? Which lines, and why?")

    def _call(self, prompt):
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": prompt}],
            "format": "json",
            "stream": False,
            # num_predict limits the answer length, so the model cannot get
            # stuck producing text forever
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 400},
        }
        start = time.time()
        r = requests.post(f"{OLLAMA_URL}/api/chat", json=body, timeout=300)
        r.raise_for_status()
        data = r.json()
        tokens = data.get("prompt_eval_count", 0) + data.get("eval_count", 0)
        return data["message"]["content"], time.time() - start, tokens

    def analyse_window(self, source, lines):
        """Returns dict with flags (bool per line), reason, latency, tokens."""
        # the cache key is simply the model name + the text of the window
        key = self.model + " | " + source + " | " + "\n".join(lines)
        if key not in self.cache:
            text, latency, tokens = self._call(self._prompt(source, lines))
            try:
                answer = json.loads(text)
                flagged = {int(n) for n in answer.get("suspicious_lines", [])}
                reason = str(answer.get("reason", ""))
            except (ValueError, TypeError):
                flagged, reason = set(), f"unparsable answer: {text[:200]}"
            self.cache[key] = {"flagged": sorted(flagged), "reason": reason,
                               "latency": latency, "tokens": tokens}
            self.cache_path.parent.mkdir(exist_ok=True)
            self.cache_path.write_text(json.dumps(self.cache, indent=1))
        res = self.cache[key]
        flagged = set(res["flagged"])
        return {**res, "flags": [i + 1 in flagged for i in range(len(lines))]}


def make_windows(records, indices, size=20):
    """Groups the given record indices into windows of `size` consecutive
    lines of the same source (indices must be sorted by time)."""
    windows = {}
    for i in indices:
        windows.setdefault(records[i]["source"], [[]])
        current = windows[records[i]["source"]]
        if len(current[-1]) == size:
            current.append([])
        current[-1].append(i)
    return [(src, w) for src, ws in windows.items() for w in ws if len(w) == size]
