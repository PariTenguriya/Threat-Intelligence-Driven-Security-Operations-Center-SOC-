"""Local Ollama connector. Explain-only: returns text for an analyst to read.
It never triggers any action. Output is labelled as unverified AI text."""
from __future__ import annotations

import json
from dataclasses import dataclass

import requests

from config.settings import ROOT, Settings
from core.models import Alert

PROMPT_FILE = ROOT / "prompts" / "alert_analysis.md"
MAX_RAW_CHARS = 3000          # keep the prompt small for a 16 GB laptop
SAFE_RAW_KEYS = ("rule", "agent", "data", "location", "full_log")


class OllamaError(RuntimeError):
    pass


@dataclass
class AnalysisResult:
    text: str
    model: str
    note: str = "AI-generated, unverified. Wazuh remains the source of truth."


def build_prompt(alert: Alert) -> str:
    system = PROMPT_FILE.read_text(encoding="utf-8")
    slim = {k: alert.raw[k] for k in SAFE_RAW_KEYS if k in alert.raw}
    blob = json.dumps(slim, indent=1, default=str)[:MAX_RAW_CHARS]
    summary = (f"rule {alert.rule_id} level {alert.rule_level} ({alert.severity}): "
               f"{alert.rule_description}; agent {alert.agent_name}; "
               f"MITRE {', '.join(alert.mitre_ids) or 'none'}")
    return f"{system}\n<ALERT_DATA>\n{summary}\n{blob}\n</ALERT_DATA>"


class OllamaClient:
    def __init__(self, settings: Settings):
        self.s = settings
        self.base = settings.ollama_url.rstrip("/")

    def list_models(self) -> list[str]:
        try:
            r = requests.get(f"{self.base}/api/tags", timeout=5)
            r.raise_for_status()
            return [m["name"] for m in r.json().get("models", [])]
        except (requests.RequestException, ValueError, KeyError) as exc:
            raise OllamaError(f"Ollama not reachable at {self.base}: {exc}") from exc

    def analyse(self, alert: Alert) -> AnalysisResult:
        if not self.s.ollama_model:
            raise OllamaError("OLLAMA_MODEL is not set")
        try:
            r = requests.post(
                f"{self.base}/api/generate",
                json={"model": self.s.ollama_model, "prompt": build_prompt(alert),
                      "stream": False, "options": {"temperature": 0.2}},
                timeout=self.s.ollama_timeout,
            )
            r.raise_for_status()
            text = (r.json().get("response") or "").strip()
        except (requests.RequestException, ValueError) as exc:
            raise OllamaError(f"Ollama request failed: {exc}") from exc
        if not text:
            raise OllamaError("Ollama returned an empty response")
        return AnalysisResult(text=text, model=self.s.ollama_model)
