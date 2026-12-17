"""Configuration from environment variables (optionally a git-ignored .env).
Variable names match .env.example. No secrets in code."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.split(" #")[0].strip().strip('"').strip("'"))


@dataclass(frozen=True)
class Settings:
    data_mode: str            # "sample" (synthetic fixtures) or "live" (Wazuh)
    indexer_url: str
    indexer_user: str
    indexer_password: str
    ca_cert: str
    verify_tls: bool
    ollama_url: str
    ollama_model: str
    ollama_timeout: int
    timeout: int
    misp_url: str
    misp_api_key: str
    misp_verify_tls: bool
    misp_ca_cert: str
    misp_timeout: int

    @classmethod
    def load(cls, env_file: Path | None = None) -> "Settings":
        _load_dotenv(env_file if env_file is not None else ROOT / ".env")
        g = os.environ.get
        return cls(
            data_mode=g("VIGIL_DATA_MODE", "sample").lower(),
            indexer_url=g("WAZUH_INDEXER_URL", ""),
            indexer_user=g("WAZUH_INDEXER_USER", ""),
            indexer_password=g("WAZUH_INDEXER_PASSWORD", ""),
            ca_cert=g("WAZUH_CA_CERT", ""),
            verify_tls=g("WAZUH_VERIFY_TLS", "true").lower() != "false",
            ollama_url=g("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
            ollama_model=g("OLLAMA_MODEL", ""),
            ollama_timeout=int(g("OLLAMA_TIMEOUT", "180")),
            timeout=int(g("WAZUH_TIMEOUT", "10")),
            misp_url=g("MISP_URL", ""),
            misp_api_key=g("MISP_API_KEY", ""),
            misp_verify_tls=g("MISP_VERIFY_TLS", "true").lower() != "false",
            misp_ca_cert=g("MISP_CA_CERT", ""),
            misp_timeout=int(g("MISP_TIMEOUT", "10")),
        )
