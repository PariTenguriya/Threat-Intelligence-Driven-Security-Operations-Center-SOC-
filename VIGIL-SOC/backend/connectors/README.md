# External system connectors

Planned connectors:
- wazuh_api.py — authenticated Wazuh API access.
- wazuh_indexer.py — read-only alert search.
- ollama_client.py — local Ollama API.
- misp_client.py — MISP REST API and IOC lookups.
- sophos_syslog.py — parsing/normalization support if needed.

Use environment-based configuration, timeouts, safe error handling and tests. Never commit API keys, passwords or tokens.