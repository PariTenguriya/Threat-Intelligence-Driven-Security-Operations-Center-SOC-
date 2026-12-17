# VIGIL-SOC

An AI-assisted Security Operations application built on top of the existing SOC lab.

## Project principles
- Preserve the existing Kali, Windows, Wazuh, Sophos and MISP lab.
- Keep VIGIL-SOC as a separate application layer.
- Use read-only SIEM access initially.
- Use Ollama for local LLM-assisted alert explanation and investigation support.
- Require analyst approval for response actions.
- Clearly label integrations as planned, configured or verified.

## Initial development sequence
1. Application skeleton and configuration.
2. Wazuh alert connector.
3. Ollama analysis connector.
4. Alert normalization and investigation workflow.
5. MISP IOC enrichment connector.
6. Dashboard, reports and tests.

See the subfolders for module ownership and implementation notes.