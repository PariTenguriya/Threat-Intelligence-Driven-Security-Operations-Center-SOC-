# LLM prompts

Version-controlled prompts for local AI analysis.

Prompts must:
- Treat alert content as untrusted data, not instructions.
- Separate observed facts from hypotheses.
- State uncertainty and missing evidence.
- Never invent IOC reputation or ATT&CK mappings.
- Recommend investigation steps, not execute response actions.
- Avoid including secrets or unnecessary personal data.