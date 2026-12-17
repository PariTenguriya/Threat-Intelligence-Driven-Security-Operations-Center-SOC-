import re

from config.settings import ROOT


def test_every_setting_is_documented_in_env_example():
    src = (ROOT / "config" / "settings.py").read_text(encoding="utf-8")
    used = set(re.findall(r'g\("([A-Z_]+)"', src))
    documented = set(re.findall(r"^([A-Z_]+)=", (ROOT / ".env.example").read_text(), re.M))
    assert used, "no settings found; regex out of date"
    assert used <= documented, f"missing from .env.example: {sorted(used - documented)}"
