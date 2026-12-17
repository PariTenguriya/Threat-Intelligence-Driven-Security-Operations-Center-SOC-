from app import components as ui
from modules import threat_intel


def render(alerts, settings) -> None:
    ui.header("Threat Intelligence", "IOC lookups against your MISP server. Real lookups only.")
    a = ui.alert_picker(alerts)
    threat_intel.render(a, settings)
