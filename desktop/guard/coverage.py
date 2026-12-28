"""Presentation state for verified, bounded user-mode protection."""
import math

def state(health, now, engine_ready):
    if not health:
        return "starting"
    age=now-health.get("time",float("nan"))
    if not math.isfinite(age) or age<0 or age>=120:
        return "stale"
    if not engine_ready:
        return "engine"
    if health.get("errors",0) or health.get("skipped",0):
        return "limited"
    # Polling is an inherent limitation, not an engine failure.
    warning=health.get("warning","")
    if warning and warning!="Polling, not instant execution blocking.":
        return "limited"
    if health.get("pending",0) or (health.get("scope")=="device" and not health.get("sweeps",0)):
        return "pending"
    return "monitoring"
