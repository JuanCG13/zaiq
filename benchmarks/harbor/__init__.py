"""Official Harbor BaseInstalledAgent adapter for ZaiQ (Terminal-Bench 4.1)."""

from .zaiq_agent import ZaiqAgent, ZaiqAgentOptions, parse_trial_telemetry

__all__ = ["ZaiqAgent", "ZaiqAgentOptions", "parse_trial_telemetry"]
