# -*- coding: utf-8 -*-
"""CGNAT-Aware SOC Super-Agent Runtime Package.

Inspired by DeepSeek Harness's Super-agent architecture ("Exploring Super-agent Design:
Toward More Autonomous Agent Systems") and adapted to Campus/Enterprise Network Provenance:

  1. Separation of Compute, State, and Environment:
     - State (`store.py`): Persistent Entity Tickets, isolated Worker thread histories,
       deterministic Tool Evidence Receipts, and Human-in-the-Loop Checkpoints.
     - Environment (`environment.py`): Declarative `EnvironmentProfile` compiled by an
       autonomous `EnvDiscoveryAgent` probing database schemas, telemetry freshness,
       and CGNAT/BRAS network entropy—decoupling code from USTC-specific CIDRs/tables.
     - Compute (`tools.py`, `worker.py`): Hybrid System-1 (deterministic zero-hallucination
       fast track) + System-2 (isolated Tool-Calling ReAct Worker session for ambiguous,
       multi-stage P0, or interactive human-steered tickets).
  2. Router & Two-Stage Event Filtering (`router.py`):
     - Single human-facing coordinator that filters high-volume IPS streams, binds
       follow-up events/messages to subscribed Entity Tickets, and surfaces only
       high-value checkpoints to scarce human attention.
  3. Dual Out-of-Loop Watchdog (`watchdog.py`):
     - Supervises Worker lease health, detects telemetry outages (e.g. stale AAA tables),
       and enforces deterministic Epistemic Guardrails (quarantining any Worker claim
       not backed by grounded tool receipts).
"""

from __future__ import annotations

__all__ = [
    "store",
    "environment",
    "tools",
    "worker",
    "watchdog",
    "router",
]
