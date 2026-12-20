"""TP-SentinelOS Core runtime, durable orchestration, event bus, model routing, and configuration.

Boundary invariant: core orchestration must never bypass security.trust_engine
for privileged tool execution.
"""
