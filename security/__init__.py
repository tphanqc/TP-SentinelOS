"""AgentTrust Security Governance Plane (strictly independent of agents/ and ui/).

Boundary invariant: security/ must intercept 100% of privileged tool and skill
execution paths and must never depend on agents/, ui/, or LLM outputs for final
authorization.
"""
