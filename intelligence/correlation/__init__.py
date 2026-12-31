"""Multi-agent evidence correlation, confidence calibration, and kill-chain timeline engine."""

from intelligence.correlation.correlator import (
    CorrelatedHypothesis,
    CorrelatedInvestigationSummary,
    CorrelationEngine,
    EvidenceConflict,
)
from intelligence.correlation.scoring import (
    CONFLICT_CONFIDENCE_FACTOR,
    MAX_CALIBRATED_CONFIDENCE,
    SINGLE_SOURCE_DISCOUNT,
    AssessmentPolarity,
    CorrelatedEntityAssessment,
    EvidenceSignal,
    calibrate_confidence,
    classify_polarity,
    extract_entities_from_text,
)
from intelligence.correlation.timeline import (
    IncidentTimeline,
    KillChainPhase,
    TimelineEntry,
    TimelineReconstructor,
    classify_kill_chain_phase,
)

__all__ = [
    "CONFLICT_CONFIDENCE_FACTOR",
    "MAX_CALIBRATED_CONFIDENCE",
    "SINGLE_SOURCE_DISCOUNT",
    "AssessmentPolarity",
    "CorrelatedEntityAssessment",
    "CorrelatedHypothesis",
    "CorrelatedInvestigationSummary",
    "CorrelationEngine",
    "EvidenceConflict",
    "EvidenceSignal",
    "IncidentTimeline",
    "KillChainPhase",
    "TimelineEntry",
    "TimelineReconstructor",
    "calibrate_confidence",
    "classify_kill_chain_phase",
    "classify_polarity",
    "extract_entities_from_text",
]
