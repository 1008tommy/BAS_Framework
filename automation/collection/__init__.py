"""Shared evidence labels for the two control collectors.

The detailed product assessment remains in each source report. These labels
only put comparable levels of evidence beside each other; they do not prove
that either control stopped an ability.
"""

COMMON_OUTCOMES = (
    "specific_detection", "generic_detection", "telemetry_only",
    "no_detection_observed", "not_assessable",
)

WAZUH_OUTCOMES = {
    "detected_labelled": "specific_detection",
    "detected_unlabelled": "generic_detection",
    "telemetry_only": "telemetry_only",
    "missed": "no_detection_observed",
    "prevented": "not_assessable",  # Old runs inferred prevention from exit status.
    "not_assessable": "not_assessable",
}

S1_ASSESSMENTS = {
    # An indicator linked to the step's process, for which S1 itself names the
    # tested technique, or its parent or sub-technique (the rule Wazuh uses too).
    "s1_technique_indicator_observed": "specific_detection",
    # The same, but S1 names no technique or a different one.
    "s1_specific_indicator_observed": "generic_detection",
    "s1_generic_indicator_only": "telemetry_only",
    "s1_process_observed": "telemetry_only",
    "ambiguous": "not_assessable",
    "no_matched_explore_evidence": "not_assessable",
    "not_assessable": "not_assessable",
    "not_collected": "not_assessable",
}


def wazuh_outcome(outcome):
    """Normalize Wazuh's existing per-ability scoring without replacing it."""
    if outcome not in WAZUH_OUTCOMES:
        raise ValueError(f"Unknown Wazuh outcome: {outcome!r}")
    return WAZUH_OUTCOMES[outcome]


def s1_outcome(assessment):
    """Normalize S1 evidence; threat-scoped Explore cannot prove a miss."""
    if assessment not in S1_ASSESSMENTS:
        raise ValueError(f"Unknown S1 assessment: {assessment!r}")
    return S1_ASSESSMENTS[assessment]
