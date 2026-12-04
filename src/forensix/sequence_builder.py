"""
Incident Sequence Builder for ForensiX.

Groups correlated TimelineEvents (connected components over Correlation links sharing
event IDs) into deterministically ordered multi-event sequences for triage review.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple
import uuid

from forensix.correlation_models import Correlation, CorrelationCollection, CorrelationType
from forensix.detection_engine import DetectionResult, DetectionResultCollection
from forensix.rule_models import SEVERITY_RANK
from forensix.timeline_models import TimelineEvent

FORENSIX_V4_SEQUENCE_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://forensix.local/v4/sequence"
)

MIN_SEQUENCE_EVENTS: int = 3
MAX_INCIDENT_SEQUENCES: int = 100
MAX_SEQUENCE_EVENTS: int = 100
QUALIFYING_SEQUENCE_RELATIONSHIP_TYPES: FrozenSet[str] = frozenset(
    {
        CorrelationType.SAME_USER.value,
        CorrelationType.SAME_SESSION.value,
        CorrelationType.AUTHENTICATION_PRIVILEGE.value,
        CorrelationType.HOST_NETWORK.value,
    }
)


def compute_deterministic_sequence_id(event_ids: Iterable[str]) -> str:
    """Compute a deterministic UUIDv5 sequence identifier (SEQ-<UUIDv5>) over sorted event IDs."""
    sorted_ids = sorted({str(eid).strip() for eid in event_ids if str(eid).strip()})
    if not sorted_ids:
        raise ValueError("Cannot compute sequence_id without event IDs")
    seq_uuid = uuid.uuid5(FORENSIX_V4_SEQUENCE_NAMESPACE, ",".join(sorted_ids))
    return f"SEQ-{seq_uuid}"


def _timestamp_sort_tuple(ts: Optional[datetime]) -> Tuple[int, Any]:
    """Chronological sort key respecting aware, naive, and missing timestamps."""
    if ts is None:
        return (2, 0)
    if ts.tzinfo is not None and ts.tzinfo.utcoffset(ts) is not None:
        return (0, ts.astimezone(timezone.utc))
    return (1, ts)


@dataclass(frozen=True)
class IncidentSequenceEvent:
    """Compact chronological step entry within an IncidentSequence."""

    event_id: str
    timestamp: Optional[str]
    category: str
    event_type: str
    description: str
    source_path: str
    source_line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize step entry to a JSON-safe dictionary."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "category": self.category,
            "event_type": self.event_type,
            "description": self.description,
            "source_path": self.source_path,
            "source_line": self.source_line,
        }


@dataclass(frozen=True)
class IncidentSequence:
    """Ordered group of >= 3 correlated timeline events sharing link endpoints."""

    sequence_id: str
    event_count: int
    correlation_count: int
    events: Tuple[IncidentSequenceEvent, ...]
    start_timestamp: Optional[str] = None
    end_timestamp: Optional[str] = None
    relationship_types: Tuple[str, ...] = ()
    highest_severity: Optional[str] = None
    matched_detection_ids: Tuple[str, ...] = ()
    matched_rule_names: Tuple[str, ...] = ()
    events_truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Serialize sequence to a deterministic JSON-safe dictionary."""
        return {
            "sequence_id": self.sequence_id,
            "event_count": self.event_count,
            "correlation_count": self.correlation_count,
            "events": [e.to_dict() for e in self.events],
            "start_timestamp": self.start_timestamp,
            "end_timestamp": self.end_timestamp,
            "relationship_types": list(self.relationship_types),
            "highest_severity": self.highest_severity,
            "matched_detection_ids": list(self.matched_detection_ids),
            "matched_rule_names": list(self.matched_rule_names),
            "events_truncated": self.events_truncated,
        }


def build_incident_sequences(
    correlations: Optional[Union[CorrelationCollection, Sequence[Correlation]]],
    events: Sequence[TimelineEvent],
    detections: Optional[Union[DetectionResultCollection, Sequence[DetectionResult]]] = None,
    *,
    min_events: int = MIN_SEQUENCE_EVENTS,
    max_sequences: int = MAX_INCIDENT_SEQUENCES,
    max_events_per_sequence: int = MAX_SEQUENCE_EVENTS,
) -> Tuple[IncidentSequence, ...]:
    """
    Join correlations sharing event IDs into chronologically ordered IncidentSequences.

    Only components with at least `min_events` (default 3) resolved timeline events
    are kept, ordered highest severity first (critical -> high -> medium -> low -> unranked),
    then by larger event count and earliest timestamp.
    """
    if not correlations or not events:
        return ()

    corr_list: Sequence[Correlation] = (
        correlations.correlations if isinstance(correlations, CorrelationCollection) else correlations
    )
    if not corr_list:
        return ()

    event_map: Dict[str, TimelineEvent] = {ev.event_id: ev for ev in events}

    # Union-Find over event IDs present in correlations and event_map
    parent: Dict[str, str] = {}

    def _find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def _union(a: str, b: str) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    for corr in corr_list:
        valid_eids = [eid for eid in corr.event_ids if eid in event_map]
        if not valid_eids:
            continue
        first = valid_eids[0]
        if first not in parent:
            parent[first] = first
        for eid in valid_eids[1:]:
            if eid not in parent:
                parent[eid] = eid
            _union(first, eid)

    if not parent:
        return ()

    # Collect component events and touching correlations
    comp_events: Dict[str, List[str]] = {}
    for eid in sorted(parent.keys()):
        root = _find(eid)
        comp_events.setdefault(root, []).append(eid)

    comp_corr_ids: Dict[str, Set[str]] = {}
    comp_rel_types: Dict[str, Set[str]] = {}
    for corr in corr_list:
        valid_eids = [eid for eid in corr.event_ids if eid in parent]
        if not valid_eids:
            continue
        root = _find(valid_eids[0])
        comp_corr_ids.setdefault(root, set()).add(corr.correlation_id)
        comp_rel_types.setdefault(root, set()).add(corr.relationship_type.value)

    det_list: Sequence[DetectionResult] = ()
    if detections is not None:
        det_list = (
            detections.results if isinstance(detections, DetectionResultCollection) else detections
        )
    matched_dets = [d for d in det_list if d.matched]

    built: List[Tuple[Tuple[int, int, Tuple[int, Any], str], IncidentSequence]] = []
    for root, eids in comp_events.items():
        if len(eids) < min_events:
            continue
        rel_types = comp_rel_types.get(root, set())
        if not (rel_types & QUALIFYING_SEQUENCE_RELATIONSHIP_TYPES):
            continue

        ordered_evs = sorted(
            (event_map[eid] for eid in eids),
            key=lambda ev: (_timestamp_sort_tuple(ev.timestamp), ev.event_id),
        )
        anchored_dts = [ev.timestamp for ev in ordered_evs if ev.timestamp is not None]
        start_ts_dt = anchored_dts[0] if anchored_dts else None
        end_ts_dt = anchored_dts[-1] if anchored_dts else None

        eid_set = set(eids)
        cid_set = comp_corr_ids.get(root, set())

        touching_det_ids: List[str] = []
        touching_rule_names: List[str] = []
        best_sev: Optional[str] = None
        best_rank = 99
        for det in matched_dets:
            if (set(det.matched_event_ids) & eid_set) or (set(det.matched_correlation_ids) & cid_set):
                touching_det_ids.append(det.detection_id)
                if det.rule_name not in touching_rule_names:
                    touching_rule_names.append(det.rule_name)
                rank = SEVERITY_RANK.get(det.severity, 99)
                if rank < best_rank:
                    best_rank = rank
                    best_sev = det.severity

        truncated_evs = len(ordered_evs) > max_events_per_sequence
        kept_evs = ordered_evs[:max_events_per_sequence]
        step_models = tuple(
            IncidentSequenceEvent(
                event_id=ev.event_id,
                timestamp=ev.timestamp.isoformat() if ev.timestamp is not None else None,
                category=ev.category.value,
                event_type=ev.event_type,
                description=ev.description,
                source_path=ev.source_path,
                source_line=ev.source_line,
            )
            for ev in kept_evs
        )

        seq_id = compute_deterministic_sequence_id(eids)
        seq = IncidentSequence(
            sequence_id=seq_id,
            event_count=len(ordered_evs),
            correlation_count=len(cid_set),
            events=step_models,
            start_timestamp=start_ts_dt.isoformat() if start_ts_dt is not None else None,
            end_timestamp=end_ts_dt.isoformat() if end_ts_dt is not None else None,
            relationship_types=tuple(sorted(comp_rel_types.get(root, set()))),
            highest_severity=best_sev,
            matched_detection_ids=tuple(touching_det_ids),
            matched_rule_names=tuple(touching_rule_names),
            events_truncated=truncated_evs,
        )
        sort_key = (
            best_rank,
            -seq.event_count,
            _timestamp_sort_tuple(start_ts_dt),
            seq_id,
        )
        built.append((sort_key, seq))

    built.sort(key=lambda item: item[0])
    return tuple(seq for _, seq in built[:max_sequences])

