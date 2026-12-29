import os
import sys
from collections import Counter
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ark_time  # noqa: E402  (the one date-time grammar, RFC 3339)

# PROV-DM direction, encoded as (src node kind, dst node kind) per edge type:
# wasGeneratedBy(entity, activity), used(activity, entity),
# wasAssociatedWith(activity, agent), wasDerivedFrom(generated, used entity).
EDGE_ENDPOINTS = {
    "wasGeneratedBy": ("entity", "activity"),
    "used": ("activity", "entity"),
    "wasAssociatedWith": ("activity", "agent"),
    "wasDerivedFrom": ("entity", "entity"),
}


def _node_ids(nodes: Any, neg: List[str]) -> List[Any]:
    ids = []
    for n in nodes if isinstance(nodes, list) else []:
        if isinstance(n, dict) and isinstance(n.get("id"), str) and n["id"]:
            ids.append(n["id"])
        else:
            neg.append("NEG.PROV.MISSING_ID")
    return ids


def _declared_times(nodes: Any, act_ids: List[str], neg: List[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """``activity id -> instant`` of the declared starts and ends (absent, null: no time).

    Start against end is a question about one node, whatever its id. Edges refer to ids, so the times of
    an id that names several activities belong to none of them: which one counted would be array order.
    """
    named = Counter(act_ids)
    times: Dict[str, Dict[str, Any]] = {"start_utc": {}, "end_utc": {}}
    for n in nodes if isinstance(nodes, list) else []:
        if not isinstance(n, dict):
            continue
        own = {}
        for member in times:
            if n.get(member) is not None:
                try:
                    own[member] = ark_time.instant(n[member])
                except ValueError:
                    neg.append("NEG.PROV.INVALID_TIME")
        if len(own) == 2 and own["start_utc"] > own["end_utc"]:
            neg.append("NEG.PROV.TIME_ORDER")
        if isinstance(n.get("id"), str) and named[n["id"]] == 1:
            for member, instant in own.items():
                times[member][n["id"]] = instant
    return times["start_utc"], times["end_utc"]


def _check_order(ents: set, edges: Dict[str, List[tuple]], starts: Dict[str, Any], ends: Dict[str, Any]) -> List[str]:
    """Can the events of the graph happen in an order that its edges and declared times allow?

    The order (SPECS/PROVENANCE_MINIMAL_v1.md): an activity starts before it generates or uses, and
    ends after; an entity is generated before it is used, and strictly before one derived from it.
    Nothing precedes a start and nothing follows an end, so only derivations can form a cycle, and
    one pass over the entities in derivation order carries the latest start that must lie before
    each generation: complete, and linear in the size of the graph.
    """
    neg = []
    sources: Dict[str, int] = {e: 0 for e in ents}
    derived: Dict[str, List[str]] = {e: [] for e in ents}
    for new, old in edges["wasDerivedFrom"]:
        sources[new] += 1
        derived[old].append(new)
    # Lower bound of a generation: (instant, True if the generation must lie strictly after it).
    bound: Dict[str, tuple] = {}
    until: Dict[str, List[Any]] = {e: [] for e in ents}  # ends of the activities that generate or use it
    for entity, activity in edges["wasGeneratedBy"]:
        if activity in starts:
            bound[entity] = max(bound.get(entity, (starts[activity], False)), (starts[activity], False))
        if activity in ends:
            until[entity].append(ends[activity])
    for activity, entity in edges["used"]:
        if activity in ends:
            until[entity].append(ends[activity])
    ready = [e for e in ents if not sources[e]]
    ordered = 0
    while ready:
        entity = ready.pop()
        ordered += 1
        if entity in bound:
            instant, strict = bound[entity]
            if any(end < instant or strict and end == instant for end in until[entity]):
                neg.append("NEG.PROV.TIME_ORDER")
        for new in derived[entity]:
            if entity in bound:
                bound[new] = max(bound.get(new, (bound[entity][0], True)), (bound[entity][0], True))
            sources[new] -= 1
            if not sources[new]:
                ready.append(new)
    if ordered < len(ents):
        neg.append("NEG.PROV.DERIVATION_CYCLE")
    return neg


def validate_prov_min(doc: Dict[str, Any]) -> List[str]:
    """Sorted NEG IDs of the graph. What is no object, or no list where one belongs, holds nothing and is a finding."""
    doc = doc if isinstance(doc, dict) else {}
    neg: List[str] = []
    ent_ids = _node_ids(doc.get("entities", []), neg)
    act_ids = _node_ids(doc.get("activities", []), neg)
    agt_ids = _node_ids(doc.get("agents", []), neg)
    all_ids = ent_ids + act_ids + agt_ids
    if len(set(all_ids)) != len(all_ids):
        neg.append("NEG.PROV.DUPLICATE_ID")
    ents, acts, ags = set(ent_ids), set(act_ids), set(agt_ids)
    if not ents or not acts or not ags:
        neg.append("NEG.PROV.MISSING_CORE_NODE")
    kinds = {"entity": ents, "activity": acts, "agent": ags}
    gen_count = {eid: 0 for eid in ents}
    assoc_count = {aid: 0 for aid in acts}
    edges: Dict[str, List[tuple]] = {etype: [] for etype in EDGE_ENDPOINTS}
    links = doc.get("edges")
    for e in links if isinstance(links, list) else []:
        etype = e.get("type") if isinstance(e, dict) else None
        if not isinstance(etype, str) or etype not in EDGE_ENDPOINTS:
            neg.append("NEG.PROV.UNKNOWN_EDGE_TYPE")
            continue
        src_kind, dst_kind = EDGE_ENDPOINTS[etype]
        src, dst = e.get("src"), e.get("dst")
        if not isinstance(src, str) or not isinstance(dst, str) \
                or src not in kinds[src_kind] or dst not in kinds[dst_kind]:
            neg.append("NEG.PROV.BROKEN_REF")
            continue
        edges[etype].append((src, dst))
        if etype == "wasGeneratedBy":
            gen_count[src] += 1
        elif etype == "wasAssociatedWith":
            assoc_count[src] += 1
    for eid, c in gen_count.items():
        if c != 1:
            neg.append("NEG.PROV.MISSING_GENERATION_EDGE")
    for aid, c in assoc_count.items():
        if c < 1:
            neg.append("NEG.PROV.MISSING_ASSOCIATION_EDGE")
    starts, ends = _declared_times(doc.get("activities", []), act_ids, neg)
    neg += _check_order(ents, edges, starts, ends)
    return sorted(set(neg))
