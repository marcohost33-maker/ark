# PROVENANCE_MINIMAL_v1
Version: 1.3.0
Status: DRAFT

Minimal graph:
Nodes: Entity, Activity, Agent
Edges: wasGeneratedBy, used, wasAssociatedWith, wasDerivedFrom

Minimum constraints:
- each emitted entity has exactly one wasGeneratedBy edge
- each activity has at least one wasAssociatedWith edge
- referenced node IDs must exist

Edge direction (PROV-DM; `src` is the subject of the relation):

| Edge | src | dst |
|---|---|---|
| wasGeneratedBy | Entity | Activity |
| used | Activity | Entity |
| wasAssociatedWith | Activity | Agent |
| wasDerivedFrom | Entity (generated) | Entity (used) |

The reference constraint applies to **every** edge type. Violations:
- `NEG.PROV.BROKEN_REF` — an endpoint is missing or has the wrong node kind
- `NEG.PROV.UNKNOWN_EDGE_TYPE` — edge type outside the four above
- `NEG.PROV.DUPLICATE_ID` — the same id names more than one node
- `NEG.PROV.MISSING_ID` — a node without a non-empty string id

## Order of events (normative)
A graph whose events cannot have happened in any order is no provenance. For an activity A and entities E, F:

1. A starts before it generates or uses, and ends after (`PROV-CONSTRAINTS`: start-precedes-end,
   usage-within-activity, generation-within-activity).
2. An entity is generated before it is used (generation-precedes-usage).
3. If E was derived from F, F was generated **strictly** before E (derivation-generation-generation-ordering).

"Before" in 1 and 2 includes the same instant: an activity may use what it generated, and two activities may
feed each other.

- `NEG.PROV.DERIVATION_CYCLE` — an entity is derived, directly or through others, from itself. Rule 3 makes
  this impossible, with or without times.
- `NEG.PROV.INVALID_TIME` — a `start_utc` or `end_utc` that is neither absent, `null` nor an RFC 3339
  `date-time`.
- `NEG.PROV.TIME_ORDER` — the declared times contradict rules 1-3, also across entities and activities without
  times. The check is complete if the ids are unique: without this ID and without a cycle, instants exist for
  all events that fit every declared time. Under a `DUPLICATE_ID` it is not: the times of an id that names two
  activities are compared within each of the two only.

PROV itself orders events without physical clocks. That declared times are compared across activities is a rule
of ARK, and it takes them as readings of one clock: clocks that differ can cause the finding. It is a WARNING,
like every `NEG.PROV.*`.
