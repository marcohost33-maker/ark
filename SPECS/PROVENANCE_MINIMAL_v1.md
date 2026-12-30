# PROVENANCE_MINIMAL_v1
Version: 1.8.0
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
like every `NEG.PROV.*` above.

## Provenance of a run (normative)
A correct graph can belong to another run. `validate_run --require-provenance` (API: `require_provenance`) therefore
checks the graph **and** ties it to the kernels by their content, as in-toto and SLSA tie a statement to its subject
by digest. It is a requirement of the caller; without it the gate `provenance` stays `NOT_EVALUATED`.

- The graph is the file `provenance/prov.json` of the run, stored under exactly these names, a regular file of at most 64 MiB,
  I-JSON and valid against `SCHEMAS/prov_min.schema.json`. Anything else, also a missing file, is `NEG.PROV.UNREADABLE`.
  Links are followed, as for kernel files: the content counts, not where it lies.
- If the gate found no kernel file, the graph is not opened and the gate stays `NOT_EVALUATED`. The missing kernels have made
  the run a REJECT already.
- All constraints above apply, with the severity stated there.
- An entity **names a kernel** if its `location_ref` is exactly `kernels/<file name>`. No other spelling (`./kernels/...`,
  a backslash, another case) names one.
- An entity **covers** the kernel it names if its `hash` equals the `content_hash` of that kernel as the gate recomputes it
  (`KERNEL_CONTENT_HASH_v1`), not as the kernel states it.
- `NEG.PROV.KERNEL_HASH_MISMATCH`: an entity names a kernel and states another `jcs-sha256` value. A near miss (`JCS-SHA256:...`,
  upper-case digits, a short digest, a blank) is another value, as in `KERNEL_CONTENT_HASH_v1`. One such entity is enough, also if a second one covers the kernel: `location_ref` says where the entity lies now.
- `NEG.PROV.KERNEL_NOT_COVERED`: a kernel file of the run, required, optional or additional, that no entity covers and
  for which no entity states a wrong value. A `hash` that is absent or of another scheme covers nothing.
- `NEG.PROV.KERNEL_ABSENT`: an entity has the `location_ref` `kernels/<name>` with a name that the gate would read as a
  kernel (`kernel.*.json`), and the run has no such file, whatever `hash` it states. An optional kernel (a baseline, metrics, an
  additional one) that was removed later shows nowhere else.

The kernels of the graph are thus exactly those of the run, as a BagIt manifest is complete only if every file is listed and every
listed file is there (RFC 8493, section 3). These four IDs are HARD_FAIL and non-downgradable: the producer writes the graph and may write the
`policy.json`, and leaving something out must not be better for them than stating it wrongly. A caller who also wants the constraints of the graph
to stop a run raises their severity in an own `--policy`, or requires `PASS` for the gate.

What it proves: the graph speaks about these kernels. It does not prove who wrote it or that the stated activities
took place. The producer can hash and describe anything; only a digest from outside the run
(`--expect-kernel-set`) or a signature adds that. The gate compares nothing but kernels; every entity whose `hash`
it did not compare is listed as `unchecked`, also one that names a kernel with a value of another scheme. An input kernel of another run therefore needs another `location_ref`.

`TOOLS/kernel_hash.py --entities RUN/kernels` prints the kernel entities for the producer of a graph. Activities, agents and
edges it does not invent: only the producer knows them.
