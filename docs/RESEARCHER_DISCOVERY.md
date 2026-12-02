# Discover shared approved knowledge

An enrolled researcher uses the same authenticated Synkrita Streamable HTTP
`/mcp` endpoint for discovery and retrieval. Upstream providers are configured by
the operator; these calls do not contact them or forward the researcher's token.

Start without an internal record ID:

```json
{"name":"discover_qualified_decisions","arguments":{"query":"ASSAY_001","limit":5}}
```

An empty query (or empty arguments object) browses. The tool returns `items`
containing eligible `decision_id`, approved statement, stored reviewed `use` and
`context`, plus supporting `sources`. Each source has a receipt ID, citation ID,
identity, operation, original observation time, approved scalar `selected` fields,
and `published_source_report` status. Source reports are not independently
validated biological conclusions. `scientific_truth_established` remains false.

Pass the returned decision ID to `read_qualified_decision` to recheck its current
eligibility. Pass a source receipt to `read_public_observation` to retrieve its
approved values, original timestamp, hash and exact citation selectors. The
decision supports only its stored context/use; discovery cannot decide whether
it applies to a new research task or authorize a new use. Withdrawal between
discovery and retrieval can make the later read unavailable.

## Search and coverage

This is literal case-insensitive substring filtering, not biological or semantic
search. It matches only an eligible decision's approved statement/use/context,
source identity/operation and published scalar fields. It introduces no synonym,
accession, orthology, disease or cross-source mapping. Matching `ASSAY_001` needs
that literal in the approved content; it cannot infer related assays or genes.

For the small pilot, each request examines at most the **latest 32 decision
registrations**, including ones that have since become ineligible. It returns
up to 10 eligible results (default 5), within 32 KiB of canonical structured
response data. MCP framing/text duplication adds bounded wire overhead. Entries
that do not fit are omitted whole; reviewed scope is never silently truncated.
The query is at most 128 UTF-8 bytes of printable text. Existing per-account
request limits, body bounds, single-worker SQLite locking and error handling apply.
The work cap is a candidate count, not a hard synchronous wall-clock deadline.

`coverage` is always `bounded_non_exhaustive`. There is no total, hidden-item
count, cursor or full-store enumeration. Older eligible decisions can fall
outside the window; an empty result is not evidence of absence. This is intended
for a small curated pilot, not a general scientific search service.

Standalone observations, Findings, unapproved interpretations/candidates,
arbitrary raw fields and private investigations are not searchable. The current
data model lacks a general approved descriptive-metadata and freshness contract
for standalone observations. They remain retrievable by their existing exact
IDs when publication permits. This limitation is preferable to exposing raw
record metadata or assigning it invented scientific qualification.

## Access and privacy

The existing boundary validates token, audience, client, scope and enabled account
before discovery; it rechecks account/grant/token eligibility inside the same
transaction as the reads. The current institutional catalogue is shared with all
enrolled `research:access` accounts. It does not implement per-account restricted
source subscriptions; data needing those entitlements must stay outside it.

Only after `HostedStore.qualified` and `public` succeed are searchable fields
assembled. These existing paths recheck active publication policies, exact
projections, hashes, source registration, reviewer grant/signature, stored scope,
current binding and evidence age. Withheld, expired, revoked or corrupt entries
contribute no titles, identifiers, fields or reported counts. There is no claim
of constant-time execution or protection against a compromised service owner.

Private investigations remain owner-only exact-ID reads. Discovery never reads
that table or returns an owner's question/notes. Source content outside an
approved projection is neither matched nor returned. Search text is not added
to audit/usage records; discovery audits have no target/query. To keep existing
usage tables compatible, discovery is accounted under `tools/call` rather than
requiring a new usage-operation enum or migration. Disable request-body logging
at the client and ingress, as required by the existing deployment policy.

## Local verification versus client acceptance

Run the [study-lineage demonstration](STUDY_LINEAGE_EXAMPLE.md). It configures a
synthetic source via TOML, collects typed evidence, publishes projections, signs
a scoped fixture decision, and uses two local sessions to discover and retrieve
the shared result. It checks private isolation, publication withdrawal and account
suspension, with zero provider calls during hosted reads.

This tests the real hosted app, SDK, signatures and local JWT verification with
mocked issuer transport. It does not test live ChatGPT/Claude OAuth registration,
sign-in, exchange, refresh, real TLS ingress or deployment acceptance. Use the
existing client connection guides and target acceptance process before enrolling
live researchers. After connecting an approved client, ask it to call
`discover_qualified_decisions` with a known approved scientific identifier or an
empty query, read a returned decision, and retrieve its supporting citations.
Do not give clients upstream provider credentials.
