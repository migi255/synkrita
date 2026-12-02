# Onboard a scientific MCP source

This is a local operator workflow. Researchers connect to Synkrita's one hosted
`/mcp` endpoint; upstream credentials and source invocation remain with the
separate collector. Adding a compatible provider uses configuration and existing
publication/review commands, without changing the core or adding an adapter.
REST/OpenAPI onboarding is outside this procedure.

## 1. Record the proposed source and rights

Keep a short private review note alongside the local configuration. Record:

| Field | Required decision |
| --- | --- |
| Name and identity | Unique local alias and exact HTTPS MCP endpoint, including path/trailing slash |
| Transport/authentication | Streamable HTTP compatibility; documented complete Authorization header scheme and credential owner |
| Operations and bounds | Exact read-only names, permitted arguments, backend work/pagination limits and client budgets |
| Contracts | Actual deployed tool names, input/output schema declarations, interface fingerprint, error and response semantics |
| Attribution/provenance | Provider attribution, source release/context, collection time and retained declaration/receipt IDs and hashes |
| Rights | Access, local retention, redistribution, allowed audience/use and expiry; dataset-specific restrictions |
| Status | Proposed, discovered, invocation permitted, observed, structurally assessed, published, or scoped decision activated; never collapse these into one "connected" flag |
| Reassessment | Schema/interface/release/context changes, changed credentials/rights, expiry, errors, reviewer withdrawal or source-policy withdrawal |

Source access does not grant publication rights. The hosted shared catalogue is
for projections approved for **all enrolled `research:access` accounts**. It has
no per-account restricted-source entitlement layer. Do not import protected
MoTrPAC information, private investigations, or rights-incompatible records.
Keep the collector database separate from the hosted database.

## 2. Configure discovery, with no invocation grant

Create a private `.local/sources.toml`, using the existing `RemoteSource` fields:

```toml
[sources.provider]
endpoint = "https://provider.example.invalid/mcp"
view = "public"
allowed_operations = []
# Only if documented/needed; value is supplied outside this file.
authorization_env = "SYNKRITA_PROVIDER_AUTHORIZATION"
timeout_seconds = 10
max_session_seconds = 30
max_http_requests = 32
max_response_bytes = 1048576
max_tools = 256
max_catalogue_bytes = 524288
```

Use an appropriately restricted view for restricted local collection; it cannot
be relabelled public to obtain hosted publication. Header environment variables
contain the complete value, for example `Bearer ...` where the provider documents
Bearer authentication. Never put credentials in TOML, Git, prompts, arguments or
debug logs. Prefer an existing operator secret mechanism. For an approved Bearer
provider, this Bash subshell accepts hidden input and limits environment lifetime:

```bash
(
  set +x
  read -r -s -p 'Provider token (hidden): ' source_token
  printf '\n'
  export SYNKRITA_PROVIDER_AUTHORIZATION="Bearer $source_token"
  unset source_token
  synkrita mcp-discover --config .local/sources.toml --source provider \
    --database .local/collector.sqlite --output .local/discovery.json
)
```

For public sources with no credentials, omit `authorization_env`. Use a private
local directory/file mode and a network-enabled approved terminal. No automatic
OAuth flow, refresh, alternate auth destination, or token relay is implemented.

`mcp-discover` retains deployed declarations and negotiated protocol/server
information. Inspect its declaration via `synkrita inspect DATABASE DECLARATION_ID`.
Review the actual interface, rather than assuming documentation names match it.
Discovery creates no Finding and permits no scientific operation. See the
[transport bounds and limitations](REMOTE_MCP_QUALIFICATION.md).

## 3. Permit a bounded operation and inspect an observation

After reviewing read-only behavior, rights, response/errors, identifiers, context
and backend bounds, add only the exact operation to `allowed_operations`. Client
byte limits do not prove bounded backend work. Keep the input and operation grant
specific; never grant arbitrary query/routing tools by name alone.

Run `mcp-observe` with an approved arguments file to capture one observation, or
`mcp-probe` with approved probe/current argument files when the existing typed
capability qualification path applies. Both reuse the configuration and controls
documented in [remote qualification](REMOTE_MCP_QUALIFICATION.md). Read the result
and receipt; a successful HTTP or MCP call is not scientific qualification.

The current core requires a nonempty output schema and structured output. Wrapped
JSON strings require separately supported profiles; the release metadata
[profiles](INNER_PAYLOAD_CONTRACTS.md) validate only their narrow retained
payloads and admit no Findings. No generic parser, inferred schema, or local
contract fallback is introduced by this onboarding process. Schema absence can
be valid MCP, including older negotiated protocols; it is an applicability limit
of this admission profile, not provider noncompliance.

## 4. Publish only an approved projection

Use the existing service-owner `remote-mcp admin` interface. Its JSON input is a
private file or stdin; it is not a researcher-facing write tool. These are the
required action payloads (values shown symbolically, not real provider approval):

| Action | JSON fields |
| --- | --- |
| `register-source` | `name`, `identity` |
| `add-source-policy` | `identity`, `operation`, `contract_sha`, `license`, `retain_until`, `projection` |
| `retain-public` | unchanged observation `body`, `policy` ID |
| `publish-receipt` | existing hosted `receipt` ID, `policy` ID |
| `propose` | `statement`, `scope`, `allowed_uses`, `semantics`, `references`, `expires_at`, optional `max_evidence_age` |
| `add-reviewer` | scoped reviewer's public key `public_key`, `scope`, `uses` |
| `activate` | signed `attestation`, hexadecimal `signature`, approved public `references` |

For example, `synkrita remote-mcp admin --database .local/hosted.sqlite
register-source --input .local/source-registration.json` calls the existing
operator method. Policy `contract_sha` is `synkrita.models.digest` of the exact
retained capability, not a source alias or documentation URL. `projection` maps
labels to `{ "path": "/output/...", "type": "identifier" }` (or `number` or
`boolean`), with at most eight fields. It cannot publish arbitrary text, strings
decoded from a wrapper, raw source responses, or extractor/literature records.
`retain_until` is an approved future Unix timestamp, not proof of licence rights.
The operator must independently establish those rights and put the attribution
and limits in the private review note.

No separate source registry is added: TOML grants collection; the existing hosted
source policies govern sharing. Retain/import the unchanged bounded direct
observation, verify its hosted citation/projection, and record the returned IDs.
A published source report remains a source report, not a biological conclusion.

For a qualified decision, use existing candidates and independently authorized
scoped reviewers. The Ed25519 attestation binds purpose, reviewer, candidate and
candidate digest, verdict, basis, reviewed_at and use. The operator never needs
the reviewer's private key. Activation rechecks projected references, signature,
scope and evidence age (maximum one day). Revalidation never refreshes capture
time. The [synthetic example](STUDY_LINEAGE_EXAMPLE.md) shows exact method calls
and signature construction, playing both roles only for technical demonstration.

## 5. Activate discovery, then maintain or withdraw

The hosted catalogue discovers only currently eligible **activated decisions**
and the public scalar projections supporting them. Source registration, a
published observation, a Finding, or a pending interpretation alone cannot make
a discovery result. See [researcher discovery](RESEARCHER_DISCOVERY.md).

On source/review/rights changes, use `withdraw-source-policy`, `revoke-decision`
or `disable-reviewer`; account/grant/token controls remain separate. Discovery
and retrieval recheck eligibility rather than retaining a second search index.
Old raw evidence remains historical under its retention policy. A new source
contract or context requires new evidence/review, not an in-place schema widening.

## Current source applicability

These are retained evaluation findings, not newly tested upstream sessions:

| Source | What can be reused now | Gate still outstanding |
| --- | --- | --- |
| GlyGen | Configured endpoint, deployed catalogue, retained release metadata and protein/publication investigation evidence | Wrapped-output/profile and scientific-context qualification are operation-specific; retained extracted research is not automatically hosted-admissible |
| BiomarkerKB | Configured endpoint, deployed catalogue, retained release metadata and narrow structural profile | No general biological response or scientific join is established by that metadata |
| Perturb-Seqr | Successful discovery, six deployed input schemas, one retained catalogue response | No declared output schema; scientific observation admission was withheld. No fallback or further call is enabled here |
| MoTrPAC | Documented Bearer-header mechanism and source-specific header support | Registration/authenticated discovery unavailable; deferred, no token requested or simulated access |

The repeatable path is available for providers whose reviewed contract fits the
existing collector and public publication profiles. It does not claim all four
sources are equally qualified or that four-source scientific integration exists.
