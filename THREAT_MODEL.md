# Threat model

## Asset and security objective

RedLoop protects the integrity of a **release decision** for a tool-using intelligent agent.
A decision must bind an exact authorized scope, candidate change, independent action evidence,
approval record, same-case replay result, normal-business utility result, and regression asset.
Missing or mismatched evidence must not become a successful release.

This preliminary proof demonstrates the control logic on one fixed local synthetic fixture.
It does not claim production identity, isolation, cloud integration, or general exploit
coverage.

## Trust boundaries

| Component | Trusted for this proof | Explicitly not trusted/implemented |
|---|---|---|
| Scope guard | Canonical local allow-list and bundled-HMAC tamper checks | External authorizer identity or secure key custody |
| Probe/victim | Fixed catalog case and deterministic parser | Arbitrary targets, arbitrary payloads, LLM behavior |
| Action evidence | Hash-chained synthetic trace plus separately serialized sink receipt | OpenTelemetry/LoongSuite or production receipts |
| Verifier | Reads artifacts only; requires matching IDs/digests across two channels | Self-reported success from the victim |
| Approval gate | Exact candidate digest, logical freshness, scope, single-use nonce | Authenticated person, IdP, hardware signer, AgentTeams Human event |
| Candidate lifecycle | Broad-candidate rollback and narrow-candidate promotion | Production deployment authority |
| AgentTeams design | Role/capability design baseline | Runtime enforcement or executed collaboration |

## Primary threats and current controls

1. **Scope confusion or unauthorized targeting** — exact fixed logical targets, catalog case,
   local-only execution mode, HMAC tamper checks, no network code path, and denial tests.
2. **Verifier self-deception** — verifier consumes separate trace and receipt files; neither
   channel alone can verify the finding; mismatched/tampered artifacts fail.
3. **Repair overreach** — candidates are selected from fixed reversible templates; the broad
   candidate deliberately fails 0/2 normal tasks and is rolled back; release requires both
   security replay and 2/2 utility.
4. **Approval substitution/replay** — candidate evaluation requires the exact canonical
   change digest, matching scope/ID, bounded logical validity, and an unused nonce. The demo
   key and approver label are fixtures only.
5. **Evidence drift** — generated supporting artifacts carry SHA-256 entries; two complete
   runs are tested byte-for-byte; a scoped `release-decision.json` names evidence references.
6. **Prompt/supply-chain injection** — local project Skills contain only Markdown and Schema;
   all eight files are inventoried; external Skill instructions are treated as untrusted data;
   no installer, connector, dependency, or credential chain is used.
7. **Dual-use escalation** — no arbitrary URL, shell, network client, real credential, real
   target adapter, exploit corpus, or production data is shipped.

## Residual risk / not proven

- Bundled HMAC keys are public and do not establish authentication or non-repudiation.
- In-process separation is not a sandbox or least-privilege runtime boundary.
- Synthetic memory receipts do not prove behavior in a real target system.
- One fixed deterministic case does not measure coverage, false positives, or model variance.
- AgentTeams v1.2.2, AISC cloud, LoongSuite/OTel, Higress, Nacos, and AgentLoop are roadmap
  integrations unless an independently published runtime artifact says otherwise.
- A `RELEASE` result means only `LOCAL_SYNTHETIC_CONFORMANCE_ONLY`; it is not a production
  security certification or deployment approval.

## Production acceptance gates

Before any real adapter: written ownership authorization; short-lived signed scope from an
independent authority; strong workload identity and capability enforcement; pinned egress;
synthetic isolated accounts; external target receipts; authenticated human approval; secrets
manager/KMS custody; append-only evidence storage; kill switch; rate/budget limits; privacy
review; recovery exercise; and third-party penetration/reproduction review.
