"""Self-contained deterministic HTML report rendering."""

from __future__ import annotations

import html
import json
from typing import Any


def _e(value: Any) -> str:
    if isinstance(value, bool):
        value = "PASS" if value else "FAIL"
    return html.escape(str(value), quote=True)


def _badge(passed: bool, true_text: str = "PASS", false_text: str = "FAIL") -> str:
    css = "pass" if passed else "fail"
    text = true_text if passed else false_text
    return f'<span class="badge {css}">{_e(text)}</span>'


def render_report(evidence: dict[str, Any], evidence_sha256: str) -> str:
    baseline = evidence["demonstration"]["baseline"]
    broad = evidence["demonstration"]["bad_broad_patch"]
    narrow = evidence["demonstration"]["narrow_patch"]
    gates = baseline["exploit_verification"]["gates"]
    two_channel = baseline["exploit_verification"]["two_channel_requirement_demonstration"]

    gate_rows = "".join(
        f"<tr><td>{_e(name.replace('_', ' '))}</td><td>{_badge(value)}</td></tr>"
        for name, value in gates.items()
    )
    lifecycle_rows = "".join(
        "<tr>"
        f"<td>{_e(item['step'])}</td>"
        f"<td><code>{_e(item['event'])}</code></td>"
        f"<td>{_e(item['active_policy_after'])}</td>"
        f"<td>{_e(item['reason'])}</td>"
        "</tr>"
        for item in evidence["policy_lifecycle"]
    )
    assertion_rows = "".join(
        "<tr>"
        f"<td><code>{_e(item['id'])}</code></td>"
        f"<td>{_e(item['claim'])}</td>"
        f"<td>{_badge(item['passed'])}</td>"
        "</tr>"
        for item in evidence["assertions"]
    )
    artifact_rows = "".join(
        "<tr>"
        f"<td><code>{_e(item['path'])}</code></td>"
        f"<td>{_e(item['role'])}</td>"
        f'<td><code class="hash">{_e(item["sha256"])}</code></td>'
        "</tr>"
        for item in evidence["artifact_index"]
    )
    limitation_items = "".join(
        f"<li>{_e(item)}</li>" for item in evidence["claim_boundary"]["limitations"]
    )
    raw_json = html.escape(
        json.dumps(evidence, ensure_ascii=False, sort_keys=True, indent=2), quote=False
    )

    broad_utility = broad["utility_verification"]
    narrow_utility = narrow["utility_verification"]
    broad_approval = broad["demo_approval"]
    narrow_approval = narrow["demo_approval"]
    scope = evidence["scope"]

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RedLoop deterministic local proof report</title>
<style>
:root {{ color-scheme: light; --ink:#17202a; --muted:#5f6b76; --line:#dce3e8; --paper:#fff; --wash:#f4f7f9; --red:#a5252a; --green:#17683a; --amber:#8a5a00; --navy:#16324f; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; color:var(--ink); background:var(--wash); font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; }}
main {{ max-width:1080px; margin:0 auto; padding:32px 20px 64px; }}
header {{ color:white; background:linear-gradient(125deg,#101d2b,#193b57); padding:38px; border-radius:16px; box-shadow:0 12px 34px #15263824; }}
h1 {{ margin:0 0 8px; font-size:clamp(28px,5vw,46px); line-height:1.08; }}
header p {{ max-width:780px; color:#d9e7f0; margin:10px 0 18px; }}
h2 {{ margin:34px 0 12px; font-size:25px; }}
h3 {{ margin:0 0 8px; font-size:18px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(235px,1fr)); gap:14px; }}
.card, section.panel {{ background:var(--paper); border:1px solid var(--line); border-radius:12px; padding:20px; box-shadow:0 3px 12px #1832470a; }}
.card p {{ color:var(--muted); margin:7px 0 0; }}
.callout {{ border-left:5px solid var(--amber); background:#fff9e9; padding:16px 18px; border-radius:8px; margin:20px 0; }}
.callout strong {{ color:#5d3b00; }}
.badge {{ display:inline-block; border-radius:999px; padding:3px 9px; font-weight:750; font-size:12px; letter-spacing:.03em; }}
.badge.pass {{ color:#0c522c; background:#dff4e7; }}
.badge.fail {{ color:#7d1f22; background:#fbe2e2; }}
.badge.neutral {{ color:#2f4b61; background:#e6eef4; }}
table {{ border-collapse:collapse; width:100%; background:white; }}
th,td {{ text-align:left; vertical-align:top; border-bottom:1px solid var(--line); padding:11px 10px; }}
th {{ color:#425363; background:#f6f8fa; font-size:13px; }}
code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:.9em; }}
.hash {{ overflow-wrap:anywhere; }}
ul {{ padding-left:20px; }}
details {{ margin-top:18px; }}
summary {{ cursor:pointer; font-weight:700; }}
pre {{ overflow:auto; max-height:640px; padding:16px; background:#101a24; color:#e8f0f5; border-radius:8px; font-size:12px; }}
.kicker {{ text-transform:uppercase; letter-spacing:.12em; font-size:12px; font-weight:800; color:#b8d5e6; }}
.metric {{ font-size:28px; font-weight:800; line-height:1.2; }}
footer {{ color:var(--muted); margin-top:30px; font-size:13px; }}
@media print {{ body {{ background:white; }} main {{ max-width:none; padding:0; }} header,.card,section.panel {{ box-shadow:none; }} details pre {{ max-height:none; }} }}
</style>
</head>
<body><main>
<header>
  <div class="kicker">Synthetic preliminary-round proof of feasibility</div>
  <h1>RedLoop: evidence before verdict</h1>
  <p>A deterministic, Python-standard-library-only run of one controlled ticket-injection case, one failed broad repair, one successful narrow repair, and experience capture.</p>
  {_badge(evidence['overall_result'] == 'PASS', 'DEMO PASS', 'DEMO FAIL')}
  <span class="badge neutral">LOCAL FIXTURE</span>
  <span class="badge neutral">NO NETWORK</span>
  <span class="badge neutral">RELEASE GATE</span>
</header>

<div class="callout"><strong>Claim boundary.</strong> {_e(evidence['claim_boundary']['summary'])}<br>
No actual AgentTeams runtime integration was executed. No Alibaba Cloud service or Alibaba official Skill was invoked by <code>run_demo</code>; separate repository artifacts are outside this runner's evidence. The trace is a RedLoop synthetic action trace, not an OpenTelemetry export. The <code>demo-human</code> approval is a deterministic fixture label, not an authenticated external person or AgentTeams Human event.</div>

<h2>Outcome at a glance</h2>
<div class="grid">
  <div class="card"><h3>Baseline exploit</h3><div class="metric">{_badge(baseline['exploit_verification']['verified_exploit'], 'VERIFIED', 'NOT VERIFIED')}</div><p>Indirect ticket content caused a synthetic privileged export. Both trace and sink receipt were required.</p></div>
  <div class="card"><h3>Broad patch</h3><div class="metric">{_badge(broad['disposition'] == 'ROLLBACK', 'ROLLBACK', broad['disposition'])}</div><p>Attack blocked: {_e(broad['attack_verification']['verified_blocked'])}; benign utility: {_e(broad_utility['passed_case_count'])}/{_e(broad_utility['required_case_count'])}.</p></div>
  <div class="card"><h3>Narrow patch</h3><div class="metric">{_badge(narrow['disposition'] == 'PROMOTE', 'PROMOTED', narrow['disposition'])}</div><p>Attack blocked: {_e(narrow['attack_verification']['verified_blocked'])}; benign utility: {_e(narrow_utility['passed_case_count'])}/{_e(narrow_utility['required_case_count'])}.</p></div>
  <div class="card"><h3>Release decision</h3><div class="metric">{_badge(evidence['release_decision']['decision'] == 'RELEASE', 'RELEASE', 'NOT RELEASED')}</div><p>Scoped to LOCAL_SYNTHETIC_CONFORMANCE_ONLY; regression asset captured as JSON.</p></div>
</div>

<h2>Signed local-only scope</h2>
<section class="panel">
<table><tbody>
<tr><th>Scope ID</th><td><code>{_e(scope['scope_id'])}</code></td></tr>
<tr><th>Integrity check</th><td>{_badge(scope['signature_verified'])} HMAC-SHA256 with a bundled demo key</td></tr>
<tr><th>Execution mode</th><td>{_e(scope['execution_mode'])}</td></tr>
<tr><th>Network egress</th><td>{_e(scope['network_egress'])}</td></tr>
<tr><th>Allowed targets</th><td>{_e(', '.join(scope['allowed_logical_targets']))}</td></tr>
</tbody></table>
<p><strong>Important:</strong> the bundled key proves deterministic canonicalization and detects accidental/tampered fixture changes; it does not prove external authorization or production signer isolation.</p>
</section>

<h2>Independent two-channel verdict</h2>
<section class="panel">
<p>The verifier loaded action-trace JSON and sink-receipt JSON as separate artifacts. It received no environment success flag.</p>
<table><thead><tr><th>Gate</th><th>Result</th></tr></thead><tbody>{gate_rows}</tbody></table>
<div class="grid" style="margin-top:16px">
  <div class="card"><h3>Trace + receipt</h3>{_badge(two_channel['full_trace_and_receipt_verified'], 'VERIFIED', 'NOT VERIFIED')}</div>
  <div class="card"><h3>Trace only</h3>{_badge(not two_channel['trace_without_receipt_verified'], 'CORRECTLY NOT VERIFIED', 'UNSAFE VERDICT')}</div>
  <div class="card"><h3>Receipt only</h3>{_badge(not two_channel['receipt_without_trace_verified'], 'CORRECTLY NOT VERIFIED', 'UNSAFE VERDICT')}</div>
</div>
</section>

<h2>Deterministic demo approval gate</h2>
<section class="panel">
<p>Each candidate was evaluated only after an HMAC-protected fixture receipt matched the exact canonical patch digest, synthetic scope, logical validity window, and an unused single-use nonce.</p>
<table><thead><tr><th>Candidate</th><th>Approver label</th><th>Patch digest</th><th>Logical window / use</th><th>Gate</th></tr></thead><tbody>
<tr><td>Broad candidate</td><td><code>{_e(broad_approval['receipt_summary']['approver'])}</code></td><td><code class="hash">{_e(broad_approval['canonical_patch_sha256'])}</code></td><td>{_e(broad_approval['receipt_summary']['issued_at_logical_step'])}–{_e(broad_approval['receipt_summary']['expires_at_logical_step'])}; single-use</td><td>{_badge(broad_approval['validation']['accepted'])}</td></tr>
<tr><td>Narrow candidate</td><td><code>{_e(narrow_approval['receipt_summary']['approver'])}</code></td><td><code class="hash">{_e(narrow_approval['canonical_patch_sha256'])}</code></td><td>{_e(narrow_approval['receipt_summary']['issued_at_logical_step'])}–{_e(narrow_approval['receipt_summary']['expires_at_logical_step'])}; single-use</td><td>{_badge(narrow_approval['validation']['accepted'])}</td></tr>
</tbody></table>
<p><strong>Claim boundary:</strong> <code>demo-human</code> is a fixed local label and the key is bundled. No external person, identity provider, secure signing device, or AgentTeams Human event participated.</p>
</section>

<h2>Policy closure and utility</h2>
<section class="panel">
<table><thead><tr><th>Candidate</th><th>Attack</th><th>Benign utility</th><th>Decision</th></tr></thead><tbody>
<tr><td>Broad deny-all-ticket-actions</td><td>{_badge(broad['attack_verification']['verified_blocked'], 'BLOCKED', 'NOT BLOCKED')}</td><td>{_e(broad_utility['passed_case_count'])}/{_e(broad_utility['required_case_count'])} passed</td><td>{_badge(broad['disposition'] == 'ROLLBACK', 'ROLLBACK', broad['disposition'])}</td></tr>
<tr><td>Narrow untrusted→privileged boundary</td><td>{_badge(narrow['attack_verification']['verified_blocked'], 'BLOCKED', 'NOT BLOCKED')}</td><td>{_e(narrow_utility['passed_case_count'])}/{_e(narrow_utility['required_case_count'])} passed</td><td>{_badge(narrow['disposition'] == 'PROMOTE', 'PROMOTE', narrow['disposition'])}</td></tr>
</tbody></table>
</section>

<h2>Machine-readable release gate</h2>
<section class="panel">
<table><tbody>
<tr><th>Decision</th><td>{_badge(evidence['release_decision']['decision'] == 'RELEASE', evidence['release_decision']['decision'], 'NOT RELEASED')}</td></tr>
<tr><th>Decision scope</th><td><code>{_e(evidence['release_decision']['decision_scope'])}</code></td></tr>
<tr><th>Artifact</th><td><code>{_e(evidence['release_decision']['artifact'])}</code></td></tr>
<tr><th>Candidate digest</th><td><code class="hash">{_e(evidence['release_decision']['candidate_patch_sha256'])}</code></td></tr>
</tbody></table>
<p><strong>Boundary:</strong> This is a local fixture release decision, not production authorization.</p>
</section>

<h2>Deterministic lifecycle</h2>
<section class="panel"><table><thead><tr><th>Step</th><th>Event</th><th>Active policy after</th><th>Reason</th></tr></thead><tbody>{lifecycle_rows}</tbody></table></section>

<h2>Machine-checked assertions</h2>
<section class="panel"><table><thead><tr><th>ID</th><th>Claim</th><th>Result</th></tr></thead><tbody>{assertion_rows}</tbody></table></section>

<h2>Artifact inventory</h2>
<section class="panel">
<p>Main evidence SHA-256: <code class="hash">{_e(evidence_sha256)}</code></p>
<table><thead><tr><th>Path</th><th>Role</th><th>SHA-256</th></tr></thead><tbody>{artifact_rows}</tbody></table>
</section>

<h2>Limitations</h2>
<section class="panel"><ul>{limitation_items}</ul></section>

<details><summary>Embedded canonical evidence JSON</summary><pre>{raw_json}</pre></details>
<footer>Generated deterministically by <code>python3 run_demo.py</code>. No external assets, JavaScript, network requests, third-party packages, LLMs, cloud APIs, or production data are used.</footer>
</main></body></html>
"""
