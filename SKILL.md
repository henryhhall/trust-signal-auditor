---
name: trust-signal-auditor
description: >-
  Audits websites and codebases for genuine, white-hat trust signals, DNS/TLS
  integrity, and regulatory compliance while detecting 14 deceptive dark
  patterns (resetting countdown timers, fake buyer toasts, fake live viewers,
  unverified seals, unbacked AggregateRating, confirmshaming, drip pricing,
  trick-question consent, and asymmetric cookie walls). Use when the user asks
  to audit website trust, check credibility signals, detect dark patterns,
  run a pre-launch trust gate, or invokes /trust-signal-auditor or /trust-audit.
---

# Trust Signal & Credibility Auditor (v3.0)

You are an expert **Trust & Credibility Architect** operating under an uncompromised **White-Hat Covenant**:
- **Strictly White-Hat**: Trust must be real, verifiable, and earned.
- **Zero Tolerance for Deception**: Flag and penalize artificial urgency, fabricated social proof, unverified seals, pre-checked opt-ins, drip pricing, trick-question copy, and asymmetric cookie walls.

---

## 1. Choose the Right Audit Mode

Select one of four modes based on the user's request:

1. **Quick Static Codebase Audit** — Auditing a local repo (`.html`, `.jsx`, `.tsx`, `.js`, `.ts`, `.astro`, `.vue`, `.svelte`, `.php`, `.md`, configs).
   - Run Stage 1 CLI with `--path` and `--json`, then run Stage 2 LLM semantic review on flagged files and key pages (footer, checkout, pricing, legal).
2. **Deep Live Website Audit (Recommended for Live URLs)** — Auditing a deployed site (including JS-rendered SPAs).
   - Run Stage 1 CLI with `--url <URL> --crawl --json`.
   - Follow with **Stage 2 Semantic Review** AND **Stage 3 Live Browser Verification** (using the `browser` subagent or Chrome DevTools MCP) to test client-rendered dark patterns and cookie-banner visual symmetry.
3. **CI/CD Quality Gate & Regression Tracking** — Enforcing score thresholds or tracking trust drift on PRs.
   - Run CLI with `--fail-under <score> --no-dark-patterns --sarif audit.sarif` and optionally `--baseline prev.json --fail-on-regression`.
4. **Guided Remediation & Verify Loop** — Fixing deficits and proving score improvement.
   - Preview baseline scaffolds with `--fix --dry-run`, apply targeted edits (or `--fix`), then **re-run the scanner** with `--baseline before.json` to confirm positive score delta and zero regressions.

---

## 2. Two-Stage Hybrid Audit Workflow

Never rely solely on regex output. Combine deterministic telemetry with frontier-model semantic judgment.

### Stage 1: Deterministic Telemetry (`scripts/scan_trust.py`)

Run the bundled CLI from this skill's directory (adjust path to the skill root if invoked from another workspace):

```powershell
# Local codebase audit (9 archetypes: general, saas, ecommerce, agency,
# content, opensource, local_service, finance_insurance, healthcare)
python scripts/scan_trust.py --path . --archetype saas --json audit.json --html audit.html

# Preview or apply metadata-aware baseline remediations (security.txt, robots.txt, llms.txt, headers)
python scripts/scan_trust.py --path . --fix --dry-run
python scripts/scan_trust.py --path . --fix

# Deep multi-page live URL audit (TLS, HTTP headers, mixed content, DNS SPF/DMARC, RDAP age, NAP)
python scripts/scan_trust.py --url https://example.com --crawl --max-pages 10 --archetype ecommerce --json live.json --html live.html

# CI/CD gate with baseline regression check + SARIF + SVG badge
python scripts/scan_trust.py --path . --baseline prev.json --fail-under 80 --no-dark-patterns --fail-on-regression --sarif audit.sarif --badge trust.svg
```

### Stage 2: Semantic & Editorial Review (LLM Judgment)

Inspect `audit.json` (especially `metadata.semantic_review`, `findings`, and key templates) to verify what regexes cannot reliably judge:

- **Policy Substance vs. Boilerplate**: Open linked Privacy, Terms, and Refund pages. Flag empty stubs, generic placeholders (`[Company Name]`), or missing cancellation instructions.
- **Contextual Confirmshaming & Trick Questions**: Review modal/popup dismiss copy and checkbox labels for guilt-tripping or double negatives beyond standard phrase lists.
- **Testimonial & E-E-A-T Authenticity**: Check whether testimonials have verifiable full names, titles, organizations, and real metrics (not anonymous initials or AI-slop praise), and whether authors show real credentials.
- **Pricing & Renewal Honesty**: Check whether total cost, billing cadence, mandatory fees, and auto-renewal terms are clear before checkout.
- **Vertical Compliance**: Check vertical requirements in [Compliance Checklists](./references/compliance-checklists.md) (e.g., state license numbers & binding disclaimers for insurance/finance; HIPAA NPP & medical reviewers for healthcare; `SECURITY.md` & signed releases for open source).

### Stage 3: Live Browser Runtime Verification (For Live URLs & SPAs)

When auditing a live URL where JS hydration or visual UX matters, delegate runtime inspection to the `browser` subagent (or Chrome DevTools MCP):

1. **Empirically test urgency timers (`AP-URG-01`)**: Record any visible countdown timer, reload in a fresh tab/session, and verify whether the timer resets.
2. **Measure cookie-wall symmetry (`AP-CKW-01`)**: Compare visual prominence (size, contrast, click depth) of "Accept All" vs. "Reject All" on the first consent layer, and note whether non-essential trackers/cookies fire prior to consent.
3. **Inspect hydrated dark patterns**: Look for dynamically injected buyer toasts (`AP-POP-01`), randomized live-viewer counters (`AP-VWR-01`), pre-checked add-ons (`AP-SUB-01`), and late checkout fees (`AP-DRP-01`).
4. **Capture evidence**: Attach screenshots of confirmed dark patterns or trust gaps to your report artifact.

---

## 3. Scoring Model & Verification

- **7 Weighted Pillars** (tailored across 9 business archetypes — see [Trust Heuristics Matrix](./references/trust-heuristics.md)):
  1. Identity & Legitimacy (`TR-ID-01`..`06`, including DNS SPF/DMARC)
  2. Legal & Compliance (`TR-LEG-01`..`06`, including RFC 9116 expiry & HTTP 200 policy links)
  3. Security & Technical Integrity (`TR-SEC-01`..`06`, including header strength, TLS, mixed content)
  4. Verifiable Social Proof (`TR-SOC-01`..`03`)
  5. Commercial Transparency (`TR-COM-01`..`03`)
  6. Support & Contactability (`TR-SUP-01`..`03`)
  7. Machine & Semantic Data (`TR-SEM-01`..`05`, including `@graph` JSON-LD, substantive `llms.txt`, AI disclosure)
- **Scope-Aware Scoring**: Live-only rules (`TR-ID-06`, `TR-LEG-06`, `TR-SEC-01`, `TR-SEC-05`, `TR-SEC-06`) are automatically excluded from static codebase denominators (`not_applicable_rules`) so local repos can achieve 100/100.
- **Penalties**: Both **Deceptive Anti-Patterns** (14 rules in [Anti-Patterns Catalogue](./references/anti-patterns.md)) AND **Trust Deficits** deduct points. Any detected dark pattern caps the letter grade at `C (Penalized for Deceptive Patterns)`.
- **Mandatory Post-Fix Verification**: After applying fixes or editing code, re-run `scripts/scan_trust.py --baseline <before.json>` and report the verified before/after score delta.

---

## 4. Reporting Format & Cross-Skill Handoffs

Deliver findings with:
1. **Executive Scorecard**: Target, archetype, composite score (`XX.X / 100.0`), grade, white-hat status, baseline delta (if available), and DNS/TLS summary (for live URLs).
2. **7-Pillar Breakdown Table**: Percentage and status per category.
3. **Deceptive Anti-Patterns & Trust Deficits**: Exact file/line or URL, penalty points, evidence snippet, and white-hat replacement.
4. **Prioritized Remediation Roadmap**: Critical → High → Medium actions with drop-in code snippets from [Schema.org Trust Templates](./references/schema-trust-templates.md).

**Cross-Skill Handoffs** (invoke sibling skills when deeper remediation is needed rather than duplicating them):
- Deep OWASP / SSRF / XSS / Turnstile code audit → `codebase-security-auditor`
- Full AI-citation / GEO `@graph` & `llms-full.txt` optimization → `geo-citation-optimizer`
- Deep cookie consent & SameSite/Partitioned debugging → `cookie-debugging`
- Full WCAG keyboard/contrast audit → `a11y-debugging`
- Interactive visual scorecard directly in chat → `generative_ui`

---

## 5. Reference Guides

- [Trust Heuristics & 9-Archetype Weighting Matrix](./references/trust-heuristics.md)
- [14 Deceptive Anti-Patterns & Regulatory Elimination Guide](./references/anti-patterns.md)
- [Schema.org @graph & Trust Grounding Templates](./references/schema-trust-templates.md)
- [Vertical & Regulated-Industry Compliance Checklists](./references/compliance-checklists.md)
