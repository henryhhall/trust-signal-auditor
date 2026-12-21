# Trust Signal & Credibility Auditor (v3.0)

[![Antigravity Skill](https://img.shields.io/badge/Antigravity-Skill-4285F4?style=flat-square&logo=google)](https://github.com/henryhhall/trust-signal-auditor)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![White-Hat Covenant](https://img.shields.io/badge/White--Hat-Strict-brightgreen.svg?style=flat-square)](#the-white-hat-covenant)
[![Zero Deception](https://img.shields.io/badge/Dark%20Patterns-14%20Detected-red.svg?style=flat-square)](#deceptive-anti-patterns-detected)

A modern **Antigravity Skill** and modular Python **Trust & Credibility Auditing Engine** built for autonomous AI agents, security engineers, and full-stack developers.

**Trust Signal & Credibility Auditor v3.0** combines a fast deterministic scanning engine (static codebase + multi-page live URL + TLS + DNS SPF/DMARC + RDAP) with a structured **Two-Stage Hybrid LLM + Live Browser Verification** workflow. It evaluates websites against 32 white-hat credibility heuristics across 7 pillars and 9 business archetypes while aggressively penalizing 14 deceptive dark patterns.

---

## The White-Hat Covenant

1. **Strictly White-Hat**: Credibility must be real, transparent, and verifiable by third parties.
2. **Zero Tolerance for Deception**: Immediate point penalties and a `C` grade cap for artificial urgency timers, unverified testimonials, fake buyer/viewer counters, unverified trust seals, unbacked `AggregateRating` schema, confirmshaming, trick-question consent copy, drip pricing, pre-checked opt-ins, and asymmetric cookie walls.

---

## What's New in v3.0

- **Shared Scope-Aware Scoring Engine (`trust_engine/scoring.py`)**:
  - Excludes live-only rules (`TR-SEC-01`, `TR-SEC-05`, `TR-SEC-06`, `TR-LEG-06`, `TR-ID-06`) from static codebase denominators so clean repositories can reach **100.0 / A+**.
  - Deducts both **Trust Deficits** and **Deceptive Anti-Patterns** accurately, and deduplicates multi-threaded/multi-page findings.
  - Adds **CI/CD Baseline Regression Diffing** (`--baseline prev.json --fail-on-regression`).
- **DNS & Domain Authenticity (`trust_engine/dns_inspector.py`)**:
  - Zero-dependency DNS-over-HTTPS inspection for **SPF**, **DMARC** (flagging monitor-only `p=none`), **CAA**, and **RDAP domain age** (`< 90` days risk alert).
- **Multi-Page Live Crawling & Deep Technical Checks (`trust_engine/url_scanner.py`)**:
  - Bounded internal route discovery (`--crawl --max-pages 10`) that audits discovered trust pages and flags broken internal routes (`4xx`/`5xx`).
  - Security header **directive strength grading** (weak HSTS `max-age`, permissive CSP `'unsafe-eval'`/`*`, missing `Secure`/`SameSite` cookie flags), **mixed-content** detection (`TR-SEC-06`), **NAP consistency** checks between visible `tel:` links and JSON-LD, RFC 9116 `security.txt` expiration validation, and `HEAD` -> `GET` fallback for WAF-protected legal links.
- **Expanded Static & Dark Pattern Engine**:
  - Scans `.js`, `.ts`, `.mjs`, `.mdx`, `.liquid`, `.twig`, `.toml`, `.yml`, `SECURITY.md`, `nginx.conf`, and `.htaccess` in addition to `.html`/`.jsx`/`.tsx`/`.astro`/`.vue`/`.svelte`/`.php`/`.md`.
  - Eliminates false positives (strict honeypot detection via BeautifulSoup, tightened street-address regex), parses Schema.org `@graph` and `LocalBusiness` subtypes, and implements all 32 rules + **14 dark patterns** (adding `AP-VWR-01`, `AP-SEAL-01`, `AP-SCH-01`, `AP-TRK-01`, and active `AP-GHO-01` detection).
- **9 Business Archetypes**: `general`, `saas`, `ecommerce`, `agency`, `content`, `opensource`, `local_service`, `finance_insurance`, and `healthcare`.
- **XSS-Hardened Interactive HTML Dashboard & Smart Remediation**:
  - Escapes all untrusted fields with `html.escape()`, adds section filter controls, metadata-aware `--fix` with `--dry-run`, dynamic future RFC 9116 `Expires:` dates, and SARIF v2.1.0 export.
- **Agent-Native `SKILL.md`**: Two-stage deterministic + semantic LLM audit protocol, live browser runtime verification workflow, and cross-skill handoffs.

---

## Repository Structure

```text
trust-signal-auditor/
├── SKILL.md                           # Antigravity skill instructions (hybrid + browser workflow)
├── main.py                            # Windows/PowerShell showcase entry point
├── README.md                          # Documentation
├── requirements.txt                   # requests, beautifulsoup4, colorama, pytest, flake8
├── scripts/
│   └── scan_trust.py                  # Full-featured CLI scanner & CI/CD quality gate
├── trust_engine/
│   ├── __init__.py                    # Package exports
│   ├── models.py                      # TrustFinding, TrustScore, AuditDiff, RuleScope, 9 archetypes
│   ├── heuristics.py                  # 32 white-hat rules, 14 dark patterns, 9 archetype matrices
│   ├── scoring.py                     # Scope-aware scoring, deduplication, baseline diffing
│   ├── dns_inspector.py               # DoH SPF/DMARC/CAA + RDAP domain-age inspector
│   ├── dark_pattern_detector.py       # 14-rule multi-match dark pattern detector
│   ├── code_scanner.py                # Multi-threaded static codebase & @graph JSON-LD scanner
│   ├── url_scanner.py                 # Live URL, multi-page crawler, TLS, headers, mixed content, NAP
│   ├── remediator.py                  # Metadata- & framework-aware generator (--fix / --dry-run)
│   └── report_generator.py            # Terminal, Markdown, JSON, SARIF, SVG, XSS-safe HTML
├── references/
│   ├── trust-heuristics.md            # 32 rules & 9-archetype weighting table
│   ├── anti-patterns.md               # 14 dark patterns & FTC/EU DSA remediation guide
│   ├── schema-trust-templates.md      # @graph Organization, LocalBusiness, Product, FAQ templates
│   └── compliance-checklists.md       # Sector checklists (SaaS, E-Com, Finance, Healthcare, OSS)
└── tests/                             # Automated pytest suite
```

---

## Installation & Quick Start (Windows PowerShell)

```powershell
pip install -r requirements.txt

# Run the full interactive showcase
python main.py

# Run static codebase audit
python scripts/scan_trust.py --path . --archetype saas --json audit.json --html audit.html

# Preview or apply metadata-aware baseline fixes
python scripts/scan_trust.py --path . --fix --dry-run
python scripts/scan_trust.py --path . --fix

# Deep multi-page live URL audit (with TLS, DNS SPF/DMARC, mixed content, NAP)
python scripts/scan_trust.py --url https://example.com --crawl --max-pages 10 --archetype ecommerce --html live.html

# CI/CD gate with baseline regression protection
python scripts/scan_trust.py --path . --baseline prev.json --fail-under 80 --no-dark-patterns --fail-on-regression --sarif audit.sarif --badge trust.svg

# Run tests and PEP 8 lint
python -m pytest tests -v
python -m flake8 trust_engine scripts tests main.py --max-line-length=120
```

---

## Deceptive Anti-Patterns Detected

`AP-URG-01` (Fake Urgency Timers) | `AP-REV-01` (Fabricated Testimonials) | `AP-POP-01` (Fake Buyer Toasts) | `AP-SUB-01` (Pre-Checked Opt-Ins) | `AP-GHO-01` (Ghost Identity) | `AP-FOR-01` (Roach Motel Cancellation) | `AP-SHA-01` (Confirmshaming) | `AP-STK-01` (Fake Scarcity) | `AP-DRP-01` (Drip Pricing) | `AP-CKW-01` (Asymmetric Cookie Walls) | `AP-VWR-01` (Fake Live Viewers) | `AP-SEAL-01` (Unverified Security Seals) | `AP-SCH-01` (Unbacked `AggregateRating`) | `AP-TRK-01` (Trick-Question Copy)

---

## License

MIT License — see [LICENSE](./LICENSE).
