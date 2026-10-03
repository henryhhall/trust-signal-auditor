# 🛡️ Trust Signal & Credibility Auditor

[![Antigravity Skill](https://img.shields.io/badge/Antigravity-Skill-4285F4?style=flat-square&logo=google)](https://github.com/henryhhall/trust-signal-auditor)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![White-Hat Covenant](https://img.shields.io/badge/White--Hat-Strict-brightgreen.svg?style=flat-square)](#-the-white-hat-covenant)
[![Zero Deception](https://img.shields.io/badge/Dark%20Patterns-Zero%20Tolerance-red.svg?style=flat-square)](#-deceptive-anti-patterns-detected)
[![Tests Passing](https://img.shields.io/badge/Tests-27%20Passed-brightgreen.svg?style=flat-square)](#7-running-the-automated-test-suite)

An enterprise-grade **Antigravity Skill** and standalone **Trust & Credibility Scanner** designed for autonomous AI agents, growth architects, security engineers, and full-stack developers.

**Trust Signal & Credibility Auditor** evaluates websites and codebases for genuine, white-hat trust vectors that build enduring customer confidence, maximize legitimate conversion rates, and ground AI search engines (GEO / E-E-A-T)—while aggressively detecting and penalizing deceptive dark patterns (fake countdown timers, unverified star ratings, fabricated purchase toasts, confirmshaming, drip pricing, and roach-motel cancellations).

---

## 📑 Table of Contents

- [The White-Hat Covenant](#-the-white-hat-covenant)
- [Key Features](#-key-features)
- [Repository Structure](#-repository-structure)
- [Installation & Setup](#-installation--setup)
  - [Prerequisites](#prerequisites)
  - [Option A: Global Antigravity Skill (Recommended)](#option-a-global-antigravity-skill-recommended)
  - [Option B: Workspace-Level Skill](#option-b-workspace-level-skill)
  - [Option C: Standalone CLI Tool (No Agent Required)](#option-c-standalone-cli-tool-no-agent-required)
- [Showcase Demonstration (`main.py`)](#-showcase-demonstration-mainpy)
- [How to Use with Antigravity](#-how-to-use-with-antigravity)
- [CLI Scanner (`scripts/scan_trust.py`)](#-cli-scanner-scriptsscan_trustpy)
  - [1. Local Codebase Scan](#1-local-codebase-scan)
  - [2. Live URL Scan](#2-live-url-scan)
  - [3. Business Model Archetypes (`--archetype`)](#3-business-model-archetypes---archetype)
  - [4. Automated Code Remediation (`--fix`)](#4-automated-code-remediation---fix)
  - [5. Multi-Format Exports (Markdown, HTML, SARIF & SVG Badge)](#5-multi-format-exports-markdown-html-sarif--svg-badge)
  - [6. CI/CD Quality Gates (`--fail-under`, `--no-dark-patterns`)](#6-cicd-quality-gates---fail-under---no-dark-patterns)
  - [7. Running the Automated Test Suite](#7-running-the-automated-test-suite)
  - [Sample Terminal Output](#sample-terminal-output)
- [The 7 Pillars of White-Hat Trust & Archetype Weighting](#-the-7-pillars-of-white-hat-trust--archetype-weighting)
- [Deceptive Anti-Patterns Detected](#-deceptive-anti-patterns-detected)
- [Reference Guides & Templates](#-reference-guides--templates)
- [Actionable Quick-Start Snippets](#-actionable-quick-start-snippets)
  - [1. Schema.org Organization JSON-LD](#1-schemaorg-organization-json-ld)
  - [2. RFC 9116 `security.txt`](#2-rfc-9116-securitytxt)
  - [3. Modern Security Headers](#3-modern-security-headers)
  - [4. Accessible Form Honeypot](#4-accessible-form-honeypot)
- [License](#-license)

---

## 🤝 The White-Hat Covenant

Trust cannot be faked, manufactured, or simulated. In contrast to temporary black-hat tricks that cause high chargeback rates, destroy customer lifetime value (LTV), and invite severe regulatory enforcement (FTC Act Section 5, EU Digital Services Act, EU Unfair Commercial Practices Directive), genuine white-hat credibility produces compounding brand equity.

The auditor operates under a non-negotiable standard:
1. **Strictly White-Hat:** Credibility must be earned, transparent, and verifiable by third parties.
2. **Zero Tolerance for Deceptive Tactics:** Immediate penalties for artificial urgency timers, unverified star ratings, fake buyer notifications, confirmshaming, drip pricing, pre-checked opt-ins, and obstructed cancellations.

---

## ✨ Key Features

- **Autonomous Agent Orchestration (`SKILL.md`):** Equips Google Antigravity agents with rigorous heuristics to inspect templates, configs, headers, and DOM elements automatically.
- **Dual-Mode Scanning Engine:**
  - **Local Codebase Scanner:** Multi-threaded traversal (`ThreadPoolExecutor`) across templates and components (`.astro`, `.tsx`, `.jsx`, `.html`, `.vue`, `.svelte`, `.php`, `.md`) respecting `.gitignore` and `.trustignore`. Filters out placeholder emails (`example.com`, etc.) and parses Schema.org JSON-LD via safe JSON validation.
  - **Live URL Scanner:** Inspects live endpoints over HTTP/HTTPS with socket-level TLS/SSL certificate verification (validity, expiration, CA chain, TLS version), modern security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`), deep legal link resolution (preventing dead 404 policies), live DOM elements, and crawler directives (`robots.txt`, `llms.txt`).
- **Archetype-Tailored Scoring Matrix:** Six tailored business models (`general`, `saas`, `ecommerce`, `agency`, `content`, `opensource`) adjusting the 7 trust dimension weights to match domain expectations.
- **10 Deceptive Dark Patterns Detected:** Identifies client-side countdown scripts (`sessionStorage`, `Date.now()`), randomized buyer notification toasts, confirmshaming CTAs, hardcoded stock scarcity, drip pricing surcharges, and asymmetric cookie consent walls.
- **Automated Code Remediation Engine (`--fix`):** Automatically generates RFC 9116 `security.txt`, `robots.txt`, `llms.txt`, Cloudflare/Netlify `_headers`, and Schema.org JSON-LD scaffolds directly into target directories.
- **0–100 Credibility Scorecard:** Evaluates 7 weighted dimensions and issues letter grades (`A+` to `F`), White-Hat compliance status, and granular category breakdowns.
- **Multi-Format Enterprise Reporting:** Renders clean ASCII-safe terminal summaries for Windows PowerShell, GitHub-Flavored Markdown reports, machine-readable JSON, standalone interactive HTML dashboards, OASIS SARIF v2.1.0 for GitHub Code Scanning, and Shields.io-compatible SVG Trust Badges.
- **CI/CD Quality Gates:** CLI threshold enforcement via `--fail-under <score>` and `--no-dark-patterns` to block builds that fail trust criteria.

---

## 📁 Repository Structure

```text
trust-signal-auditor/
├── .gitignore                        # Git ignore rules for Python, cache, and test outputs
├── main.py                           # Python showcase entry point (Windows/PowerShell ready)
├── SKILL.md                          # Antigravity agent definition & scoring rules
├── README.md                         # Repository documentation & user guide
├── requirements.txt                  # Python package dependencies
├── scripts/
│   └── scan_trust.py                 # Multi-mode CLI tool (Local codebase & Live URL)
├── tests/                            # Comprehensive automated unit test suite (27 tests)
│   ├── __init__.py
│   ├── test_code_scanner.py          # Multi-threading, ignore rules, mock filter tests
│   ├── test_dark_pattern_detector.py # 10 anti-pattern detection tests
│   ├── test_heuristics_scoring.py    # Archetype weighting & scoring tests
│   ├── test_remediator.py            # Automated file generation & remediation tests
│   └── test_report_generator.py      # Markdown, HTML, SARIF, SVG badge tests
├── trust_engine/                     # Core Python audit engine (PEP 8 compliant)
│   ├── __init__.py                   # Package exports
│   ├── models.py                     # Data models (TrustFinding, TrustScore, TrustArchetype)
│   ├── heuristics.py                 # Master catalogue of trust rules & archetype weights
│   ├── code_scanner.py               # Static template & codebase scanner (multi-threaded)
│   ├── url_scanner.py                # Live URL, TLS socket inspector, headers & DOM crawler
│   ├── dark_pattern_detector.py      # Deceptive anti-pattern analysis engine
│   ├── remediator.py                 # Automated code remediation engine
│   └── report_generator.py           # Terminal, Markdown, JSON, HTML, SARIF, SVG renderers
└── references/                       # Deep-dive guides and checklists
    ├── trust-heuristics.md           # The 7 vectors & mathematical weighting matrix
    ├── anti-patterns.md              # Dark UX catalogue & FTC/EU regulatory guide
    ├── schema-trust-templates.md     # Organization, LocalBusiness, Product & FAQ JSON-LD
    └── compliance-checklists.md      # Industry checklists (SaaS, E-Commerce, Agency, Media)
```

---

## 🚀 Installation & Setup

### Prerequisites

- Python 3.8+
- Python packages: `requests`, `beautifulsoup4`, `colorama`, `pytest`, `flake8`

Install all dependencies from the root directory:
```bash
pip install -r requirements.txt
```

### Option A: Global Antigravity Skill (Recommended)

Install globally so the skill is accessible across **all** your projects in Antigravity IDE:

#### Windows (PowerShell):
```powershell
git clone https://github.com/henryhhall/trust-signal-auditor.git "$HOME\.gemini\config\skills\trust-signal-auditor"
```

#### macOS / Linux:
```bash
git clone https://github.com/henryhhall/trust-signal-auditor.git ~/.gemini/config/skills/trust-signal-auditor
```

### Option B: Workspace-Level Skill

To bundle the skill directly within a single project repository:

```bash
# From your project root:
mkdir -p .agents/skills
git clone https://github.com/henryhhall/trust-signal-auditor.git .agents/skills/trust-signal-auditor
```

### Option C: Standalone CLI Tool (No Agent Required)

Run the auditor as a standalone command-line tool without an active Antigravity session:

```bash
git clone https://github.com/henryhhall/trust-signal-auditor.git
cd trust-signal-auditor
python scripts/scan_trust.py --help
```

---

## 🎬 Showcase Demonstration (`main.py`)

A clean, standalone entry point [`main.py`](file:///c:/Users/henry/.gemini/config/skills/trust-signal-auditor/main.py) is provided to showcase all primary engine capabilities without invoking external network requests. It adheres strictly to PEP 8, uses modular example functions, and is fully safe for Windows PowerShell console encoding:

```bash
python main.py
```

The showcase script sequentially demonstrates:
1. **Dark Pattern Detection:** Identifies simulated countdown timers, confirmshaming modals, and fake scarcity alerts.
2. **Multi-Threaded Codebase Scan:** Performs a live audit of the local skill repository and outputs category performance.
3. **Automated Remediation Engine:** Generates drop-in RFC 9116 `security.txt`, `llms.txt`, and Cloudflare `_headers` in memory.
4. **Multi-Format Enterprise Reporting:** Renders Markdown summaries, interactive HTML dashboards, OASIS SARIF v2.1.0 data, and SVG badges.

---

## 🤖 How to Use with Antigravity

When running inside Antigravity, the skill activates automatically when you ask trust, credibility, or dark pattern questions.

### Natural Language Prompts
- *"Audit this website's trust signals and check for missing credibility factors."*
- *"Scan our checkout flow and landing page for deceptive dark patterns."*
- *"Audit the live URL https://example.com for HTTPS headers, legal compliance, and trust score."*
- *"Check if our SaaS landing page complies with FTC click-to-cancel and honest pricing standards."*
- *"Review our Astro site for Schema.org organization markup and trust badges."*
- *"Run a trust audit with the SaaS archetype and generate an interactive HTML dashboard."*

### Slash Command
```text
/trust-audit
```

### Typical Agent Audit Workflow
1. **Target Discovery:** Determines whether the target is a local repository or a live URL endpoint.
2. **Archetype Selection:** Selects the appropriate business model (`saas`, `ecommerce`, `agency`, `content`, `opensource`, or `general`).
3. **Scanner Execution:** Invokes `scripts/scan_trust.py` to evaluate all 7 trust dimensions.
4. **Anti-Pattern Inspection:** Searches for artificial urgency, unlinked testimonials, confirmshaming, and deceptive upsells.
5. **Score Calculation:** Computes the composite 0–100 score and assigns a letter grade (`A+` to `F`).
6. **Remediation Plan:** Generates prioritized code fixes (Schema.org JSON-LD, RFC 9116 `security.txt`, security headers, honeypots) or runs with `--fix`.

---

## 🔍 CLI Scanner (`scripts/scan_trust.py`)

The scanner supports both local codebases and remote live URLs. It is 100% self-contained within this repository.

> **Path Note**: The examples below assume you are running from within the `trust-signal-auditor` directory (`python scripts/scan_trust.py`). If installed as an Antigravity skill:
> - **Global install**: `python "$HOME/.gemini/config/skills/trust-signal-auditor/scripts/scan_trust.py" ...`
> - **Workspace install**: `python .agents/skills/trust-signal-auditor/scripts/scan_trust.py ...`

### 1. Local Codebase Scan

Scans template files (`.html`, `.jsx`, `.tsx`, `.astro`, `.vue`, `.svelte`, `.php`), markdown files, and configurations while respecting `.gitignore` and `.trustignore`:

```bash
# Scan current directory with default general weights
python scripts/scan_trust.py --path .

# Scan specific project directory with custom worker count
python scripts/scan_trust.py --path /path/to/your/project --workers 8
```

### 2. Live URL Scan

Fetches the target URL, conducts socket-level TLS certificate inspection (validity, expiration, CA, version), inspects response headers (`HSTS`, `CSP`, `X-Frame-Options`), verifies active legal links without dead 404s, checks `/.well-known/security.txt`, and parses DOM elements:

```bash
python scripts/scan_trust.py --url https://example.com --archetype saas
```

### 3. Business Model Archetypes (`--archetype`)

Different business models carry different trust requirements. An open-source project does not require refund policies; an e-commerce store lives or dies by payment seals and verified reviews. Use the `--archetype` flag to apply domain-tailored weighting:

```bash
# Available archetypes: general, saas, ecommerce, agency, content, opensource
python scripts/scan_trust.py --path . --archetype ecommerce
python scripts/scan_trust.py --url https://my-saas-app.com --archetype saas
python scripts/scan_trust.py --path /path/to/oss-repo --archetype opensource
```

### 4. Automated Code Remediation (`--fix`)

Generate missing foundational trust files automatically into your project's root and public directories:

```bash
python scripts/scan_trust.py --path . --fix
```

When `--fix` is passed, the auditor inspects missing critical trust assets and scaffolds:
- `public/.well-known/security.txt`: RFC 9116 vulnerability disclosure policy
- `public/robots.txt`: Modern crawler directives referencing sitemaps and llms.txt
- `public/llms.txt`: Curated markdown summary for AI search models (GEO)
- `public/_headers`: Production-ready security headers (`HSTS`, `CSP`, `X-Frame-Options`)

### 5. Multi-Format Exports (Markdown, HTML, SARIF & SVG Badge)

Generate reports for client deliverables, PR reviews, CI/CD pipelines, or GitHub Security Scanning:

```bash
# Export GitHub-Flavored Markdown report
python scripts/scan_trust.py --path . --output trust_audit_report.md

# Export standalone interactive HTML dashboard
python scripts/scan_trust.py --path . --html trust_audit_dashboard.html

# Export OASIS SARIF v2.1.0 for GitHub Code Scanning / IDE alerts
python scripts/scan_trust.py --path . --sarif trust_audit.sarif

# Export Shields.io-compatible SVG Trust Badge
python scripts/scan_trust.py --path . --badge trust_badge.svg

# Export machine-readable JSON data
python scripts/scan_trust.py --path . --json trust_audit_report.json
```

### 6. CI/CD Quality Gates (`--fail-under`, `--no-dark-patterns`)

Integrate automated trust verification into your GitHub Actions, GitLab CI, or deployment pipelines:

```bash
# Fail build with exit code 1 if trust score drops below threshold (e.g. 80.0)
python scripts/scan_trust.py --path . --fail-under 80.0

# Fail build immediately if any deceptive dark patterns are detected
python scripts/scan_trust.py --path . --no-dark-patterns

# Combine both gates for strict release enforcement
python scripts/scan_trust.py --path . --fail-under 85.0 --no-dark-patterns
```

### 7. Running the Automated Test Suite

The test suite covers all 10 anti-pattern detectors, multi-threaded codebase scanning, mock filtering, archetype scoring, automated remediation, and multi-format report generators:

```bash
python -m pytest tests/
```

To run lint checks:
```bash
flake8 --max-line-length=120
```

### Sample Terminal Output

```text
======================================================================
  ANTIGRAVITY WHITE-HAT TRUST & CREDIBILITY AUDIT REPORT
======================================================================
Target:       my-saas-platform (CODEBASE)
Timestamp:    2026-10-03T14:30:00+00:00
Archetype:    saas
White-Hat:    100% White-Hat Compliant (Zero Deceptive Patterns)
----------------------------------------------------------------------
Score:        86.4/100.0 [=========================-----] (Grade: A)
Signals:      20 Verified | Missing: 4 Recommended | Anti-Patterns: 0 Penalties
----------------------------------------------------------------------

CATEGORY PERFORMANCE:
  * Identity & Legitimacy          [#########.]  90.0%
  * Legal & Compliance             [##########] 100.0%
  * Security & Technical           [########..]  85.0%
  * Verifiable Social Proof        [#######...]  75.0%
  * Commercial Transparency        [########..]  85.0%
  * Support & Contactability       [#########.]  90.0%
  * Machine & Structured Data      [#######...]  75.0%

[+] TOP VERIFIED TRUST STRENGTHS (20):
  [OK] Verified: Physical Business Address Present (src/components/Footer.astro)
  [OK] Verified: Legal Entity Registration & Tax Identification (src/pages/legal.astro)
  [OK] Verified: Dedicated Privacy Policy Available (src/pages/privacy.astro)
  [OK] Verified: Terms of Service / Terms of Use Available (src/pages/terms.astro)
  [OK] Verified: RFC 9116 security.txt Disclosed (public/.well-known/security.txt)
  [OK] Verified: Verified Payment Gateway Badges (src/components/Pricing.astro)

[*] HIGH-PRIORITY TRUST RECOMMENDATIONS (3):
  [REC] [Machine & Structured Data] Missing: Schema.org Organization Entity Grounding
        Action: Embed a JSON-LD Organization block in your root layout header.
  [REC] [Security & Technical] Missing: Form Abuse Decoy Honeypot Protection
        Action: Insert an accessible, hidden decoy honeypot input in your contact forms.
  [REC] [Machine & Structured Data] Missing: AI Crawler Discovery Directives (llms.txt)
        Action: Provide a curated /llms.txt markdown file to ground AI search models.
======================================================================
```

---

## 🏛️ The 7 Pillars of White-Hat Trust & Archetype Weighting

The composite Trust Score is calculated using 7 core dimensions. Depending on the `--archetype` selected, the scoring engine recalibrates the relative weights:

| Pillar | General | SaaS | E-Commerce | Agency | Content | Open-Source | Key Verification Checkpoints |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **1. Identity & Legitimacy** | **18%** | 15% | 15% | 25% | 15% | 15% | Street address, business registry/tax ID, domain corporate email, executive leadership team. |
| **2. Legal & Compliance** | **18%** | 20% | 20% | 15% | 15% | 10% | Privacy policy, Terms of Service, refund/cancellation terms, cookie consent, TLS certificate. |
| **3. Security & Integrity** | **18%** | 20% | 20% | 10% | 10% | 25% | HTTPS enforcement, valid TLS cert, security headers (`HSTS`, `CSP`), RFC 9116 `security.txt`, honeypots. |
| **4. Verifiable Social Proof** | **16%** | 15% | 15% | 20% | 15% | 15% | 3rd-party review links (Trustpilot, G2), case studies, security certifications (SOC 2, ISO 27001). |
| **5. Commercial Transparency** | **12%** | 15% | 18% | 10% | 10% | 5% | Transparent pricing tables, money-back guarantees, zero pre-checked add-ons, self-serve cancellation. |
| **6. Support & Contactability** | **10%** | 10% | 7% | 12% | 15% | 10% | Multi-channel support (phone, email, live chat), response SLAs, searchable FAQ. |
| **7. Machine & Structured Data** | **8%** | 5% | 5% | 8% | 20% | 20% | Schema.org JSON-LD (`Organization`, `Product`, `FAQPage`), clean `robots.txt`, and modern `llms.txt`. |

---

## 🚫 Deceptive Anti-Patterns Detected

The scanner automatically flags and heavily penalizes predatory UX tactics across 10 critical anti-pattern vectors:

| ID | Anti-Pattern | Description | Penalty | White-Hat Remediation |
| :---: | :--- | :--- | :---: | :--- |
| **`AP-URG-01`** | **Deceptive Urgency** | Countdown timers restarting on reload or calculated dynamically via client JavaScript. | `-15 pts` | Use static, server-enforced promotion cutoffs with explicit dates (*"Offer ends Nov 14 at 11:59 PM EST"*). |
| **`AP-REV-01`** | **Fabricated Testimonials** | Static 5-star rating blocks with generic names, stock headshots, or fake `AggregateRating` schema. | `-20 pts` | Embed official 3rd-party widgets (Google, Trustpilot, G2) linking directly to live customer reviews. |
| **`AP-POP-01`** | **Fake Buyer Toasts** | Floating client-side notifications cycling simulated purchases (*"Sarah from Dallas just bought..."*). | `-15 pts` | Remove notification scripts. Display verified aggregate metrics (*"Trusted by 1,200+ organizations"*). |
| **`AP-SUB-01`** | **Negative Option Billing** | Pre-checked checkboxes for warranty add-ons, extra fees, or recurring membership renewals. | `-18 pts` | All optional charges and recurring terms must require affirmative, explicit opt-in (unchecked by default). |
| **`AP-FOR-01`** | **Roach Motel / Obstructed Cancellation** | Seamless 30-second online signup, but cancellation requires phone calls during limited hours. | `-20 pts` | Follow FTC Click-to-Cancel rules: cancellation must be as simple and self-serve as signup. |
| **`AP-GHO-01`** | **Ghost Entity Anonymity** | Accepting payments with zero physical location, no legal business entity, and only a free webmail form. | `-25 pts` | Disclose physical corporate address, registered agent jurisdiction, company registration ID, and domain email. |
| **`AP-SHA-01`** | **Confirmshaming** | Manipulative decline CTA copy intended to induce guilt (*"No thanks, I hate saving money"*). | `-10 pts` | Provide neutral, objective opt-out language (*"No thanks"*, *"Skip for now"*). |
| **`AP-STK-01`** | **Fake Scarcity / Artificial Stock** | Hardcoded client-side alerts claiming artificial stock limits (*"Only 2 items left at this price!"*). | `-12 pts` | Only display inventory notices if tied to live, real-time database stock levels. |
| **`AP-DRP-01`** | **Drip Pricing / Hidden Surcharges** | Concealing mandatory processing, handling, or administrative fees until the final checkout step. | `-15 pts` | Include all mandatory fees in the headline advertised price upfront. |
| **`AP-CKW-01`** | **Dark Cookie Wall / Asymmetric Consent** | Cookie banners with prominent "Accept All" buttons but missing, hidden, or buried "Reject" options. | `-12 pts` | Provide equal-prominence "Accept" and "Reject All" buttons on the first tier of the consent notice. |

---

## 📚 Reference Guides & Templates

The [`references/`](references/) directory provides in-depth documentation and implementation guides:

- **[Trust Heuristics Matrix](references/trust-heuristics.md):** Detailed scoring criteria, category breakdowns, and credibility vectors.
- **[Anti-Patterns & Dark UX Elimination](references/anti-patterns.md):** Catalogue of deceptive design patterns, regulatory enforcement risks, and white-hat alternatives.
- **[Schema.org Trust Templates](references/schema-trust-templates.md):** Production-ready JSON-LD snippets for `Organization`, `LocalBusiness`, `Product` (with verified `AggregateRating`), and `FAQPage`.
- **[Compliance & Credibility Checklists](references/compliance-checklists.md):** Sector-specific checklists for SaaS, E-Commerce, Professional Agencies, and Content Publishers.

---

## 🛠️ Actionable Quick-Start Snippets

### 1. Schema.org Organization JSON-LD

Place inside the `<head>` of your root layout:

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "Organization",
  "name": "Acme Innovations Inc.",
  "legalName": "Acme Innovations Incorporated",
  "url": "https://acme.example.com",
  "logo": "https://acme.example.com/logo.png",
  "address": {
    "@type": "PostalAddress",
    "streetAddress": "100 Innovation Way, Suite 400",
    "addressLocality": "Austin",
    "addressRegion": "TX",
    "postalCode": "78701",
    "addressCountry": "US"
  },
  "contactPoint": [{
    "@type": "ContactPoint",
    "telephone": "+1-800-555-0199",
    "contactType": "customer service",
    "availableLanguage": ["English"]
  }],
  "sameAs": [
    "https://www.linkedin.com/company/acme-innovations",
    "https://github.com/acme-innovations",
    "https://x.com/acmeinnovations"
  ]
}
</script>
```

### 2. RFC 9116 `security.txt`

Save as `public/.well-known/security.txt` (or generate automatically via `--fix`):

```text
Contact: mailto:security@example.com
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en
Canonical: https://example.com/.well-known/security.txt
Policy: https://example.com/security-policy
```

### 3. Modern Security Headers

Add to your server configuration (Cloudflare Pages `_headers`, Netlify `_headers`, or Nginx):

```text
/*
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```

### 4. Accessible Form Honeypot

Drop into contact or lead forms to block spam bots without disrupting real users:

```html
<!-- Visible to bots; hidden from real users and screen readers -->
<div style="position: absolute; left: -9999px; top: -9999px;" aria-hidden="true">
  <label for="company_fax_number">Do not fill this field</label>
  <input type="text" id="company_fax_number" name="company_fax_number" tabindex="-1" autocomplete="off" />
</div>
```

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
