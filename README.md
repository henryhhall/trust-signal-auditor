# 🛡️ Trust Signal & Credibility Auditor

[![Antigravity Skill](https://img.shields.io/badge/Antigravity-Skill-4285F4?style=flat-square&logo=google)](https://github.com/henryhhall/trust-signal-auditor)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg?style=flat-square)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![White-Hat Covenant](https://img.shields.io/badge/White--Hat-Strict-brightgreen.svg?style=flat-square)](#-the-white-hat-covenant)
[![Zero Deception](https://img.shields.io/badge/Dark%20Patterns-Zero%20Tolerance-red.svg?style=flat-square)](#-deceptive-anti-patterns-detected)

An enterprise-grade **Antigravity Skill** and standalone **Trust & Credibility Scanner** designed for autonomous AI agents, growth architects, and full-stack developers.

**Trust Signal & Credibility Auditor** evaluates websites and codebases for genuine, white-hat trust vectors that build enduring customer confidence, maximize legitimate conversion rates, and ground AI search engines (GEO / E-E-A-T)—while detecting and penalizing deceptive dark patterns (fake countdown timers, unverified reviews, fabricated purchase toasts, and roach-motel cancellations).

---

## 📑 Table of Contents

- [The White-Hat Covenant](#-the-white-hat-covenant)
- [Key Features](#-key-features)
- [Repository Structure](#-repository-structure)
- [Installation & Setup](#-installation--setup)
  - [Option A: Global Antigravity Skill (Recommended)](#option-a-global-antigravity-skill-recommended)
  - [Option B: Workspace-Level Skill](#option-b-workspace-level-skill)
  - [Option C: Standalone CLI Tool (No Agent Required)](#option-c-standalone-cli-tool-no-agent-required)
- [How to Use with Antigravity](#-how-to-use-with-antigravity)
- [CLI Scanner (`scripts/scan_trust.py`)](#-cli-scanner-scriptsscan_trustpy)
  - [Local Codebase Scan](#1-local-codebase-scan)
  - [Live URL Scan](#2-live-url-scan)
  - [Exporting Reports (Markdown & JSON)](#3-exporting-reports-markdown--json)
  - [Sample Terminal Output](#sample-terminal-output)
- [The 7 Pillars of White-Hat Trust](#-the-7-pillars-of-white-hat-trust)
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

Trust cannot be faked, manufactured, or simulated. In contrast to temporary black-hat tricks that cause high chargeback rates and invite regulatory enforcement (FTC Act Section 5, EU Unfair Commercial Practices Directive), genuine white-hat credibility produces compounding brand equity.

The auditor operates under a non-negotiable standard:
1. **Strictly White-Hat:** Credibility must be earned, transparent, and verifiable by third parties.
2. **Zero Tolerance for Deceptive Tactics:** Immediate penalties for artificial urgency timers, unverified star ratings, fake buyer notifications, pre-checked opt-ins, and obstructed cancellations.

---

## ✨ Key Features

- **Autonomous Agent Orchestration (`SKILL.md`):** Equips Google Antigravity agents with rigorous heuristics to inspect templates, configs, headers, and DOM elements automatically.
- **Dual-Mode Scanning Engine:**
  - **Local Codebase Scanner:** Traverses templates and components (`.astro`, `.tsx`, `.jsx`, `.html`, `.vue`, `.svelte`, `.php`, `.md`) to detect addresses, legal policies, payment seals, honeypots, and Schema structured data.
  - **Live URL Scanner:** Inspects live domains over HTTP/HTTPS for SSL/TLS enforcement, modern security headers (`HSTS`, `CSP`, `X-Frame-Options`), `/.well-known/security.txt`, live DOM elements, and crawler directives (`robots.txt`, `llms.txt`).
- **Dark Pattern Elimination:** Identifies deceptive JavaScript countdown scripts (`sessionStorage`, `Date.now()`), randomized buyer notification toasts, and hidden recurring fees.
- **0–100 Credibility Scorecard:** Evaluates 7 weighted dimensions and issues letter grades (`A+` to `F`), White-Hat compliance status, and granular category breakdowns.
- **Multi-Format Reporting:** Renders clean, colorized, ASCII-safe terminal summaries for Windows PowerShell, rich GitHub-Flavored Markdown reports, and structured JSON for CI/CD pipelines.
- **Production-Ready Remediation:** Supplies drop-in Schema.org JSON-LD snippets, RFC 9116 security policies, server security headers, and accessible bot defense inputs.

---

## 📁 Repository Structure

```text
trust-signal-auditor/
├── SKILL.md                          # Antigravity agent definition & scoring rules
├── README.md                         # Repository documentation & user guide
├── scripts/
│   └── scan_trust.py                 # Multi-mode CLI tool (Local codebase & Live URL)
├── trust_engine/                     # Core Python audit engine (PEP 8 compliant)
│   ├── __init__.py                   # Package exports
│   ├── models.py                     # Data models (TrustFinding, TrustScore, etc.)
│   ├── heuristics.py                 # Master catalogue of trust rules & weights
│   ├── code_scanner.py               # Static template & codebase scanner
│   ├── url_scanner.py                # Live URL, TLS, headers & DOM crawler
│   ├── dark_pattern_detector.py      # Deceptive anti-pattern analysis engine
│   └── report_generator.py           # Terminal, Markdown, and JSON report renderers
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
- Python packages: `requests`, `beautifulsoup4`, `colorama`

Install dependencies:
```bash
pip install requests beautifulsoup4 colorama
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

## 🤖 How to Use with Antigravity

When running inside Antigravity, the skill activates automatically when you ask trust, credibility, or dark pattern questions.

### Natural Language Prompts
- *"Audit this website's trust signals and check for missing credibility factors."*
- *"Scan our checkout flow and landing page for deceptive dark patterns."*
- *"Audit the live URL https://example.com for HTTPS headers, legal compliance, and trust score."*
- *"Check if our SaaS landing page complies with FTC click-to-cancel and honest pricing standards."*
- *"Review our Astro site for Schema.org organization markup and trust badges."*

### Slash Command
```text
/trust-audit
```

### Typical Agent Audit Workflow
1. **Target Discovery:** Determines whether the target is a local repository or a live URL endpoint.
2. **Scanner Execution:** Invokes `scripts/scan_trust.py` to evaluate all 7 trust dimensions.
3. **Anti-Pattern Inspection:** Searches for artificial urgency, unlinked testimonials, and deceptive upsells.
4. **Score Calculation:** Computes the composite 0–100 score and assigns a letter grade (`A+` to `F`).
5. **Remediation Plan:** Generates prioritized code fixes (Schema.org JSON-LD, RFC 9116 `security.txt`, security headers, honeypots).

---

## 🔍 CLI Scanner (`scripts/scan_trust.py`)

The scanner supports both local codebases and remote live URLs. It is 100% self-contained within this repository.

> **Path Note**: The examples below assume you are running from within the `trust-signal-auditor` directory (`python scripts/scan_trust.py`). If installed as an Antigravity skill:
> - **Global install**: `python "$HOME/.gemini/config/skills/trust-signal-auditor/scripts/scan_trust.py" ...`
> - **Workspace install**: `python .agents/skills/trust-signal-auditor/scripts/scan_trust.py ...`

### 1. Local Codebase Scan

Scans template files (`.html`, `.jsx`, `.tsx`, `.astro`, `.vue`, `.svelte`, `.php`), markdown files, and configurations while automatically skipping build directories (`node_modules`, `.git`, `dist`, `.next`, etc.):

```bash
# Scan a specific directory
python scripts/scan_trust.py --path /path/to/your/project

# Scan the current working directory
python scripts/scan_trust.py --path .
```

### 2. Live URL Scan

Fetches the target URL, tests TLS encryption, inspects response headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`), verifies `/.well-known/security.txt`, checks `robots.txt` and `llms.txt`, and parses DOM elements:

```bash
python scripts/scan_trust.py --url https://example.com
```

### 3. Exporting Reports (Markdown & JSON)

Generate reports for client deliverables, PR reviews, or CI/CD pipelines:

```bash
# Export GitHub-Flavored Markdown report
python scripts/scan_trust.py --path . --output trust_audit_report.md

# Export machine-readable JSON data
python scripts/scan_trust.py --path . --json trust_audit_report.json

# Audit a live URL and export both formats
python scripts/scan_trust.py --url https://example.com -o report.md --json report.json
```

### Sample Terminal Output

```text
======================================================================
  ANTIGRAVITY WHITE-HAT TRUST & CREDIBILITY AUDIT REPORT
======================================================================
Target:       my-saas-platform (CODEBASE)
Timestamp:    2026-09-27T21:53:31.044683+00:00
White-Hat:    100% White-Hat Compliant (Zero Deceptive Patterns)
----------------------------------------------------------------------
Score:        84.5/100.0 [=========================-----] (Grade: A)
Signals:      19 Verified | Missing: 5 Recommended | Anti-Patterns: 0 Penalties
----------------------------------------------------------------------

CATEGORY PERFORMANCE:
  * Identity & Legitimacy          [#########.]  90.0%
  * Legal & Compliance             [##########] 100.0%
  * Security & Technical           [########..]  80.0%
  * Verifiable Social Proof        [#######...]  75.0%
  * Commercial Transparency        [########..]  85.0%
  * Support & Contactability       [#########.]  90.0%
  * Machine & Structured Data      [#######...]  72.0%

[+] TOP VERIFIED TRUST STRENGTHS (19):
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

## 🏛️ The 7 Pillars of White-Hat Trust

The composite Trust Score is calculated using 7 weighted categories:

| Pillar | Weight | Key Verification Checkpoints |
| :--- | :---: | :--- |
| **1. Identity & Legitimacy** | **18%** | Physical street address, company registration / VAT / EIN, domain-matched corporate email, executive leadership profiles with LinkedIn links, editorial author credentials. |
| **2. Legal & Compliance** | **18%** | Dedicated Privacy Policy (GDPR/CCPA compliant), Terms of Service, plain-English Refund & Cancellation Policy, granular cookie consent, RFC 9116 `security.txt`. |
| **3. Security & Integrity** | **18%** | Enforced HTTPS with 301 redirects, modern HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`), recognized payment gateway badges (Stripe, PayPal, PCI-DSS), bot honeypots / Turnstile. |
| **4. Verifiable Social Proof** | **16%** | 3rd-party review platform widgets (Trustpilot, Google Business, G2, Capterra) linking to external profiles, attributed case studies with named clients, accredited certification seals (SOC 2, ISO 27001). |
| **5. Commercial Transparency** | **12%** | Explicit pricing tables stating currency and billing intervals, plain-English money-back guarantees, zero pre-checked checkout add-ons, transparent renewal terms. |
| **6. Support & Contactability** | **10%** | Multi-channel direct contact (phone, corporate email, live chat), published support turnaround SLAs (e.g. "Replies within 2 hours"), searchable pre-sale FAQ. |
| **7. Machine & Structured Data** | **8%** | Schema.org JSON-LD (`Organization`, `LocalBusiness`, `PostalAddress`, `ContactPoint`), clean `robots.txt`, and modern `llms.txt` for AI agent grounding. |

---

## 🚫 Deceptive Anti-Patterns Detected

The scanner automatically flags and penalizes predatory UX tactics:

| ID | Anti-Pattern | Description | Penalty | White-Hat Remediation |
| :---: | :--- | :--- | :---: | :--- |
| **`AP-URG-01`** | **Deceptive Urgency** | Countdown timers that restart on reload or calculate deadlines dynamically via client JavaScript. | `-15 pts` | Use static, server-enforced promotion cutoffs with explicit dates (*"Offer ends Friday, Nov 14 at 11:59 PM EST"*). |
| **`AP-REV-01`** | **Fabricated Testimonials** | Static 5-star rating blocks with generic names, stock headshots, or fake `AggregateRating` schema. | `-20 pts` | Embed official 3rd-party widgets (Google, Trustpilot, G2) linking directly to live customer reviews. |
| **`AP-POP-01`** | **Fake Buyer Toasts** | Floating client-side notifications cycling simulated purchases (*"Sarah from Dallas just bought..."*). | `-15 pts` | Remove notification scripts. Display verified aggregate metrics (*"Trusted by 1,200+ organizations"*). |
| **`AP-SUB-01`** | **Negative Option Billing** | Pre-checked checkboxes for warranty add-ons, extra fees, or recurring membership renewals. | `-18 pts` | All optional charges and recurring terms must require affirmative, explicit opt-in (unchecked by default). |
| **`AP-FOR-01`** | **Roach Motel / Forced Phone Cancellation** | Seamless 30-second online signup, but cancellation requires phone calls during limited hours. | `-20 pts` | Follow FTC Click-to-Cancel rules: cancellation must be as simple and self-serve as signup. |
| **`AP-GHO-01`** | **Ghost Entity Anonymity** | Accepting payments with zero physical location, no legal business entity, and only a free webmail form. | `-25 pts` | Disclose physical corporate address, registered agent jurisdiction, company registration ID, and domain email. |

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

Save as `public/.well-known/security.txt`:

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
