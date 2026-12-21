# White-Hat Trust Heuristics & Scoring Matrix (v3.0)

Trust is the foundation of user conversion, retention, and brand equity. In contrast to temporary black-hat tricks (fake countdown timers, fabricated reviews, roach-motel cancellations), genuine white-hat trust signals deliver compounding credibility.

---

## The 7 Trust Vectors (32 Rules)

Live-only rules marked `[LIVE]` are automatically excluded from the denominator during static local codebase scans so repositories are scored fairly.

### 1. Identity & Legitimacy (Default Weight: 18%)
- **`TR-ID-01` Physical Street Address**: Clear street address, PO Box, or City/State/ZIP in footer or Contact page.
- **`TR-ID-02` Legal Entity Registration / Tax ID / License**: Company registration number, VAT ID, EIN, NMLS, or state professional license.
- **`TR-ID-03` Domain-Matched Corporate Email**: Branded domain email (`contact@company.com`), never consumer webmail (`@gmail.com`).
- **`TR-ID-04` Verifiable Team & Leadership**: Real leadership/team pages and verifiable LinkedIn profiles.
- **`TR-ID-05` Content Authorship & E-E-A-T**: Author bylines, `rel="author"`, `<meta name="author">`, `Article` author schema, and review/update dates.
- **`TR-ID-06` `[LIVE]` DNS Email Authentication (SPF & DMARC)**: Published `v=spf1` and `_dmarc` `v=DMARC1` records (flags monitor-only `p=none` and newly registered domains `< 90` days via RDAP).

### 2. Legal & Compliance (Default Weight: 18%)
- **`TR-LEG-01` Dedicated Privacy Policy**: Discloses data collection, retention, third-party processors, and GDPR/CCPA/state privacy rights.
- **`TR-LEG-02` Terms of Service / Terms of Use**: Mutual contractual expectations, liability limits, and governing jurisdiction.
- **`TR-LEG-03` Refund & Cancellation Policy**: Plain-English return windows, cancellation instructions, and turnaround times.
- **`TR-LEG-04` Cookie Consent Transparency**: Honest consent mechanism respecting user choice before firing non-essential pixels.
- **`TR-LEG-05` RFC 9116 `security.txt` / `SECURITY.md`**: Valid vulnerability disclosure file with a non-expired `Expires:` timestamp.
- **`TR-LEG-06` `[LIVE]` Active Legal Policy Resolution**: Legal links return HTTP 200 (tested with `HEAD` -> `GET` fallback).

### 3. Security & Technical Integrity (Default Weight: 18%)
- **`TR-SEC-01` `[LIVE]` HTTPS Transport Enforcement**: Site served strictly over HTTPS.
- **`TR-SEC-02` Modern HTTP Security Headers**: Presence AND directive strength of HSTS (`max-age >= 180d`), CSP (flagging `*` / `'unsafe-eval'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and secure cookie flags.
- **`TR-SEC-03` Secure Payment Gateway Badges**: Recognizable Stripe, PayPal, Apple Pay, or PCI-DSS notices in checkout UI.
- **`TR-SEC-04` Form Abuse & Bot Defense**: Dedicated form honeypot inputs or privacy-first verification (Cloudflare Turnstile, ALTCHA, hCaptcha, reCAPTCHA).
- **`TR-SEC-05` `[LIVE]` Valid Production TLS Certificate**: Socket-verified unexpired CA certificate (>14 days remaining) over modern TLS.
- **`TR-SEC-06` `[LIVE]` Zero Mixed Content & Clean HTTPS**: Zero insecure `http://` subresources loaded on HTTPS pages.

### 4. Verifiable Social Proof (Default Weight: 16%)
- **`TR-SOC-01` Verifiable 3rd-Party Reviews**: Links/widgets to live external profiles (Trustpilot, Google Business/Maps, G2, Capterra, BBB, Clutch, Yotpo, Judge.me).
- **`TR-SOC-02` Attributed Case Studies & Testimonials**: Dedicated case studies or attributed quotes with real names, titles, and organizations.
- **`TR-SOC-03` Accredited Certifications & Seals**: SOC 2, ISO 27001, HIPAA, PCI-DSS, FedRAMP, or BBB Accredited seals.

### 5. Commercial Transparency (Default Weight: 12%)
- **`TR-COM-01` Explicit Pricing Details**: Visible currency, billing cadence (monthly/annual), and tier inclusions.
- **`TR-COM-02` Plain-English Money-Back Guarantee**: Clear satisfaction/refund guarantee terms.
- **`TR-COM-03` Clean Opt-In Compliance**: Forms and checkout flows contain zero pre-checked add-ons or hidden billing traps.

### 6. Direct Support & Contactability (Default Weight: 10%)
- **`TR-SUP-01` Multi-Channel Direct Contact**: At least two direct channels (`tel:` and `mailto:`, live chat, or portal).
- **`TR-SUP-02` Stated Support Response SLAs**: Clear turnaround expectations (e.g., "Replies within 2 business hours").
- **`TR-SUP-03` FAQ / Self-Service Knowledge Base**: Dedicated `/faq`, `/help-center`, `/docs`, or `FAQPage` structured data.

### 7. Machine & Semantic Structured Data (Default Weight: 8%)
- **`TR-SEM-01` Schema.org Entity Markup**: `Organization`, `LocalBusiness`, or vertical subtypes (`InsuranceAgency`, `LegalService`, `MedicalBusiness`, etc.) — including `@graph` arrays.
- **`TR-SEM-02` PostalAddress & ContactPoint Markup**: Structured address and telephone/contact points (cross-checked for NAP consistency).
- **`TR-SEM-03` `sameAs` Entity Grounding**: Verified social and registry profiles linked inside JSON-LD.
- **`TR-SEM-04` Crawler Directives (`robots.txt` & `llms.txt`)**: Transparent directives for web and AI crawlers.
- **`TR-SEM-05` AI Transparency & Rich Grounding**: Substantive `llms.txt` index, interconnected `@graph` JSON-LD, or explicit AI usage/C2PA disclosure.

---

## Business Archetype Weighting Matrix (9 Profiles)

Pass `--archetype <name>` to tailor pillar weights to the business model (each row sums to 100%):

| Archetype | Identity | Legal | Security | Social Proof | Commercial | Support | Semantic |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `general` | 18% | 18% | 18% | 16% | 12% | 10% | 8% |
| `saas` | 6% | 20% | **24%** | 16% | 10% | 16% | 8% |
| `ecommerce` | 6% | 18% | 20% | 20% | **22%** | 10% | 4% |
| `agency` | **25%** | 14% | 10% | **25%** | 5% | 16% | 5% |
| `content` | **25%** | 20% | 15% | 12% | 5% | 5% | 18% |
| `opensource` | 15% | **25%** | **25%** | 10% | 0% | 5% | 20% |
| `local_service` | **26%** | 12% | 10% | 22% | 4% | 18% | 8% |
| `finance_insurance` | 20% | **24%** | **24%** | 12% | 6% | 10% | 4% |
| `healthcare` | 22% | **26%** | **24%** | 8% | 2% | 12% | 6% |
