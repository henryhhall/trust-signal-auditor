# White-Hat Trust Heuristics & Scoring Matrix

Trust is the foundation of user conversion, retention, and brand equity. In contrast to temporary black-hat tricks (fake countdown timers, fabricated reviews, roach-motel cancellations), genuine white-hat trust signals deliver compounding credibility.

---

## The 7 Trust Vectors

### 1. Identity & Corporate Legitimacy (Weight: 18%)
Users must know who is legally and physically responsible for the service.
- **Physical Street Address**: Proves tangible existence. Remote companies should disclose headquarters jurisdiction or registered corporate agent address.
- **Company Registration / VAT / EIN**: Anchors business legitimacy in government registries.
- **Domain-Matched Corporate Email**: Contact emails must match the root domain (`contact@company.com`). Generic webmail (`@gmail.com`) damages institutional credibility.
- **Real Team & Leadership**: Transparent "About Us" page with real photos, executive biographies, and external links to verified LinkedIn profiles.
- **E-E-A-T Authorship**: Explicit author bylines, credentials, and last-updated timestamps on editorial content.

### 2. Legal & Privacy Compliance (Weight: 18%)
Demonstrates respect for consumer rights and statutory regulations.
- **Privacy Policy**: Plainly discloses data collection, retention, third-party processors, and GDPR/CCPA consumer rights.
- **Terms of Service**: Mutual contractual expectations, liability limits, and dispute resolution terms.
- **Refund & Cancellation Policy**: Stated timelines, conditions, and step-by-step return procedures with zero hidden clauses.
- **Cookie Consent Banner**: Honest cookie notification allowing granular opt-in prior to activating tracking pixels.
- **RFC 9116 `security.txt`**: Standardized vulnerability disclosure policy at `/.well-known/security.txt`.
- **Active Legal Link Resolution**: Legal links resolve with HTTP 200 rather than placeholder `#` or 404 errors.

### 3. Security & Technical Integrity (Weight: 18%)
Technical defense-in-depth visible to browsers and users.
- **HTTPS Enforcement**: TLS 1.3 encryption, automatic HTTP-to-HTTPS 301 redirects, and zero mixed-content warnings.
- **Valid Production TLS Certificate**: Valid accredited CA certificate with >14 days remaining before expiration.
- **Modern Security Headers**:
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
  - `Content-Security-Policy: default-src 'self' ...`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: SAMEORIGIN` or `DENY`
  - `Referrer-Policy: strict-origin-when-cross-origin`
- **Recognized Payment Badges**: Authentic Stripe, PayPal, Apple Pay logos with PCI-DSS Level 1 compliance notices.
- **Form Abuse & Bot Protection**: Hidden honeypot trap inputs and privacy-first CAPTCHA alternatives (Cloudflare Turnstile).

### 4. Verifiable Social Proof (Weight: 16%)
Third-party validated proof without self-fabricated claims.
- **3rd-Party Review Platform Widgets**: Embedded or linked profiles from Trustpilot, Google Business, G2, Capterra, BBB, or Clutch.
- **Attributed Case Studies**: Named customer quotes with real titles, companies, and measurable results.
- **Accredited Certifications**: SOC 2 Type II, ISO 27001, HIPAA, or BBB Accredited seals with live verification links.
- **Press & Media Mentions**: Direct hyperlinks to third-party press articles rather than static unlinked logos.

### 5. Commercial Transparency (Weight: 12%)
Unambiguous, honest financial relationships.
- **Explicit Pricing Tables**: Visible currency, itemized tier features, and clear billing intervals (monthly vs annual).
- **Money-Back Guarantee**: Stated guarantee duration and claim instructions in plain English.
- **Zero Sneak-In Costs**: No pre-checked checkboxes for warranties, recurring clubs, or add-ons.

### 6. Direct Support & Contactability (Weight: 10%)
Accessible channels indicating human responsiveness.
- **Multi-Channel Contact**: At least two direct contact methods (telephone, corporate email, live chat, or ticketing).
- **Stated Support SLAs**: Clear expectations on reply turnaround times (e.g., "Replies within 2 hours").
- **Knowledge Base & FAQ**: Comprehensive pre-sale and post-sale question answering.

### 7. Machine & Semantic Structured Data (Weight: 8%)
Grounding knowledge graph entities for search engines and AI agents.
- **Schema.org JSON-LD**: `Organization`, `LocalBusiness`, `PostalAddress`, `ContactPoint`, and `sameAs`.
- **Crawler Directives**: Clean `robots.txt` and informational `llms.txt`.

---

## 🏛️ Business Archetype Weighting Matrix

Credibility priorities shift across different business models. The auditor adjusts category weights dynamically via `--archetype`:

| Category | General | SaaS | E-Commerce | Agency | Content | Open Source |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Security & Technical** | 18% | **24%** | 20% | 10% | 15% | **25%** |
| **Legal & Compliance** | 18% | 20% | 18% | 14% | 20% | **25%** |
| **Identity & Legitimacy** | 18% | 6% | 6% | **25%** | **25%** | 15% |
| **Verifiable Social Proof**| 16% | 16% | 20% | **25%** | 12% | 10% |
| **Commercial Transparency**| 12% | 10% | **22%** | 5% | 5% | 0% |
| **Support & Contact** | 10% | 16% | 10% | 16% | 5% | 5% |
| **Machine & Semantic Data**| 8% | 8% | 4% | 5% | 18% | 20% |
