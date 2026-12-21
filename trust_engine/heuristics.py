"""Heuristic definitions, rule scoring matrices, and trust benchmarks.

This module houses the master catalogue of white-hat trust rules, deceptive
anti-patterns, rule execution scopes, and archetype weighting matrices used
during website and codebase audits. All code strictly follows PEP 8 guidelines.
"""

from typing import Any, Dict

from trust_engine.models import (
    FindingSeverity,
    FindingType,
    RuleScope,
    TrustArchetype,
    TrustCategory,
)

# Weights assigned to each category when calculating the total composite score
CATEGORY_WEIGHTS: Dict[TrustCategory, float] = {
    TrustCategory.IDENTITY: 0.18,
    TrustCategory.LEGAL: 0.18,
    TrustCategory.SECURITY: 0.18,
    TrustCategory.SOCIAL_PROOF: 0.16,
    TrustCategory.COMMERCIAL: 0.12,
    TrustCategory.SUPPORT: 0.10,
    TrustCategory.SEMANTIC: 0.08,
}

# Archetype-tailored category weight profiles (each sums strictly to 1.0)
ARCHETYPE_WEIGHTS: Dict[TrustArchetype, Dict[TrustCategory, float]] = {
    TrustArchetype.GENERAL: CATEGORY_WEIGHTS,
    TrustArchetype.SAAS: {
        TrustCategory.SECURITY: 0.24,
        TrustCategory.LEGAL: 0.20,
        TrustCategory.SUPPORT: 0.16,
        TrustCategory.SOCIAL_PROOF: 0.16,
        TrustCategory.COMMERCIAL: 0.10,
        TrustCategory.SEMANTIC: 0.08,
        TrustCategory.IDENTITY: 0.06,
    },
    TrustArchetype.ECOMMERCE: {
        TrustCategory.COMMERCIAL: 0.22,
        TrustCategory.SECURITY: 0.20,
        TrustCategory.SOCIAL_PROOF: 0.20,
        TrustCategory.LEGAL: 0.18,
        TrustCategory.SUPPORT: 0.10,
        TrustCategory.IDENTITY: 0.06,
        TrustCategory.SEMANTIC: 0.04,
    },
    TrustArchetype.AGENCY: {
        TrustCategory.IDENTITY: 0.25,
        TrustCategory.SOCIAL_PROOF: 0.25,
        TrustCategory.SUPPORT: 0.16,
        TrustCategory.LEGAL: 0.14,
        TrustCategory.SECURITY: 0.10,
        TrustCategory.COMMERCIAL: 0.05,
        TrustCategory.SEMANTIC: 0.05,
    },
    TrustArchetype.CONTENT: {
        TrustCategory.IDENTITY: 0.25,
        TrustCategory.LEGAL: 0.20,
        TrustCategory.SEMANTIC: 0.18,
        TrustCategory.SECURITY: 0.15,
        TrustCategory.SOCIAL_PROOF: 0.12,
        TrustCategory.SUPPORT: 0.05,
        TrustCategory.COMMERCIAL: 0.05,
    },
    TrustArchetype.OPEN_SOURCE: {
        TrustCategory.LEGAL: 0.25,
        TrustCategory.SECURITY: 0.25,
        TrustCategory.SEMANTIC: 0.20,
        TrustCategory.IDENTITY: 0.15,
        TrustCategory.SOCIAL_PROOF: 0.10,
        TrustCategory.SUPPORT: 0.05,
        TrustCategory.COMMERCIAL: 0.00,
    },
    TrustArchetype.LOCAL_SERVICE: {
        TrustCategory.IDENTITY: 0.26,
        TrustCategory.SOCIAL_PROOF: 0.22,
        TrustCategory.SUPPORT: 0.18,
        TrustCategory.LEGAL: 0.12,
        TrustCategory.SECURITY: 0.10,
        TrustCategory.SEMANTIC: 0.08,
        TrustCategory.COMMERCIAL: 0.04,
    },
    TrustArchetype.FINANCE_INSURANCE: {
        TrustCategory.LEGAL: 0.24,
        TrustCategory.SECURITY: 0.24,
        TrustCategory.IDENTITY: 0.20,
        TrustCategory.SOCIAL_PROOF: 0.12,
        TrustCategory.SUPPORT: 0.10,
        TrustCategory.COMMERCIAL: 0.06,
        TrustCategory.SEMANTIC: 0.04,
    },
    TrustArchetype.HEALTHCARE: {
        TrustCategory.LEGAL: 0.26,
        TrustCategory.SECURITY: 0.24,
        TrustCategory.IDENTITY: 0.22,
        TrustCategory.SUPPORT: 0.12,
        TrustCategory.SOCIAL_PROOF: 0.08,
        TrustCategory.SEMANTIC: 0.06,
        TrustCategory.COMMERCIAL: 0.02,
    },
}

# Master catalogue of white-hat trust rules
TRUST_RULES: Dict[str, Dict[str, Any]] = {
    # -------------------------------------------------------------------------
    # 1. Identity & Legitimacy
    # -------------------------------------------------------------------------
    "TR-ID-01": {
        "title": "Physical Business Address Present",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Clear physical street address displayed in the footer or contact "
            "page confirms the enterprise exists as a verifiable entity in the "
            "physical world."
        ),
        "recommendation": (
            "Display your registered legal entity street address in the site "
            "footer and Contact page. If a remote organization, disclose the "
            "registered headquarters or registered agent jurisdiction."
        ),
    },
    "TR-ID-02": {
        "title": "Legal Entity Registration & Tax Identification",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 20.0,
        "description": (
            "Displaying an official company registration number, VAT ID, EIN, "
            "or state professional license anchors brand legitimacy."
        ),
        "recommendation": (
            "Add registered corporate details (e.g., 'Company No. XXXXXXXX', "
            "'EIN / VAT ID', or state license number) to the footer or Legal notice page."
        ),
    },
    "TR-ID-03": {
        "title": "Domain-Matched Official Email Address",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 20.0,
        "description": (
            "Using a domain-matched corporate email (e.g. contact@yourdomain.com) "
            "rather than free consumer webmail (e.g. gmail.com) confirms "
            "domain control and professional operation."
        ),
        "recommendation": (
            "Replace generic free email addresses on public contact links with "
            "authenticated custom domain mailboxes."
        ),
    },
    "TR-ID-04": {
        "title": "Verifiable Team & Leadership Profiles",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 20.0,
        "description": (
            "An About page showcasing real executives and team members with "
            "authentic bios and LinkedIn profiles eliminates faceless anonymity."
        ),
        "recommendation": (
            "Include an 'About Us' or 'Leadership' section with real team "
            "photographs, bios, and links to professional profiles (e.g., LinkedIn)."
        ),
    },
    "TR-ID-05": {
        "title": "Content Authorship & E-E-A-T Disclosures",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.LOW,
        "scope": RuleScope.BOTH,
        "points": 15.0,
        "description": (
            "Clear author bylines, expert credentials, publication dates, and "
            "editorial review notices signal trustworthiness for informational content."
        ),
        "recommendation": (
            "Add author bylines, credentials, and last-updated timestamps to "
            "articles, guides, and documentation."
        ),
    },
    "TR-ID-06": {
        "title": "DNS Email Authentication (SPF & DMARC)",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.LIVE_URL,
        "points": 15.0,
        "description": (
            "Publishing SPF and DMARC DNS TXT records prevents phishing actors "
            "from spoofing the organization's official domain in customer emails."
        ),
        "recommendation": (
            "Publish a valid SPF record (v=spf1 ...) and a DMARC record at "
            "_dmarc.yourdomain.com enforcing p=quarantine or p=reject."
        ),
    },
    # -------------------------------------------------------------------------
    # 2. Legal & Compliance
    # -------------------------------------------------------------------------
    "TR-LEG-01": {
        "title": "Dedicated Privacy Policy Available",
        "category": TrustCategory.LEGAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.CRITICAL,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "A comprehensive privacy policy disclosing data collection, cookie "
            "usage, third-party processors, and GDPR/CCPA rights is mandatory "
            "for consumer trust and legal compliance."
        ),
        "recommendation": (
            "Link a dedicated, clear, and up-to-date Privacy Policy page in "
            "the primary navigation footer."
        ),
    },
    "TR-LEG-02": {
        "title": "Terms of Service / Terms of Use Available",
        "category": TrustCategory.LEGAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Clear Terms of Service establish mutual contractual expectations, "
            "liability limits, and governing jurisdiction."
        ),
        "recommendation": (
            "Provide an easily accessible Terms of Service link in the footer "
            "and during customer sign-up / purchase checkout."
        ),
    },
    "TR-LEG-03": {
        "title": "Transparent Refund & Cancellation Policy",
        "category": TrustCategory.LEGAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Disclosing refund terms, cancellation steps, and timelines in plain "
            "language directly dissolves buyer skepticism before purchase."
        ),
        "recommendation": (
            "Publish a dedicated Refund and Cancellation Policy stating exact "
            "eligibility windows, return procedures, and turnaround times."
        ),
    },
    "TR-LEG-04": {
        "title": "Cookie Consent & Tracking Transparency",
        "category": TrustCategory.LEGAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 15.0,
        "description": (
            "Informing users about tracking cookies with an honest consent "
            "banner respecting user choice satisfies ePrivacy and builds trust."
        ),
        "recommendation": (
            "Deploy a cookie consent mechanism that allows granular opt-in "
            "before firing non-essential analytics or advertising pixels."
        ),
    },
    "TR-LEG-05": {
        "title": "Security Vulnerability Disclosure (security.txt)",
        "category": TrustCategory.LEGAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.LOW,
        "scope": RuleScope.BOTH,
        "points": 10.0,
        "description": (
            "Hosting an unexpired RFC 9116 compliant security.txt (or SECURITY.md) "
            "signals that the organization welcomes responsible vulnerability reports."
        ),
        "recommendation": (
            "Publish a /.well-known/security.txt file declaring contact info, "
            "a future Expires timestamp, and your vulnerability disclosure policy."
        ),
    },
    "TR-LEG-06": {
        "title": "Verifiable Active Legal Policies (No Broken Links)",
        "category": TrustCategory.LEGAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.LIVE_URL,
        "points": 20.0,
        "description": (
            "Legal policy links resolve with HTTP 200 rather than placeholder "
            "anchors or 404/500 dead links."
        ),
        "recommendation": (
            "Ensure all footer and checkout policy links point to active, published pages."
        ),
    },
    # -------------------------------------------------------------------------
    # 3. Security & Technical Integrity
    # -------------------------------------------------------------------------
    "TR-SEC-01": {
        "title": "HTTPS & Transport Encryption Enforcement",
        "category": TrustCategory.SECURITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.CRITICAL,
        "scope": RuleScope.LIVE_URL,
        "points": 30.0,
        "description": (
            "Ensuring all connections and sub-resources use TLS encryption "
            "protects user data integrity and displays the browser security badge."
        ),
        "recommendation": (
            "Enforce HTTPS across all pages and redirect all HTTP traffic. "
            "Eliminate any mixed-content resources."
        ),
    },
    "TR-SEC-02": {
        "title": "Modern HTTP Security Headers",
        "category": TrustCategory.SECURITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Headers such as HSTS, Content-Security-Policy, X-Frame-Options, "
            "X-Content-Type-Options, and Referrer-Policy demonstrate rigorous engineering."
        ),
        "recommendation": (
            "Configure Strict-Transport-Security, Content-Security-Policy, "
            "X-Content-Type-Options: nosniff, and X-Frame-Options: DENY or "
            "SAMEORIGIN on web server responses."
        ),
    },
    "TR-SEC-03": {
        "title": "Secure Payment Gateway Trust Badges",
        "category": TrustCategory.SECURITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Displaying recognizable, authentic payment provider badges (Stripe, "
            "PayPal, Apple Pay) reassures customers during financial checkout."
        ),
        "recommendation": (
            "Show legitimate payment provider logos and state PCI-DSS compliant "
            "checkout processing clearly near payment action buttons."
        ),
    },
    "TR-SEC-04": {
        "title": "Form Abuse & Bot Protection (Honeypots / Turnstile)",
        "category": TrustCategory.SECURITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 20.0,
        "description": (
            "Protecting public forms with honeypots or privacy-preserving "
            "Cloudflare Turnstile / ALTCHA prevents abuse without degrading UX."
        ),
        "recommendation": (
            "Implement accessible hidden honeypots or privacy-first CAPTCHA "
            "alternatives (Cloudflare Turnstile or ALTCHA) on contact and sign-up forms."
        ),
    },
    "TR-SEC-05": {
        "title": "Valid Production TLS Certificate & Modern Ciphers",
        "category": TrustCategory.SECURITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.LIVE_URL,
        "points": 20.0,
        "description": (
            "A valid, unexpired TLS certificate from an accredited CA using "
            "modern protocols (TLS 1.2 or 1.3) verifies secure encrypted communication."
        ),
        "recommendation": (
            "Ensure TLS certificates are renewed automatically at least 30 days "
            "prior to expiration and enforce modern cipher suites."
        ),
    },
    "TR-SEC-06": {
        "title": "Zero Mixed Content & Clean HTTPS Redirects",
        "category": TrustCategory.SECURITY,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.LIVE_URL,
        "points": 15.0,
        "description": (
            "Loading zero insecure http:// subresources on HTTPS pages and "
            "redirecting http:// traffic cleanly prevents browser warnings."
        ),
        "recommendation": (
            "Upgrade all script, image, stylesheet, and iframe URLs to HTTPS "
            "and enforce 301 HTTP-to-HTTPS redirection at the edge."
        ),
    },
    # -------------------------------------------------------------------------
    # 4. Verifiable Social Proof
    # -------------------------------------------------------------------------
    "TR-SOC-01": {
        "title": "Verifiable Third-Party Review Embeds",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 35.0,
        "description": (
            "Third-party reviews from verified platforms (Google Reviews, "
            "Trustpilot, G2, Capterra, BBB, Clutch) with links to live profiles "
            "prove genuine reputation rather than self-made claims."
        ),
        "recommendation": (
            "Integrate official widgets or links pointing directly to your "
            "public profile on reputable third-party review platforms."
        ),
    },
    "TR-SOC-02": {
        "title": "Attributed Case Studies & Authentic Client Testimonials",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 35.0,
        "description": (
            "Case studies detailing real customer results, complete with full "
            "names, job titles, company names, and measurable project metrics."
        ),
        "recommendation": (
            "Ensure every featured quote includes the person's real name, "
            "position, organization, and where possible, a link to the case study."
        ),
    },
    "TR-SOC-03": {
        "title": "Accredited Certifications & Industry Seals",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 30.0,
        "description": (
            "Recognized industry compliance seals (SOC 2, ISO 27001, HIPAA, "
            "BBB Accredited) with verification links anchor enterprise credibility."
        ),
        "recommendation": (
            "Showcase earned certifications with direct links to certificate "
            "verifiers or verification landing pages."
        ),
    },
    # -------------------------------------------------------------------------
    # 5. Commercial Transparency
    # -------------------------------------------------------------------------
    "TR-COM-01": {
        "title": "Explicit & Transparent Pricing Details",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 40.0,
        "description": (
            "Clear pricing structures stating currency, billing cycles "
            "(monthly vs annual), and what is included prevents purchase friction."
        ),
        "recommendation": (
            "Display an unambiguous pricing table with clear feature tiers, "
            "renewal terms, and tax inclusion/exclusion notices."
        ),
    },
    "TR-COM-02": {
        "title": "Money-Back Guarantee Terms Stated in Plain English",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 35.0,
        "description": (
            "Prominently stating satisfaction guarantee terms with zero "
            "hidden escape clauses builds high consumer confidence."
        ),
        "recommendation": (
            "Accompany guarantee badges with plain English summary terms "
            "(e.g., '100% refund within 30 days, no questions asked')."
        ),
    },
    "TR-COM-03": {
        "title": "No Pre-Selected Checkboxes or Hidden Fees",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Never sneak optional fees, warranties, or newsletters into orders "
            "via pre-checked form inputs or concealed checkout surcharges."
        ),
        "recommendation": (
            "Ensure all transactional opt-ins and add-ons default to unchecked "
            "and require explicit affirmative user action."
        ),
    },
    # -------------------------------------------------------------------------
    # 6. Support & Contactability
    # -------------------------------------------------------------------------
    "TR-SUP-01": {
        "title": "Multi-Channel Direct Contact Availability",
        "category": TrustCategory.SUPPORT,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 40.0,
        "description": (
            "Offering multiple reliable avenues (direct phone, email, support "
            "tickets, live chat) demonstrates accessible customer care."
        ),
        "recommendation": (
            "Provide at least two direct contact methods (such as direct email "
            "and telephone or live chat) on your Contact page."
        ),
    },
    "TR-SUP-02": {
        "title": "Stated Customer Support Response Times",
        "category": TrustCategory.SUPPORT,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 30.0,
        "description": (
            "Setting transparent expectations on turnaround time (e.g., 'Our "
            "support team responds within 2 business hours') reduces uncertainty."
        ),
        "recommendation": (
            "Explicitly display expected response times on contact forms "
            "and help centers."
        ),
    },
    "TR-SUP-03": {
        "title": "Comprehensive FAQ / Self-Service Knowledge Base",
        "category": TrustCategory.SUPPORT,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 30.0,
        "description": (
            "Addressing common objections, shipping details, and usage "
            "questions proactively signals customer-first operations."
        ),
        "recommendation": (
            "Provide a searchable Help Center or dedicated FAQ section addressing "
            "common pre-sale and post-sale concerns."
        ),
    },
    # -------------------------------------------------------------------------
    # 7. Machine & Structured Data
    # -------------------------------------------------------------------------
    "TR-SEM-01": {
        "title": "Schema.org Organization / LocalBusiness Structured Data",
        "category": TrustCategory.SEMANTIC,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.HIGH,
        "scope": RuleScope.BOTH,
        "points": 35.0,
        "description": (
            "Embedding JSON-LD structured data for Organization or LocalBusiness "
            "(including @graph entities and vertical subtypes) enables search "
            "engines and AI assistants to verify company identity."
        ),
        "recommendation": (
            "Inject Schema.org JSON-LD declaring official name, legalName, "
            "url, logo, and contactPoint in the root HTML template."
        ),
    },
    "TR-SEM-02": {
        "title": "Schema.org PostalAddress & ContactPoint Markup",
        "category": TrustCategory.SEMANTIC,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.MEDIUM,
        "scope": RuleScope.BOTH,
        "points": 25.0,
        "description": (
            "Structured address and contact details provide unambiguous "
            "machine-verifiable grounding."
        ),
        "recommendation": (
            "Add 'address' and 'contactPoint' properties inside your "
            "Organization JSON-LD schema."
        ),
    },
    "TR-SEM-03": {
        "title": "Schema.org sameAs Social Entity Grounding",
        "category": TrustCategory.SEMANTIC,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.LOW,
        "scope": RuleScope.BOTH,
        "points": 15.0,
        "description": (
            "Linking authoritative social profiles via 'sameAs' in JSON-LD "
            "grounds organizational knowledge graph connections."
        ),
        "recommendation": (
            "Include your official verified profiles (LinkedIn, X, GitHub, "
            "Wikidata, BBB) inside the 'sameAs' array in your schema."
        ),
    },
    "TR-SEM-04": {
        "title": "Transparent Crawler Directives (robots.txt & llms.txt)",
        "category": TrustCategory.SEMANTIC,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.LOW,
        "scope": RuleScope.BOTH,
        "points": 15.0,
        "description": (
            "Hosting a clean robots.txt and modern llms.txt provides transparent "
            "navigation instructions for web crawlers and AI search engines."
        ),
        "recommendation": (
            "Deploy a valid robots.txt and an informative llms.txt summarizing "
            "your site's mission and trusted knowledge boundaries."
        ),
    },
    "TR-SEM-05": {
        "title": "AI Transparency & Rich Semantic Grounding",
        "category": TrustCategory.SEMANTIC,
        "type": FindingType.STRENGTH,
        "severity": FindingSeverity.LOW,
        "scope": RuleScope.BOTH,
        "points": 10.0,
        "description": (
            "Providing a substantive llms.txt index, linked @graph JSON-LD "
            "entities, or explicit AI usage disclosures signals modern transparency."
        ),
        "recommendation": (
            "Publish a structured llms.txt with canonical links, interconnect "
            "Schema.org entities via @graph/@id, and disclose any AI-assisted tools."
        ),
    },
}

# -----------------------------------------------------------------------------
# Anti-Pattern & Dark Pattern Catalogue (Deceptive Practices to Penalize)
# -----------------------------------------------------------------------------
ANTI_PATTERNS: Dict[str, Dict[str, Any]] = {
    "AP-URG-01": {
        "title": "Deceptive Countdown Timer / False Urgency",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.CRITICAL,
        "penalty_points": 20.0,
        "description": (
            "Countdown timers that reset automatically on page reload or "
            "manipulate localStorage/sessionStorage to simulate artificial urgency."
        ),
        "recommendation": (
            "Remove fake countdown scripts immediately. If running a genuine "
            "promotional deadline, tie it to a real server-side timestamp "
            "with a static stated end date."
        ),
    },
    "AP-REV-01": {
        "title": "Fabricated Testimonials / Unverified Star Ratings",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.CRITICAL,
        "penalty_points": 25.0,
        "description": (
            "Hardcoded 5-star quotes using stock photo avatars, single-name "
            "initials (e.g. 'John D.'), or star graphics without verifiable "
            "third-party review profiles."
        ),
        "recommendation": (
            "Eliminate unverified testimonials. Replace with embedded 3rd-party "
            "widgets (Trustpilot, Google Reviews, G2) linking to actual profiles."
        ),
    },
    "AP-POP-01": {
        "title": "Deceptive Social Proof / Fake Purchase Notification Toasts",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.CRITICAL,
        "penalty_points": 20.0,
        "description": (
            "JavaScript widgets cycling randomized fake purchase toasts "
            "(e.g., 'Sarah from Austin just purchased Widget X 3 minutes ago!') "
            "from a client-side array."
        ),
        "recommendation": (
            "Remove fabricated purchase notification scripts entirely. Real "
            "buyers quickly identify randomized toasts, causing immediate bounce."
        ),
    },
    "AP-SUB-01": {
        "title": "Pre-Checked Checkboxes / Negative Option Billing",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Pre-checking recurring subscriptions, paid warranties, or "
            "promotional emails without explicit user opt-in violates FTC "
            "and EU consumer protection standards."
        ),
        "recommendation": (
            "All optional checkout selections and subscription agreements must "
            "default to unchecked, requiring positive affirmative user action."
        ),
    },
    "AP-GHO-01": {
        "title": "Ghost Identity / Anonymous Commercial Entity",
        "category": TrustCategory.IDENTITY,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "A transactional or commercial site completely lacking any "
            "physical address, legal registration number, or domain-matched "
            "direct contact information."
        ),
        "recommendation": (
            "Add verifiable physical address, corporate registry information, "
            "and domain-matched direct contact details to establish accountability."
        ),
    },
    "AP-FOR-01": {
        "title": "Roach Motel / Obstructed Cancellation Flows",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Making purchase instantaneous online while requiring customers "
            "to call during limited phone hours or submit complex forms to cancel."
        ),
        "recommendation": (
            "Follow Click-to-Cancel standards: cancelling a service must be "
            "as simple and frictionless as signing up."
        ),
    },
    "AP-SHA-01": {
        "title": "Confirmshaming / Manipulative Opt-Out Copy",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Manipulative copy on opt-out buttons designed to shame or guilt "
            "the user (e.g., 'No thanks, I hate saving money')."
        ),
        "recommendation": (
            "Use neutral, respectful dismissal language on all dialogs and popups "
            "(e.g., 'No thanks', 'Close', or 'Skip')."
        ),
    },
    "AP-STK-01": {
        "title": "Fabricated Scarcity / Deceptive Low-Stock Alerts",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.CRITICAL,
        "penalty_points": 20.0,
        "description": (
            "Hardcoded or randomized low-stock alerts ('Only 2 left in stock!') "
            "lacking dynamic inventory binding to pressure immediate purchase."
        ),
        "recommendation": (
            "Remove hardcoded stock warnings. Connect stock counters strictly "
            "to real-time inventory management databases."
        ),
    },
    "AP-DRP-01": {
        "title": "Drip Pricing / Concealed Mandatory Fees",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.CRITICAL,
        "penalty_points": 20.0,
        "description": (
            "Withholding mandatory handling, service, or administrative fees "
            "until the final payment step to artificially deflate upfront prices."
        ),
        "recommendation": (
            "Comply with FTC and EU omnibus directives by stating all mandatory "
            "charges and estimated taxes prominently upfront."
        ),
    },
    "AP-CKW-01": {
        "title": "Asymmetric Cookie Consent / Deceptive Consent Wall",
        "category": TrustCategory.LEGAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Cookie banners where 'Accept All' is high-contrast and prominent, "
            "while 'Reject All' is omitted, buried in nested sub-menus, or "
            "rendered in hidden/invisible styling."
        ),
        "recommendation": (
            "Provide symmetrical, equally visible 'Accept' and 'Reject' actions "
            "on the primary tier of cookie consent dialogs."
        ),
    },
    "AP-VWR-01": {
        "title": "Fabricated Live Viewer / Activity Counter",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.CRITICAL,
        "penalty_points": 20.0,
        "description": (
            "Simulated live visitor counters ('37 people are viewing this right now!') "
            "generated via client-side Math.random() or hardcoded intervals."
        ),
        "recommendation": (
            "Remove synthetic viewer counters. Display only server-verified "
            "telemetry or omit live viewer widgets completely."
        ),
    },
    "AP-SEAL-01": {
        "title": "Unverified / Self-Hosted Security Trust Seal",
        "category": TrustCategory.SECURITY,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Displaying static self-hosted third-party security seal images "
            "(e.g., Norton Secured, McAfee Secure, BBB Accredited) without a "
            "clickable link to an accredited external verifier."
        ),
        "recommendation": (
            "Wrap accredited certification badges in direct hyperlinks to live "
            "external verification pages, or remove unverified badge graphics."
        ),
    },
    "AP-SCH-01": {
        "title": "Unbacked Schema.org AggregateRating Markup",
        "category": TrustCategory.SOCIAL_PROOF,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Injecting Schema.org AggregateRating JSON-LD claiming star ratings "
            "without visible on-page reviews or a verifiable third-party review "
            "source violates Google Rich Results policies."
        ),
        "recommendation": (
            "Pair AggregateRating structured data with genuine, visible reviews "
            "and verifiable third-party review profiles."
        ),
    },
    "AP-TRK-01": {
        "title": "Trick-Question / Double-Negative Consent Copy",
        "category": TrustCategory.COMMERCIAL,
        "type": FindingType.ANTI_PATTERN,
        "severity": FindingSeverity.HIGH,
        "penalty_points": 15.0,
        "description": (
            "Confusing double-negative checkbox copy (e.g. 'Uncheck this box if "
            "you do not wish to stop receiving promotional offers') designed to "
            "trick users into unintended opt-ins."
        ),
        "recommendation": (
            "Write clear, affirmative opt-in labels in plain English "
            "(e.g. 'Send me product updates by email')."
        ),
    },
}
