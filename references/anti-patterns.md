# Deceptive Anti-Patterns & Dark UX Elimination (14 Rules)

Deceptive patterns (dark patterns) exploit cognitive biases or fabricate proof to pressure users into unintended actions. They trigger high chargeback rates, destroy brand equity, and violate FTC Act Section 5, EU Digital Services Act (DSA), EU Unfair Commercial Practices Directive, and state privacy statutes (CPRA/CTDPA).

---

## Master Anti-Pattern Catalogue

| Rule ID | Pattern | Severity | Penalty | White-Hat Replacement |
| :--- | :--- | :---: | :---: | :--- |
| `AP-URG-01` | Resetting Countdown Timer / False Urgency | Critical | -20 pts | Server-enforced fixed deadline with static stated end date |
| `AP-REV-01` | Fabricated Testimonials / Unverified 5-Star Blocks | Critical | -25 pts | Embedded 3rd-party review widgets (Trustpilot, Google, G2) |
| `AP-POP-01` | Fake Social Proof / Purchase Notification Toasts | Critical | -20 pts | Remove client-side arrays; use verifiable aggregate metrics |
| `AP-SUB-01` | Pre-Checked Checkboxes / Negative Option Billing | High | -15 pts | Default all optional add-ons and renewals to unchecked |
| `AP-GHO-01` | Ghost Identity / Anonymous Commercial Entity | High | -15 pts | Publish physical address, corporate registry ID, domain email |
| `AP-FOR-01` | Roach Motel / Obstructed Phone-Only Cancellation | High | -15 pts | Self-serve online cancellation as simple as signup |
| `AP-SHA-01` | Confirmshaming / Manipulative Opt-Out Copy | High | -15 pts | Neutral dismissal copy ("No thanks", "Skip", "Close") |
| `AP-STK-01` | Fabricated Scarcity / Hardcoded Low-Stock Alerts | Critical | -20 pts | Bind stock counters strictly to real-time inventory APIs |
| `AP-DRP-01` | Drip Pricing / Concealed Mandatory Fees | Critical | -20 pts | Display total price including mandatory fees upfront |
| `AP-CKW-01` | Asymmetric Cookie Consent / Dark Cookie Walls | High | -15 pts | Equal-prominence "Accept All" and "Reject All" on layer 1 |
| `AP-VWR-01` | Fabricated Live Viewer / Activity Counter | Critical | -20 pts | Remove `Math.random()` viewer widgets; omit or use live telemetry |
| `AP-SEAL-01` | Unverified / Self-Hosted Security Trust Seal | High | -15 pts | Link certification badges to external verifier pages or remove |
| `AP-SCH-01` | Unbacked Schema.org `AggregateRating` Markup | High | -15 pts | Only emit `AggregateRating` when backed by visible/linked reviews |
| `AP-TRK-01` | Trick-Question / Double-Negative Consent Copy | High | -15 pts | Plain-English affirmative opt-in labels |

---

## Deep-Dive Notes on Newly Added 2026 Patterns

### 11. `[AP-VWR-01]` Fabricated Live Viewer / Activity Counters
- **The Pattern**: Widgets displaying *"37 people are viewing this right now!"* powered by `Math.floor(Math.random() * ...)` or client-side `setInterval`.
- **Verification Tip**: Open the page in two browser tabs side by side or refresh twice — synthetic counters jump randomly.
- **White-Hat Alternative**: Omit synthetic activity badges completely.

### 12. `[AP-SEAL-01]` Unverified / Self-Hosted Security Seals
- **The Pattern**: Dropping static images (`norton-secured.png`, `mcafee-secure.svg`, `bbb-accredited.png`) into a checkout footer with no clickable link to an official external verification portal.
- **White-Hat Alternative**: Link directly to the issuer's live certificate/trust center (e.g., Vanta/Drata Trust Center, official BBB profile) or rely on authentic payment processor marks.

### 13. `[AP-SCH-01]` Unbacked Schema.org `AggregateRating`
- **The Pattern**: Injecting `"@type": "AggregateRating"` claiming 4.9/5 across hundreds of reviews when no visible reviews or third-party review profiles exist on the page.
- **Regulatory & SEO Risk**: Directly violates Google Structured Data guidelines and invites manual rich-result penalties.
- **White-Hat Alternative**: Render authentic customer reviews visibly on-page and link to the external review source.

### 14. `[AP-TRK-01]` Trick-Question / Double-Negative Consent Copy
- **The Pattern**: Confusing opt-in phrasing such as *"Uncheck this box if you do not wish to stop receiving partner promotions."*
- **White-Hat Alternative**: Use unambiguous affirmative language (*"Email me product updates"*) with an unchecked default state.
