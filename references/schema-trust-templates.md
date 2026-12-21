# Schema.org Trust & Entity Grounding Templates (v3.0)

Embedding clean JSON-LD structured data enables search engines and AI assistants to unambiguously verify your entity, physical location, contact channels, and authority links. Prefer interconnected `@graph` blocks using `@id` references.

---

## 1. Interconnected `@graph` Organization + WebSite Schema (Recommended)

Place inside your root layout's `<head>` tag:

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": "https://apexcloud.example.com/#organization",
      "name": "Apex Cloud Solutions",
      "legalName": "Apex Cloud Solutions Incorporated",
      "url": "https://apexcloud.example.com",
      "logo": "https://apexcloud.example.com/logo.png",
      "description": "Enterprise cloud infrastructure and managed architectural hosting.",
      "foundingDate": "2021",
      "address": {
        "@type": "PostalAddress",
        "streetAddress": "700 Congress Ave, Suite 2100",
        "addressLocality": "Austin",
        "addressRegion": "TX",
        "postalCode": "78701",
        "addressCountry": "US"
      },
      "contactPoint": [
        {
          "@type": "ContactPoint",
          "telephone": "+1-800-555-0199",
          "contactType": "customer service",
          "areaServed": "US",
          "availableLanguage": ["English"]
        }
      ],
      "sameAs": [
        "https://www.linkedin.com/company/apex-cloud",
        "https://github.com/apex-cloud",
        "https://www.wikidata.org/wiki/Q000000"
      ]
    },
    {
      "@type": "WebSite",
      "@id": "https://apexcloud.example.com/#website",
      "url": "https://apexcloud.example.com",
      "name": "Apex Cloud Solutions",
      "publisher": {
        "@id": "https://apexcloud.example.com/#organization"
      }
    }
  ]
}
</script>
```

---

## 2. LocalBusiness / Vertical Subtype Schema (e.g., `InsuranceAgency`, `Dentist`, `LegalService`)

Use the most specific Schema.org subtype for your vertical and keep `telephone` and `address` 100% consistent with your visible footer and Contact page (NAP consistency):

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "LocalBusiness",
  "@id": "https://austindental.example.com/#business",
  "name": "Austin Dental Associates",
  "image": "https://austindental.example.com/office.jpg",
  "telephone": "+1-512-555-0144",
  "email": "care@austindental.example.com",
  "priceRange": "$$",
  "address": {
    "@type": "PostalAddress",
    "streetAddress": "1200 S Congress Ave",
    "addressLocality": "Austin",
    "addressRegion": "TX",
    "postalCode": "78704",
    "addressCountry": "US"
  },
  "geo": {
    "@type": "GeoCoordinates",
    "latitude": 30.2520,
    "longitude": -97.7495
  },
  "openingHoursSpecification": [
    {
      "@type": "OpeningHoursSpecification",
      "dayOfWeek": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"],
      "opens": "08:00",
      "closes": "17:00"
    }
  ]
}
</script>
```

---

## 3. Product with Verifiable `AggregateRating` Schema

> [!IMPORTANT]
> Only declare `AggregateRating` when backed by genuine, visible reviews on the page or a verified third-party review profile. Unbacked `AggregateRating` blocks are flagged as `AP-SCH-01`.

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "Product",
  "name": "CloudBackup Pro Enterprise",
  "image": "https://example.com/images/product.jpg",
  "description": "Automated cross-region database backup with zero downtime.",
  "brand": {
    "@type": "Brand",
    "name": "Apex Cloud"
  },
  "aggregateRating": {
    "@type": "AggregateRating",
    "ratingValue": "4.9",
    "reviewCount": "420",
    "bestRating": "5",
    "worstRating": "1"
  },
  "offers": {
    "@type": "Offer",
    "url": "https://example.com/pricing",
    "priceCurrency": "USD",
    "price": "49.00",
    "priceValidUntil": "2027-12-31",
    "availability": "https://schema.org/InStock"
  }
}
</script>
```

---

## 4. FAQPage Schema

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "FAQPage",
  "mainEntity": [
    {
      "@type": "Question",
      "name": "What is your refund policy?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "We offer a full 30-day money-back guarantee. Submit a request to support@example.com for a full refund within 3 business days."
      }
    },
    {
      "@type": "Question",
      "name": "Can I cancel my subscription anytime?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Yes. You can cancel with one click inside your billing settings at any time with zero termination fees."
      }
    }
  ]
}
</script>
```
