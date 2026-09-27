# Schema.org Trust & Entity Grounding Templates

Implementing structured data in JSON-LD enables search engines, AI models, and web crawlers to unambiguously map and verify your organizational identity.

---

## 1. Complete Organization Schema (Corporate / SaaS)

Place inside your root layout's `<head>` tag:

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "Organization",
  "name": "Apex Cloud Solutions",
  "legalName": "Apex Cloud Solutions Incorporated",
  "url": "https://apexcloud.example.com",
  "logo": "https://apexcloud.example.com/logo.png",
  "description": "Enterprise cloud infrastructure and managed architectural hosting.",
  "foundingDate": "2021",
  "founders": [{
    "@type": "Person",
    "name": "Alex Mercer"
  }],
  "address": {
    "@type": "PostalAddress",
    "streetAddress": "700 Congress Ave, Suite 2100",
    "addressLocality": "Austin",
    "addressRegion": "TX",
    "postalCode": "78701",
    "addressCountry": "US"
  },
  "contactPoint": [{
    "@type": "ContactPoint",
    "telephone": "+1-800-555-0199",
    "contactType": "customer service",
    "areaServed": "US",
    "availableLanguage": ["English"]
  }],
  "sameAs": [
    "https://www.linkedin.com/company/apex-cloud",
    "https://github.com/apex-cloud",
    "https://x.com/apexcloud"
  ]
}
</script>
```

---

## 2. LocalBusiness Schema (Physical Stores & Services)

```html
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "LocalBusiness",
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
      "dayOfWeek": [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday"
      ],
      "opens": "08:00",
      "closes": "17:00"
    }
  ]
}
</script>
```

---

## 3. Product with Verifiable AggregateRating Schema

> [!IMPORTANT]
> Google guidelines require that `AggregateRating` only be declared when the reviews are authentic, visible on the page, and verifiable. Do not declare fake review aggregates.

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
        "text": "We offer a full 30-day money-back guarantee. If you are not satisfied, submit a refund request to support@example.com for a full refund within 3 business days."
      }
    },
    {
      "@type": "Question",
      "name": "Can I cancel my subscription anytime?",
      "acceptedAnswer": {
        "@type": "Answer",
        "text": "Yes. You can cancel your subscription with 1-click inside your billing settings at any time with no termination fees."
      }
    }
  ]
}
</script>
```
