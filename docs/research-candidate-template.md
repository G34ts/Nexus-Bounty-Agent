# Researched lead — fill this in, then `npm run research -- add --file <this>`

A copy of this lives nowhere else: it is the shape `lib/research.js` validates.
Delete the comments before ingesting, or leave them — the store keeps only the
fields it knows.

```json
{
  "id": "short-slug-of-the-technique",
  "class": "the weakness family, matching a template category where one exists",
  "severity": "Critical | High | Med | Low — what the evidence pays, not the worst case",
  "source": {
    "url": "https://…",
    "title": "…",
    "publishedAt": "YYYY-MM-DD",
    "license": "vendor-blog | mit | cc-by | link-only",
    "contentHash": null
  },
  "affected": { "product": "…", "versions": "…" },
  "precondition": "what must be observable on a target for this to apply",
  "requestShape": { "method": "GET", "path": "/…", "headers": {}, "body": null },
  "expectedSignal": "the observation that would make this real",
  "falsePositiveGuard": "the observation that means it is NOT this bug",
  "fixture": null,
  "control": null
}
```

## Why each field is mandatory

- **source.url + license** — the intake policy forbids pasting restricted text.
  A candidate with no citation cannot be re-checked when it goes stale.
- **class** — without it the lead cannot be matched to a category or a family.
- **falsePositiveGuard** — an entry with no reject condition is a hunch, and
  hunches are what get closed as informative. The store refuses it.
- **precondition** — "this CMS is probably vulnerable" is not testable
  applicability. State what you can observe.

## The ladder

```
candidate → needs-fixture → needs-control → fixture-proven → promoted
                  ↓                ↓
              rejected          rejected
```

`promote` refuses until BOTH `fixture` and `control` are recorded. That is the
gate `docs/research-intake.md` describes in prose, enforced in code:

```bash
npm run research -- add --file lead.json
npm run research -- fixture <id> --path "tests/scripts-test.js#<case>"
npm run research -- control <id> --ref "control:<name>"
npm run research -- promote <id>
```

A promoted candidate still does not run. It means the lead earned a fixture —
the template that uses it is written and reviewed separately.