# NexaConnect XSS Practice Lab — Writeups

A collection of 18 hands-on Cross-Site Scripting (XSS) exercises completed against **NexaConnect**, a dedicated web application built for XSS training.

Each writeup documents the vulnerable code path, the reasoning used to find it, the exact payload, and a remediation note.

The exercises span reflected, DOM-based, stored, second-order, framework-specific, and mutation XSS, along with context-specific exploitation and filter and sanitizer bypasses.

---

## Findings Summary

| Category | Completed Labs |
|---|---:|
| Reflected XSS | 1 |
| DOM-Based XSS | 4 |
| Stored XSS | 4 |
| Context-Specific XSS | 2 |
| Filter and Sanitizer Bypass | 4 |
| Mutation XSS (mXSS) | 1 |
| Second-Order XSS | 1 |
| Framework-Specific XSS | 1 |
| **Total** | **18** |

Findings are grouped by exploitation technique or vulnerable context. Some categories overlap with primary XSS classifications, but each finding is counted only once.

---

## Contents

- [Scope and Disclaimer](#scope-and-disclaimer)
- [Methodology](#methodology)
- [Tools Used](#tools-used)
- [Skills Demonstrated](#skills-demonstrated)
- [Repository Structure](#repository-structure)
- [Lab Index](#lab-index)
  - [Reflected XSS](#reflected-xss)
  - [DOM-Based XSS](#dom-based-xss)
  - [Stored XSS](#stored-xss)
  - [Context-Specific XSS](#context-specific-xss)
  - [Filter and Sanitizer Bypass](#filter-and-sanitizer-bypass)
  - [Mutation XSS](#mutation-xss)
  - [Second-Order XSS](#second-order-xss)
  - [Framework-Specific XSS](#framework-specific-xss)
- [Security Assessment Report](#security-assessment-report)
- [Limitations](#limitations)
- [License](#license)

---

## Scope and Disclaimer

All testing in this repository was performed against **NexaConnect**, a self-contained application built specifically for XSS training, running on a local instance (`localhost:8280`). No real users, organizations, production systems, or live data were involved at any point.

This repository documents **completed training exercises for learning and portfolio purposes**. It is **not** a penetration test report for a client, a production system, or a third-party organization, and nothing here should be read as evidence of testing against any system other than this training lab.

Challenge flags, session tokens, and other platform-specific secrets are excluded from published writeups and screenshots.

See also: [`SECURITY.md`](SECURITY.md) for the full scope statement, and [`LICENSE`](LICENSE) for usage terms.

---

## Methodology

The following methodology was adapted to each exercise based on the vulnerable functionality and execution context:

1. **Identify the source** — where attacker-controlled data enters the application (`location.hash`, `location.search`, a form field, an uploaded file, a stored database field, etc.).
2. **Trace to the sink** — where applicable, read the application's client-side JavaScript (in DevTools → Sources) to find where that data is written into the DOM, evaluated as code, or serialized into HTML/JSON, and whether it's encoded for that specific context.
3. **Craft a context-appropriate payload** — the correct payload depends on where the data lands: HTML body, an HTML attribute, a JS string/template literal, a CSS `url()`, or an inline `<script>` JSON block all require context-specific techniques.
4. **Validate execution** — confirm JavaScript execution using `alert(document.domain)` and, where applicable, verify cross-user execution through the platform's built-in victim simulation.
5. **Document root cause and fix** — note *why* the specific encoding/validation step was missing or insufficient, and what the correct fix is.

---

## Tools Used

- **Google Chrome DevTools** — Elements (DOM inspection), Sources (reading the application's bundled/minified JavaScript to trace source → sink), Console, Network.
- **Browser console `fetch()` / `URLSearchParams`** — used to send requests directly to the server, bypassing client-side form validation (HTML `pattern`/`maxlength` attributes and JS `submit` validators), and to debug raw server responses (status codes, error bodies) when a request was rejected.
- **Caido** — an intercepting proxy used where form interception was more convenient (notably for capturing and modifying the ticket `reference` field request in the Support Agent Console lab).
- **Lab victim simulation** — used to verify cross-user execution in a separate browser session as the target user, where applicable.

---

## Skills Demonstrated

- Reading bundled/minified application JavaScript to trace a value from its source to its rendering or execution sink.
- Context-aware payload construction across HTML body text, HTML attributes, `<title>`/RCDATA, CSS `url()`, JS string literals, JS template literals, and inline `<script>` JSON hydration blocks.
- Bypassing client-side-only form validation (regex `pattern`, `maxlength`, JS `submit` handlers) by sending the HTTP request directly instead of through the rendered form — via both the browser console and an intercepting proxy.
- Diagnosing and fixing malformed requests (wrong `Content-Type`, wrong field names, missing required fields) from raw server error responses.
- Identifying and exploiting a **parser/serialization differential**: a client-side sanitizer that parses input with `DOMParser` (scripting disabled) and later re-inserts the result via `innerHTML` (scripting enabled), where `<noscript>` and raw-text elements (`<xmp>`) behave differently under each scripting state.
- Recognizing when a well-maintained sanitizer library had its default configuration deliberately loosened, and exploiting the resulting gap (an allowed auto-firing attribute) rather than a library bug.
- Defeating a case-sensitive scheme blocklist (`javascript:`) with case variation, since browsers treat URL schemes case-insensitively.
- Defeating a "validate once, decode again" pattern by double-encoding a payload so it passes validation before the second decode exposes it.
- Exploiting unsafe state hydration in a server-rendered app (`window.__NEXA_STATE__` assigned a raw `JSON.stringify()` output inside an inline `<script>` tag), where a literal `</script>` sequence inside a JSON string closes the script block early — despite the same data being safely escaped when rendered through the view layer.
- Identifying a **second-order** sink: a field encoded correctly everywhere it is normally displayed, but concatenated unencoded into a separately generated, stored HTML report.

---

## Repository Structure

```text
nexaconnect-xss-research/
├── README.md
├── SECURITY.md
├── LICENSE
│
├── reports/
│   └── nexaconnect-xss-lab-report.md
│
├── reflected-xss/
│   └── 01-global-search-context-matrix.md
│
├── dom-xss/
│   ├── 01-files-hash-router.md
│   ├── 02-help-center-search-history.md
│   ├── 03-notification-center.md
│   └── 04-custom-metric-calculator.md
│
├── stored-xss/
│   ├── 01-project-comments.md
│   ├── 02-support-agent-console.md
│   ├── 03-team-page-bio.md
│   └── 04-profile-banner-url.md
│
├── context-specific-xss/
│   ├── 01-js-template-literal-composer.md
│   └── 02-shared-svg-document.md
│
├── filter-and-sanitizer-bypass/
│   ├── 01-regex-filter-team-announcements.md
│   ├── 02-case-sensitive-url-scheme.md
│   ├── 03-double-decoding-discussion-highlight.md
│   └── 04-misconfigured-html-sanitizer.md
│
├── mutation-xss/
│   └── 01-noscript-xmp-parser-differential.md
│
├── second-order-xss/
│   └── 01-admin-access-review-report.md
│
├── framework-specific-xss/
│   └── 01-react-ssr-state-injection.md
│
└── assets/
    ├── reflected-xss/
    ├── dom-xss/
    ├── stored-xss/
    ├── context-specific-xss/
    ├── filter-and-sanitizer-bypass/
    ├── mutation-xss/
    ├── second-order-xss/
    └── framework-specific-xss/
```

---

## Lab Index

### Reflected XSS

**Folder:** [`reflected-xss/`](reflected-xss/) · **Screenshots:** [`assets/reflected-xss/`](assets/reflected-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [Global search context matrix](reflected-xss/01-global-search-context-matrix.md) | Search term reflected unencoded in `<title>`, `<h1>`, and the search input's `value` attribute | CWE-79 |

### DOM-Based XSS

**Folder:** [`dom-xss/`](dom-xss/) · **Screenshots:** [`assets/dom-xss/`](assets/dom-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [Files hash router](dom-xss/01-files-hash-router.md) | `location.hash` decoded and written into `innerHTML` by the client-side folder router | CWE-79 |
| 2 | [Help center search history](dom-xss/02-help-center-search-history.md) | `location.search` term persisted to `localStorage` and re-rendered via `insertAdjacentHTML` on every page load | CWE-79 |
| 3 | [Notification center](dom-xss/03-notification-center.md) | A stored notification excerpt rendered unescaped, despite the originating comment thread encoding it correctly | CWE-79 |
| 4 | [Custom metric calculator](dom-xss/04-custom-metric-calculator.md) | `location.search` value passed into `new Function()` to build a per-row formula evaluator | CWE-79 |

### Stored XSS

**Folder:** [`stored-xss/`](stored-xss/) · **Screenshots:** [`assets/stored-xss/`](assets/stored-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [Project comments](stored-xss/01-project-comments.md) | Comment body rendered directly via `innerHTML` with no output encoding | CWE-79 |
| 2 | [Support agent console](stored-xss/02-support-agent-console.md) | Client-side-only reference format validation bypassed by posting the request directly; stored value rendered unescaped in a staff-only console | CWE-79 |
| 3 | [Team page bio](stored-xss/03-team-page-bio.md) | Profile bio encoded correctly on the server-rendered profile page, but rendered unescaped when the team page builds its member grid from a JSON API in the browser | CWE-79 |
| 4 | [Profile banner URL](stored-xss/04-profile-banner-url.md) | `new URL()` + protocol allowlist validated the URL but not its HTML-safety; the raw string was then embedded unescaped in a server-rendered attribute | CWE-79 |

### Context-Specific XSS

**Folder:** [`context-specific-xss/`](context-specific-xss/) · **Screenshots:** [`assets/context-specific-xss/`](assets/context-specific-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [JS template literal (message composer)](context-specific-xss/01-js-template-literal-composer.md) | Backslash, backtick, and `</` were escaped, but `${...}` expression interpolation inside the template literal was not | CWE-79, CWE-95 |
| 2 | [Shared SVG document](context-specific-xss/02-shared-svg-document.md) | An uploaded `.svg` file served with `Content-Type: image/svg+xml` executes embedded scripts when opened directly (outside an `<img>` context) | CWE-79, CWE-434, CWE-1336 |

### Filter and Sanitizer Bypass

**Folder:** [`filter-and-sanitizer-bypass/`](filter-and-sanitizer-bypass/) · **Screenshots:** [`assets/filter-and-sanitizer-bypass/`](assets/filter-and-sanitizer-bypass/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [Regex filter on team announcements](filter-and-sanitizer-bypass/01-regex-filter-team-announcements.md) | Regex blocklist for `<script>`, `on...=`, and `javascript:` missed entity-encoded payloads nested inside an `<iframe srcdoc>` (and a simpler `<svg/onload=...>` slash-separator bypass) | CWE-79, CWE-184, CWE-185 |
| 2 | [Case-sensitive URL scheme filter](filter-and-sanitizer-bypass/02-case-sensitive-url-scheme.md) | Blocklist checked for lowercase `javascript:` only; browsers treat URL schemes case-insensitively | CWE-79, CWE-178, CWE-184 |
| 3 | [Double decoding after validation](filter-and-sanitizer-bypass/03-double-decoding-discussion-highlight.md) | Input validated for dangerous characters *before* a second decode pass, allowing a double-encoded payload to pass validation and then be decoded into live HTML | CWE-79, CWE-174, CWE-179 |
| 4 | [Misconfigured HTML sanitizer](filter-and-sanitizer-bypass/04-misconfigured-html-sanitizer.md) | A maintained sanitizer library (`sanitize-html`) had its attribute allowlist loosened to fix formatting, inadvertently permitting `autofocus`/`onfocus` | CWE-79, CWE-1173 |

### Mutation XSS

**Folder:** [`mutation-xss/`](mutation-xss/) · **Screenshots:** [`assets/mutation-xss/`](assets/mutation-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [`<noscript>` + `<xmp>` parser differential](mutation-xss/01-noscript-xmp-parser-differential.md) | An in-house sanitizer parsed input with `DOMParser` (scripting disabled) then rendered the result via `innerHTML` (scripting enabled); `<noscript>` parses as normal markup in the first pass and as raw text in the second, and `<xmp>`'s raw-text serialization doesn't escape `</`, letting the serialized output close the `<noscript>` early on re-parse | CWE-79, CWE-436 |

### Second-Order XSS

**Folder:** [`second-order-xss/`](second-order-xss/) · **Screenshots:** [`assets/second-order-xss/`](assets/second-order-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [Admin access-review report](second-order-xss/01-admin-access-review-report.md) | A profile field encoded correctly in every normal view (top bar, profile, team pages) was concatenated unencoded into a separately generated, stored HTML report for administrators | CWE-79, CWE-116 |

### Framework-Specific XSS

**Folder:** [`framework-specific-xss/`](framework-specific-xss/) · **Screenshots:** [`assets/framework-specific-xss/`](assets/framework-specific-xss/)

| # | Lab | Root cause | CWE |
|---|-----|------------|-----|
| 1 | [React SSR state injection](framework-specific-xss/01-react-ssr-state-injection.md) | React escaped the rendered review text correctly, but the same value was serialized a second time with a raw `JSON.stringify()` into an inline `<script>` hydration block, where a literal `</script>` in the string closes the script tag early | CWE-79, CWE-116 |

---

## Security Assessment Report

Consolidated security assessment report covering all 18 findings:

- [`reports/nexaconnect-xss-lab-report.md`](reports/nexaconnect-xss-lab-report.md)

---

## Limitations

- These are structured training exercises against a dedicated lab application, not an assessment of a live production system or any third-party organization.
- CWE-79 is used as the primary classification for XSS findings. Additional CWE identifiers are based on the lab platform's scenario descriptions and are included where relevant to the underlying weakness.
- Severity is described qualitatively (e.g. "stored, affects an administrator session") rather than assigned a numeric CVSS score, since the relevant production deployment context is unavailable.
- Challenge flags, credentials, session tokens, and other platform-internal secrets are excluded from published evidence.

---

## License

See [`LICENSE`](LICENSE).
