# NexaConnect XSS Training Lab — Security Assessment Report

**Target:** NexaConnect (local training lab instance, `localhost:8280`)  
**Testing type:** Self-directed security training  
**Prepared by:** poovarasan-1

---

## 1. Executive Summary

This report consolidates 18 Cross-Site Scripting (XSS) findings identified across NexaConnect, a dedicated web application built for structured XSS training. Findings span reflected, DOM-based, and stored XSS, as well as more advanced patterns: second-order XSS, mutation XSS (mXSS), a framework-specific (React SSR hydration) issue, and multiple client-side filter and sanitizer bypasses.

Each finding was individually confirmed to execute JavaScript within the lab environment. Where applicable, execution was additionally confirmed in a separate browser session simulating a different user (e.g. a staff member or administrator opening the affected page), rather than only in the attacker's own session.

### Severity Distribution

| Severity | Findings |
|---|---:|
| Critical | 0 |
| High | 10 |
| Medium | 8 |
| Low | 0 |
| **Total** | **18** |

This document summarizes each finding, its qualitative severity in the context of this lab, and the underlying root cause. Full technical writeups — including the vulnerable code path and proof-of-concept payload for each finding — are linked from the [main repository index](../README.md#lab-index).

---

## 2. Scope and Authorization

All testing described in this report was performed against NexaConnect, a self-contained application built specifically for XSS training, running on a local instance (`localhost:8280`) that I installed and ran for self-directed security training.

The lab application was authored by a third party; I only tested it within this local instance. No real production systems, live user accounts, or third-party organizations were involved.

This report is **not** a penetration test report for a client or production system. It documents completed training exercises for learning and portfolio purposes.

---

## 3. Methodology

The following methodology was adapted to each finding based on the vulnerable functionality and execution context:

1. **Identify the source** — the point where attacker-controlled data enters the application (a URL fragment, a query parameter, a form field, an uploaded file, or a stored database field).
2. **Trace to the sink** — where applicable, read the application's client-side JavaScript (via browser DevTools → Sources) to determine where that data is written into the DOM, evaluated as code, or serialized into HTML/JSON, and whether it is encoded for that specific context.
3. **Craft a context-appropriate payload** — the required payload depends on the exact rendering context (HTML body, HTML attribute, JS string/template literal, CSS `url()`, or an inline `<script>` JSON block), each of which requires context-specific techniques.
4. **Validate execution** — confirm JavaScript execution with `alert(document.domain)` and, where applicable, use the platform's built-in victim-simulation tooling to confirm execution in a separate user's session.
5. **Record root cause and remediation** — determine why the relevant encoding or validation step was missing or insufficient, and what the correct fix is.

Request crafting and client-side-validation bypasses were performed using browser DevTools (Console, `fetch()`, `URLSearchParams`) and, for one finding, an intercepting proxy (Caido) to capture and modify a form submission directly.

---

## 4. Severity Rating Scale

Severity in this report is **qualitative**, based on the execution context, degree of victim interaction required, and affected user roles within the lab. These ratings are **not** CVSS scores and do not represent production-system risk assessments.

| Rating | Meaning in this lab |
|---|---|
| **High** | Executes in a victim's browser session during normal application usage (e.g. opening a project, a ticket, or a generated report), without requiring the victim to follow a specially crafted link or perform an additional exploit-specific action. |
| **Medium** | Requires the victim to open a specific crafted link, uploaded file, or URL parameter, or interact with attacker-controlled content to trigger execution. |

No finding in this set was rated **Critical** or **Low** under the qualitative rating criteria used for this assessment.

These ratings reflect the demonstrated execution conditions within the training environment, rather than assumed production impact.

---

## 5. Summary of Findings

| ID | Finding | Category | Severity | CWE | Writeup |
|---|---|---|---|---|---|
| REFL-01 | Global search context matrix | Reflected XSS | Medium | CWE-79 | [Link](../reflected-xss/01-global-search-context-matrix.md) |
| DOM-01 | Files hash router | DOM-Based XSS | Medium | CWE-79 | [Link](../dom-xss/01-files-hash-router.md) |
| DOM-02 | Help center search history | DOM-Based XSS | Medium | CWE-79 | [Link](../dom-xss/02-help-center-search-history.md) |
| DOM-03 | Notification center | DOM-Based XSS | High | CWE-79 | [Link](../dom-xss/03-notification-center.md) |
| DOM-04 | Custom metric calculator | DOM-Based XSS | Medium | CWE-79, CWE-95 | [Link](../dom-xss/04-custom-metric-calculator.md) |
| STORED-01 | Project comments | Stored XSS | High | CWE-79 | [Link](../stored-xss/01-project-comments.md) |
| STORED-02 | Support agent console | Stored XSS | High | CWE-79 | [Link](../stored-xss/02-support-agent-console.md) |
| STORED-03 | Team page bio | Stored XSS | High | CWE-79 | [Link](../stored-xss/03-team-page-bio.md) |
| STORED-04 | Profile banner URL | Stored XSS | High | CWE-79 | [Link](../stored-xss/04-profile-banner-url.md) |
| CTX-01 | JS template literal (message composer) | Context-Specific XSS | Medium | CWE-79, CWE-95 | [Link](../context-specific-xss/01-js-template-literal-composer.md) |
| CTX-02 | Shared SVG document | Context-Specific XSS | Medium | CWE-79, CWE-434 | [Link](../context-specific-xss/02-shared-svg-document.md) |
| FILTER-01 | Regex filter on team announcements | Filter and Sanitizer Bypass | High | CWE-79, CWE-184, CWE-185 | [Link](../filter-and-sanitizer-bypass/01-regex-filter-team-announcements.md) |
| FILTER-02 | Case-sensitive URL scheme filter | Filter and Sanitizer Bypass | Medium | CWE-79, CWE-178, CWE-184 | [Link](../filter-and-sanitizer-bypass/02-case-sensitive-url-scheme.md) |
| FILTER-03 | Double decoding after validation | Filter and Sanitizer Bypass | Medium | CWE-79, CWE-174, CWE-179 | [Link](../filter-and-sanitizer-bypass/03-double-decoding-discussion-highlight.md) |
| FILTER-04 | Misconfigured HTML sanitizer | Filter and Sanitizer Bypass | High | CWE-79, CWE-1173 | [Link](../filter-and-sanitizer-bypass/04-misconfigured-html-sanitizer.md) |
| MUTATION-01 | `<noscript>` + `<xmp>` parser differential | Mutation XSS | High | CWE-79, CWE-436 | [Link](../mutation-xss/01-noscript-xmp-parser-differential.md) |
| SO-01 | Admin access-review report | Second-Order XSS | High | CWE-79, CWE-116 | [Link](../second-order-xss/01-admin-access-review-report.md) |
| FW-01 | React SSR state injection | Framework-Specific XSS | High | CWE-79, CWE-116 | [Link](../framework-specific-xss/01-react-ssr-state-injection.md) |

Findings are grouped by exploitation technique or vulnerable context. Some categories overlap with primary XSS classifications, but each finding is counted only once.

---

## 6. Finding Summaries

### Reflected XSS

**REFL-01 — Global Search Context Matrix.** The global search functionality reflects user-controlled search input into multiple HTML contexts, including the `<title>` element, the `<h1>` heading, and the search input's `value` attribute. The absence of appropriate context-specific output encoding allows reflected input to be interpreted as executable markup. Testing examined the different rendering contexts and confirmed JavaScript execution through the vulnerable search functionality.

### DOM-Based XSS

**DOM-01 — Files Hash Router.** The Files area's folder view is a client-side router driven by `location.hash` (`#/folder/<name>`). The router decodes the hash value and writes it into `innerHTML` while building breadcrumbs, with no escaping. Because the hash fragment never reaches the server as part of the HTTP request, a crafted link executes purely client-side without passing through server-side request filtering.

**DOM-02 — Help Center Search History.** The help center reads a search term from `location.search`, persists it to `localStorage`, and re-renders a "recent searches" list via `insertAdjacentHTML` on every page load. The search-results heading correctly uses `textContent`, but the recent-searches renderer does not — so a single crafted link stores a payload that re-fires on later visits to the page, including visits that no longer contain the malicious parameter, provided the stored value remains in browser storage.

**DOM-03 — Notification Center.** When a comment mentions a user, the backend generates a notification containing an excerpt of that comment. The comment thread itself safely encodes the content, but the notification center fetches and renders the excerpt from a separate API response via unescaped DOM insertion. The same underlying data is handled safely in one view and unsafely in another.

**DOM-04 — Custom Metric Calculator.** A reporting feature builds a per-row metric formula from a `metric` query-string parameter and evaluates it with `new Function()`. Because the parameter is inserted directly into the generated function body, a crafted expression using the comma operator executes arbitrary JavaScript during row evaluation, with no need to break out of any surrounding string or HTML.

### Stored XSS

**STORED-01 — Project Comments.** Comment bodies are rendered directly into the page via `innerHTML` with no output encoding. Any user able to post a comment on a project can execute JavaScript in the browser of another user who later opens the affected project's comment thread.

**STORED-02 — Support Agent Console.** The support-ticket "reference" field is restricted by an HTML `pattern` attribute and a matching JavaScript validator on form submission, but the restriction is enforced only client-side. Submitting the ticket-creation request directly, bypassing the rendered form, stored an unrestricted value, which the internal agent console then rendered unescaped as part of a "quick search" link visible only to support staff.

**STORED-03 — Team Page Bio.** A user's "About me" bio is correctly HTML-encoded on their server-rendered profile page. The same field also appears on team pages, which build their member grid client-side from a JSON API response — and that client-side renderer inserts the bio without escaping. The same stored value is safe in one view and exploitable in another.

**STORED-04 — Profile Banner URL.** A profile banner image URL is validated with `new URL()` plus a check that the protocol is `https:`. This confirms that the input can be parsed as an HTTPS URL, but does not establish whether the original input string is safe to embed in an HTML attribute. A crafted URL passed validation, and the unescaped original value broke out of the attribute it was placed into on the server-rendered page.

### Context-Specific XSS

**CTX-01 — JS Template Literal (Message Composer).** A "share" link pre-fills a message composer by embedding the message body directly into a JavaScript template literal inside an inline `<script>` tag. The implementation escapes backslashes, backticks, and the literal sequence `</`, blocking common breakout techniques, but does not account for `${...}` expression interpolation, which is evaluated as live JavaScript inside the template literal regardless of those escapes.

**CTX-02 — Shared SVG Document.** Users can upload and share files, including SVG images, in a shared Files area. Opening a shared file serves it directly with an `image/svg+xml` content type. Because SVG is an XML-based, script-capable format, embedded scripts and event handlers can execute when the file is opened as a standalone document, subject to applicable browser security controls. This differs from the restricted image context when the same file is embedded via an `<img>` tag.

### Filter and Sanitizer Bypass

**FILTER-01 — Regex Filter on Team Announcements.** Team announcements are filtered by a custom regular expression that strips `<script>` blocks, `on...=` attributes, and `javascript:` URIs before the HTML is saved. The filter operates on the literal string only: an HTML-entity-encoded event handler nested inside an `<iframe srcdoc>` attribute, and separately a plain `<svg/onload=...>` payload using a slash instead of a space before the attribute, both bypassed the same filter.

**FILTER-02 — Case-Sensitive URL Scheme Filter.** A profile "website" field is blocked from starting with `javascript:` by a check against the lowercase string. Browsers treat URL schemes case-insensitively, so a mixed-case variant of the same scheme passed the check and executed when the link was clicked.

**FILTER-03 — Double Decoding After Validation.** A discussion page reflects a `highlight` query parameter into a results banner after first stripping the characters `<`, `>`, `"`, and `'`. Because the application decodes the parameter a second time after this check — a leftover behavior from when digest links were double-encoded — a payload encoded twice contained none of the blocked characters at validation time, and was fully decoded into live markup only afterward.

**FILTER-04 — Misconfigured HTML Sanitizer.** Project descriptions are cleaned server-side with `sanitize-html`, a maintained sanitization library that strips `<script>` elements under its default configuration. A later configuration change intended to preserve formatting that was otherwise being lost loosened the attribute allowlist enough to permit `autofocus` and `onfocus` on an allowed tag, letting a link element fire its `onfocus` handler automatically on page load under the tested conditions, with no click required.

### Mutation XSS

**MUTATION-01 — `<noscript>` + `<xmp>` Parser Differential.** Discussion replies are sanitized client-side by an in-house function: the reply HTML is parsed with `DOMParser` (scripting disabled), dangerous elements and attributes are stripped from the resulting tree, and the cleaned tree is serialized back to an HTML string that the page then assigns to `innerHTML` (scripting enabled). `<noscript>` parses as ordinary markup under the first condition and as raw text under the second. By nesting the payload inside an `<xmp>` element — whose raw-text content is serialized without escaping `</` — the sanitizer never saw the payload as an element to strip, and the second, scripting-enabled parse closed the `<noscript>` block early, exposing a live `<img>` element with an `onerror` handler.

### Second-Order XSS

**SO-01 — Admin Access-Review Report.** A user's job title is shown in several places across the application — the top bar, their profile, people lists, and team pages — and those views encode it correctly. A separate, administrator-only feature builds and stores a static HTML access-review report by concatenating the same field into the report markup without equivalent encoding. The stored title only becomes dangerous when the affected report is generated and opened.

### Framework-Specific XSS

**FW-01 — React SSR State Injection.** An integration page is server-rendered with `react-dom/server` and hydrated in the browser. User-submitted reviews are rendered through React, which escapes them correctly in the markup. To support hydration, the server also serializes the same page data into `window.__NEXA_STATE__` inside an inline `<script>` block using raw `JSON.stringify()` output without additional script-context escaping. Because that serialization does not escape `<` or `>`, a review containing the literal sequence `</script>` closed the hydration script early, letting the remainder of the review be parsed as live HTML. The vulnerability lies in the application's state serialization, not React's default output escaping.

---

## 7. Remediation Themes

Grouping the 18 findings by underlying pattern rather than by individual fix:

1. **Missing or inconsistent output encoding across rendering paths** — (REFL-01, DOM-01, DOM-02, DOM-03, STORED-01, STORED-02, STORED-03, STORED-04, SO-01, FW-01). User-controlled data was rendered without appropriate encoding, or the same field was safely encoded in one view and not in another. Fix: apply context-aware output encoding at *every* point a field is rendered, not only the primary or most visible one. Use safe DOM APIs such as `textContent` for plain-text rendering and prefer shared rendering utilities over re-implementing encoding per feature.

2. **Validation enforced only client-side** — (STORED-02). Fix: treat client-side validation (HTML `pattern`, JS `submit` handlers) as a UX convenience only; enforce the required input rules server-side, since any client-side check can be bypassed by sending the request directly. Independently apply context-aware output encoding when rendering the stored reference value in the support agent console.

3. **Blocklist-based filtering and inconsistent decoding** — (FILTER-01, FILTER-02, FILTER-03). Fix: replace character/string/scheme blocklists with appropriate allowlists, and avoid custom regex filters for HTML sanitization in favor of a maintained library used with a secure configuration. Parse and validate URLs against explicitly permitted schemes. Canonicalize input before validation and avoid additional decoding operations that could invalidate earlier security checks.

4. **Loosening a secure default configuration** — (FILTER-04). Fix: any change to a sanitizer or validator's configuration should go through the same review as a security-relevant code change, particularly when the motivation is a cosmetic/formatting complaint. Do not permit executable event-handler attributes in untrusted HTML.

5. **Building executable code or markup from user input** — (DOM-04, CTX-01, FW-01). Fix: avoid `new Function()`/`eval()`-style evaluation of user-supplied expressions, avoid raw string interpolation into `<script>` contexts, and use a safe JSON-for-script serializer wherever hydration data is embedded inline. Ensure literal `<` characters are escaped so that user-controlled JSON cannot terminate the enclosing script element.

6. **Serving user-uploaded content as active content** — (CTX-02). Fix: serve untrusted script-capable uploads with `Content-Disposition: attachment` or from a separate, isolated origin that does not share application authentication cookies or privileged access. Restrict permitted file types according to application requirements.

7. **Client-side sanitizers that re-parse their own output** — (MUTATION-01). Fix: use a dedicated, actively maintained HTML sanitizer (e.g. DOMPurify) rather than a custom `DOMParser`-based implementation. Keep the sanitizer updated, use a secure configuration, and avoid modifying or re-parsing sanitized output in ways that could invalidate its security guarantees.

---

## 8. Limitations

- These are structured training exercises against a dedicated lab application, not an assessment of a live production system or any third-party organization.
- The assessment is limited to Cross-Site Scripting (XSS) and does not represent a comprehensive penetration test of the application.
- Severity ratings in this report are qualitative and specific to this lab's execution conditions and victim-interaction model; they are not CVSS scores and should not be read as such.
- CWE-79 is used as the baseline classification for all findings. Additional CWE identifiers are based on the lab platform's scenario descriptions where provided and are included where relevant to the underlying weakness.
- Demonstrated JavaScript execution is distinguished from potential consequences that were not independently validated.
- Challenge flags, credentials, session tokens, and other platform-internal secrets are excluded from this report and from all linked writeups.

---

For the full technical detail, exact payloads, and screenshots for each finding, see the corresponding writeup linked in the table above, or the [main repository README](../README.md).
