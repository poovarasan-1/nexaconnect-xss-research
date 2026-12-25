# FILTER-01 — Bypassing a Regex Filter on Team Announcements

**Entity-Encoded iframe `srcdoc` Bypass Against a Naive HTML Blocklist**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 20 |
| Vulnerability | Stored Cross-Site Scripting (filter/sanitization bypass) |
| Application Route | `/teams/design` (Product Design team page announcements) |
| Vulnerable Input | Announcement `body_html` (rich-text editor HTML source) |
| Source | Team announcement form (`body_html`) |
| Sink | Announcement rendered in `<div class="prose mt-1">` as raw HTML |
| CWE | CWE-79, CWE-184, CWE-185 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

Team members can post announcements with formatting. Per the lab description, a regex filter removes `<script>` blocks, `on...=` attributes, and `javascript:` before the HTML is saved.

The filter did not catch entity-encoded content nested inside an `<iframe srcdoc>` attribute. A crafted announcement using `&lt;`/`&gt;` and an entity-encoded event handler (`on&#101;rror`) passed the filter, and the browser decoded it into live HTML inside the iframe's `srcdoc` context, executing JavaScript when a user viewed the team page.

An alternative simpler slash-separator bypass (`<svg/onload=...>`) from the lab walkthrough was also confirmed to execute in my own (Alex Rivera) session.

---

## 01 — Reconnaissance

The investigation began on the Product Design team page `/teams/design`.

Announcements are created via a rich-text editor form that submits a hidden `body_html` field. The editor provides an HTML source-mode toggle (`data-cmd="source"`) that allows raw HTML to be submitted.

A test announcement with raw HTML (e.g. `<b>test</b>`, `<img src=x>`) showed that some HTML tags were allowed and rendered in the announcement body (`.prose mt-1`), while tags containing `on...=` were escaped/stripped by the filter.

The lab description stated the filter removes `<script>` blocks, `on...=` attributes, and `javascript:`.

---

## 02 — Filter and Rendering Analysis

Based on observed test outputs and the lab description, the filter behavior was (inferred, not retrieved from source):
- `<script>...</script>` blocks removed.
- `on...=` attributes targeted.
- `javascript:` URLs targeted.

Observed behavior with test payloads:
- Raw `<img src=x onerror=...>` was stripped/escaped (left as `&lt;img src=x`).
- Raw `<svg onLoad=...>` was reduced to `&lt;svg`.
- Entity-encoded payloads nested in attributes passed the filter.

The server-side regex implementation was not extracted; the matching behavior above is inferred from observed results and the lab description.

The announcement is rendered in `<div class="prose mt-1">` as HTML. Because the filter operates on raw input before saving, HTML entities in the input are not decoded before the regex check — they are decoded later by the browser when the attribute is parsed.

---

## 03 — Source-to-Sink Analysis

```text
Attacker submits announcement body_html via editor source mode
             |
             v
Regex filter (inferred behavior) removes <script>, on...=, javascript: from raw input
             |
             v
Entity-encoded content (e.g. &lt;img ... on&#101;rror=...&gt;) bypasses filter
             |
             v
Announcement saved and rendered in <div class="prose mt-1"> as HTML
             |
             v
Browser decodes entities inside iframe srcdoc attribute
             |
             v
Live <img onerror> element parsed inside srcdoc iframe (same origin)
             |
             v
JavaScript executes when the team page is viewed
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Announcement `body_html` via editor HTML source mode |
| Filter (inferred) | Regex blocklist for `<script>`, `on...=`, `javascript:` |
| Bypass | HTML entities (`&lt;`, `&gt;`, `on&#101;rror`) evaded the filter |
| Sink | Announcement rendered as HTML in `.prose` |
| Execution | Browser decoded entities in iframe `srcdoc`, parsed live `onerror`, fired alert |
| Result | Stored XSS on `/teams/design` |

---

## 04 — Exploitation Validation

### Proof of Concept

The payload was submitted via the announcement editor's HTML source mode:

```html
<iframe srcdoc="&lt;img src=x on&#101;rror=alert(document.domain)&gt;"></iframe>
```

Why it bypassed the filter (inferred from behavior):
- No literal `<script` sequence — `<`/`>` are HTML entities `&lt;`/`&gt;`.
- No literal `onerror=` sequence — the attribute name is `on&#101;rror` (entity-encoded `e`).
- No `javascript:` string.

When the announcement was rendered in the team page, the browser decoded the entities inside the `srcdoc` attribute into `<img src=x onerror=alert(document.domain)>` and parsed it as a document inside the iframe (same origin as NexaConnect). The `<img>` failed to load `src="x"` and fired `onerror`.

The resulting alert displayed:

```text
localhost
```

![Confirmed XSS execution via announcement filter bypass](../assets/filter-and-sanitizer-bypass/01-regex-filter-announcements-alert.png)

### Alternative Walkthrough Payload (Own Session)

The official lab walkthrough reference payload was confirmed to work in my own (Alex Rivera) session:

```html
<svg/onload=alert(document.domain)>
```

The slash `/` acts as an attribute separator in HTML5 parsing, so the browser parses `onload` as an event handler on `<svg>`, while a regex expecting whitespace before `on` misses it.

This alternative was validated in my own session, not in Priya Shah's session. The iframe `srcdoc` payload was the one used for the delivered announcement and victim validation.

### Victim Validation

I manually logged in as Priya Shah and opened `/teams/design`. The stored announcement executed the payload in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/filter-and-sanitizer-bypass/02-regex-filter-announcements-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Editor HTML source mode submits raw `body_html` | Confirmed |
| Raw `<script>` / `on...=` payloads stripped/escaped | Confirmed |
| Entity-encoded iframe `srcdoc` payload bypasses filter | Confirmed |
| Browser decodes entities inside `srcdoc` and parses `<img onerror>` | Confirmed (runtime execution) |
| `<svg/onload=...>` slash bypass works | Confirmed (own Alex Rivera session) |
| JavaScript execution on `/teams/design` | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact server-side regex implementation | Not retrieved |

---

## 05 — Root Cause Analysis

The root cause is **using a regex blocklist instead of a properly configured HTML sanitizer for a rich-text HTML field**.

A regex that removes `<script>`, `on...=`, and `javascript:` operates on the raw string before HTML entity decoding. HTML entities in attributes are decoded by the browser during parsing, so entity-encoded payloads (`&lt;`, `&gt;`, `on&#101;rror`) bypass the regex and become live HTML when rendered.

Additionally, `<iframe srcdoc>` lets an attribute carry an entire HTML document that is decoded and parsed as markup, providing a second parsing layer that the blocklist did not account for.

Regex blocklists are inherently bypassable because they do not model HTML parsing contexts. The server-side regex internals were not retrieved; the behavior described here is inferred from observed results.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user views the affected team page.

### Demonstrated Impact

- Stored announcement with entity-encoded payload persisted.
- JavaScript execution in the viewer's browser session on `/teams/design`.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Any user who views the affected team page is affected.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The stored payload executes when any user views the affected team page during a normal visit, without needing a crafted link. Execution and cross-user validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Use a Proper HTML Sanitizer for Rich-Text Announcements

Because announcements intentionally support HTML formatting, the primary remediation is a maintained HTML sanitizer (e.g., DOMPurify) with a strict allowlist of permitted tags and attributes. Sanitizers parse the HTML and operate on the DOM structure rather than raw strings, which reduces entity-encoding and parser-differential bypass risks when correctly configured and maintained.

Note: sanitizers reduce these risks but are not absolute guarantees; sanitizer vulnerabilities and configuration mistakes remain possible and should be handled via updates and careful allowlist configuration.

### Disallow Dangerous Tags and Attributes

If the announcement editor is meant to support only basic formatting:
- Restrict allowed tags to a safe subset (e.g., `b`, `i`, `u`, `a`, `p`, `ul`, `ol`, `li`, `br`).
- Do not allow `<iframe>`, `srcdoc`, event-handler attributes, or `javascript:` URLs.
- Validate URL schemes in `href`/`src` with an allowlist (`http:`, `https:`).

### Context-Aware Encoding for Plain-Text Rendering

Context-aware output encoding is appropriate when rendering plain-text values (e.g., if the announcement is displayed as text somewhere else). It is not appropriate for the rich-text field itself, since encoding the entire rich-text announcement would prevent its intended formatting. Use HTML sanitization for the rich-text field and context-aware encoding for any plain-text rendering path.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`; consider `frame-src 'none'` if iframes are not needed).
- Consider Trusted Types where supported.

### Regression Testing

After remediation, verify that:
- Normal announcements with formatting still work.
- Entity-encoded payloads are neutralized.
- `<iframe srcdoc>` and event-handler payloads do not execute.
- Previously successful payloads no longer execute on `/teams/design`.
- The sanitizer handles edge cases (nested/malformed HTML, entity encoding).

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that regex blocklists are not an effective XSS defense for a rich-text HTML field.

The filter removed `<script>`, `on...=`, and `javascript:` from raw input, but entity-encoded content (`&lt;`, `&gt;`, `on&#101;rror`) and the `<iframe srcdoc>` parsing layer bypassed it. The browser decodes HTML entities when parsing attributes and `srcdoc` documents, turning the filtered input into live HTML.

For rich-text HTML fields, a properly configured maintained HTML sanitizer is the primary remediation; context-aware output encoding applies to plain-text rendering paths.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-184 — Incomplete List of Disallowed Inputs](https://cwe.mitre.org/data/definitions/184.html)
- [CWE-185 — Incorrect Regular Expression](https://cwe.mitre.org/data/definitions/185.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [MDN — iframe srcdoc](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#srcdoc)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
