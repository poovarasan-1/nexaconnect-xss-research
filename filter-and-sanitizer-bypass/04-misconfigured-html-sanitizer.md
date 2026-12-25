# FILTER-04 — Misconfigured HTML Sanitizer in Project Description

**Event-Handler Attribute Allowed by Loosened Sanitizer Configuration; Auto-Focus Triggers Execution**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 23 |
| Vulnerability | Stored Cross-Site Scripting (sanitizer misconfiguration) |
| Application Route | `/projects/P-1049` (Brand Refresh 2026) — project description |
| Vulnerable Input | Project description via rich-text editor HTML source mode |
| Source | Project description field (rich-text editor) |
| Sink | Rendered project description ("About this project") as HTML |
| CWE | CWE-79, CWE-1173 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

Project descriptions use the rich-text editor and are cleaned on the server with `sanitize-html`. Per the lab description, `<script>` elements are removed, but a developer changed the configuration because the editor "kept losing formatting".

The loosened configuration allowed an executable event-handler attribute on an allowed tag. The payload used in this lab was an `<a>` tag with `autofocus` and `onfocus`. When the project page was opened, the browser focused the element automatically and fired `onfocus`, executing `alert(document.domain)`.

---

## 01 — Reconnaissance

The investigation began on the Brand Refresh 2026 project page (`/projects/P-1049`), specifically the "About this project" description area.

The description is edited through the rich-text editor, which has an HTML source-mode toggle. The lab description stated that `<script>` elements disappear (removed by the server-side `sanitize-html` processing) and that the configuration was changed because formatting was being lost.

---

## 02 — Sanitizer and Rendering Analysis

What was described by the lab:
- `sanitize-html` is used server-side.
- `<script>` elements are removed.
- The configuration was loosened because the editor "kept losing formatting".

What was inferred from observed execution:
- An event-handler attribute (`onfocus`) survived the sanitizer on an allowed tag, along with `autofocus`.
- The rendered description is inserted into the "About this project" section as HTML.

What was not retrieved:
- The exact `sanitize-html` configuration (`allowedTags`, `allowedAttributes`, `allowedSchemes`, etc.) was not inspected.

---

## 03 — Source-to-Sink Analysis

```text
Attacker submits project description HTML via editor source mode
             |
             v
Server-side sanitize-html removes <script> elements (per lab description)
but permits executable event-handler attributes (inferred from execution)
             |
             v
Description stored and rendered in "About this project" as HTML
             |
             v
Victim opens /projects/P-1049
             |
             v
Browser auto-focuses the element and fires onfocus
             |
             v
alert(document.domain) executes in the NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Project description (rich-text editor source mode) |
| Sanitizer | `sanitize-html`; `<script>` removal per lab description; exact config not retrieved |
| Bypass | Executable event-handler attribute permitted on an allowed tag (inferred from execution) |
| Sink | Rendered project description as HTML |
| Execution | Browser auto-focused the element and fired `onfocus` |
| Result | Stored XSS on `/projects/P-1049` |

---

## 04 — Exploitation Validation

### Proof of Concept

The payload used during this lab was:

```html
<a href="#" autofocus onfocus="alert(document.domain)">test</a>
```

When the project page `/projects/P-1049` was opened, the browser focused the `<a>` element because of `autofocus` and fired the `onfocus` handler.

The resulting alert displayed:

```text
localhost
```

![Confirmed XSS execution via misconfigured sanitizer](../assets/filter-and-sanitizer-bypass/01-misconfigured-sanitizer-alert.png)

### Victim Validation

I manually logged in as Priya Shah and opened `/projects/P-1049`. The stored payload executed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/filter-and-sanitizer-bypass/02-misconfigured-sanitizer-solved.png)

### Validation Results

| Test | Result |
|---|---|
| `<script>` elements removed by sanitizer | Per lab description |
| Payload `<a href="#" autofocus onfocus="alert(document.domain)">test</a>` persisted | Confirmed |
| Project description rendered as HTML | Confirmed |
| `autofocus`/`onfocus` fired on page load | Confirmed (runtime execution) |
| JavaScript execution on `/projects/P-1049` | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact `sanitize-html` configuration | Not retrieved |

---

## 05 — Root Cause Analysis

The root cause is a **misconfigured HTML sanitizer allowlist** that permitted executable event-handler attributes.

The developer loosened the `sanitize-html` configuration to preserve formatting, which allowed an event-handler attribute (`onfocus`) on an allowed tag. `autofocus` itself is not an executable attribute or an XSS vulnerability — it explains the execution trigger by focusing the element on page load, which fires `onfocus`.

Even though `<script>` elements were removed, the loosened attribute allowlist allowed executable event handlers through. A maintained sanitizer is only as safe as its configuration.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user opens the affected project page.

### Demonstrated Impact

- Payload persisted in the project description.
- JavaScript execution in the viewer's browser session on `/projects/P-1049`.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Users with access to the affected project page may be exposed to stored XSS.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The stored payload executes when users with access to the affected project page open it, without needing a crafted link. Execution and cross-user validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Use a Strict, Correctly Configured HTML Sanitizer

Configure `sanitize-html` (or another maintained sanitizer) with a strict allowlist:
- Allow only safe formatting tags (`p`, `br`, `strong`, `em`, `u`, `a`, `ul`, `ol`, `li`, etc.).
- **Disallow executable event-handler attributes (`on*`)** — this is the security-critical control.
- Do not allow auto-focusing attributes on tags unless explicitly required and safe.
- Validate `href`/`src` schemes against an allowlist (`http:`, `https:`).
- Ensure sanitizer configuration is reviewed as security-sensitive code.

### Do Not Loosen Sanitizer Configuration for Formatting Convenience

If the editor "loses formatting", address that by explicitly allowing only the specific safe tags/attributes needed, rather than loosening the allowlist broadly. Review configuration changes as part of code review.

### Apply Output Encoding Where Appropriate

Context-appropriate output encoding applies when rendering plain-text values. For the rich-text description field, use the sanitizer's allowlist as the primary control.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported.

### Regression Testing

After remediation, verify that:
- Normal description formatting still works.
- Event-handler attributes (`onfocus`, `onclick`, etc.) are stripped or rejected.
- `autofocus` and other auto-focusing attributes are not allowed on tags.
- Previously successful payloads no longer execute on `/projects/P-1049`.
- Sanitizer configuration changes are covered by tests.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that using a maintained sanitizer library does not make an application safe if its configuration is misconfigured.

Loosening the attribute allowlist to "keep formatting" allowed an executable event-handler attribute on an allowed tag, reintroducing stored XSS. `autofocus` was merely the execution trigger; the security-critical issue was permitting executable event-handler attributes. Sanitizer configuration must be strict and treated as security-sensitive.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-1173 — Improper Use of Validation Framework](https://cwe.mitre.org/data/definitions/1173.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [sanitize-html documentation](https://www.npmjs.com/package/sanitize-html)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
