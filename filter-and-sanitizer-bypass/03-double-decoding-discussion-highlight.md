# FILTER-03 — Double Decoding After Validation in Discussion Highlights

**Double URL-Encoding Bypass Against a Post-Filter Decode Pass**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 22 |
| Vulnerability | Reflected Cross-Site Scripting (double-decoding bypass) |
| Application Route | `/discussions/2?highlight=...` |
| Vulnerable Input | `highlight` query-string parameter |
| Source | HTTP query-string parameter `highlight`, rendered in the discussion highlight banner |
| Sink | Highlight banner ("Showing replies that mention ...") rendered in HTML context |
| CWE | CWE-79, CWE-174, CWE-179 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools |
| Status | Confirmed |

## Overview

Links in the e-mail digest open a discussion with matching replies highlighted via `/discussions/2?highlight=...`.

Per the lab description, the banner strips `< > " '` from the value to stay safe, and the value is decoded once more afterwards because digest links used to be double-encoded.

The character stripping occurred before the additional decoding pass. By double-encoding the payload, the stripping pass saw no dangerous raw characters, and the subsequent decode produced an active `<svg onload=...>` element in the highlight banner, executing JavaScript in the browser.

---

## 01 — Reconnaissance

The investigation began with a discussion page with the highlight parameter:

```text
http://localhost:8280/discussions/2?highlight=async
```

The page displays a banner:

```text
Showing replies that mention "async"
```

The lab description stated that the banner strips `< > " '` from the value, and that the value is decoded once more afterwards because digest links used to be double-encoded. The character stripping is the filtering operation; the key detail is that it runs before the additional decoding pass.

---

## 02 — Filter and Rendering Analysis

Per the lab description, the processing is:
- The raw value is filtered by stripping `<`, `>`, `"`, `'`.
- The value is decoded once more afterwards.

The double-encoding bypass relies on the order: the stripping step checks the still-encoded value and sees no literal `<`, `>`, `"`, `'`. The subsequent decode turns the encoded payload into live markup, which is then rendered in the highlight banner.

The exact server-side implementation was not retrieved. The processing sequence described here is inferred from the lab description and observed execution.

---

## 03 — Source-to-Sink Analysis

The following conceptual sequence is **inferred** from the lab description and observed behavior (implementation not retrieved):

```text
Attacker crafts a /discussions/2?highlight=... URL with a double-encoded payload
             |
             v
Initial query-parameter parsing (framework decoding)
             |
             v
Filter step: strip < > " ' from the still-encoded value
             |
             v
Additional decode pass decodes the value into <svg onload=...>
             |
             v
Value rendered in the highlight banner ("Showing replies that mention ...")
             |
             v
Browser parses the decoded value as HTML
             |
             v
JavaScript executes in the NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | `highlight` query parameter (double-encoded) |
| Initial parsing | Framework query-parameter decoding (inferred) |
| Filter | Strips `< > " '` before the extra decode pass (per lab description) |
| Additional decoding | Post-filter decode pass (inferred from lab description and observed execution) |
| Sink | Highlight banner rendered in HTML context |
| Result | Reflected XSS on `/discussions/2` |

---

## 04 — Exploitation Validation

### Proof of Concept

The payload was `<svg onload=alert(document.domain)>`.

It was URL-encoded once:

```text
%3Csvg%20onload%3Dalert(document.domain)%3E
```

and then double-encoded (each `%` → `%25`):

```text
%253Csvg%2520onload%253Dalert(document.domain)%253E
```

**Full URL:**

```text
http://localhost:8280/discussions/2?highlight=%253Csvg%2520onload%253Dalert(document.domain)%253E
```

Opening this URL resulted in successful JavaScript execution, and the lab platform marked the exercise as completed.

![Confirmed XSS via double-decoding highlight](../assets/filter-and-sanitizer-bypass/01-double-decoding-highlight-solved.png)

*(The screenshot shows the URL with the double-encoded payload and the solved banner with the yellow highlight box in the "Showing replies that mention ..." area. An alert dialog was not visible in the captured screenshot.)*

### Validation Results

| Test | Result |
|---|---|
| `highlight` parameter rendered in banner | Confirmed |
| Filter strips `< > " '` before extra decode | Per lab description |
| Double-encoded payload bypasses first-pass strip | Inferred from runtime execution and lab description |
| Additional decode produces `<svg onload=...>` | Inferred from runtime execution and lab description |
| JavaScript execution in browser | Confirmed (lab completion) |
| Lab completion | Confirmed |
| Exact server-side filter/decode implementation | Not retrieved |
| Intermediate decoded value / DOM inspection | Not independently inspected |

---

## 05 — Root Cause Analysis

The root cause is **filtering performed before an additional decoding pass** (double-decoding order bug).

The application strips dangerous characters from the raw value and then decodes the value once more. Because the filtering happens before the second decode, an attacker can double-encode the payload so that the first pass sees only harmless encoded characters, and the second decode turns them into active HTML.

The correct approach is to establish the canonical decoded representation of the input, then validate it, and apply context-appropriate output encoding for rendering.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user opens a crafted `/discussions/2?highlight=...` link.

### Demonstrated Impact

- Double-encoded payload resulted in JavaScript execution in the browser.
- Lab platform marked the exercise as completed.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.
- Exfiltration of data accessible to same-origin scripts.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**Medium — Qualitative**

JavaScript execution was confirmed with a crafted link. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Decode to a Canonical Representation Before Validation

Ensure the application accounts for decoding already performed by its framework. Avoid redundant decoding passes. Validate the canonical decoded representation of the input rather than a partially decoded form.

### Use an Allowlist for the Highlight Term

The highlight value is intended to be a search term. Validate it against a strict allowlist (e.g., alphanumeric characters and safe punctuation only) after decoding to the canonical representation.

### Apply Context-Appropriate Output Encoding

Render the highlight term using text-based DOM APIs (`textContent`) or context-appropriate output encoding in the banner, rather than inserting it as raw HTML.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported.

### Regression Testing

After remediation, verify that:
- Normal highlight terms work.
- Double-encoded payloads are not decoded into active HTML.
- `<`, `>`, `"`, `'` are properly handled after canonical decoding.
- Previously successful payloads no longer execute.
- Highlight terms with special characters display safely as text.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that validation order matters. Stripping dangerous characters before an additional decoding pass is bypassable with double-encoded payloads.

The correct sequence is: establish the canonical decoded representation once (accounting for framework decoding), then validate, then apply context-appropriate output encoding for rendering.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-174 — Double Decoding of the Same Data](https://cwe.mitre.org/data/definitions/174.html)
- [CWE-179 — Incorrect Behavior Order: Early Validation](https://cwe.mitre.org/data/definitions/179.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [MDN — decodeURIComponent](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/decodeURIComponent)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
