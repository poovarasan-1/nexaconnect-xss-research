# FILTER-02 — Case-Sensitive URL Scheme Filter on Profile Website

**Mixed-Case `javascript:` Scheme Bypass in Profile Website Link**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 21 |
| Vulnerability | Stored Cross-Site Scripting (URL scheme filter bypass) |
| Application Route | Profile settings → `/people/<handle>` (profile page website link) |
| Vulnerable Input | Profile `website` field |
| Source | Profile edit form (website URL) |
| Sink | Profile "Contact" section website link (`<a href="...">`) |
| CWE | CWE-79, CWE-178, CWE-184 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

NexaConnect profiles can link to a personal website. After a security review, the developers block websites that start with `javascript:`.

The filter was case-sensitive: it only blocked lowercase `javascript:`. Browsers treat URL schemes case-insensitively, so a mixed-case scheme such as `JaVaScRiPt:` was not blocked and executed as JavaScript when the profile website link was clicked.

---

## 01 — Reconnaissance

The investigation began in profile settings (`/account/profile`), where a personal website URL can be set.

The profile page `/people/<handle>` renders the website URL as a clickable link in the Contact section.

The lab description stated that the developers block websites that start with `javascript:`.

---

## 02 — Filter and Rendering Analysis

Per the lab description, the validation checks whether the website value starts with `javascript:`.

Because URL schemes are case-insensitive in browsers, the check needed to be case-insensitive (or better, an allowlist of `http:`/`https:` only). A case-sensitive `startsWith("javascript:")`-style check only blocks the exact lowercase string.

The server-side filter implementation was not extracted; the case-sensitive behavior is per the lab description and the observed successful bypass.

The website URL is rendered as a link in the profile Contact section. Clicking the link navigates to the URL, and browsers interpret mixed-case `javascript:` schemes as JavaScript.

---

## 03 — Source-to-Sink Analysis

```text
Attacker sets profile website field to a mixed-case javascript: payload
             |
             v
Case-sensitive filter only blocks lowercase javascript:
             |
             v
Payload passes validation and is persisted in profile website
             |
             v
Victim opens /people/<handle> and clicks the website link
             |
             v
Browser treats mixed-case scheme as javascript: (schemes are case-insensitive)
             |
             v
JavaScript executes in the NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Profile website field |
| Filter | Case-sensitive check blocking lowercase `javascript:` only (per lab description) |
| Bypass | Mixed-case scheme `JaVaScRiPt:` |
| Sink | Profile Contact website link |
| Execution | JavaScript executed on link click in victim's session |

---

## 04 — Exploitation Validation

### Proof of Concept

The profile website field was set to:

```text
JaVaScRiPt:alert(document.domain)
```

The mixed-case scheme bypassed the case-sensitive `javascript:` filter and was persisted.

When the website link on `/people/alex.rivera` was clicked, the browser treated `JaVaScRiPt:` as the `javascript:` scheme (schemes are case-insensitive) and executed `alert(document.domain)`.

The resulting alert displayed:

```text
localhost
```

![Confirmed XSS execution via mixed-case javascript: scheme](../assets/filter-and-sanitizer-bypass/01-case-sensitive-scheme-alert.png)

### Victim Validation

I manually logged in as Priya Shah, opened `/people/alex.rivera`, and clicked the website link in the Contact section. JavaScript execution was confirmed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/filter-and-sanitizer-bypass/02-case-sensitive-scheme-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Lowercase `javascript:` blocked by filter | Per lab description |
| Mixed-case `JaVaScRiPt:` accepted by filter | Confirmed |
| Website link rendered on profile Contact section | Confirmed (screenshot) |
| JavaScript execution on link click | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact server-side filter implementation | Not retrieved |

---

## 05 — Root Cause Analysis

The root cause is **case-sensitive URL scheme validation**.

URL schemes are case-insensitive in browsers and per the URL specification. A filter that only checks for the exact lowercase `javascript:` string can be bypassed by a mixed-case variation such as `JaVaScRiPt:`. This investigation confirmed the mixed-case bypass specifically; it did not exhaustively test every possible case variation.

The underlying issue is not the case-sensitivity alone — it is the blocklist approach of checking for `javascript:` instead of validating against an allowlist of safe schemes (`http:`, `https:`).

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user clicks the profile website link.

### Demonstrated Impact

- Mixed-case `javascript:` scheme bypassed the case-sensitive filter.
- Stored in profile website field and rendered as a link.
- JavaScript execution confirmed in the victim's browser session when the link was clicked.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.
- Abuse of profile links to target users who view the profile and click the link.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**Medium — Qualitative**

JavaScript execution and cross-user validation were confirmed. Exploitation requires the victim to click the profile website link. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Validate URL Schemes Against an Allowlist (Case-Insensitive)

Parse the URL and validate the scheme against an allowlist of safe schemes (`http:`, `https:`). URL schemes must be compared case-insensitively.

### Reject Dangerous Schemes Regardless of Case

Do not rely on `startsWith("javascript:")` or similar blocklists. If blocklisting is used at all, it must be case-insensitive and should still be supplemented by an allowlist.

### Safely Render URLs in `href`

When rendering the website URL into an `href`, use the parsed/normalized URL and ensure only safe schemes are allowed. Apply HTML attribute encoding when inserting into the HTML attribute.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of `javascript:` URL execution.
- Use framework-provided URL safety mechanisms as supplementary protection, while enforcing application-level URL scheme validation. Application-level validation should remain the primary security control.

### Regression Testing

After remediation, verify that:
- `http://` and `https://` website URLs are accepted and render correctly.
- `javascript:` URLs in any case (`javascript:`, `JaVaScRiPt:`, `JAVASCRIPT:`) are rejected.
- Previously successful payloads no longer execute.
- Other schemes (`data:`, `vbscript:`) are also rejected by the allowlist.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that URL scheme filtering must be case-insensitive, and that blocklists are weaker than allowlists.

Browsers treat URL schemes case-insensitively, so a case-sensitive check for `javascript:` can be bypassed with a mixed-case variation. The robust approach is to parse the URL and allow only safe schemes (`http:`, `https:`).

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-178 — Improper Handling of Case Sensitivity](https://cwe.mitre.org/data/definitions/178.html)
- [CWE-184 — Incomplete List of Disallowed Inputs](https://cwe.mitre.org/data/definitions/184.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [MDN — URL](https://developer.mozilla.org/en-US/docs/Web/API/URL)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
