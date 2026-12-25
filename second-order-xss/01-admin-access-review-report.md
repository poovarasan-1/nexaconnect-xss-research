# SO-01 — Second-Order XSS in Admin Access-Review Report

**Unsafe Rendering of Stored Profile Job Title in Generated Admin Report HTML**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 26 |
| Vulnerability | Second-order Cross-Site Scripting |
| Application Route | `/admin/reports/<id>` (admin access-review report) |
| Vulnerable Input | Profile job title field |
| Source | Profile job title |
| Sink | Admin access-review report generated and stored as HTML |
| CWE | CWE-79, CWE-116 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, manual victim login as Dana Whitfield |
| Status | Confirmed |

## Overview

NexaConnect displays a user's job title in the top bar, profile, people lists, and team pages. Per the lab description, those normal views encode it correctly.

Workspace administrators periodically generate an access review for auditors. The report is built once and stored as HTML. When the report is generated, the stored profile job title is rendered unsafely into the report HTML without appropriate output encoding. Opening the generated report as an administrator executes the stored payload.

A payload placed in the job title field executed when Dana Whitfield (workspace administrator) generated and opened the report at `/admin/reports/3`.

---

## 01 — Reconnaissance

The investigation began with the profile settings page (`/account/profile`) where the job title field is editable.

Normal views displaying the job title (top bar, profile page, people lists, team pages) encoded the value correctly per the lab description.

The lab scenario pointed to workspace administrators periodically generating an access review for auditors, with the report built once and stored as HTML. The report is accessible at `/admin/reports/<id>`.

---

## 02 — Rendering Analysis

Per the lab description:
- Normal views encode the job title correctly.
- The admin access-review report is built once and stored as HTML.

The admin report generator rendered the stored profile job title unsafely into the report HTML without appropriate output encoding. When an administrator opens the generated report, the browser parses the stored HTML and executes any embedded payload.

The server-side report generation source and escaping behavior were not retrieved; the behavior above is per the lab description and observed execution. The exact implementation technique (e.g., string concatenation vs template interpolation) was not verified.

---

## 03 — Source-to-Sink Analysis

```text
Attacker sets profile job title to an XSS payload
             |
             v
Job title stored on the user profile
             |
             v
Administrator generates the access-review report
             |
             v
Report built once and stored as HTML, rendering the job title without appropriate output encoding
             |
             v
Administrator opens /admin/reports/<id>
             |
             v
Browser parses the report HTML including the unsafely rendered job title
             |
             v
JavaScript executes in the administrator's browser session
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Profile job title field |
| Safe context | Normal views encode the job title correctly (per lab description) |
| Sink | Admin access-review report generated and stored as HTML |
| Security weakness | Job title rendered unsafely into report HTML without appropriate output encoding |
| Result | Second-order XSS in the administrator's session |

---

## 04 — Exploitation Validation

### Proof of Concept

The payload used in the job title field was:

```html
<img src=x onerror=alert(document.domain)>
```

When Dana Whitfield generated the access-review report and opened `/admin/reports/3`, the stored job title payload was rendered in the report HTML and executed.

The screenshot showed Alex Rivera's report row, an apparently blank Job Title cell, and the browser alert.

The resulting alert displayed:

```text
localhost
```

![Confirmed second-order XSS execution in admin report](../assets/second-order-xss/01-admin-report-alert.png)

### Victim Validation

I manually logged in as Dana Whitfield (IT & Workspace Administrator), generated the access-review report, and opened `/admin/reports/3`. JavaScript execution was confirmed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/second-order-xss/02-admin-report-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Job title field accepts payload | Confirmed |
| Normal views encode job title (per lab description) | Per lab description |
| Admin report generated and stored as HTML | Per lab description |
| Report opened by administrator | Confirmed |
| JavaScript execution in administrator's session | Confirmed |
| Victim validation (manual login as Dana Whitfield) | Successful |
| Lab completion | Confirmed |
| Exact server-side report generation source | Not retrieved |

---

## 05 — Root Cause Analysis

The root cause is **inconsistent output encoding across rendering paths**, specifically in the admin access-review report generator.

The application encoded the job title correctly in normal views (top bar, profile, people lists, team pages), but the report generator rendered the stored job title unsafely into the generated report HTML without appropriate output encoding.

The vulnerability is second-order because the payload is stored via one feature (profile job title) and rendered unsafely in a separate operation (administrator report generation/opening).

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context in the browser session of an administrator who opens the generated access-review report.

### Demonstrated Impact

- Payload persisted in the profile job title field.
- Unsafe rendering of the job title in the generated admin report.
- JavaScript execution in the administrator's browser session (Dana Whitfield).
- Cross-user execution confirmed via manual login as the administrator.

### Potential Impact

Depending on the administrator's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the administrator's browser session.
- Unauthorized actions within the administrator's authenticated session.
- Modification of report content displayed to the administrator.
- Manipulation of the application interface.
- Abuse of the administrator's session to access or act on admin functions.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The stored payload executes in the administrator's browser session when the access-review report is opened. Execution and cross-user validation were confirmed. Further consequences, including full account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Apply Output Encoding in the Report Generator

The report generator must context-encode the job title (and all other user-controlled fields) when building report HTML. Use a templating engine with auto-escaping, or explicitly encode values for HTML context.

### Consistent Encoding Across All Rendering Paths

The application encoded the job title safely in normal views but not in the report generator. Apply context-appropriate output encoding consistently across every rendering path, including generated reports, exports, and stored HTML artifacts.

### Regenerate or Invalidate Previously Generated Reports

Regenerate or invalidate previously stored HTML reports containing unsafely rendered user-controlled data. Correcting the report generator alone may not remove vulnerable content from existing report artifacts, since the application stores generated reports as HTML.

### Sanitize If Rich Formatting Is Required

If reports need to support formatting, sanitize fields with a maintained HTML sanitizer (e.g., DOMPurify) with a strict allowlist before embedding them in the stored report HTML.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing in the admin session.
- Consider Trusted Types where supported.

### Regression Testing

After remediation, verify that:
- Normal access-review reports render correctly.
- User-controlled fields in reports are context-encoded.
- Previously successful payloads no longer execute in `/admin/reports/<id>`.
- Existing stored reports containing unsafe content are regenerated or invalidated.
- Other report types and exports handle user-controlled fields safely.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that encoding a field safely in normal views does not protect a separate feature that renders the same field unsafely.

The job title was encoded correctly in the top bar, profile, people lists, and team pages, but the admin access-review report generator rendered it unsafely into stored HTML. Second-order XSS occurs when a value is accepted/stored in one context and rendered unsafely in another operation.

Context-appropriate output encoding must be applied consistently across all rendering paths, including generated reports and exports. Existing stored report artifacts may also need to be regenerated or invalidated after the fix.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-116 — Improper Encoding or Escaping of Output](https://cwe.mitre.org/data/definitions/116.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
