# FW-01 — Server-Side Rendering State Injection in Integration Reviews

**`</script>` Breakout in Inline SSR Hydration State JSON**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 29 |
| Vulnerability | Cross-Site Scripting (SSR hydration state injection / framework-specific) |
| Application Route | `/integrations/cargotrack` |
| Vulnerable Input | Integration review content (`body` field) |
| Source | Review content stored and serialized into SSR hydration state |
| Sink | Inline `<script>` block containing `window.__NEXA_STATE__ = {...}` |
| CWE | CWE-79, CWE-116 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

NexaConnect integration pages (`/integrations/cargotrack`) are server-side rendered with `react-dom/server` and then hydrated in the browser. Reviews are rendered by React, which escapes them correctly in the rendered markup.

To hydrate, the server also hands the page data to the browser in an inline script (`window.__NEXA_STATE__ = {...}`). Review content was serialized into that inline script without escaping `</script>` sequences. A review containing `</script>` closed the inline script element early, allowing injected HTML to be parsed as live markup and execute JavaScript in the browser.

---

## 01 — Reconnaissance

The investigation began on the CargoTrack Live integration page:

```text
http://localhost:8280/integrations/cargotrack
```

The page displays integration details, reviews, and a "Write a review" form.

The lab description noted that the page is server-side rendered with `react-dom/server` and hydrated in the browser, and that the server hands page data to the browser in an inline script.

Viewing the raw HTML source revealed the SSR hydration state inline script:

```js
window.__NEXA_STATE__ = {"integration":{...},"reviews":[{...}],"average":4.666...,"canReview":true,"csrfToken":"..."};
```

The review objects in the state JSON include the review `body` field. React's rendered review markup escapes the review text correctly (as seen when the payload appears as literal text in the Reviews list).

---

## 02 — Rendering Analysis

The page has two rendering paths for review content:

1. **React JSX rendering:** React escapes review content, so the payload appears as literal text in the Reviews list (observed in the screenshot: `</script><svg onload=alert(document.domain)>` displayed as text).
2. **SSR hydration state inline script:** The server serializes the page data (including review content) into `window.__NEXA_STATE__ = {...}` inside an inline `<script>` block. Based on the observed execution (and consistent with how inline-script serialization behaves when `</script>` is not escaped), the serialization did not escape `</script>` sequences in the review content.

The HTML parser inside a `<script>` element looks for the literal sequence `</script>` to close the script block — it does not parse JavaScript string syntax. A review body containing `</script>` therefore closes the script element early; the remaining content after `</script>` is parsed as normal HTML.

The exact server-side serialization function/template was not retrieved, and the modified raw HTML after review submission was not separately inspected. The unsafe serialization behavior is inferred from the observed execution and the pre-submission source structure.

---

## 03 — Source-to-Sink Analysis

```text
Attacker submits a review containing </script> and an HTML payload
             |
             v
Review persisted in the integration data
             |
             v
Server-side renders /integrations/cargotrack with react-dom/server
             |
             v
Server serializes page data into inline <script>:
   window.__NEXA_STATE__ = {... "body":"</script><svg onload=...>" ...};
             |
             v
HTML parser closes the <script> block at the literal </script> in the JSON string
             |
             v
Remaining markup (<svg onload=...>) parsed as live HTML
             |
             v
onload fires → JavaScript executes in the NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Review body submitted via "Write a review" form |
| Persistence | Review persisted in integration data (per lab description) |
| Safe context | React JSX rendering escapes review text correctly |
| Vulnerable context | SSR hydration state inline `<script>` — unsafe serialization inferred from execution |
| Result | Stored XSS via SSR state injection when the integration page loads |

---

## 04 — Exploitation Validation

### Proof of Concept

A review was submitted on CargoTrack Live with headline `xss check` and body:

```html
</script><svg onload=alert(document.domain)>
```

When `/integrations/cargotrack` was loaded, the server-serialized `window.__NEXA_STATE__` inline script contained the review body with the literal `</script>` sequence (inferred — the modified raw HTML was not separately inspected). The HTML parser closed the script block early, and the remaining `<svg onload=alert(document.domain)>` was parsed as live HTML.

The resulting alert displayed:

```text
localhost
```

The screenshot showed the review rendered in the Reviews list as literal text (`</script><svg onload=alert(document.domain)>` — React escaping it correctly in the rendered markup) and the alert dialog triggered by the SSR state injection.

![Confirmed SSR state injection XSS](../assets/framework-specific-xss/01-ssr-state-injection-alert.png)

### Victim Validation

I manually logged in as Priya Shah and opened `/integrations/cargotrack`. JavaScript execution was confirmed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/framework-specific-xss/02-ssr-state-injection-solved.png)

### Validation Results

| Test | Result |
|---|---|
| SSR hydration state inline script present | Confirmed (raw HTML source) |
| React JSX rendering escapes review text | Confirmed (screenshot shows literal text) |
| SSR state serialization fails to escape `</script>` | Inferred from observed execution |
| JavaScript execution on `/integrations/cargotrack` | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact server-side serialization function | Not retrieved |
| Modified raw HTML after submission inspected | Not inspected |

---

## 05 — Root Cause Analysis

The root cause is **unsafe serialization of user-controlled data into an inline `<script>` block during SSR hydration state transfer**.

The exact server-side serializer was not retrieved. However, the documented behavior of `JSON.stringify()` is that it escapes quotes and backslashes inside JSON strings but does not escape `<` and `>`. A serializer with that behavior would leave a literal `</script>` sequence inside a JSON string, which the HTML parser recognizes as the end of the script element; the rest of the JSON string after `</script>` then becomes live HTML in the page. This documented behavior is consistent with the observed execution.

React's JSX escaping protects the rendered markup but does not protect the separate inline-script serialization path.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user views the affected integration page.

### Demonstrated Impact

- Stored review payload triggered execution when `/integrations/cargotrack` was loaded.
- JavaScript execution confirmed in the browser on the NexaConnect origin.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Users who view the affected integration page may be exposed to stored XSS.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The stored payload executes when the affected integration page loads during normal page view, without requiring the victim to interact with a crafted link. Execution and cross-user validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Escape `<` in Inline Script Serialization

When embedding JSON in an inline `<script>` block, the essential protection against script-element termination is escaping the less-than character (`<` → `\u003c`). Additional escaping (`>`, `&`, `\u2028`, `\u2029`) is supplementary and context-dependent. Use a dedicated safe serializer (e.g., `serialize-javascript`) that handles these escapes, rather than a serializer that does not escape `<`.

### Prefer Safe Hydration Data Delivery

Consider delivering hydration state via:
- `<script type="application/json">` with the JSON content escaped for HTML script context (note: JSON inside a non-JS script type still requires `</script>` escaping).
- A separate JSON API endpoint fetched by the client.
- `data-*` attributes for small values, with context-appropriate HTML attribute encoding applied to the attribute values.

### Defense in Depth

- Apply a restrictive Content Security Policy that disallows inline event handlers. A nonce authorizing the original hydration script does not authorize injected event handlers. CSP provides defense in depth but does not replace safe server-side serialization.
- Trusted Types can provide supplementary protection for client-side injection sinks, but does not directly correct unsafe HTML generated by the server.

### Regression Testing

After remediation, verify that:
- Normal reviews render correctly in React markup and hydration state.
- Review content containing `</script>`, `<!--`, etc. does not break out of the inline script.
- Previously successful payloads no longer execute on `/integrations/<slug>`.
- Other SSR pages that embed user-controlled data in inline script are also safe.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that framework-level escaping (React JSX) does not protect a separate serialization path. The SSR hydration state inline script serialized review content without escaping `</script>`, allowing an HTML parser close-out even though React's rendered markup escaped the same content correctly.

Escaping the less-than character (`<` → `\u003c`) is the essential protection against the demonstrated script-element termination issue in inline script serialization. Additional character escapes are supplementary and context-dependent.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-116 — Improper Encoding or Escaping of Output](https://cwe.mitre.org/data/definitions/116.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [MDN — JSON.stringify](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify)
- [serialize-javascript](https://www.npmjs.com/package/serialize-javascript)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
