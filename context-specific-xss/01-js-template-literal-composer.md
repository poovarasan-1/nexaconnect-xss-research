# CTX-01 — XSS in a JavaScript Template Literal (Message Composer Prefill)

**Expression Interpolation Bypass in Server-Generated Template Literal**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 16 |
| Vulnerability | Cross-Site Scripting (JavaScript template literal context) |
| Application Route | `/messages/new` |
| Vulnerable Input | `body` query-string parameter |
| Source | HTTP query-string parameter `body`, embedded by the server into an inline JavaScript template literal |
| Sink | `window.composeDraft = { body: \`...\` };` (JavaScript template literal) |
| CWE | CWE-79, CWE-95 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

NexaConnect has a "Share" feature that opens the message composer pre-filled via `/messages/new?to=...&body=...`. The server reads the `body` query parameter and embeds it into the page inside an inline `<script>` as a JavaScript template literal:

```html
<script>
window.composeDraft = { body: `` };
</script>
```

Per the lab description, the server escapes backslashes, backticks, and `</` so the literal or script cannot be terminated directly.

However, the value is inserted into a JavaScript **template literal**, where `${...}` expressions are evaluated. The `${` syntax was not blocked, allowing JavaScript expression evaluation when the page loads.

---

## 01 — Reconnaissance

The investigation began with the message composer prefill endpoint:

```text
http://localhost:8280/messages/new?to=...&body=...
```

The server-rendered HTML snippet observed was:

```html
<script>
window.composeDraft = { body: `` };
</script>
```

The client-side `initCompose()` function reads `window.composeDraft` and prefills the message textarea (`#compose-body`) if the textarea is empty.

The lab description stated that backslashes, backticks, and `</` are escaped — meaning direct termination of the template literal or script block is not possible. The focus was therefore on what remains executable inside a template literal without those characters.

---

## 02 — Rendering Analysis

The `body` parameter is embedded by the server into a JavaScript template literal inside an inline `<script>` block:

```js
window.composeDraft = { body: `...` };
```

Template literals in JavaScript support `${ expression }` interpolation. Even when backticks, backslashes, and `</` are escaped, a `${...}` sequence inside the template literal is evaluated as JavaScript when the script runs.

The server-side escaping function/template code was not directly extracted; the escaping behavior described above is per the lab description.

---

## 03 — Source-to-Sink Analysis

```text
Attacker crafts a /messages/new URL with body containing ${...}
             |
             v
Server embeds body into inline <script> template literal
             |
             v
Browser parses <script>, template literal is evaluated
             |
             v
${...} expression executes as JavaScript at page load
             |
             v
JavaScript executes in the NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | `body` query parameter (server-embedded into inline script) |
| Escaping | `\`, `` ` ``, `</` escaped (per lab description) |
| Missing handling | `${...}` expression interpolation not blocked |
| Sink | JavaScript template literal in inline `<script>` |
| Result | JavaScript expression evaluation at page load |

---

## 04 — Exploitation Validation

### Proof of Concept

**Payload used:**

```text
${alert(document.domain)}
```

**URL-encoded `body`:**

```text
%24%7Balert(document.domain)%7D
```

**Full URL (as shown in the browser address bar in the screenshot):**

```text
http://localhost:8280/messages/new?to=priya.shah&body=%24%7Balert(document.domain)%7D
```

The server embedded the decoded `body` into the template literal:

```js
window.composeDraft = { body: `${alert(document.domain)}` };
```

When the page loaded, the browser evaluated the template literal, executing `alert(document.domain)` in the NexaConnect origin.

Because `alert(...)` returns `undefined`, the template literal evaluated to the string `"undefined"`, which `initCompose()` then prefilled into the message textarea. This was observable in the screenshot: the message field contained `undefined`, and the alert dialog displayed `localhost`.

The resulting alert displayed:

```text
localhost
```

![Confirmed XSS execution via template literal](../assets/context-specific-xss/01-js-template-literal-alert.png)

### Victim Validation

I manually logged in as Priya Shah and opened the crafted `/messages/new?to=priya.shah&body=...` link. JavaScript execution was confirmed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/context-specific-xss/02-js-template-literal-solved.png)

### Validation Results

| Test | Result |
|---|---|
| `body` embedded into inline `<script>` template literal | Confirmed (server-rendered HTML) |
| `\`, `` ` ``, `</` escaping (per lab description) | Per lab description |
| `${alert(document.domain)}` evaluates as expression | Confirmed |
| JavaScript execution on page load | Confirmed |
| Textarea prefilled with `"undefined"` from expression result | Confirmed (screenshot) |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact server-side escaping function | Not retrieved |

---

## 05 — Root Cause Analysis

The root cause is **incomplete context handling for a JavaScript template literal**.

The server escaped characters that affect literal/script termination and escape handling: backtick (`` ` ``) is the template-literal delimiter, backslash (`\`) affects escape-sequence interpretation, and `</` is the beginning of a script-closing sequence (`</script`) that the HTML parser looks for. However, the server did not account for `${...}` expression interpolation, which is evaluated as JavaScript inside any template literal.

Escaping delimiters and escape characters is not sufficient. Untrusted data placed inside a JavaScript template literal must either be avoided entirely or serialized/encoded so that no expression interpolation can occur (e.g., `JSON.stringify` plus HTML-safe script embedding, or passing data via a non-script mechanism).

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user opens a crafted `/messages/new` link.

### Demonstrated Impact

- JavaScript expression evaluation via template literal interpolation.
- Execution confirmed on the NexaConnect origin at page load.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the victim's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the victim's browser session.
- Unauthorized actions within the victim's authenticated session.
- Modification of application content displayed to the victim.
- Manipulation of the application interface.
- Exfiltration of data accessible to same-origin scripts.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**Medium — Qualitative**

JavaScript execution and cross-user validation were confirmed. Exploitation requires the victim to open a crafted link. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Do Not Interpolate Untrusted Data into JavaScript Template Literals

The `body` value should not be embedded into an inline `<script>` template literal. Passing untrusted input directly into JavaScript source is inherently risky.

### Safely Embed Data for Client-Side Hydration

If the value must be delivered to the client for prefill, use a safe mechanism:
- Serialize data with `JSON.stringify` and escape `<`, `>`, `&`, and line-separator characters when embedding in an inline script.
- Or deliver the value via a `data-*` attribute (HTML-attribute-encoded) and read it with the DOM.
- Or fetch the draft from a JSON API endpoint instead of embedding it in inline script.

Do not rely on escaping only template-literal delimiters (`` ` ``, `\`) or `</`; `${` expression evaluation must also be prevented.

### Supplementary Controls (Defense in Depth)

- A restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) can help reduce inline script execution, but CSP may not prevent execution if the vulnerable inline script is itself authorized through a nonce or hash-based policy.
- Trusted Types can restrict certain DOM XSS sinks, but does not directly prevent server-generated JavaScript source injection of this kind.

These are supplementary controls, not direct fixes for this finding.

### Regression Testing

After remediation, verify that:
- Normal message prefill works with arbitrary text (including `$`, `{`, `}`, backticks, quotes).
- `${...}` sequences in `body` are not evaluated.
- Previously successful payloads no longer execute.
- The composer textarea is prefilled with the literal text, not an evaluated expression.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that escaping the obvious delimiters of a JavaScript template literal (backtick, backslash, `</`) is not sufficient if `${...}` expression interpolation remains unblocked.

Context-appropriate handling for a JavaScript template literal must prevent expression evaluation, not just literal termination. Untrusted data should not be embedded directly into JavaScript source.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-95 — Improper Neutralization of Directives in Dynamically Evaluated Code](https://cwe.mitre.org/data/definitions/95.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [MDN — Template literals](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Template_literals)
- [MDN — JSON.stringify](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
