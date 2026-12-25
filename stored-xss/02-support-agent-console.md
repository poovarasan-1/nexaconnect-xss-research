# STORED-02 — Stored XSS in Support Agent Console

**Insufficient Server-Side Validation Bypass Leading to Stored XSS in the Internal Agent Console**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 09 |
| Vulnerability | Stored Cross-Site Scripting (second-order into a privileged staff view) |
| Application Route | `/support/console/<ticketNumber>` |
| Vulnerable Input | `tickets.reference` (ticket creation `POST /support/tickets`) |
| Source | Ticket creation form / direct HTTP POST / proxy interception |
| Sink | Agent Console quick-search link (`#ticket-reference`) |
| CWE | CWE-79 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, console `fetch()`/`URLSearchParams`, Caido (intercepting proxy), lab victim simulation |
| Status | Confirmed |

## Overview

NexaConnect lets any user raise a support ticket. The ticket form includes an optional order/invoice/asset reference field with a strict format (`INV-88213`) enforced by an HTML `pattern` attribute and client-side JavaScript.

Support agents see the ticket reference as a quick-search link in the internal Agent Console at `/support/console/<ticketNumber>`.

Client-side validation was bypassed by submitting the ticket request directly (via browser console `fetch`/`URLSearchParams` and via Caido interception). Server-side validation was insufficient to reject the crafted reference, and the stored `reference` was rendered unsafely into the Agent Console quick-search link. This allowed a stored payload to execute in the support agent's browser session when they opened the ticket.

---

## 01 — Reconnaissance

The investigation began with the support ticket creation form.

The form fields included:
- `subject` (required)
- `category` (`IT & access`, `General`, etc.)
- `priority` (`low`, `normal`, `high`, `urgent`)
- `reference` (optional, `maxlength="16"`, `pattern="[A-Z]{2,4}-[0-9]{3,8}"`)
- `description` (required)

Client-side validation in the page module (`initTicketForm`) used the regex `/^[A-Z]{2,4}-[0-9]{3,8}$/` and blocked form submission for invalid references.

Tickets created via the form appeared in the Agent Console at `/support/console/<ticketNumber>`, where the reference was displayed as a quick-search link.

---

## 02 — Validation and Rendering Analysis

### Client-side validation

The ticket form's validation was enforced in the browser via:
- The HTML `pattern` attribute on the `reference` input.
- A JavaScript `submit` event handler that checked the same regex and prevented submission on failure.

Because this validation ran only in the browser, the ticket creation request could be sent directly to the server, bypassing the client-side check.

### Observed HTTP responses

Direct requests were tested with different request formats and field values. The following HTTP responses were observed:
- A `500` response when the request was sent using `FormData` (`multipart/form-data`).
- A `400` response on some requests where field values or required fields differed from the form's expected inputs.
- A successful response when the request matched the form's `application/x-www-form-urlencoded` format and included valid required fields.

The exact server-side causes of the `500` and `400` responses were suspected (request format mismatch, invalid/omitted fields, reference validation) but were not conclusively proven from server-side source or logs.

### Agent Console rendering

In the Agent Console ticket detail view (`/support/console/<ticketNumber>`), the reference was rendered inside a quick-search link under an element with `id="ticket-reference"`. A normal ticket displayed:

```html
<dd class="mono" id="ticket-reference">
  <a href="/search?q=INV-123">INV-123</a>
</dd>
```

When a ticket was created with a payload in the `reference` field, the stored value was rendered unsafely into this quick-search link context.

The exact server-side template or function responsible for the Agent Console rendering was not extracted during this lab; the unsafe rendering was confirmed through DOM inspection and runtime execution.

---

## 03 — Source-to-Sink Analysis

The data flow is:

```text
Attacker submits a support ticket with a crafted reference value
  (direct POST / URLSearchParams / Caido interception)
             |
             v
Client-side pattern + JS validation bypassed
             |
             v
Ticket persisted with the crafted reference
             |
             v
Support agent opens the ticket in /support/console/<ticketNumber>
             |
             v
Reference rendered unsafely into the quick-search link (#ticket-reference)
             |
             v
Browser parses injected markup / event handler
             |
             v
JavaScript executes in the agent's session
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Support ticket creation form (`POST /support/tickets`) |
| Validation bypassed | HTML `pattern` + client-side JS regex |
| Persistence | Ticket persisted with the crafted reference |
| Rendering | Agent Console quick-search link (`#ticket-reference`) |
| Security weakness | Unsafe rendering of stored reference into HTML; insufficient server-side validation |
| Result | Stored XSS in the support agent's browser session |

---

## 04 — Exploitation Validation

### Bypassing Client-Side Validation

Client-side validation on the `reference` field was bypassed by sending the ticket creation request directly, without going through the form's JavaScript `submit` handler. Two methods were used:

1. **Browser console (`fetch` + `URLSearchParams`)** — for quick iteration and response debugging.
2. **Caido (intercepting proxy)** — to intercept the ticket creation request, modify the `reference` value, and forward it to the server.

### Using Caido to Intercept and Modify the Request

The Caido workflow was:

1. Start Caido with browser traffic routed through it and interception enabled.
2. Fill in the ticket creation form normally (with a valid reference such as `INV-123`) and submit it.
3. In Caido, intercept the outgoing `POST /support/tickets` request before it reaches the server.
4. In the intercepted request body (`application/x-www-form-urlencoded`), modify the `reference` parameter to the crafted payload.
5. Forward the modified request to the server.

A Caido screenshot from one of the test requests showed a `302` redirect to `/login?next=%2Fsupport%2Ftickets` — that particular forwarded request was redirected to login (session state at that moment) and does not by itself demonstrate payload persistence. Other requests created tickets with the crafted reference, as confirmed by the tickets later appearing in the Agent Console.

### Proof of Concept

**Payload used (stored in `reference`):**

```text
INV-123"><img src=x onerror=alert(document.domain)>
```

**Example form-encoded request body (as used in direct POST / proxy-modified request):**

```text
_csrf=<token>&subject=t&category=General&priority=normal&reference=INV-123%22%3E%3Cimg+src%3Dx+onerror%3Dalert%28document.domain%29%3E&description=d
```

Multiple test tickets were created during iteration. The exact request that created the final successful ticket was not conclusively linked to a single captured request body; however, tickets with crafted references were created and subsequently viewed in the Agent Console.

### Execution Results

Both screenshots observed during testing showed the alert dialog displaying the NexaConnect origin (`localhost`), confirming `alert(document.domain)` executed.

| Evidence | NC-4833 | NC-4835 |
|---|---|---|
| Victim | Marcus Oyelaran | Marcus Oyelaran |
| Screenshot alert | `localhost` (`alert(document.domain)`) | `localhost` (`alert(document.domain)`) |
| Automated victim log | Reported `alert("nexaconnect")` | — |
| Result | Successful | Successful |

- **NC-4833:** Opening `/support/console/NC-4833` as Marcus Oyelaran executed `alert(document.domain)` — the screenshot shows `localhost:8280 says localhost`. The platform's automated victim log recorded the same execution as `alert("nexaconnect")` on `/support/console/NC-4833`.
- **NC-4835:** A later ticket created during the same testing also executed `alert(document.domain)` — screenshot shows `localhost:8280 says localhost`.

Both observations confirm JavaScript execution in the support agent's browser session.

![Confirmed stored XSS execution in Agent Console](../assets/stored-xss/01-support-agent-console-alert.png)

### Victim Validation

The lab victim simulation signed in as Marcus Oyelaran (Support Team Lead), opened the Agent Console, and clicked the ticket entry. JavaScript execution was confirmed in his session, and the lab platform marked the exercise as completed.

![Successful victim validation](../assets/stored-xss/02-support-agent-console-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Client-side reference validation blocked normal form submit | Confirmed |
| Direct POST bypassed client-side validation | Confirmed |
| Caido interception modified `reference` in transit | Confirmed |
| `FormData` request produced HTTP 500 | Observed |
| Incorrect fields / request format produced HTTP 400 | Observed |
| Correct `application/x-www-form-urlencoded` request accepted when fields valid | Confirmed |
| Payload reference persisted in ticket | Confirmed (via Agent Console rendering) |
| Unsafe rendering in Agent Console quick-search link | Confirmed (DOM inspection) |
| JavaScript execution in agent session (NC-4833) | Confirmed (screenshot `localhost`; automated log `nexaconnect`) |
| JavaScript execution in agent session (NC-4835) | Confirmed (screenshot `localhost`) |
| Victim validation (Marcus Oyelaran) | Successful |
| Lab completion | Confirmed |

---

## 05 — Root Cause Analysis

The root cause is a combination of weaknesses:

1. **Insufficient server-side validation** on the ticket `reference` field. Client-side validation (HTML `pattern` + JS regex) was bypassed by sending the request directly; invalid reference values were still accepted and persisted.
2. **Unsafe rendering of the stored reference** in the Agent Console quick-search link, where the stored value was inserted into HTML without appropriate output encoding.

The stored value was accepted by the server when the request format and required fields matched, and the Agent Console rendering path treated the stored reference as HTML rather than plain text.

### Why This Is Stored XSS

| Characteristic | Observation |
|---|---|
| Input location | Support ticket creation form (`POST /support/tickets`) |
| Validation bypassed | Client-side `pattern` + JS regex; server-side validation insufficient |
| Persistence | Ticket persisted with crafted `reference` |
| Rendering | Agent Console quick-search link (`#ticket-reference`) |
| Execution environment | Support agent's browser session |
| Result | Stored JavaScript execution in a privileged internal view |

The payload targets a privileged internal view (Agent Console) rather than the original submitter, making the impact higher than a self-only XSS.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context in the browser session of a support agent viewing the affected ticket in the Agent Console.

### Demonstrated Impact

- Stored payload persisted via the ticket `reference` field.
- Unsafe rendering of the stored reference in the Agent Console quick-search link.
- JavaScript execution in the support agent's browser session (confirmed via screenshots for NC-4833 and NC-4835 showing `localhost`, and automated victim log for NC-4833).
- Successful cross-user execution in a privileged internal view.

### Potential Impact

Depending on the support agent's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the agent's browser session.
- Unauthorized actions within the agent's authenticated session.
- Modification of ticket/agent console content displayed to the agent.
- Manipulation of the application interface.
- Abuse of the support agent's session to access or act on support-related functions.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The vulnerability executes in a privileged internal support view (Agent Console) when the agent opens the affected ticket. Client-side validation was bypassed, and cross-user execution in the agent's session was confirmed. Further consequences, including full account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Server-Side Validation for the Reference Field

Validate the `reference` field server-side using an anchored allowlist regex:

```text
^[A-Z]{2,4}-[0-9]{3,8}$
```

The field is optional, so empty references must remain permitted. Non-empty reference values must satisfy the allowlist regex.

Client-side validation should remain as a UX convenience but must not be relied on as a security control.

### Safe Rendering in the Agent Console

Render the stored reference as text and/or build the quick-search link with DOM APIs rather than raw HTML concatenation:
- Use `textContent` for the visible link text.
- Set `href` via the DOM property, encoding the query parameter with `encodeURIComponent()`.
- Avoid interpolating the reference directly into an HTML template string.

### Consistent Encoding Across Views

Ensure the reference value is context-encoded everywhere it appears (customer ticket view, Agent Console, search results, exports, notifications).

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported to restrict unsafe assignments to HTML-parsing sinks.

### Regression Testing

After remediation, verify that:
- Normal ticket creation still works with valid references.
- Empty references remain accepted (field is optional).
- Non-empty invalid references are rejected server-side regardless of client-side bypass attempts.
- The Agent Console renders references safely (as text) and the quick-search link functions correctly.
- Previously successful payloads no longer execute in `/support/console/<ticket>`.
- Reference values are safely handled in all other views where they appear.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated a stored XSS in a privileged internal view (Agent Console) enabled by insufficient server-side validation on the ticket reference field and unsafe HTML rendering of the stored value.

Client-side validation can be bypassed simply by sending the HTTP request directly (via browser console `fetch`/`URLSearchParams` or via an intercepting proxy like Caido). Validation must be enforced server-side.

Stored user input that appears in privileged internal views must be treated as untrusted and rendered with context-appropriate output encoding.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [MDN — Node.textContent](https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent)
- [MDN — URLSearchParams](https://developer.mozilla.org/en-US/docs/Web/API/URLSearchParams)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
