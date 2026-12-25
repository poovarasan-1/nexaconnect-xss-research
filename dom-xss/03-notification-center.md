# DOM-03 — DOM-Based XSS in Notification Center

**Stored Notification Excerpt Rendered Unsafely in the Client**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 13 |
| Vulnerability | Stored DOM-Based Cross-Site Scripting |
| Primary Category | DOM-Based XSS |
| Persistence | Server-side notification record |
| Delivery | JSON API response (`/api/notifications`) |
| Application Route | `/notifications` |
| Vulnerable Input | Stored notification `excerpt` generated from a project comment that mentions the victim |
| CWE | CWE-79 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, lab victim simulation |
| Status | Confirmed (execution); client-side sink not captured from source |

## Overview

NexaConnect shows notifications when a user is mentioned in a project comment. The comment thread itself encodes user content correctly. However, the notification center renders stored notification excerpts in the browser from the `/api/notifications` JSON response.

During testing, I confirmed that a stored comment payload mentioning the victim executed when the victim opened `/notifications`. The vulnerable input and cross-user execution are confirmed. The exact client-side rendering function responsible for interpreting the excerpt as HTML was not captured from source during this test; observed runtime behavior demonstrates that the excerpt is interpreted as HTML rather than rendered as text.

---

## 01 — Reconnaissance

The investigation began with the notification center at `/notifications`.

The lab description identified `/api/notifications` as the JSON API responsible for delivering notification data. Testing focused on the behavior of the stored excerpt when rendered in the notification center.

The notification center displays each notification as a list item containing:
- The actor name.
- The action (verb).
- The notification title.
- The excerpt text.
- A timestamp.

The scenario stated that comments mention users and that the comment thread itself encoded content correctly. The focus was therefore on how notification excerpts are produced and rendered in the notification center.

---

## 02 — Source Analysis

The specific client-side rendering function was **not captured from source** during this test. The notification rendering code in the client module was not extracted or inspected at the time of testing.

Based on observed runtime behavior — the stored excerpt executing when the notification center rendered — the notification list inserts the excerpt into the DOM as HTML (via a method such as `innerHTML` or `insertAdjacentHTML`) rather than as text. The exact function and line responsible were not independently confirmed.

This writeup therefore separates:
- **Confirmed runtime behavior:** stored excerpt is interpreted as HTML in the notification center and executes JavaScript.
- **Not confirmed from source:** the specific client-side sink/function that performs the unsafe insertion.

---

## 03 — Source-to-Sink Analysis

The following data flow is based on the lab description and observed runtime behavior:

```text
Attacker posts a project comment containing a mention and an XSS payload
             |
             v
Server creates a notification for the mentioned user
             |
             v
Notification record contains excerpt derived from the comment
             |
             v
GET /api/notifications returns the notification JSON
             |
             v
Client-side notification rendering inserts the excerpt
             |
             v
Browser interprets the excerpt as active markup
             |
             v
JavaScript executes in the mentioned user's session
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Project comment mentioning the victim |
| Server storage | Notification record with an `excerpt` derived from the comment |
| Delivery | `/api/notifications` JSON response (from lab description) |
| Rendering | Client-side notification list |
| Security weakness | Stored excerpt interpreted as active HTML in the browser |
| Sink identification | Not confirmed from source; inferred from runtime behavior |
| Result | JavaScript execution in the victim's notification center |

The key distinction from the earlier Stored XSS in Project Comments lab is that the comment thread itself encoded content correctly; the vulnerability was in the **notification excerpt rendering path**, not the comment thread.

---

## 04 — Exploitation Validation

### Proof of Concept

1. A project comment was created mentioning the victim and containing an XSS payload in the comment text.
2. The server generated a notification for the mentioned user. The notification excerpt contained the payload.
3. When the mentioned user opened `/notifications`, the notification center loaded the excerpt and executed the payload.

**Payload used in the comment:**

```html
<img src=x onerror=alert(1)>
```

**Example comment:**

```text
@Priya Shah <img src=x onerror=alert(1)>
```

*(The exact mention syntax accepted by the app was not exhaustively verified; the workflow is: post a comment containing a mention of the victim plus the payload.)*

The notification excerpt retained the payload, and when the victim viewed `/notifications`, the browser parsed the injected image element, failed to load `src="x"`, and fired `onerror`.

The resulting alert displayed:

```text
1
```

![Confirmed DOM XSS execution in the notification center](../assets/dom-xss/01-notification-center-alert.png)

### Victim Simulation

The victim simulation signed in as Priya Shah, opened `/notifications`, and confirmed successful JavaScript execution. The lab platform marked the exercise as completed.

![Successful victim simulation](../assets/dom-xss/02-notification-center-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Comment mention generates notification | Confirmed |
| Notification excerpt contains stored payload | Confirmed |
| Notification delivery through `/api/notifications` | Identified from lab description; response not independently verified |
| JavaScript execution on `/notifications` | Confirmed |
| Victim simulation | Successful |
| Lab completion | Confirmed |
| Client-side sink identification | Not confirmed from source |

---

## 05 — Root Cause Analysis

The root cause is the unsafe rendering of a stored notification excerpt derived from user-controlled comment content.

Although the original comment thread encoded user content correctly, the notification generation pipeline stored an excerpt derived from the comment, and the notification center rendered that excerpt in a way that allowed HTML execution in the victim's browser.

### Why This Is DOM-Based XSS

| Characteristic | Observation |
|---|---|
| Input source | Stored project comment (mention) |
| Intermediate storage | Notification record with excerpt |
| Delivery | JSON API (`/api/notifications`) |
| Client-side processing | Notification rendering code |
| Vulnerable operation | Unsafe interpretation of excerpt as HTML in the browser |
| Execution environment | Browser (victim's session) |
| Server-side reflection required | No |

The server does not directly reflect the payload into an HTML response. The payload is stored, delivered via JSON, and rendered unsafely on the client. The vulnerability therefore has both stored and DOM-based characteristics; these classifications are not mutually exclusive.

### Inconsistent Encoding Across Rendering Paths

The same underlying user-controlled data (comment content) was handled safely in one view (the comment thread) but unsafely in another view (the notification center excerpt).

This demonstrates a common weakness in applications that reuse stored content across multiple rendering paths without applying context-appropriate output encoding consistently.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when the mentioned user opens the notification center.

### Demonstrated Impact

- Stored payload delivered through the notification system.
- Unsafe interpretation of the stored notification excerpt in the client.
- JavaScript execution in the mentioned user's browser session.
- Successful cross-user execution through the lab's victim simulation.

### Potential Impact

Depending on the victim's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the victim's browser session.
- Modification of application content displayed to the victim.
- Unauthorized actions within the victim's authenticated session.
- Manipulation of the application interface.
- Abuse of mention/notification workflows to deliver payloads to privileged users (e.g., project owners, team leads, administrators).

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

Unlike labs that require the victim to open a specially crafted link, here the victim simply visits their normal notification center. JavaScript execution and victim simulation were confirmed in the mentioned user's session. The attacker only needs the ability to post a comment mentioning the victim; the victim does not need to interact with a crafted URL.

Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Render Notification Excerpts Safely

The notification excerpt should be rendered as plain text rather than interpreted as HTML.

Where excerpts are built in the client, use text-based DOM APIs (e.g., `textContent`) rather than interpolation into HTML strings or attributes.

Where excerpts are built on the server, ensure the stored excerpt is treated as plain text when rendered in the client.

### Apply Consistent Context-Aware Encoding Across Rendering Paths

The application encoded comment content safely in the comment thread but not in the notification excerpt path.

All rendering paths that display user-controlled content should apply context-appropriate output encoding consistently, including:
- Comment threads.
- Notification excerpts.
- Activity feeds.
- Digest emails.
- Search results.

### Sanitize Notification Content If HTML Is Required

If notification excerpts need to support safe formatting, sanitize the excerpt using a maintained HTML sanitizer (e.g., DOMPurify) with a strict allowlist before rendering. However, safe text rendering is preferred for plain excerpts.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported to restrict unsafe assignments to HTML-parsing sinks.

### Regression Testing

After remediation, verify that:
- Normal mention notifications still appear correctly.
- Notification excerpts display mention text as literal text.
- Special characters in comments do not introduce active markup in the notification center.
- Previously successful payloads no longer execute in `/notifications`.
- Other rendering paths that display comment-derived content remain safe.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated a stored DOM-based XSS in which the originating feature (project comments) encoded content correctly, but a downstream feature (notification center) rendered a derived excerpt unsafely.

Security controls must be applied consistently across all rendering paths. Encoding content safely in one view does not protect another view that displays the same underlying data.

A secondary takeaway is methodological: confirmed runtime execution and complete source-level sink identification are separate findings. Where source analysis does not conclusively pinpoint the sink, the report should state that limitation rather than present unverified code as retrieved evidence.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — DOM-Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
