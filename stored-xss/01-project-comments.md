# STORED-01 — Stored XSS in Project Comments

**Raw HTML Comment Body Rendered Unsafely in the Comment Thread**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 07 |
| Vulnerability | Stored Cross-Site Scripting |
| Application Route | `/projects/P-1042/comments` |
| Vulnerable Input | Project comment body |
| Source | Comment submission form |
| Sink | Comment thread rendering (`.comment-body`) |
| CWE | CWE-79 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, lab victim simulation |
| Status | Confirmed |

## Overview

NexaConnect project pages include a comment thread at `/projects/<id>/comments`. Comments support `@first.last` mentions and preserve line breaks.

While testing, I found that the comment body is persisted by the application and rendered directly into the comment thread as HTML without output encoding. A comment containing an HTML payload executed JavaScript when the comment thread was viewed, including by the project owner.

---

## 01 — Reconnaissance

The investigation began on the Carrier Portal v3 project comment thread:

```text
http://localhost:8280/projects/P-1042/comments
```

Normal comments were displayed under a `.comment-body` container inside the thread.

Submitting a benign comment (`hello`) showed the comment stored and rendered under `.comment-body`. I then tested a comment containing raw HTML to determine whether the comment body was encoded or rendered as markup.

---

## 02 — HTML Rendering Analysis

The comment thread renders the comment body as HTML without encoding.

A test comment containing raw HTML confirmed the behavior through DOM inspection: the submitted markup appeared in the `.comment-body` container as active DOM rather than being displayed as literal text.

This demonstrated that the comment thread rendering path treats the comment body as HTML rather than as plain text.

The vulnerable rendering behavior was confirmed through DOM inspection. The exact application function or server-side template responsible for rendering the comment body was not independently identified.

---

## 03 — Source-to-Sink Analysis

The data flow is:

```text
Attacker submits a comment containing HTML/JS on a project
             |
             v
Comment is persisted by the application
             |
             v
Project comment thread is opened by a viewer (e.g., project owner)
             |
             v
Comment body is rendered into .comment-body as HTML
             |
             v
Browser parses the comment body as active markup
             |
             v
JavaScript executes in the viewer's session
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Project comment submission form |
| Persistence | Comment persisted by the application |
| Rendering | Comment thread `.comment-body` container |
| Security weakness | Comment body rendered as HTML without output encoding |
| Result | Stored JavaScript execution when the comment thread is viewed |

---

## 04 — Exploitation Validation

### Proof of Concept

A comment was submitted on Carrier Portal v3 containing:

```html
<img src=x onerror=alert(1)>
```

The comment was persisted and rendered directly in the `.comment-body` container:

```html
<div class="comment-body"><img src=x onerror=alert(1)></div>
```

Because no output encoding was applied, the browser parsed the `<img>` element. The invalid `src="x"` failed to load and fired the `onerror` handler, executing `alert(1)`.

The resulting alert displayed:

```text
1
```

![Confirmed stored XSS execution in project comments](../assets/stored-xss/01-project-comments-alert.png)

### Victim Validation

I logged in as Priya Shah, the project owner, and opened the Carrier Portal v3 comment thread. JavaScript execution was confirmed in her browser session, and the lab exercise was successfully completed.

![Successful victim validation](../assets/stored-xss/02-project-comments-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Comment body accepted and persisted | Confirmed (via cross-user execution) |
| Comment body rendered as HTML in `.comment-body` | Confirmed (DOM inspection) |
| `<img onerror>` payload parsed as element | Confirmed |
| JavaScript execution in viewer's browser | Confirmed |
| Victim validation as project owner | Successful |
| Lab completion | Confirmed |

---

## 05 — Root Cause Analysis

The root cause is the unsafe rendering of the persisted comment body as HTML without output encoding or sanitization.

The comment thread is intended to display user-submitted comment text, with support for mentions and line breaks. However, the rendering path inserts the comment body into the DOM as HTML, so any markup in the comment is interpreted as active content.

### Why This Is Stored XSS

| Characteristic | Observation |
|---|---|
| Input location | Project comment submission form |
| Persistence | Comment persisted by the application |
| Rendering | Comment thread `.comment-body` |
| Execution environment | Viewer's browser |
| User interaction required | Only opening the project comment thread |
| Result | Persistent JavaScript execution when the thread is viewed |

Unlike reflected XSS, the payload is persisted by the application and executes when the affected comment thread is opened.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when the affected project comment thread is viewed.

### Demonstrated Impact

- Stored comment payload rendered as active HTML.
- JavaScript execution in the viewer's browser session.
- Cross-user execution confirmed in the project owner's session (Priya Shah).

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Any user who opens the comment thread is affected without needing to interact with a crafted link.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.
- Abuse of comment threads to target project owners, team leads, or administrators.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

Unlike labs requiring a victim to open a crafted link, the stored payload executes when a user views the affected comment thread. Execution and victim validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Render Comment Bodies as Plain Text

Comment bodies should be rendered as text rather than interpreted as HTML, unless a strict safe-subset formatting model is required.

Use text-based DOM APIs (e.g., `textContent` / `document.createTextNode`) for plain comments, and apply mention and line-break handling without concatenating raw HTML.

### Context-Aware Encoding for Any Rich Formatting

If comments must support formatting, sanitize the comment body with a maintained HTML sanitizer (e.g., DOMPurify) using a strict allowlist before rendering, and ensure output is encoded for the target context.

Do not rely on manual regex filtering or blocklists.

### Consistent Encoding Across All Rendering Paths

Comment-derived content appears in multiple places (comment thread, notifications, activity feeds). Ensure all rendering paths apply safe output handling consistently.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported to restrict unsafe assignments to HTML-parsing sinks.

### Regression Testing

After remediation, verify that:
- Normal comments and mentions still render correctly.
- Line breaks are preserved safely.
- HTML in comments is displayed as text or rejected.
- Previously successful payloads no longer execute.
- Comment-derived content in other views (notifications, feeds) remains safe.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated direct stored XSS in a project comment thread.

The vulnerability was not in a secondary/derived view (unlike the notification center lab) but in the comment thread itself: the persisted comment body was rendered as HTML without output encoding.

The key lesson is that persisted user content must be treated as untrusted at every rendering point, and plain-text comment bodies should not be inserted into HTML-parsing sinks.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [MDN — Node.textContent](https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
