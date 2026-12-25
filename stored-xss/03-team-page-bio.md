# STORED-03 — Stored XSS via JSON API on Team Page Bio

**Inconsistent Output Encoding: Safe on Profile Page, Unsafe on Team Page Grid**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 10 |
| Vulnerability | Stored DOM-Based Cross-Site Scripting (via JSON API rendering) |
| Primary Category | Stored XSS / DOM-Based XSS |
| Application Route | `/teams/design` (Product Design team page) |
| Vulnerable Input | Profile "About me" / biography (`users.bio`) |
| Source | Profile edit form → stored user record |
| Delivery | JSON API identified from lab description and client-side JS (`/api/teams/design/members`) |
| Sink | Client-side team member grid rendering |
| CWE | CWE-79 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed (execution); exact client-side sink not conclusively identified |

## Overview

NexaConnect user profiles include an "About me" / biography field. According to the lab scenario, the profile page (`/people/<handle>`) is server-rendered and encodes the biography correctly.

The team page (`/teams/<slug>`) builds its people grid in the browser from a JSON API. Testing showed that a payload placed in the profile biography was rendered unsafely in the team member grid, allowing a stored payload to execute when a user visits the team page.

---

## 01 — Reconnaissance

The investigation began on the Product Design team page:

```text
http://localhost:8280/teams/design
```

The lab description and client-side JavaScript analysis identified a JSON API used to populate the team member grid. The client-side team module (`initTeam()` / `renderMemberCards()`) fetches member data from `/api/teams/<slug>/members` and renders the member cards in the browser.

The profile page `/people/alex.rivera` also displays the biography. The lab scenario stated that this page encodes it correctly, so the focus was on how the team page renders the biography from the JSON API.

---

## 02 — Rendering Analysis

### JavaScript source review

The client-side team module was reviewed, including `renderMemberCards()`, `initTeam()`, the `h()` DOM helper, and `compileTemplate()`.

The reviewed implementation appeared to handle biography strings as text nodes. However, this did not conclusively explain the observed JavaScript execution. JavaScript analysis was therefore performed but did not conclusively identify the vulnerable operation.

### Observed rendering

During testing, a payload placed in the profile biography field was reflected into the team page's member grid when the page rendered the member cards from the JSON API. The browser interpreted the biography content as active HTML, resulting in JavaScript execution.

The exact client-side sink (function/line) responsible for inserting the biography unsafely into the team grid was not conclusively identified from the reviewed source. Based on observed runtime behavior, the team grid rendering inserts the biography into the DOM as HTML rather than as plain text, but the specific operation was not confirmed.

By contrast, the lab scenario described the profile page `/people/<handle>` as encoding the biography correctly. That behavior was described by the lab scenario; the same biography was not independently re-tested on the profile page to confirm non-execution.

---

## 03 — Source-to-Sink Analysis

The data flow is:

```text
Attacker sets a profile "About me" / bio payload
             |
             v
Biography persisted on the user record
             |
             v
Victim visits /teams/<slug> (e.g. /teams/design)
             |
             v
Client fetches /api/teams/<slug>/members (JSON)
             |
             v
Client-side team grid rendering inserts bio as HTML
             |
             v
Browser parses the bio as active markup
             |
             v
JavaScript executes in the viewer's session
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Profile "About me" / bio field |
| Storage | Persisted on the user record |
| Safe context | Server-rendered profile page (per lab scenario; not independently re-tested) |
| Delivery | JSON API identified from lab description and JS analysis |
| Rendering | Client-side member grid on `/teams/<slug>` |
| Security weakness | Bio rendered as HTML in team grid (observed at runtime) |
| Sink identification | Not conclusively identified from source; inferred from runtime behavior |
| Result | Stored JavaScript execution when the team page is viewed |

---

## 04 — Exploitation Validation

### Proof of Concept

A payload placed in the profile "About me" / bio field led to JavaScript execution when visiting `/teams/design`. *(The exact submitted payload string was not explicitly recorded; the screenshot shows the alert displayed `1`.)*

When visiting `/teams/design`, JavaScript execution was observed during the rendering of the stored biography. The resulting browser alert displayed:

```text
1
```

This confirmed execution in the team page context.

![Confirmed stored XSS execution on team page](../assets/stored-xss/01-team-page-bio-alert.png)

### Victim Validation

I manually logged in as Priya Shah and visited `/teams/design`. The team page rendered the Product Design people grid from the JSON API, and the stored payload in the biography executed in her browser session. The lab exercise was successfully completed.

![Successful victim validation](../assets/stored-xss/02-team-page-bio-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Payload persisted in profile bio | Confirmed |
| Profile page encodes bio safely | Described by lab scenario (not independently re-tested) |
| JSON API identified for team members | From lab description and JS analysis |
| Team page grid renders bio as HTML | Confirmed (via runtime execution) |
| JavaScript execution on `/teams/design` | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact client-side sink function | Not conclusively identified |

---

## 05 — Root Cause Analysis

The root cause is **inconsistent output encoding across rendering paths**: the same stored biography value is encoded safely on the server-rendered profile page (as described by the lab scenario), but rendered unsafely as HTML when the team page builds its member grid from the JSON API.

The application treats the biography as plain text in one view and as HTML in another. The unsafe client-side rendering path allows stored markup to execute.

### Why This Is Stored DOM-Based XSS

| Characteristic | Observation |
|---|---|
| Input location | Profile biography field |
| Persistence | Stored on the user record |
| Delivery | JSON API (`/api/teams/<slug>/members`) |
| Vulnerable operation | Client-side insertion of bio as HTML (observed at runtime) |
| Execution environment | Viewer's browser (team page) |
| Result | Stored JavaScript execution on team page view |

The vulnerability has both stored and DOM-based characteristics: the payload is persisted server-side and rendered unsafely on the client via a JSON API.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when any user visits the affected team page.

### Demonstrated Impact

- Stored payload persisted in the profile biography.
- JavaScript execution in the viewer's browser session on `/teams/design`.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Any user visiting the affected team page is affected without needing to interact with a crafted link.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The stored payload executes when a user views the affected team page, without requiring a crafted link. Execution and cross-user validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Render the Biography as Plain Text in the Team Grid

The team page member grid should render the biography using text-based DOM APIs (e.g., `textContent`) rather than inserting it as HTML.

### Consistent Encoding Across All Views

The application encoded the biography safely on the profile page but not on the team page. Apply context-appropriate output encoding consistently across every rendering path that displays the biography, including server-rendered pages, JSON-API-driven client views, exports, and notifications.

### Sanitize If Rich Formatting Is Required

If the biography is intended to support formatting, sanitize it with a maintained HTML sanitizer (e.g., DOMPurify) using a strict allowlist before rendering. Plain-text rendering is preferred for plain biography fields.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported to restrict unsafe assignments to HTML-parsing sinks.

### Regression Testing

After remediation, verify that:
- Normal biographies render correctly on both profile and team pages.
- Special characters in biographies are displayed as text.
- Previously successful payloads no longer execute on `/teams/design`.
- All views that display biography data handle it safely.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that encoding a stored value safely in one view does not protect another view that renders the same data.

The biography was safely encoded on the server-rendered profile page but rendered unsafely on the team page, where the data was delivered via a JSON API and inserted into the DOM client-side.

A secondary takeaway is methodological: JavaScript source review showed a path that appeared to treat the bio as text, yet runtime execution was confirmed — highlighting the importance of distinguishing observed runtime behavior from what static review alone suggests.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — DOM-Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [MDN — Node.textContent](https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
