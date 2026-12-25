# DOM-02 — DOM-Based XSS in Help Center Search History

**Persistent Unsafe Rendering via `localStorage` and `insertAdjacentHTML`**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 12 |
| Vulnerability | DOM-Based Cross-Site Scripting (Client-Side Persisted) |
| Application Route | `/support/help` |
| Vulnerable Input | `q` query-string parameter persisted to `localStorage['nc.help.recent']` |
| Source | `location.search` → `localStorage` |
| Sink | `insertAdjacentHTML("beforeend", ...)` |
| CWE | CWE-79 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, JavaScript source analysis |
| Status | Confirmed |

## Overview

The NexaConnect Help Center search page keeps a list of recent searches in browser storage so users can repeat previous queries.

When a search term is submitted via the `q` query parameter, it is saved to `localStorage` and then rendered into the "Recent searches" list on the page.

The search result headings themselves are rendered safely as text, but the recent-search history list is built with `insertAdjacentHTML()` using the stored term without appropriate output encoding.

This results in DOM-based XSS whose payload is persisted client-side in `localStorage` and re-rendered on subsequent visits to `/support/help` within the same origin and browser profile.

---

## 01 — Reconnaissance

The investigation began with the Help Center page at `/support/help`.

Submitting a search term navigated to:

```text
http://localhost:8280/support/help?q=<term>
```

The page displayed:
- Search results for the submitted term.
- A "Recent searches" sidebar list containing the submitted term.

A benign canary string containing special characters was used to observe where the input was reflected:

```text
adeiii@$*
```

Observing the page and its DOM showed the term stored in `localStorage` under the key `nc.help.recent` and rendered again in the "Recent searches" list on each page load.

This indicated the application was persisting the search term in client-side storage and re-rendering it later.

---

## 02 — JavaScript Source Analysis

I inspected the application's JavaScript in DevTools → Sources and identified the relevant functions in the Help Center page module.

| Function | Responsibility |
|---|---|
| `loadRecent()` | Reads and parses the stored recent searches from `localStorage` |
| `saveRecent(term)` | Adds the new term to the list (deduplicated, max 6 entries) and saves it to `localStorage` |
| `renderRecent(list)` | Renders the recent searches into the sidebar list |
| `initHelp()` | Initializes the page: reads `q`, saves it, renders recent searches, and runs the search |

### Identifying the Source

`initHelp()` reads the `q` parameter from `location.search`:

```js
let term = (new URLSearchParams(location.search).get("q") || "").trim();
```

If `term` is present, it is passed to `saveRecent(term)`, which persists it in `localStorage`.

### Identifying the Sink

`renderRecent(list)` renders each stored term using `insertAdjacentHTML()`:

```js
for (let term of list)
  ul.insertAdjacentHTML("beforeend", `<li><a href="/support/help?q=${encodeURIComponent(term)}">${term}</a></li>`);
```

The term is URL-encoded inside the `href`, but the **visible link text** (`${term}`) is interpolated raw into the HTML string passed to `insertAdjacentHTML()`.

Because `insertAdjacentHTML()` parses its input as HTML, any markup in the stored term is interpreted as active HTML rather than displayed as text.

---

## 03 — Source-to-Sink Analysis

The complete data flow is:

```text
User-controlled q query parameter
             |
             v
        location.search
             |
             v
         initHelp()
             |
             v
      saveRecent(term)
             |
             v
   localStorage['nc.help.recent']
             |
             v
       loadRecent()
             |
             v
       renderRecent(list)
             |
             v
 insertAdjacentHTML("beforeend", ...)
             |
             v
        Browser DOM
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | `q` query parameter (`location.search`) |
| Persistence | `localStorage['nc.help.recent']` |
| Rendering function | `renderRecent()` |
| Rendering sink | `insertAdjacentHTML("beforeend", ...)` |
| Security weakness | Unencoded interpolation of stored term into HTML |
| Result | Stored term interpreted as HTML on each page render |

The persistence in `localStorage` means the payload is not just reflected once — it is stored in the browser and re-rendered each time `/support/help` is opened.

---

## 04 — Exploitation Validation

### Proof of Concept

**Payload used:**

```html
<img src=x onerror=alert(document.domain)>
```

**URL-encoded query:**

```text
http://localhost:8280/support/help?q=%3Cimg%20src%3Dx%20onerror%3Dalert(document.domain)%3E
```

When this URL is opened:

1. `initHelp()` reads `q`, decodes it, and passes the raw payload to `saveRecent(term)`.
2. `saveRecent()` stores the payload in `localStorage['nc.help.recent']`.
3. `renderRecent(saveRecent(term))` immediately renders the list.
4. The stored payload is inserted via `insertAdjacentHTML()`.
5. The browser parses `<img src=x onerror=...>` as an element, fails to load `src="x"`, and fires `onerror`.
6. `alert(document.domain)` executes in the NexaConnect origin.

The resulting alert displayed:

```text
localhost
```

![Confirmed DOM XSS execution](../assets/dom-xss/01-help-recent-alert.png)

### Persistence Behavior

Because the term is persisted in `localStorage`, the payload remains in the browser after the initial visit. Opening `/support/help` again without the original query string causes `loadRecent()` to read the stored value and `renderRecent()` to re-render it, which can trigger execution again on subsequent visits within the same origin and browser profile, including across browser restarts, until the affected entry is removed or storage is cleared.

Persistence is limited by the application's recent-search retention policy. The affected entry may also be removed when displaced by newer searches.

### Victim Simulation

Following local validation, the crafted link was delivered to the simulated user (Priya Shah) through the lab platform. The platform confirmed successful JavaScript execution and marked the lab as completed.

![Successful victim simulation](../assets/dom-xss/02-help-recent-solved.png)

### Validation Results

| Test | Result |
|---|---|
| User-controlled `q` parameter | Confirmed |
| Persistence to `localStorage` | Confirmed |
| Unsafe `insertAdjacentHTML` rendering | Confirmed |
| JavaScript execution | Confirmed |
| Re-execution on subsequent page load | Supported by source analysis |
| Victim simulation | Successful |
| Lab completion | Confirmed |

---

## 05 — Root Cause Analysis

The root cause is the unsafe rendering of a stored, user-controlled term through `insertAdjacentHTML()`.

The application URL-encodes the term for the `href` attribute but does not HTML-encode it for the visible link text.

The term is intended to be a plain-text search query. However, because it is interpolated raw into an HTML string passed to `insertAdjacentHTML()`, the browser interprets any HTML markup in the term as active content.

### Why This Is DOM-Based Client-Side Persisted XSS

| Characteristic | Observation |
|---|---|
| Input location | URL query parameter |
| Persistence | Browser `localStorage` |
| Input processing | Client-side JavaScript |
| Vulnerable operation | `insertAdjacentHTML` with raw interpolation |
| Execution environment | Browser |
| Server-side reflection required | No |

The server does not need to reflect the payload; the unsafe rendering happens entirely in the browser after the term is read and stored client-side.

Persistence is client-side and limited to the affected browser's storage context. The finding does not demonstrate server-side storage or automatic propagation of the stored content between user accounts.

### `localStorage` Is Not a Security Boundary

Storing data in `localStorage` does not sanitize it. When the stored value is later rendered into an HTML sink without encoding, it becomes executable just like any other untrusted input.

`insertAdjacentHTML()` parses HTML — unlike `textContent`, it does not treat the input as plain text.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context whenever a victim opens a crafted Help Center search link.

Because the input is persisted in `localStorage`, it can continue to trigger JavaScript execution on subsequent visits to the Help Center within the same origin and browser profile, including across browser restarts, until the affected entry is removed or the stored data is cleared.

### Demonstrated Impact

- Persistent client-side storage of attacker-controlled input.
- Unsafe HTML rendering of the stored term.
- JavaScript execution in the application's browser context during the initial crafted-link visit.
- Successful cross-user execution through the lab's victim simulation.

### Potential Impact

Depending on the victim's privileges and the application's security controls, successful exploitation could potentially result in:

- Re-execution of the payload on subsequent visits to `/support/help` within the same origin and browser profile (supported by source analysis; not independently validated at runtime).
- Unauthorized access to information available within the victim's browser session.
- Modification of application content displayed to the victim.
- Unauthorized actions within the victim's authenticated session.
- Manipulation of the application interface (e.g., phishing or social engineering).
- Continued execution across multiple visits due to persistence in `localStorage`.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**Medium — Qualitative**

JavaScript execution, client-side persistence, and victim simulation were confirmed. Exploitation requires the victim to open a crafted link, and persistence in `localStorage` theoretically allows repeated execution on subsequent visits within the same browser profile.

Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Render Stored Terms as Plain Text

The recent-search term should be rendered as a text node rather than interpolated into an HTML string.

Replace `insertAdjacentHTML()` with safe DOM construction:

```javascript
function renderRecent(list) {
  const ul = document.getElementById("help-recent");
  document.getElementById("help-recent-empty").hidden = list.length > 0;
  ul.replaceChildren();

  for (const term of list) {
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = `/support/help?q=${encodeURIComponent(term)}`;
    a.textContent = term;
    li.appendChild(a);
    ul.appendChild(li);
  }
}
```

`textContent` ensures that the search term is rendered as plain text. The link destination is assigned through the `href` DOM property, with the query parameter encoded using `encodeURIComponent()`, avoiding HTML-string construction.

### Normalize / Validate Stored Input

Before storing the term, consider normalizing or rejecting obviously invalid inputs (e.g., non-printable characters, excessively long strings). However, input validation should supplement safe rendering, not replace it.

### Clear Storage on Logout (Optional Defense)

`localStorage` persists across sessions unless explicitly cleared. If the application stores sensitive or potentially untrusted data in `localStorage`, consider clearing it on logout or providing an easy way for users to clear the recent-search list.

### Implement Defense in Depth

A restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) reduces the likelihood of injected JavaScript executing.

Trusted Types, where supported, can help restrict unsafe assignments to HTML-parsing sinks.

Neither mechanism replaces safe rendering practices.

### Regression Testing

After remediation, verify that:

- Normal Help Center search still works.
- Recent searches render correctly as plain text.
- Special characters in search terms are displayed literally.
- Previously successful payloads no longer execute.
- Stored terms cannot introduce new HTML elements or attributes.
- The "Clear recent" button still works as expected.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This investigation showed that DOM-based XSS can be combined with client-side persistence to create a stored-like effect entirely within the browser.

`localStorage` is not a trusted data store — data persisted there must still be treated as untrusted when rendered into the DOM.

The critical observation was the contrast between two rendering paths in the same feature:
- The search results heading was rendered safely as text.
- The recent-search list used `insertAdjacentHTML()` with raw interpolation, making it vulnerable.

Context-appropriate output handling must be applied consistently across all rendering paths, including data re-read from browser storage.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — DOM-Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP WSTG — Testing for DOM-Based Cross-Site Scripting](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting)
- [MDN — Element.insertAdjacentHTML()](https://developer.mozilla.org/en-US/docs/Web/API/Element/insertAdjacentHTML)
- [MDN — Node.textContent](https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent)
- [MDN — Window.localStorage](https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
