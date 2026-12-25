# STORED-04 — Stored XSS in Profile Banner URL

**HTML Attribute Breakout via Server-Rendered CSS `url()` Context**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 15 |
| Vulnerability | Stored Cross-Site Scripting (HTML attribute breakout) |
| Application Route | `/people/<handle>` (tested `/people/alex.rivera`) |
| Vulnerable Input | Stored profile `users.banner_url` |
| Source | Profile banner image URL field |
| Sink | Server-rendered `.profile-hero` placeholder (`style="background-image: url('...')"`) |
| CWE | CWE-79 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

NexaConnect profiles can display a custom banner image. The server validates the banner URL with `new URL()` and requires `protocol === "https:"`.

The lab scenario and official walkthrough describe the profile header as initially rendered with a server-side `.profile-hero` placeholder that embeds the raw banner URL inside a `style` attribute. Because `new URL()` + protocol validation only checks URL syntax and scheme, it does not make the raw string safe for insertion into an HTML attribute.

A crafted banner URL containing a double-quote breakout closes the `style` attribute and injects an `<img onerror>` element, which executes when the profile page loads.

The client-side `renderBanner()` function in `profile.js` assigns the banner via `hero.style.backgroundImage` (CSSOM property) using `url.href` plus quote/backslash/newline replacement — a path that is safe against the investigated HTML attribute breakout. The XSS occurred via the server-rendered placeholder.

---

## 01 — Reconnaissance

The investigation began with the profile page:

```text
http://localhost:8280/people/alex.rivera
```

The page includes a banner area (`.profile-hero`). The vulnerable HTML structure (`<div class="profile-hero" style="background-image: url('...')">`) is described by the official walkthrough; a raw View Source HTML snippet from my own browser was not separately captured in this session.

The banner URL comes from the stored profile field `users.banner_url`.

---

## 02 — Rendering Analysis

### Server-side validation

The lab description states the server validates the banner URL with `new URL()` and requires `protocol === "https:"`. That validation rejects non-https URLs but does not reject characters like `"` or `'` inside the URL path.

### Client-side renderer (safe for this HTML breakout)

The profile module contains:

```js
function renderBanner(container, person) {
  let placeholder = container.querySelector(".profile-hero");
  if (!placeholder || !person.bannerUrl) return;
  let url;
  try {
    url = new URL(person.bannerUrl);
  } catch {
    return;
  }
  if (url.protocol !== "https:") return;
  let hero = h("div", { class: "profile-hero" });
  hero.style.backgroundImage = `url("${url.href.replace(/["\\\n\r]/g, (c) => encodeURIComponent(c))}")`, placeholder.replaceWith(hero);
}
```

This client path assigns the value through the `backgroundImage` CSSOM property (not by parsing raw HTML) and uses `url.href` plus escaping of quote/backslash/newline characters. That makes it safe against the investigated HTML attribute breakout. It should not be treated as a universal guarantee against all possible injection classes.

### Server-rendered placeholder (vulnerable)

The initial server-rendered `.profile-hero` embeds the raw banner URL into a double-quoted `style` attribute that itself contains single-quoted CSS `url('...')`. A `"` in the raw URL closes the `style="..."` attribute, allowing HTML attribute injection.

The exact server-side template/function was not retrieved; the structure is described by the walkthrough.

---

## 03 — Source-to-Sink Analysis

```text
Attacker sets profile banner URL to a crafted https:// URL
             |
             v
Server validates new URL(url).protocol === "https:"
             |
             v
Raw URL stored and embedded in server-rendered .profile-hero style attribute
             |
             v
Victim opens /people/<handle>
             |
             v
Browser parses the crafted URL in style="background-image: url('...')"
             |
             v
Double quote closes style attribute and injects <img onerror=...>
             |
             v
JavaScript executes in the victim's browser
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | Profile banner URL field |
| Validation | `new URL()` + `protocol === "https:"` (syntax/scheme only) |
| Safe client path | `renderBanner()` uses CSSOM property + `url.href` + escaping |
| Vulnerable path | Server-rendered `.profile-hero` style attribute with raw URL (per walkthrough) |
| Result | Stored HTML attribute breakout leading to JavaScript execution |

---

## 04 — Exploitation Validation

### Official Reference Payload

The official walkthrough reference payload for this lab is:

```text
https://images.example/a.png');"><img src=x onerror=alert(document.domain)>
```

This URL passes `new URL()` and `https:` protocol validation. When embedded into the server-rendered placeholder, the `"` closes the `style` attribute, and the injected `<img>` element is parsed into the DOM.

*(This is the official reference payload. The exact payload string I submitted during my own successful run was not separately recorded; the lab was completed using a payload consistent with the walkthrough technique.)*

Opening `/people/alex.rivera` caused the injected `<img>` to fail to load and fire `onerror`.

The resulting alert displayed:

```text
localhost
```

![Confirmed stored XSS execution in profile banner](../assets/stored-xss/01-profile-banner-alert.png)

### Victim Validation

I manually logged in as Priya Shah and opened `/people/alex.rivera`. The injected payload executed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/stored-xss/02-profile-banner-solved.png)

### Validation Results

| Test | Result |
|---|---|
| Banner URL accepted by server validation (`https:` required) | Confirmed |
| Server-rendered `.profile-hero` structure | Described by official walkthrough; not separately captured via View Source |
| Double quote closes `style` attribute and injects `<img>` | Per walkthrough technique |
| JavaScript execution on profile page | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact server-side template code | Not retrieved |
| Client-side `renderBanner()` safety against this HTML breakout | Confirmed from pasted source |

---

## 05 — Root Cause Analysis

The root cause is **output context mismatch**: the application validates the banner URL as a URL (syntax + `https:` scheme), but then embeds the raw string into an HTML attribute (`style="..."`) that itself contains a nested CSS `url('...')` context, without context-appropriate encoding for either layer.

URL validation checks that the value is a syntactically valid `https:` URL. It does not prevent a double quote (`"`) in the URL path from closing the `style="..."` HTML attribute. Characters such as single quote (`'`), parentheses, and semicolon relate to the nested CSS `url('...')` context rather than the HTML attribute boundary.

The client-side renderer `renderBanner()` handles the value safely against this HTML breakout (assigning via CSSOM property and using `url.href`), but the initial server-rendered `.profile-hero` placeholder does not, and the browser parses that placeholder before/while the client code runs.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when any user views the affected profile page.

### Demonstrated Impact

- Stored profile banner URL rendered unsafely in a server-rendered HTML attribute.
- JavaScript execution in the profile page's browser context.
- Cross-user execution confirmed by manually logging in as Priya Shah.
- No crafted link needed beyond visiting the profile page.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.
- Abuse of profile pages to target other users who view the profile.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

The stored payload executes when any user views the affected profile page, without needing to interact with a crafted link. Execution and victim validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Encode for the HTML Attribute Context

The server-rendered `.profile-hero` `style` attribute must HTML-attribute-encode the banner URL so that `"`, `'`, `<`, `>`, and `&` cannot break out of the HTML attribute boundary.

### Encode for the Nested CSS Context

Because the URL is placed inside `url('...')` within the `style` attribute, CSS escaping (or a proper CSSOM assignment) is also required to prevent breaking out of the CSS `url()` context. HTML attribute encoding and CSS escaping are separate requirements for the two nested contexts.

### Avoid Inline Style Attributes for User-Controlled URLs

Prefer setting the banner via CSSOM/DOM APIs in client-side code (as `renderBanner()` does), or serve the banner URL through a validated, encoded mechanism that avoids raw HTML string concatenation.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected event-handler JavaScript executing.
- Consider Trusted Types where supported to restrict unsafe assignments to HTML-parsing sinks.

### Regression Testing

After remediation, verify that:
- Normal `https://` banner URLs still render correctly.
- URLs containing quotes, angle brackets, or parentheses are safely encoded or rejected.
- Previously successful payloads no longer execute on `/people/<handle>`.
- The client-side `renderBanner()` path remains safe.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that input validation alone is not an XSS defence.

`new URL()` + `protocol === "https:"` validates that the value is an `https:` URL, but does not make the raw string safe to embed in an HTML attribute. The server-rendered `.profile-hero` placeholder embedded the raw URL into `style="background-image: url('...')"`, allowing a `"` to break out of the attribute and inject an `<img onerror>` element.

A second lesson: the same value can be handled safely in one rendering path (`renderBanner()` via CSSOM property + escaped `url.href`) and unsafely in another (server-rendered placeholder). Context-appropriate encoding must be applied consistently to every rendering path.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)
- [MDN — URL](https://developer.mozilla.org/en-US/docs/Web/API/URL)
- [MDN — encodeURIComponent](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/encodeURIComponent)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
