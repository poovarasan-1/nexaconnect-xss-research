# MUTATION-01 — Mutation XSS After Client-Side Sanitisation and Re-parsing

**DOMParser (scripting disabled) vs `innerHTML` (scripting enabled) Parser Differential via `<noscript>` + `<xmp>`**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 25 |
| Vulnerability | Mutation XSS (mXSS) via parser/serialization differential |
| Application Route | `/discussions/4#latest` (Design critique thread reply) |
| Vulnerable Input | User-controlled discussion reply HTML |
| Source | User-controlled discussion reply HTML |
| Sanitizer | `cleanPostHtml(dirty)` |
| Sink | `container.innerHTML` in `renderPostBody()` |
| CWE | CWE-79, CWE-436 |
| Severity | High (Qualitative) |
| Tools | Browser DevTools, JavaScript source analysis, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

Discussion replies are stored as editor HTML and sanitised in the browser by an in-house function (`cleanPostHtml`). The function parses the reply with `DOMParser`, removes dangerous elements and attributes, and returns `doc.body.innerHTML`, which the page assigns to `innerHTML`.

Because `DOMParser.parseFromString(..., "text/html")` parses with **scripting disabled**, while `innerHTML` on a live element parses with **scripting enabled**, elements whose parsing depends on the scripting flag behave differently between the two passes. In particular `<noscript>` and raw-text elements (`<xmp>`) can be used to hide a payload from the sanitizer in the first pass and turn it into live HTML in the second.

The `<noscript>` + `<xmp>` mXSS payload was confirmed to bypass `cleanPostHtml` and execute JavaScript when the discussion thread rendered the reply.

---

## 01 — Reconnaissance

The investigation began with the discussion reply form on a discussion thread (`/discussions/4`).

The client-side code for rendering replies was reviewed. `renderPostBody(container, dirty)` assigns sanitized HTML to `container.innerHTML`. The sanitizer `cleanPostHtml(dirty)` was retrieved and inspected from the application's client module (`discussion.js`).

The lab description explicitly framed this as a parser differential: the sanitizer uses `DOMParser` on the client, then the page assigns the result to `innerHTML`. The question was whether the two parsing passes (DOMParser with scripting disabled vs `innerHTML` with scripting enabled) differ for some element.

---

## 02 — JavaScript Source Analysis (Retrieved)

The sanitizer and renderer were retrieved from `discussion.js`:

```js
var REMOVE_ELEMENTS = "script, style, iframe, object, embed, link, meta, base, form, svg, math, template";
function cleanPostHtml(dirty) {
  let doc = new DOMParser().parseFromString(`<!DOCTYPE html><html><body>${dirty}`, "text/html");
  doc.body.querySelectorAll(REMOVE_ELEMENTS).forEach((node) => node.remove());
  for (let el of doc.body.querySelectorAll("*"))
    for (let attr of [...el.attributes]) {
      let name = attr.name.toLowerCase(), value = attr.value.replace(/[\s\u0000-\u001f]+/g, "").toLowerCase();
      (name.startsWith("on") || name === "style" || name === "srcdoc" || /^(javascript|vbscript|data):/.test(value)) && el.removeAttribute(attr.name);
    }
  return doc.body.innerHTML;
}
function renderPostBody(container, dirty) {
  container.innerHTML = cleanPostHtml(dirty);
}
```

Key observations from the retrieved source:

- **Tag removal:** `REMOVE_ELEMENTS` removes `script, style, iframe, object, embed, link, meta, base, form, svg, math, template`. Notably, `<noscript>` and `<xmp>` are **not** in this list.
- **Attribute removal:** attributes whose name starts with `on`, or is `style` or `srcdoc`, or whose value starts with `javascript:`, `vbscript:`, or `data:` (after stripping whitespace/control chars) are removed.
- **Two parsing passes:** `DOMParser().parseFromString(..., "text/html")` parses with **scripting disabled**; `container.innerHTML = ...` parses with **scripting enabled**.
- **Serialization:** `doc.body.innerHTML` serializes the sanitized DOM back to HTML, and that string is re-parsed by `innerHTML`.

---

## 03 — Parser Differential Analysis

The differential relies on how `<noscript>` and `<xmp>` behave in the two parsing passes:

| Element | DOMParser (scripting **disabled**) | `innerHTML` (scripting **enabled**) |
|---|---|---|
| `<noscript>` | Parsed as a normal element; children parsed as HTML | Parsed as RAWTEXT; content treated as text until a literal `</noscript>` |
| `<xmp>` | Raw-text element; content treated as text | Raw-text element; content treated as text (unchanged by scripting state) |

The `cleanPostHtml` tag-removal list does **not** include `noscript` or `xmp`, and the attribute loop only inspects real DOM elements — not markup hidden inside raw text.

Additionally, Chromium escapes `<` and `>` in attribute values during serialization (confirmed in this session by a test where `<noscript><p title="</noscript>...">` serialized the title attribute as `&lt;/noscript&gt;`), so the classic attribute-breakout variant does not work. The `<xmp>` raw-text variant, however, serializes its text content **without escaping `<` and `>`**, which preserves a literal `</noscript>` inside the output.

---

## 04 — Source-to-Sink Analysis

```text
Attacker submits reply HTML containing a payload hidden inside <xmp> within <noscript>
             |
             v
cleanPostHtml(dirty)
   |
   v
DOMParser(text/html, scripting disabled):
   <noscript> parsed as normal element
   <xmp> parsed as raw text; payload is text, not DOM
             |
             v
Tag removal: noscript/xmp not in REMOVE_ELEMENTS
Attribute loop: sees no dangerous elements (payload is text in xmp)
             |
             v
Serialization: doc.body.innerHTML — <xmp> raw-text serialization does NOT escape < >
   Output contains literal </noscript> inside the xmp text
             |
             v
container.innerHTML = sanitized string (scripting ENABLED):
   <noscript> parsed as RAWTEXT; closes early at the literal </noscript>
   inside the xmp text
             |
             v
Remaining markup (<img src=x onerror=alert(document.domain)>) parsed as live HTML
             |
             v
onerror fires → JavaScript executes in the NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | User-controlled discussion reply HTML |
| Sanitizer | `cleanPostHtml(dirty)` — DOMParser, tag removal, attribute removal |
| Removal list | Excludes `noscript` and `xmp` |
| First parse | DOMParser with scripting disabled; `<xmp>` hides payload as text |
| Serialization | `doc.body.innerHTML` — `<xmp>` raw text not escaped, literal `</noscript>` preserved |
| Sink | `container.innerHTML` in `renderPostBody()` with scripting enabled |
| Result | Stored mXSS; JavaScript executes when the reply is rendered |

---

## 05 — Exploitation Validation

### Proof of Concept

The payload used was:

```html
<noscript><xmp></noscript><img src=x onerror=alert(document.domain)></xmp></noscript>
```

Why it works against `cleanPostHtml`:

1. **DOMParser pass (scripting disabled):** `<noscript>` is parsed as a normal element. Inside it, `<xmp>` is parsed as a raw-text element; everything until `</xmp>` — including `</noscript><img src=x onerror=alert(document.domain)>` — is treated as text. The sanitizer's `querySelectorAll("*")` therefore sees only `<noscript>` and `<xmp>`, not an `<img>` element, so there is no `onerror` attribute to remove.
2. **Serialization:** `<xmp>` raw-text serialization does not escape `<` and `>`, so the literal `</noscript>` survives in the returned `doc.body.innerHTML`.
3. **`innerHTML` pass (scripting enabled):** `<noscript>` is now parsed as RAWTEXT, and the parser closes it early at the literal `</noscript>` inside the xmp text. The remaining markup is parsed as live HTML: `<img src=x onerror=alert(document.domain)>` is created, its `src="x"` fails, and `onerror` fires.

### Validation Test 1 — Console Test Against `cleanPostHtml`

A direct Console test invoked the sanitizer on the payload and re-parsed the output:

- The sanitized string preserved the payload.
- Re-parsing via `div.innerHTML` produced a live `<img>` element with the `onerror` attribute (`IMGS: 1, ONERROR: true`).
- `window.__xss` was initially `undefined` immediately after re-parse (before the image load failed asynchronously).
- After a 500 ms wait, `window.__xss` became `1`, confirming the `onerror` handler executed asynchronously when the image load failed.

### Validation Test 2 — Discussion Page Alert

The payload was then posted as a reply on the `/discussions/4` (Design critique) thread. When the discussion thread rendered the reply, the browser parsed the mutated HTML and executed `alert(document.domain)`.

The resulting alert displayed:

```text
localhost
```

![Confirmed mXSS execution in discussion reply](../assets/mutation-xss/01-noscript-xmp-alert.png)

### Victim Validation

I manually logged in as Priya Shah and opened the discussion thread. JavaScript execution was confirmed in her browser session, and the lab platform marked the exercise as completed.

![Successful lab completion](../assets/mutation-xss/02-noscript-xmp-solved.png)

### Validation Results

| Test | Result |
|---|---|
| `cleanPostHtml` source retrieved | Confirmed |
| DOMParser scripting-disabled behavior for `<noscript>`/`<xmp>` | Confirmed via Console tests |
| Attribute value `<`/`>` escaping on serialization | Confirmed (Console test) |
| Payload survives `cleanPostHtml` | Confirmed (`SANITIZED` output preserved payload) |
| Re-parsed via `innerHTML` yields live `<img onerror>` | Confirmed (`IMGS: 1, ONERROR: true`) |
| `onerror` fires asynchronously | Confirmed (`window.__xss = 1` after 500 ms) |
| Alert displayed in discussion page | Confirmed (screenshot) |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |

---

## 06 — Root Cause Analysis

The root cause is a **parser/serialization differential** between the sanitizer's parsing pass and the page's re-parsing pass:

- `DOMParser.parseFromString(..., "text/html")` parses with scripting **disabled**.
- `container.innerHTML = ...` parses with scripting **enabled**.
- `<noscript>` behaves differently under the two scripting states: normal element when scripting is disabled, RAWTEXT when scripting is enabled.
- `<xmp>` is a raw-text element in both states, and its serialized text is not HTML-escaped, allowing a literal `</noscript>` to survive inside it.
- The sanitizer's tag removal list does not include `noscript` or `xmp`, and its attribute loop cannot inspect markup hidden as text inside raw-text elements.

Combining these, a payload hidden as text in the first pass becomes live HTML in the second pass. This is a classic mutation XSS / interpretation-conflict issue.

---

## 07 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user views the affected discussion thread.

### Demonstrated Impact

- Payload bypassed the client-side `cleanPostHtml` sanitizer.
- Re-parsing via `innerHTML` turned hidden text into a live `<img onerror>` element.
- JavaScript execution confirmed in the browser on the discussion thread.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Users who view the affected discussion thread may be exposed to stored XSS.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**High — Qualitative**

Automatic JavaScript execution was demonstrated during normal rendering of the affected discussion thread under the tested browser conditions, without requiring the victim to click a crafted link. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 08 — Remediation

### Replace the Custom Sanitizer with a Maintained HTML Sanitizer (Primary)

The primary remediation is to replace the in-house `cleanPostHtml` DOMParser+attribute-loop sanitizer with a maintained sanitizer library (e.g., DOMPurify) that is designed to handle parser/serialization differentials and mutation XSS.

### Avoid Unnecessary Serialization and Re-parsing

Avoid unnecessary HTML serialization and re-parsing. Prefer a maintained, correctly configured HTML sanitizer that returns a sanitized DOM fragment suitable for insertion into the document.

### Expand the Removal List (Supplementary)

As a supplementary measure (not a comprehensive solution), if the custom sanitizer is retained:
- Add `noscript`, `xmp`, `plaintext`, `noembed`, `noframes` and other raw-text elements to the removal list if they are not needed.
- Do not rely on an attribute loop to catch payloads hidden as text inside raw-text elements.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-inline'`) to reduce the likelihood of injected JavaScript executing.
- Consider Trusted Types where supported to restrict unsafe assignments to HTML-parsing sinks.

### Regression Testing

After remediation, verify that:
- Normal discussion replies with formatting render correctly.
- `<noscript>`/`<xmp>`/raw-text element payloads do not execute.
- The sanitizer handles parser-differential edge cases.
- Previously successful payloads no longer execute.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 09 — Key Takeaway

This lab demonstrated that a client-side sanitizer that parses with DOMParser (scripting disabled) and then assigns the result to `innerHTML` (scripting enabled) can be bypassed via a parser differential.

`<noscript>` has scripting-dependent parsing behavior (normal element when scripting is disabled, RAWTEXT when scripting is enabled). `<xmp>` remains a raw-text element in both parsing states; its serialized text is not escaped, letting a literal `</noscript>` survive inside it and close `<noscript>` early on re-parse. The hidden payload then becomes live HTML and executes.

Sanitizers must account for the parser/serialization behavior of the final rendering sink, or use a maintained sanitizer designed to handle these differentials.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-436 — Interpretation Conflict](https://cwe.mitre.org/data/definitions/436.html)
- [OWASP — DOM-Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [DOMPurify — mXSS research](https://github.com/cure53/DOMPurify)
- [MDN — DOMParser](https://developer.mozilla.org/en-US/docs/Web/API/DOMParser)
- [MDN — Element.innerHTML](https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML)
- [MDN — noscript](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/noscript)
- [MDN — xmp](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/xmp)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
