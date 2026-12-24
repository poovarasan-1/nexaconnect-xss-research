# REFL-01 — Reflected XSS in Global Search

**Context-Specific Exploitation Across Multiple HTML Rendering Contexts**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 01 |
| Vulnerability | Reflected Cross-Site Scripting |
| Endpoint | `GET /search` |
| Parameter | `q` |
| CWE | CWE-79 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, manual testing |
| Status | Confirmed |

## Overview

The global search functionality in NexaConnect reflects user-controlled input into multiple locations within the returned HTML page without adequate context-specific output encoding.

Although the application exposes a single search parameter, its value is rendered in three different HTML contexts. Two of these contexts were successfully exploited during testing, resulting in JavaScript execution.

The vulnerability was further validated using the platform's built-in victim simulation.

---

## 01 — Reconnaissance

The investigation began with the global search bar, a functionality accessible throughout the application.

Submitting a search term generated a GET request to the following endpoint:

```http
GET /search?q=adeiii%40%24%2A HTTP/1.1
Host: localhost:8280
```

The search term `adeiii@$*` was used to identify where user-controlled input appeared within the page.

Instead of immediately attempting JavaScript execution, I inspected how the application handled and rendered the submitted value.

The input was reflected in three locations:

- The browser page title.
- The search results heading.
- The search input field.

The third reflection was particularly interesting because the input appeared inside a quoted HTML attribute rather than ordinary HTML text.

---
![Search input reflection](../assets/reflected-xss/01-search-input-reflection.png)

## 02 — Mapping the Reflection Contexts

The same `q` parameter was reflected across three distinct rendering contexts.

### Reflection 1 — Page Title

```html
<title>Results for "adeiii@$*" · NexaConnect</title>
```

The search term appeared inside the `<title>` element.

This is an RCDATA (Replaceable Character Data) context, where ordinary HTML tags are generally interpreted as text rather than active markup.

### Reflection 2 — Search Results Heading

```html
<h1>0 results for "adeiii@$*"</h1>
```

The search term appeared within the HTML body.

If angle brackets are not properly encoded, the browser may interpret injected elements as markup rather than displaying them as text.

### Reflection 3 — Search Input Attribute

```html
<input type="search"
       name="q"
       placeholder="Search projects, people, files, tickets…"
       aria-label="Search NexaConnect"
       autocomplete="off"
       value="adeiii@$*">
```

The search term was also reflected inside the double-quoted `value` attribute.

Unlike the heading context, the security of this rendering path depends on whether the application properly encodes characters that could terminate the attribute.

### Context Matrix

| Reflection Point | Rendering Context | Execution Confirmed |
|---|---|---|
| `<title>` | RCDATA | Not independently validated |
| `<h1>` | HTML body | Yes |
| `value="..."` | Double-quoted HTML attribute | Yes |

The HTML examples above illustrate the observed reflection contexts.

At this stage, the important distinction was that a single input parameter could reach multiple rendering contexts, each requiring separate security analysis.

---

## 03 — Context-Specific Testing

### HTML Body Context

The search results heading was tested first.

Since the input was reflected within ordinary HTML content, I examined whether the browser interpreted submitted markup as active HTML.

Testing confirmed that the application reflected the decoded input into the results heading without sufficient output encoding.

An injected SVG element was interpreted as active markup, resulting in JavaScript execution.

The resulting alert displayed:

```text
localhost
```

This confirmed JavaScript execution within the NexaConnect page.

![HTML body execution](../assets/reflected-xss/03-html-body-execution.png)


### HTML Attribute Context

The second test focused on the search input's `value` attribute.

The objective was to determine whether the application maintained the boundary between the attribute value and the surrounding HTML structure.

Testing confirmed that the attribute context was also exploitable.

The browser interpreted attacker-controlled content as additional HTML attributes rather than treating the entire submitted value as search text.

JavaScript execution was successfully demonstrated through this rendering context.

This established a separate execution context within the same vulnerable endpoint.

### RCDATA Context

The reflection inside the `<title>` element was identified during reconnaissance.

However, JavaScript execution specifically through this context was not independently validated.

It is therefore documented as an additional reflection point rather than a confirmed exploitation vector.

---

## 04 — Root Cause Analysis

The vulnerability originates from the application's failure to apply context-specific output encoding when rendering the `q` parameter.

The same user-controlled value is reused across multiple locations in the generated HTML.

### Source-to-Rendering Flow

```text
User-controlled search input
            |
            v
GET /search?q=<input>
            |
            v
Application processes search parameter
            |
            v
Search results page
            |
            +--> <title> element
            |
            +--> <h1> results heading
            |
            +--> <input value="...">
            |
            v
Browser interprets returned HTML
            |
            v
JavaScript execution in vulnerable contexts
```

The application fails to maintain the boundary between untrusted data and executable markup.

The underlying issue is not the search functionality itself, but the unsafe handling of its output across different HTML contexts.

URL encoding does not prevent this vulnerability. It allows the input to be transported within the request, but the decoded value still requires appropriate output encoding before being rendered.

---

## 05 — Exploitation Validation

After confirming JavaScript execution in my own browser session, I used NexaConnect's built-in **Deliver link to victim** functionality.

The test link was delivered to the simulated user, Priya Shah, through the lab's messaging workflow.

The platform confirmed successful exploitation and marked the exercise as completed.

![Successful victim simulation](../assets/reflected-xss/05-victim-validation.png)


This established that the vulnerability was not limited to self-triggered execution.

### Validation Results

| Test | Result |
|---|---|
| User-controlled input reflection | Confirmed |
| HTML body injection | Confirmed |
| HTML attribute injection | Confirmed |
| JavaScript execution | Confirmed |
| Victim simulation | Successful |
| Lab completion | Confirmed |

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user opens a crafted search URL.

### Demonstrated Impact

- Execution of attacker-controlled JavaScript.
- Successful exploitation through two distinct HTML rendering contexts.
- Cross-user execution through the platform's victim simulation.

### Potential Impact

Depending on the application's functionality, browser security controls, and the victim's privileges, successful exploitation could potentially allow:

- Unauthorized access to information available to the victim's browser session.
- Modification of application content displayed to the victim.
- Unauthorized actions performed within the victim's authenticated session.
- Manipulation of the application interface for phishing or social engineering.

These additional consequences were not independently tested during this exercise.

### Severity Justification

**Medium — Qualitative**

Exploitation requires a victim to open a specially crafted search link. JavaScript execution and victim simulation were confirmed, but further consequences such as account takeover or unauthorized data modification were not demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Apply Context-Specific Output Encoding

User-controlled search input must be encoded according to the context in which it is rendered.

| Rendering Context | Recommended Protection |
|---|---|
| HTML body | HTML entity encoding |
| HTML attribute | Attribute-safe encoding with quoted values |
| RCDATA / page title | Safe text rendering and appropriate HTML encoding |

### Use Safe Rendering Mechanisms

Where search results are rendered through client-side JavaScript, use text-based DOM APIs for plain-text content.

```javascript
heading.textContent = searchTerm;
searchInput.value = searchTerm;
document.title = searchTerm;
```

For server-rendered HTML, use a templating mechanism that automatically escapes untrusted values in the appropriate context.

### Avoid Blocklist-Based Protection

Blocking individual tags or event-handler names is not a reliable substitute for output encoding.

The application should prevent untrusted input from being interpreted as executable markup rather than attempting to identify every possible malicious payload.

### Implement Defense in Depth

Deploy a restrictive Content Security Policy (CSP) to reduce the likelihood of injected JavaScript executing.

CSP should supplement secure rendering practices, not replace them.

### Regression Testing

After remediation, verify that:

- Search functionality continues to operate normally.
- Special characters are displayed as text.
- User input cannot introduce additional HTML elements or attributes.
- Previously successful test cases no longer result in JavaScript execution.
- All three reflection contexts handle untrusted input safely.

---


## 08 — Key Takeaway

The most important observation from this exercise was that the input point alone does not determine the exploitation technique.

The same `q` parameter reached three different HTML contexts, and each context required a separate understanding of how the browser parses the returned content.

Identifying where untrusted data is rendered, and understanding the surrounding syntax, is essential to both accurate XSS testing and effective remediation.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP WSTG — Testing for Reflected Cross-Site Scripting](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)

