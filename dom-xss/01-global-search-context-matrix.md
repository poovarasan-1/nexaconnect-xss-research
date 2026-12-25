# DOM-01 — DOM-Based XSS in Client-Side Folder Routing

**Unsafe URL Fragment Handling in the File Management Interface**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 11 |
| Vulnerability | DOM-Based Cross-Site Scripting |
| Application Route | `/files` |
| Vulnerable Input | URL fragment (`location.hash`) |
| Source | `location.hash` |
| Sink | `innerHTML` |
| CWE | CWE-79 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, JavaScript source analysis |
| Status | Confirmed |

## Overview

The file management interface in NexaConnect uses client-side routing to navigate between folders.

The current folder is determined from the URL fragment, decoded by JavaScript, and rendered within the page's breadcrumb navigation.

During testing, I identified that the application passes this user-controlled value into an HTML rendering sink without appropriate output encoding.

This resulted in DOM-based Cross-Site Scripting, which was subsequently validated through the platform's built-in victim simulation.

---

## 01 — Reconnaissance

The investigation began with the Files section of NexaConnect.

While examining the folder navigation functionality, I observed that opening a folder changed the URL fragment.

An example of normal folder navigation was:

```text
http://localhost:8280/files#/folder/Brand%20Assets
```

The application displayed the selected folder within the breadcrumb navigation:

```text
All files / Brand Assets
```

Unlike a conventional query parameter, the URL fragment is processed by the browser and is not included in the initial HTTP request to the server.

This indicated that the folder navigation logic was handled on the client side.

The next step was to investigate how JavaScript retrieved and rendered the folder name.

---

## 02 — JavaScript Source Analysis

I examined the application's JavaScript using the browser's developer tools.

The investigation identified three relevant functions:

| Function | Responsibility |
|---|---|
| `currentFolder()` | Retrieves and decodes the current folder from the URL fragment |
| `loadFiles()` | Processes the selected folder and updates the file interface |
| `renderBreadcrumbs()` | Renders the folder name within the breadcrumb navigation |

### Identifying the Source

The `currentFolder()` function reads the browser's `location.hash` value.

The folder component is processed using `decodeURIComponent()` before being passed to other application functions.

Because the URL fragment can be controlled by the user, the resulting folder value must be treated as untrusted input.

URL decoding is a normal part of processing the folder path. However, decoding does not make the resulting value safe for HTML rendering.

### Identifying the Rendering Sink

Further analysis identified `renderBreadcrumbs()` as the function responsible for displaying the selected folder.

The function obtains the breadcrumb container through its DOM identifier (`file-crumbs`) and then uses `innerHTML` to construct the breadcrumb navigation, incorporating the decoded folder value.

The folder name is included without context-appropriate output encoding.

This confirmed that user-controlled data reached an HTML-parsing sink instead of being rendered as plain text.

---

## 03 — Source-to-Sink Analysis

The identified JavaScript functions established a complete data flow between the user-controlled URL fragment and the breadcrumb rendering operation.

```text
User-controlled URL fragment
             |
             v
       location.hash
             |
             v
      currentFolder()
             |
             v
    decodeURIComponent()
             |
             v
         loadFiles()
             |
             v
    renderBreadcrumbs()
             |
             v
       HTML rendering
             |
             v
       Browser DOM
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | User-controlled URL fragment |
| Data transformation | URL decoding |
| Rendering function | `renderBreadcrumbs()` |
| Rendering sink | `innerHTML` |
| DOM destination | Breadcrumb container |
| Security weakness | Missing context-appropriate output encoding |
| Result | Untrusted input interpreted as HTML |

The vulnerability occurs because the application does not preserve the distinction between a folder name and executable HTML content.

---

## 04 — Exploitation Validation

After identifying the unsafe rendering path, I tested whether the decoded folder value could introduce active HTML into the breadcrumb container.

### Proof of Concept

**Payload used:**

```html
<img src=x onerror=alert(document.domain)>
```

**URL-encoded hash:**

```text
http://localhost:8280/files#/folder/%3Cimg%20src%3Dx%20onerror%3Dalert(document.domain)%3E
```

`currentFolder()` calls `decodeURIComponent()`, turning `%3Cimg%20src%3Dx%20onerror%3Dalert(document.domain)%3E` back into `<img src=x onerror=alert(document.domain)>` before it is passed to `renderBreadcrumbs()` and inserted into `innerHTML`.

The `<img>` element attempted to load `src="x"`, failed, and fired its `onerror` handler.

The resulting JavaScript alert displayed:

```text
localhost
```

This confirmed JavaScript execution within the NexaConnect application context.

![Confirmed DOM XSS execution](../assets/dom-xss/01-folder-router-alert.png)

### Trigger Conditions

The `initFiles()` function invokes `loadFiles()` during page initialization and registers a `hashchange` event listener.

As a result, the folder-rendering logic runs both during the initial page load and when the URL fragment changes.

The vulnerable rendering operation is therefore part of the application's normal client-side navigation lifecycle.

### Victim Simulation

Following local validation, I used the platform's built-in victim simulation involving the simulated user, Priya Shah.

The platform confirmed successful JavaScript execution and marked the exercise as completed.

The completion banner identified the finding as:

> DOM XSS in client-side folder routing (URL fragment)

![Successful victim simulation](../assets/dom-xss/02-folder-router-solved.png)

### Validation Results

| Test | Result |
|---|---|
| User-controlled URL fragment | Confirmed |
| Client-side URL decoding | Confirmed |
| Unsafe HTML rendering | Confirmed |
| JavaScript execution | Confirmed |
| Victim simulation | Successful |
| Lab completion | Confirmed |

---

## 05 — Root Cause Analysis

The root cause is the unsafe rendering of a user-controlled folder name through `innerHTML`.

The application treats the decoded URL fragment as trusted content when constructing the breadcrumb navigation.

The folder name is intended to represent plain text. However, the rendering mechanism allows the browser to interpret that value as HTML.

### Why This Is DOM-Based XSS

Unlike reflected XSS involving unsafe server-generated HTML, this vulnerability originates from client-side JavaScript processing.

| Characteristic | Observation |
|---|---|
| Input location | URL fragment |
| Input processing | Client-side JavaScript |
| Vulnerable operation | DOM manipulation |
| Execution environment | Browser |
| Server-side reflection required | No |

The vulnerability does not require the server to reflect the submitted fragment into its HTTP response.

The unsafe transformation occurs within the browser after the application processes the URL.

### URL Decoding Is Not Sanitization

The use of `decodeURIComponent()` is not inherently insecure.

The security issue arises because the decoded value is subsequently interpreted as HTML without appropriate protection.

Encoding used for URL transport and encoding used for safe HTML rendering serve different purposes.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user opens a crafted folder-navigation link.

### Demonstrated Impact

- User-controlled data reaching an unsafe DOM rendering sink.
- Injection of active HTML into the breadcrumb navigation.
- JavaScript execution within the application's browser context.
- Successful cross-user execution through the lab's victim simulation.

### Potential Impact

Depending on the victim's privileges and the application's security controls, successful exploitation could potentially result in:

- Unauthorized access to information available within the victim's browser session.
- Modification of application content displayed to the victim.
- Unauthorized actions within the victim's authenticated session.
- Manipulation of the application interface.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**Medium — Qualitative**

JavaScript execution and victim simulation were confirmed. However, exploitation requires the victim to navigate to a crafted URL.

Further consequences, including account takeover, unauthorized data access, and persistent application modifications, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Replace Unsafe HTML Rendering

The folder name should be rendered as plain text rather than interpreted as HTML.

Where breadcrumb navigation contains both static HTML elements and dynamic text, construct the elements using safe DOM APIs.

For example:

```javascript
function renderBreadcrumbs(folder) {
    const crumbs = document.getElementById("file-crumbs");

    crumbs.replaceChildren();

    if (!folder) {
        crumbs.textContent = "All files";
        return;
    }

    const rootLink = document.createElement("a");
    rootLink.setAttribute("href", "#/");
    rootLink.textContent = "All files";

    const separator = document.createElement("span");
    separator.className = "muted";
    separator.textContent = " / ";

    const folderName = document.createTextNode(folder);

    crumbs.append(rootLink, separator, folderName);
}
```

This proposed implementation preserves the breadcrumb functionality while ensuring that the folder name is interpreted as text.

### Validate Folder Identifiers

Where possible, use application-generated folder identifiers rather than arbitrary folder names for routing.

Validate the selected identifier against the application's available folders.

Input validation should supplement safe rendering rather than replace it.

### Implement Defense in Depth

A restrictive Content Security Policy (CSP) can reduce the likelihood of injected JavaScript executing.

Where supported, Trusted Types can also help restrict unsafe assignments to HTML-parsing DOM sinks.

Neither mechanism replaces the need to handle untrusted data safely.

### Regression Testing

After remediation, verify that:

- Normal folder navigation continues to work.
- Breadcrumb links remain functional.
- Folder names containing special characters are displayed as text.
- Untrusted folder values cannot introduce additional DOM elements.
- Previously successful test cases no longer result in JavaScript execution.
- Initial page loading and subsequent fragment changes both use safe rendering.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Evidence

| Evidence | Description |
|---|---|
| [Evidence 01](../assets/dom-xss/01-folder-router-alert.png) | Confirmed JavaScript execution |
| [Evidence 02](../assets/dom-xss/02-folder-router-solved.png) | Successful victim simulation and lab completion |

---

## 09 — Key Takeaway

This investigation demonstrated that XSS vulnerabilities do not always originate from unsafe server-side responses.

Client-side routing mechanisms can introduce vulnerabilities when browser-controlled data is passed into unsafe DOM rendering operations.

Tracing the complete data flow from the input source through intermediate functions to the final rendering sink was essential to identifying the underlying weakness.

The primary lesson was that URL decoding, input processing, and safe output rendering are separate operations. Correctly implementing one does not guarantee the security of the others.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP — DOM-Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP WSTG — Testing for DOM-Based Cross-Site Scripting](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting)
- [MDN — Element.innerHTML](https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML)
- [MDN — Node.textContent](https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
