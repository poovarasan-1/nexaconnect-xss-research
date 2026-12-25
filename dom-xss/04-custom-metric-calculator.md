# DOM-04 — DOM-Based XSS via JavaScript Execution Sink in Custom Metrics

**Unsafe Dynamic Code Evaluation in the Custom Metric Calculator**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 14 |
| Vulnerability | DOM-Based Cross-Site Scripting (JavaScript execution sink) |
| Application Route | `/reports/custom` |
| Vulnerable Input | `metric` query-string parameter |
| Source | `location.search` (`metric`) |
| Sink | `new Function()` dynamic function construction |
| CWE | CWE-79, CWE-95 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, JavaScript source analysis, lab victim simulation |
| Status | Confirmed |

## Overview

The Reports section includes a "Custom metric" builder at `/reports/custom`. The page reads `metric`, `label`, and `report` parameters from the URL, fetches report data, and evaluates the metric expression per data row in the browser.

The `metric` parameter is passed into `new Function()` to build a per-row formula evaluator. Like `eval()`, the `Function` constructor dynamically compiles JavaScript from strings. Passing untrusted input to either mechanism creates a code-injection risk. This allows an attacker to craft a URL whose `metric` value executes arbitrary JavaScript when the page runs the evaluation.

---

## 01 — Reconnaissance

The investigation began with the Custom Metric page:

```text
http://localhost:8280/reports/custom?metric=closed%20/%20opened&label=Metric
```

The page:
- Populates the metric expression and label inputs from the URL.
- Fetches weekly report data from the report data API.
- Evaluates the formula for each row and displays a computed value column.

The URL parameters observed:
- `metric` — formula expression.
- `label` — display label.
- `report` — report data source.

Because the formula was being evaluated in the browser and the input was reflected into an input field and heading, I focused on how the application compiled and ran the metric expression.

---

## 02 — JavaScript Source Analysis

The lab details provided the vulnerable sink function:

```js
function compileMetric(expression) {
  return new Function("row", `with (row) { return (${expression}); }`);
}
```

The metric value is interpolated directly into the function body:

```js
`with (row) { return (${expression}); }`
```

The `with (row)` wrapper lets formula fields like `closed` and `opened` resolve against row properties. There is no sanitization or validation of the expression itself. Any JavaScript placed into `expression` is compiled and executed.

`initCustomMetric()` reads the URL parameters and compiles/evaluates the metric per row. The exact API endpoint and default parameter values were not independently verified from source for this writeup.

### Why this is a dangerous sink

`new Function("row", body)` constructs a function whose body is the string passed in. Unlike an HTML injection sink, this is **JavaScript code execution** via dynamic function construction. HTML payloads are irrelevant here; the payload must be valid JavaScript in the expression context.

---

## 03 — Source-to-Sink Analysis

```text
User-controlled metric query parameter
             |
             v
        location.search
             |
             v
     initCustomMetric()
             |
             v
      compileMetric(metric)
             |
             v
 new Function("row", `with (row) { return (${metric}); }`)
             |
             v
 compiled function executed per report row
             |
             v
 JavaScript evaluation in browser
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | `metric` query parameter (`location.search`) |
| Processing | Interpolated into a `new Function()` body |
| Execution | Compiled function invoked per report row |
| Security weakness | Untrusted input treated as JavaScript source |
| Result | Arbitrary JavaScript execution in the NexaConnect origin |

The vulnerability is direct JavaScript code injection via dynamic function construction, not an HTML injection issue.

---

## 04 — Exploitation Validation

### Expression Context Analysis

The expression is placed inside:

```js
with (row) { return (${expression}); }
```

The template already wraps the expression in parentheses. A payload must therefore be valid JavaScript in that expression position.

A standalone expression using the comma operator remains a valid expression, runs a side effect, and still returns a numeric value:

```js
(alert(document.domain), 1)
```

URL-encoded `metric`:

```text
%28alert%28document.domain%29%2C%201%29
```

Standalone URL:

```text
http://localhost:8280/reports/custom?metric=%28alert%28document.domain%29%2C%201%29&label=Metric
```

When compiled standalone, the body becomes:

```js
with (row) { return ((alert(document.domain), 1)); }
```

This is valid JavaScript: the comma operator evaluates `alert(document.domain)` (side effect), then evaluates `1`, which becomes the return value.

### Screenshot Observation

The screenshot recorded the following value in the formula input field:

```text
closed / opened (alert(document.domain), 1)
```

However, the exact expression submitted during successful victim execution was not independently verified.

### Execution Result

The lab platform confirmed successful JavaScript execution and marked the exercise as completed. The screenshot showed a dash (`—`) in the computed metric column rather than a numeric result. The dash alone does not establish which evaluation failure occurred (for example, a numeric value being called as a function or a coercion to `NaN`). Successful script execution was established independently of the formula's numeric output.

![Confirmed DOM XSS execution via new Function sink](../assets/dom-xss/01-custom-metric-alert.png)

### Failed Payloads (for context)

Earlier attempts to break out of the `return (...)` wrapper with `1);alert(...);//` or `1);alert(...);/*` failed due to syntax errors:
- `//` commented out the trailing `); }` in the single-line function body, producing an unterminated function syntax error.
- `/*` without a closing `*/` left an unterminated block comment.

The comma-operator expression avoids these issues by remaining a single valid expression.

### Victim Simulation

The crafted link was delivered to the simulated user (Priya Shah) through the lab platform. The platform confirmed successful JavaScript execution and marked the exercise as completed.

![Successful victim simulation](../assets/dom-xss/02-custom-metric-solved.png)

### Validation Results

| Test | Result |
|---|---|
| `metric` parameter read from URL | Confirmed |
| Expression compiled via `new Function()` | Confirmed |
| JavaScript execution in browser | Confirmed |
| Comma-operator expression is valid in expression context | Supported by source analysis |
| Syntax-breaking comment payloads fail | Confirmed (parse errors) |
| Victim simulation | Successful |
| Lab completion | Confirmed |
| Numeric table output from payload | Not confirmed — screenshot showed dash (`—`) |
| Exact submitted expression during victim execution | Not independently verified |

---

## 05 — Root Cause Analysis

The root cause is the use of `new Function()` on an untrusted URL parameter without validation or sandboxing.

The application intends the `metric` value to be an arithmetic formula using row fields. However, it compiles the raw string directly into a JavaScript function body. Because the `Function` constructor dynamically compiles JavaScript from strings, any JavaScript expression in the `metric` parameter is executed when the formula is evaluated.

### Why This Is DOM-Based XSS

| Characteristic | Observation |
|---|---|
| Input location | URL query parameter (`metric`) |
| Input processing | Client-side JavaScript |
| Vulnerable operation | `new Function()` dynamic code compilation |
| Execution environment | Browser (NexaConnect origin) |
| Server-side reflection required | No |

The server never needs to reflect the payload into HTML. The vulnerability is entirely client-side: the browser reads the URL, builds a JavaScript function from the parameter, and executes it.

### Why This Is Not a Typical HTML Injection

There is no HTML parsing involved in the vulnerable path. The payload is compiled as JavaScript source. Classic HTML payloads like `<img src=x onerror=...>` are not applicable because the value is not inserted into an HTML sink. The correct payload must be valid JavaScript in the expression context.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled JavaScript to execute within the NexaConnect application context when a user opens a crafted custom-metric URL.

### Demonstrated Impact

- Direct JavaScript execution via `new Function()` on a user-controlled URL parameter.
- Execution confirmed in the browser on the NexaConnect origin.
- Successful cross-user execution through the lab's victim simulation.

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

JavaScript execution and victim simulation were confirmed. Exploitation requires the victim to open a crafted link containing the malicious `metric` parameter. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Do Not Compile Untrusted Input as JavaScript

The core remediation is to stop passing untrusted input to `new Function()` or `eval()`. The custom metric feature should use a restricted expression evaluator instead of dynamic code construction.

### Proposed Restricted Arithmetic Evaluator

A safer design is to parse and evaluate the metric expression with a dedicated arithmetic evaluator that:
- Allows only numeric literals.
- Allows only known field names (e.g., `opened`, `closed`, `cycle_time_hours`, `csat`).
- Allows only arithmetic operators (`+`, `-`, `*`, `/`) and parentheses.
- Rejects any other tokens or syntax.

This is a proposed remediation. It was not independently verified as an existing feature in the application during this lab.

### Avoid `with (row)` Scoping

The `with (row)` wrapper was used to make row fields directly accessible. Prefer explicit field access (e.g., `row.closed / row.opened`) in the allowlisted evaluator.

### Defense in Depth

- Apply a restrictive Content Security Policy (`script-src 'self'` without `'unsafe-eval'`) so `new Function()`/`eval()` are blocked by the browser even if code paths change.
- Consider removing the custom-expression feature entirely if an allowlisted evaluator cannot be guaranteed.

### Regression Testing

After remediation, verify that:
- Normal custom metric formulas (e.g., `closed / opened`) still work.
- Only allowlisted fields and arithmetic operators are accepted.
- JavaScript syntax, function calls, and non-arithmetic expressions are rejected.
- Previously successful payloads no longer execute.
- `new Function()`/`eval()` is not called on user input anywhere in the metrics feature.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab differed from the HTML-injection labs: the vulnerable sink was a JavaScript execution sink (`new Function()`), not an HTML parsing sink.

The correct payload had to be valid JavaScript inside the generated `return (${expression});` wrapper. Syntax-breaking payloads failed due to parse errors; the comma operator allowed executing `alert(...)` while remaining a valid expression.

HTML output encoding and conventional input filtering do not address unsafe dynamic JavaScript evaluation. The remediation is to avoid compiling untrusted input as code — using a restricted grammar-based arithmetic evaluator, and applying CSP without `'unsafe-eval'` as defense in depth.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-95 — Improper Neutralization of Directives in Dynamically Evaluated Code](https://cwe.mitre.org/data/definitions/95.html)
- [OWASP — DOM-Based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [MDN — Function constructor](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Function/Function)
- [MDN — Comma operator](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Operators/Comma_operator)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
