# CTX-02 — Stored XSS in a Shared SVG Document

**User-Uploaded SVG Served Inline as a Standalone Document Executes Script**

---

| Field | Details |
|---|---|
| Target | NexaConnect — Local Training Lab |
| Lab ID | 18 |
| Vulnerability | Stored Cross-Site Scripting via uploaded active SVG content |
| Application Route | `/files` → `/files/<id>/raw` |
| Vulnerable Input | Uploaded SVG file (`svgxss.svg`) |
| Source | File upload form (Files area) |
| Sink | Raw file served at `/files/<id>/raw` and opened directly as a top-level browser document |
| CWE | CWE-79, CWE-434 |
| Severity | Medium (Qualitative) |
| Tools | Browser DevTools, manual victim login as Priya Shah |
| Status | Confirmed |

## Overview

The Files area lets users upload and share images, documents, and vector graphics. Clicking "Open" displays the file in the browser via `/files/<id>/raw`.

SVG files (`image/svg+xml`) are active XML documents. When an SVG is opened directly as a standalone document in the browser (top-level navigation to the raw file URL), embedded script or event content can execute in the application's origin, depending on browser security policies, CSP, and sandboxing.

An uploaded SVG containing active script content was shared in Files. When the raw file was opened in the browser in this lab environment, the script executed in the NexaConnect origin. This is a stored XSS via uploaded active content.

---

## 01 — Reconnaissance

The investigation began in the Files area at `/files`.

Files can be uploaded and opened. Opening an uploaded file navigates to:

```text
http://localhost:8280/files/<fileId>/raw
```

The lab scenario noted that the Files area lets everyone share images, documents, and vector graphics, and that SVG logos are common in Brand Assets — drawing attention to SVG handling.

---

## 02 — Rendering Analysis

An uploaded SVG file named `svgxss.svg` was created containing script content and uploaded via the Files upload form.

When the raw file was opened at its `/files/<fileId>/raw` URL (observed for the uploaded file as `/files/fl_ef8e181a83/raw`), the browser rendered the SVG as a standalone document and executed the embedded script.

Key points:
- The raw file was served such that opening it in the browser rendered the SVG as a document (`image/svg+xml` behavior), not as a downloadable attachment.
- Standalone SVG documents in a top-level browser context can execute script (subject to browser security policies, CSP, and sandboxing); SVG embedded via an `<img>` tag does not execute script.
- The exact SVG file contents and the exact response headers at `/files/<id>/raw` were not separately captured in this session; the exact content type header is inferred from the observed rendering behavior.

The server-side upload validation and raw-serving code were not extracted.

---

## 03 — Source-to-Sink Analysis

```text
Attacker uploads an SVG file containing active script content
             |
             v
File persisted by the application
             |
             v
Victim opens the uploaded file (newest file in Files)
             |
             v
Browser navigates to /files/<id>/raw
             |
             v
Browser renders SVG as a standalone document
             |
             v
Embedded script in SVG executes in NexaConnect origin
```

### Data Flow Summary

| Component | Observation |
|---|---|
| Input source | File upload form (SVG file) |
| Persistence | Supported by successful upload and access from the victim account; underlying storage implementation not verified |
| Rendering | Raw file opened at `/files/<id>/raw` as a top-level document |
| Security weakness | Insufficient sanitization and unsafe same-origin serving of user-uploaded active content |
| Result | Stored XSS when the SVG file is opened in the browser |

---

## 04 — Exploitation Validation

### Proof of Concept

An SVG file named `svgxss.svg` containing script content was uploaded to the Files area.

When the file was opened via its raw URL (`/files/fl_ef8e181a83/raw`), the embedded script executed in the browser on the NexaConnect origin.

The resulting alert displayed:

```text
localhost
```

![Confirmed XSS execution via uploaded SVG](../assets/context-specific-xss/01-shared-svg-alert.png)

*(The exact SVG content string submitted was not separately recorded in this session; the alert and raw URL were observed in the screenshot.)*

### Victim Validation

I manually logged in as Priya Shah and opened the newest file in Files (the uploaded SVG). The script executed in her browser session, and the lab exercise was marked as completed.

![Successful victim validation](../assets/context-specific-xss/02-shared-svg-solved.png)

### Validation Results

| Test | Result |
|---|---|
| SVG file uploaded via Files | Confirmed |
| Raw file opened at `/files/<id>/raw` | Confirmed |
| Browser renders SVG as standalone document | Confirmed (via runtime execution) |
| Script execution in browser | Confirmed |
| Victim validation (manual login as Priya Shah) | Successful |
| Lab completion | Confirmed |
| Exact SVG content / response headers | Not separately captured |

---

## 05 — Root Cause Analysis

The root cause is **insufficient sanitization and unsafe same-origin serving of user-uploaded active content (SVG)**.

SVG is an active document format that can contain script and event handlers. The application allowed an SVG upload to remain executable and served it inline from the application's own origin (so navigating to `/files/<id>/raw` renders it as a document). In this environment, script inside the SVG executed in the application's origin.

Server-side sanitization of uploaded SVG content was not verified to be absent; what was established is that active content remained executable and was served inline in the same origin.

---

## 06 — Security Impact

The vulnerability allows attacker-controlled script to execute within the NexaConnect application context when a user opens the uploaded SVG file.

### Demonstrated Impact

- Uploaded SVG containing active script content was persisted and opened.
- Script executed in the NexaConnect origin when the raw file was opened.
- Cross-user execution confirmed by manually logging in as Priya Shah.

### Potential Impact

Depending on the viewer's privileges and the application's security controls, successful exploitation could potentially result in:

- Any user who opens the uploaded SVG file is affected.
- Unauthorized access to information available within the viewer's browser session.
- Unauthorized actions within the viewer's authenticated session.
- Modification of application content displayed to the viewer.
- Manipulation of the application interface.
- Abuse of shared file links to target users who open the file.

These additional consequences were not independently demonstrated during testing.

### Severity Justification

**Medium — Qualitative**

The stored active content executes when a user opens the uploaded SVG file. Execution and cross-user validation were confirmed. Further consequences, including account takeover or unauthorized data modification, were not independently demonstrated.

No numeric CVSS score has been assigned.

---

## 07 — Remediation

### Do Not Serve Untrusted SVG Inline as an Active Document

User-uploaded SVG files should not be served inline in a way that allows the browser to render them as active documents in the application's origin.

Options:
- Serve uploaded files with `Content-Disposition: attachment` so they download rather than render.
- Serve untrusted content from a separate, sandboxed origin (e.g., a dedicated user-content domain) with a restrictive CSP.
- As supplementary measures, use a non-renderable content type and MIME-sniffing protection (`X-Content-Type-Options: nosniff`).

### Sanitize SVG Uploads

If SVG uploads must be supported and rendered inline, sanitize the SVG to remove script elements, event-handler attributes, and other active content (e.g., using a dedicated SVG sanitizer with a strict allowlist).

### Restrict Uploaded File Types

Consider allowlisting only safe file types for inline rendering and treating SVG as an untrusted active format.

### Defense in Depth

- Serve user content with a restrictive Content Security Policy that blocks script execution.
- Use a separate origin for user-uploaded content so script execution does not occur in the main application origin.

### Regression Testing

After remediation, verify that:
- Uploaded SVG files cannot execute script when opened.
- Normal SVG viewing functionality (if required) works safely.
- Previously uploaded malicious SVG files no longer execute.
- Raw file serving applies safe content-disposition / sandboxing.

The proposed remediation has not been applied to or independently retested against the lab application.

---

## 08 — Key Takeaway

This lab demonstrated that SVG is an active document format, not a passive image. Serving user-uploaded SVG inline in the application's origin allows embedded script to execute as stored XSS (subject to browser security policies, CSP, and sandboxing).

Allowing user-controlled active content to render in the application's own origin is dangerous regardless of output encoding on other inputs — the file itself is the attack vector.

---

## References

- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-434 — Unrestricted Upload of File with Dangerous Type](https://cwe.mitre.org/data/definitions/434.html)
- [OWASP — File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP — Stored Cross-Site Scripting](https://owasp.org/www-community/attacks/xss/)

---

*This finding was documented as part of self-directed security training against a local NexaConnect lab instance. No production systems or real user accounts were involved.*

[Repository Index](../README.md) | [Security Assessment Report](../reports/nexaconnect-xss-lab-report.md)
