# Security Policy

**Last updated:** 2026-12-24

## Scope

This repository documents completed exercises performed against **NexaConnect**, a dedicated web application built for Cross-Site Scripting (XSS) training. All testing was carried out on a local lab instance (`localhost:8280`) that I controlled for structured, self-directed security training.

No real production systems, live user accounts, or third-party organizations were tested or referenced. No part of this repository should be interpreted as an authorized-testing invitation for any system other than this specific local training instance.

## Intended use

This repository is for educational purposes only. The writeups are intended for learners studying XSS and for defenders who want to understand attack patterns. Do not use the techniques described here against any system you do not own or do not have explicit written permission to test.

## What this repository does not contain

- Challenge flags, session tokens, API keys, or other platform-internal secrets
- Real user data of any kind
- Evidence of testing against any system other than the local training lab described above

## Methodology

- **Lab:** NexaConnect, local instance at `localhost:8280`
- **Vulnerability class covered:** Cross-Site Scripting (XSS)
- **Tools used:** Browser developer tools, Caido, and manual payload construction
- **Payloads:** Included where they illustrate the vulnerability; any values specific to the local instance are noted as lab-only

## Reporting an issue with this repository

If you find anything in this repository that appears to be a credential, token, or other sensitive value that should not be public, please open an issue identifying the affected file without reproducing the sensitive value. I will review and remove it promptly.

## Disclosure of underlying lab vulnerabilities

The vulnerabilities documented here belong to the training lab platform itself, not to a production application. They are not disclosed here as 0-days or unpatched issues in a live product — they reflect the intended, designed-in weaknesses of each training exercise.
