# Security Policy

## Scope

This repository documents completed exercises performed against **NexaConnect**, a dedicated web application built for Cross-Site Scripting (XSS) training. All testing was carried out on a local lab instance (`localhost:8280`) that I was authorized to test as part of structured, self-directed security training.

No real production systems, live user accounts, or third-party organizations were tested or referenced. No part of this repository should be interpreted as an authorized-testing invitation for any system other than this specific local training instance.

## What this repository does not contain

- Challenge flags, session tokens, API keys, or other platform-internal secrets
- Real user data of any kind
- Evidence of testing against any system other than the local training lab described above

## Reporting an issue with this repository

If you find anything in this repository that appears to be a credential, token, or other sensitive value that should not be public, please let me know by opening an issue or contacting me at `[your email or preferred contact]`, and I will remove it promptly.

## Disclosure of underlying lab vulnerabilities

The vulnerabilities documented here belong to the training lab platform itself, not to a production application. They are not disclosed here as 0-days or unpatched issues in a live product — they reflect the intended, designed-in weaknesses of each training exercise.
