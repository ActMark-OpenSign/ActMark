# Security

ActMark's value is that its conclusions hold up. A flaw that makes a verifier accept something it should not, or
reject something valid, is a security issue even if nothing is "exploited".

## Reporting

Please report privately through GitHub's private vulnerability reporting on this repository (the **Security** tab, then **Report a vulnerability**), not in a public issue. Include what you did, what you expected,
and what happened; a bundle or a vector that shows it is ideal. We will acknowledge within three working days and
tell you what we plan to do.

Especially wanted:

- bundles that verify but should not (or the reverse);
- the Python and TypeScript verifiers disagreeing on any input;
- canonicalisation inputs that produce different bytes in different implementations;
- ways for a log, or a party in a bundle, to make a reader believe something about order or time that is false;
- ways to make the reference node accept an item it should refuse, or show a reader an item it should hide.

## What is in scope

This repository: the protocol, the verifiers, the SDKs, the reference node and the verification page.

## Supported versions

The latest release of each package. Fixes to verification rules are released for every supported protocol
version, because old evidence must stay verifiable.
