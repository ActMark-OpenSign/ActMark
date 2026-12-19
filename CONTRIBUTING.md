# Contributing

Thank you for your interest. At this stage we do not merge outside pull requests: the copyright of this code must
stay in one place while the protocol settles. Issues are very welcome, especially:

- a bundle, vector or input on which two implementations disagree;
- a place where the specification and the reference implementation say different things;
- an implementation in another language that runs the conformance vectors (tell us; we will link to it).

Security issues: see `SECURITY.md`.

## Rules the code keeps

These hold for every change, and the tests enforce most of them.

- **`actmark.core` does no IO**: no database, network, filesystem (except the packaged schemas) or clock. The same
  replay runs in a log, in an offline verifier and in a browser.
- **Anything that changes an identifier is a protocol change**: canonicalisation, the envelope fields, the
  signature domain, the schemas of existing types. It needs a new version, never a change in place.
  `conformance/check_vectors.py` fails when that happens; do not edit the vectors to make it pass.
- **A format change adds a schema version; it does not replace one.** Old versions stay verifiable.
- **No floats in hashed content.** Decimals are strings.
- **Missing is not wrong.** A reference the bundle does not contain is `unchecked`, not a problem.
- **A signature never makes a claim true.** Reports say whose word each conclusion rests on.
- **Entities hold keys only.** No names or personal data in an entity.
- **Know what is fixed and why before changing it.** `spec/design.md` lists every rule the protocol fixes, the reason
  for it and what breaks if it changes. Choices that belong to a log operator are settings (`core/policy.py`), not rules.
- **Only an entity changes its own keys.** The kernel has no rule for replacing a lost key; that belongs to the
  deployments that want one. `actmark.recovery` is an optional reference and stays off unless enabled.
- Code, comments and documents in English. Python 3.10+, Node 22.18+.
