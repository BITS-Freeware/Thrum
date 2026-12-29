# Agents

Coding agents follow [CONTRIBUTING.md](CONTRIBUTING.md), the same guide as
everyone else. In short:

- Fix the cause, not the symptom: take the complete, lasting fix over a quicker,
  partial, or temporary one, unless there is a compelling reason, and say what
  it is.
- Run the checks in CONTRIBUTING.md before pushing.
- Changes to the architecture, the stack, the scope, or a security property
  need a decision record in `docs/decisions/`.
- Use only published cryptographic protocols, through the platform's or a
  maintained library's implementation, never a scheme of our own, and settle any
  new use in a decision record before writing the code.
- This is a public repository: never commit secrets, tokens, or personal data.
