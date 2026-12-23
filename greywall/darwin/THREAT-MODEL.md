# Greywatch EE — Threat Model

**Scope:** the macOS endpoint (SwiftUI app + NE proxy + Endpoint Security system
extensions). It records per-connection **net events** and **filesystem-access
events** (file paths + operation) and keeps them in a local store on the
device.

## Adversaries & defenses

1. **A binary spoofing its identity to forge/dodge attribution.**
   Defense: identity is resolved from the kernel **audit token** (not
   self-reported) via `SecCodeCheckValidity` (strict, dynamic) — no field is
   trusted unless validity passes — and the parent walk is reuse-safe (kernel
   unique-id chain). Residual: unsigned/adhoc binaries resolve as invalid and are
   dropped (intended deny-by-default).

2. **Local process abusing the privileged helper (`GreywatchHelper`).**
   The root LaunchDaemon adds the MITM CA cert to the System keychain over XPC — a
   classic local privilege-escalation surface. Defense: every connection is gated
   by `setCodeSigningRequirement` (SR1, audit-token-based, per message) **and** an
   independent synchronous `SecCode` validity + entitlement/hardened-runtime check
   (SR2), both pinned to our Team OU + the exact app bundle id; the app pins the
   helper symmetrically (SR3). The helper exposes only add-cert / remove-by-CN /
   version — no arbitrary path, exec, or query — and holds no key material (the CA
   key stays in the app's keychain). Crucially the helper **never sets trust**:
   promoting a cert to a trusted root always requires a live Touch ID in the app,
   so even a fully defeated peer check yields at most an inert *untrusted* cert,
   never a silent system-wide MITM root. Residual: rests on the integrity of the
   app's Developer ID signature + hardened runtime. `remove-by-CN` is additionally
   pinned to our own CA's common name, so it can't be turned into a delete-any-cert
   primitive. The installer's setup steps run as the app itself (headless
   `--install-step`), so they're the same peer the helper already trusts — no extra
   bundle id on the peer check.
