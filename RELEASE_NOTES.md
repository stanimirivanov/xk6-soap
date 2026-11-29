# v0.1.2 release notes

This patch prepares xk6-soap for review as a Grafana Community extension.

- Run pinned golangci-lint on pull requests and pushes to main as part of the
  required CI quality check.
- Document four rule-specific gosec exceptions for the public UsernameToken
  profile URI, the protocol-required PasswordDigest calculation, and the
  bounded test subprocess runner. The annotations preserve runtime behavior.

The supported build row is Go 1.27.4, k6 v2.4.0, and xk6 v1.5.1 on Linux amd64.
Grafana catalog review, dedicated nightly performance verification, and JMeter
parity remain pending. [Supported contracts](docs/contracts.md) ·
[Release checklist](docs/release.md)

## v0.1.1

This patch improves SOAP receive behavior and expands independent runtime
verification for the existing `k6/x/soap` API.

- Accept UTF-8 XML declarations on inbound SOAP envelopes. Apply consistent
  Envelope and Body validation on plain and secured receive paths.
- Handle SOAP 1.2 Header roles, `mustUnderstand`, and `relay` according to the
  supported receiver rules. Reject invalid SOAP 1.2 Envelope and Body
  attributes and malformed Fault structure.
- Preserve XPath operator semantics after context steps and guard key-cache
  loads on a zero-value cache.
- Expand public k6 coverage for SOAP 1.2 wire behavior and Faults, signed
  multi-VU isolation under the race detector, and independent WSS4J exchanges.
  Store fixed runtime XML inputs as reviewable fixtures.

The verified build row is Go 1.27.4, k6 v2.4.0, and xk6 v1.5.1 on Linux amd64.
Dedicated nightly performance and JMeter parity remain unverified. See the
[supported contracts](docs/contracts.md) and [release checklist](docs/release.md).

## v0.1.0

The first release introduced SOAP 1.1 and 1.2 request building and response
inspection, deterministic object payloads, SOAP Faults and Body-scoped XPath,
and the documented WS-Security profiles. It also introduced SOAP metrics
alongside k6's native HTTP metrics. [Release v0.1.0](https://github.com/stanimirivanov/xk6-soap/releases/tag/v0.1.0)
