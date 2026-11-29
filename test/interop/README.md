# Independent Apache fixture

`make interop` builds and starts a real Apache CXF/WSS4J service, then runs the
Go kernel probes and native custom k6 exchanges over HTTP. Docker, GNU
`timeout`, Make and the pinned Go toolchain are required. Apache independently
owns token authentication, timestamp validation, BSP enforcement and replay checks.
The [contract report](../../docs/contracts.md) indexes the public API evidence.

## Pins

| Component | Pin |
| --- | --- |
| CXF | 4.2.4 |
| WSS4J | 4.0.3 for the complete runtime artifact family; explicit overrides of the CXF BOM |
| Jetty | 12.1.13, selected by the CXF BOM |
| Maven | 3.9.16 inside the pinned base |
| Temurin JDK | 26.0.2.1 inside the pinned base; compiler release remains 21 |
| Base image | `maven:3.9-eclipse-temurin-26@sha256:b2c1ad85954592f9928e84327c65201f308ad9b5d8ed7d5b823717c97bf23fbb` |

The image digest is immutable, even though its human-readable tag moves. Both
build and runtime stages use it. Compiler/resources/JAR/dependency/Enforcer plugins are
pinned in pom.xml. Runtime transitive dependencies follow the CXF BOM except for
the explicitly aligned WSS4J family. Builds
need Maven Central on a cold cache; there are no snapshot dependencies. This is
a test fixture, not a production deployment or a Java/container vulnerability
audit. The repository's govulncheck gates cover Go source/binaries only.

## WSS4J alignment gate

[Issue #27](https://github.com/stanimirivanov/xk6-soap/issues/27) reproduces the
failure introduced by the DOM-only upgrade in PR #20: the image packaged DOM
4.0.3 alongside common, bindings, policy and both StAX modules at 4.0.2.
DOM 4.0.3 called `DateUtil.getTimestampReplayExpiry(Instant, Instant, int)`, absent
from the loaded common 4.0.2, causing NoSuchMethodError and HTML 500s across the
security tests. Successful WSDL readiness did not exercise that path.

Local dependencyManagement entries now override all six WSS4J runtime modules
through the same `wss4j.version` property. Importing the CXF BOM alone or changing
only DOM's version does not align its managed siblings. Maven Enforcer 3.7.0 runs
in `validate`: transitive `org.apache.wss4j:*` dependencies are banned except for
the exact `[${wss4j.version}]` release. The brackets are significant; an unbounded
version expression would not enforce the selected release exactly. See
[Apache's rule documentation](https://maven.apache.org/enforcer/enforcer-rules/bannedDependencies.html).

The normal `make interop` Docker build runs this check before compilation and
packaging. It first rejected the original mixed graph; a deliberate common-only
4.0.2 downgrade also failed with BannedDependencies before starting a server.
The exact aligned POM was restored afterward. The full independent UsernameToken,
signature and both-order/AES/SOAP encryption matrix then passed on the aligned
4.0.3 graph. This is a WSS4J family check, not a general Java dependency audit.

The readiness banner reports package manifest versions for CXF, WSS4J DOM and
common instead of a hard-coded release. Keep the WSS4J property and full family
alignment together during future Dependabot upgrades. The pre-signing namespace
correction was rechecked against 4.0.3 source and remains necessary; no coverage,
BSP, replay or algorithm policy was relaxed by this fix.

## Service and policy

- `/ut11`: SOAP 1.1; `/ut12`: SOAP 1.2. Both provide `echo` in namespace
  `urn:xk6-soap:fixture`, action `urn:echo`. Responses are plain SOAP.
- Both require the WSS4J actions `Timestamp UsernameToken`, BSP compliance,
  strict timestamp expiry, and Expires. Timestamp and UsernameToken lifetime
  limits are 300 seconds, with 60 seconds of future clock tolerance.
- Digest and Text tokens are accepted for the synthetic identity
  `fixture-user` / `fixture-password`. Text tokens in this profile also carry
  Nonce and Created. These constants are public test data, never production credentials.
- CXF nonce replay caching is explicitly enabled with an endpoint-owned WSS4J
  MemoryReplayCache. Nonces are retained by Apache's TTL behavior and the cache
  is discarded with the container. The tests are sequential; they do not claim
  distributed replay protection or atomic concurrent replay exclusion.
- Echoing the value `fault` invokes a synthetic service fault after authentication.
  Authentication/policy errors also return SOAP faults. No payload logging
  interceptors are installed. Only bounded server logs are shown on failure.

The HTTP self-tests hand-assemble the OASIS PasswordDigest formula using Go's
stdlib SHA-1, raw nonce bytes and the exact serialized Created string. They test
both SOAP versions and password types: valid reference messages, exact replay,
wrong passwords/digests, stale/future timestamps/tokens, stale Timestamp with a
fresh UsernameToken, nonce-cache poisoning resistance, unknown users, missing Timestamp/UsernameToken/Expires,
missing security and
plain service faults. Responses must have the requested SOAP Envelope/Body
namespace and the expected success content or Fault. No k6 `Client.build()` or
provider self-round-trip can substitute for this test.

Fresh CSPRNG nonces and current UTC timestamps prevent cross-test cache collisions;
negative times are ten minutes away from the acceptance window, not exact timing
boundaries. Clocks must be synchronized between host and container. This is
independent interoperability evidence for these profiles only, not general
WSS4J/WCF/JMeter compatibility or signature/encryption evidence.

## Keys and containment

The Docker build runs `wss4j/generate-keys.sh` into a fresh directory. It creates
an RSA-2048/SHA256withRSA PKCS#12 identity and public PEM certificate:

- alias `fixture-server`
- subject `CN=xk6-soap-test-only,OU=Synthetic Fixture`
- public test store/key password `fixture-only`
- runtime files `/fixture/test-keys/server.p12`, `server.pem`, `identity.txt`

`identity.txt` records that build's certificate fingerprint; the exact random key,
serial and certificate bytes are intentionally not source-controlled or fixed.
The signature and encryption endpoints use the generated server identity. The
UsernameToken endpoints authenticate with their synthetic credentials. Use these
keys only for fixture trust.
The generator refuses an existing destination and does not overwrite key material.

The runner publishes port 8080 on an ephemeral host **loopback** port. It runs as
UID/GID 10001 with a read-only root, a bounded /tmp, no Linux capabilities,
no-new-privileges, and finite memory/CPU/PID budgets. Readiness probes both WSDL
endpoints with one 30-second deadline. Requests have five-second deadlines;
response reads are capped at 64 KiB. The test suite has a 90-second timeout and
Docker build/start/inspect/log/cleanup calls have separate deadlines.

The trap removes only the container recorded in the runner's private cidfile,
then its temporary files, on success, failure or interrupt. Cleanup failure is
reported as failure. Built images/layers remain as Docker build cache; the runner
does not prune other work. Runtime state and test keys are never copied into the
repository. `make interop` fails if Docker or the fixture is unavailable; it does
not skip or silently fall back to the Go mock.

CI runs the same target in the `interop` job on PRs and main pushes. The same command is the repository's pre-push gate.

Sources: [CXF WS-Security interceptors](https://cxf.apache.org/docs/ws-security.html),
[WSS4J configuration](https://ws.apache.org/wss4j/config.html),
[CXF 4.2.4 parent pins](https://repo.maven.apache.org/maven2/org/apache/cxf/cxf-parent/4.2.4/cxf-parent-4.2.4.pom),
and the pinned WSS4J UsernameTokenProcessor source (4.0.3 source JAR on Maven Central).

## Signature gate

`/sig11` and `/sig12` require Timestamp+Signature and exact Body/Timestamp coverage
through CXF's DefaultCryptoCoverageChecker. Responses are independently signed
with the generated fixture-server identity, RSA-SHA256, SHA-256 digests, BST direct
reference and Exclusive C14N/InclusiveNamespaces. The test suite asserts those
namespace parameters are present, verifies the response in Go and rejects tampering
and wrong trust.

The runner constructs a temporary build context and imports only
`internal/wssec/testdata/signing-cert.pem` as the trusted client public certificate
(alias fixture-client). Its deliberately public test private key stays outside
the image and is used only by the Go test driver. No production trust roots are
loaded. The runner copies the generated server public certificate into temporary
storage for explicit Go pinning, then removes it with other per-run files.

See [ADR-0002](../../docs/adr/0002-signature-kernel.md) for the gate outcome,
canonical-byte artifacts and [ADR-0003](../../docs/adr/0003-encryption-kernel.md) for the encryption decision. Independent
integration tests require the full runner so that endpoint readiness and trust
material are available; missing fixture inputs are failures, not skipped tests.

## Encryption kernel gate

`/ste12811`, `/ste25611`, `/ets12811`, `/ets25611` and corresponding `12`
endpoints exercise both orders/AES sizes for SOAP 1.1/1.2. Apache requires
Timestamp+Signature+Encryption and Body/Timestamp signature coverage, decrypts
with its own server key, and signs/encrypts responses to fixture-client. `ste`
signs then encrypts; `ets` encrypts then signs Body, Timestamp and EncryptedKey.
OAEP uses the XML Encryption 1.1 URI with explicit SHA-256 digest/MGF1-SHA256.
Go enforces the exact receive order, graph and algorithm/coverage profile.

`NamespaceStableSignature` materializes the OAEP parameter namespaces before
Apache signs its EncryptedKey. This fixes a pinned WSS4J namespace-incomplete DOM
whose signature changed on SOAP serialization; it relaxes no validation or
coverage. ADR-0003 records the three-canonicalizer diagnosis and scope.

The matrix checks decrypted protected application content, absence of clear Body
values, altered request tag rejection by Apache, and Go rejection of altered
response tags/MGF, partial Body and the opposite receive order. All HTTP reads
in signature/encryption tests are capped at 4 MiB, matching the kernel limits.

## Public UsernameToken/Timestamp exchanges (CP-T1)

`make interop` builds the custom k6 binary and runs `username.js` through the
same bounded subprocess runner as plain E2E. The script uses public Client.build,
k6/http and Client.parse for Digest/Text × SOAP 1.1/1.2, replay, wrong credentials,
successful overrides/default restoration and parsed authentication faults.
`/ts11` and `/ts12` require only Timestamp and exercise standalone generation.
The child has a 25-second deadline, five-second HTTP timeouts, capped diagnostics
and a failing checks threshold; the suite retains its 90-second deadline.

The selected UT profile requires nonce and Created for both password forms.
`FreshUsernameToken` adds only those presence checks before delegating to Apache's
normal validator. This was needed because default WSS4J accepts PasswordText
without Created. Independent negative requests isolate missing/stale token Created
from a fresh envelope Timestamp; all earlier expiry/replay/credential controls stay.
No password hashing, replay cache or freshness arithmetic is implemented in Java
fixture glue. Sending credentials confers no response-authenticity flag.

[CP-T1 evidence](../../docs/username-token.md) records the fixed vector and scope.
JMeter capture/migration parity remains unverified; no capture was supplied.

## Public signed-request exchanges (PR-11)

`signing.js` runs the actual custom k6 Client against `/sig11`, `/sig12`,
`/sigut11` and `/sigut12`. It sends exact built bytes and requires Apache to
accept RSA-SHA256/SHA256/BST signatures over Body/Timestamp and optional
Digest/Text UsernameToken. Body, Timestamp and token mutations must produce SOAP
faults. A valid Body/Timestamp signature with a separately inserted, valid but
unsigned UsernameToken must also fail. The signed-token endpoints use Apache's
`setSignUsernameToken(true)` coverage check in place of its default encrypted-token
requirement, retaining Body/Timestamp signature requirements. Existing endpoints
keep their original policies. The Go runner rejects synthetic secret sentinels in
captured k6 diagnostic output. The separate PR-12 receive test below exercises public response verification.

### Signed request Echo fixture

The [signed request migration](https://github.com/stanimirivanov/xk6-soap/issues/178)
moves the 84-byte [success Echo](testdata/signing/echo-success.xml) from the
former inline operation in `signing.js`. Git pins LF. The focused fixture test
compares the exact bytes, including the absence of a trailing newline. k6
loads the fixture at initialization and uses it for plain and signed builds.
The expected response marker is fixed independently of the fixture.

One plain `Client.build()` per SOAP version compares the raw Body operation
with the fixture. An additional SOAP 1.2 build changes only the namespace
declaration's quote style and preserves the Echo value and byte length. The
same comparator accepts the changed Body against the changed input and rejects
it against the checked-in fixture. The standalone checks send zero HTTP
requests and omit operation XML from diagnostics. Temporarily normalizing
quotes on both sides of the comparison must fail only the original-byte
rejection check with exit code 99.

`TestK6SignedExchanges` retains 26 live SOAP POSTs across both SOAP versions:
six HTTP 200 responses with the expected marker and 20 HTTP 500 SOAP Faults.
The Body-and-Timestamp, PasswordDigest, and PasswordText cases retain the
Body, Timestamp, and applicable UsernameToken tamper checks and the fresh,
valid but unsigned UsernameToken coverage control. The Go runner checks log
privacy, and a false plain check fails the k6 threshold while the live loop
continues.

Run these checks from the repository root. The cold interop gate includes
`TestK6SignedExchanges`.

```sh
go test ./test/interop -run '^TestInteropSignedRequestEchoFixture$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/signing-inputs.js
make verify
make interop
```

## Public response verification (PR-12)

`receive.js` sends real k6 signed requests and verifies WSS4J responses using only
the fixture server's public leaf certificate. Both SOAP versions exercise successful
responses and independently signed service faults. The signature endpoints attach
the same outbound WSS4J policy to the fault interceptor chain. Wrong trust and
modified Body/fault data must withhold Body, fault and XPath content; explicit
verification skips must yield null flags. XPath cannot traverse into the original
Security header. Captured diagnostic output must omit a synthetic private response
sentinel. These are independent response signatures, not a candidate self-round-trip.
The encryption endpoints keep their existing fault policy and regression matrix.

## Central import-BOM resolution failures

CI has reported HTTP 429 from Maven Central while resolving the pinned
`cxf-bom:4.2.4`. Earlier runs reported the same BOM absent on both
`repo.maven.apache.org` and `repo1.maven.org`. These two official hostnames share
CDN infrastructure; switching between them was insufficient. The precise upstream
cause of CI's inconsistent not-found response is still unconfirmed. Successful
local downloads alone do not establish availability from GitHub's network.

`maven-build.sh` validates the model and dependency graph before compiling.
Each validation has a 120-second deadline. The pinned Maven 3.9 Resolver uses
10-second connect and 20-second inactivity timeouts, one HTTP retry, and at
most five seconds of rate-limit backoff. `-U` bypasses cached negative lookups.

A missing imported BOM, a Central HTTP 429 while resolving an imported BOM,
or a validation timeout moves from Central to the Americas mirror. If that
mirror times out or reports HTTP 429, 500, 502, 503, or 504 while transferring
an artifact, validation moves to the EU mirror. Both are documented
[Google Cloud Storage Maven Central endpoints](https://storage-download.googleapis.com/maven-central/index.html).
GitHub Actions previously reached the Americas mirror after a Central 429,
then exhausted the outer 600-second Docker build deadline during validation.

Each endpoint is attempted at most once. The wrapper prints the selected
endpoint and original failure. Other errors, including semantic validation
failures, stop the build. The selected endpoint runs exactly one package
and copy-dependencies invocation. Compilation and test failures propagate.
The fixture retains its pinned dependencies and HTTPS certificate validation.
Deterministic recovery and settings tests run in `make verify`. Cold Docker
builds exercise live dependency resolution.

`make interop` now always uses `docker build --no-cache`, matching a clean CI build
rather than trusting a previous Maven layer. With repository hooks enabled,
pre-push runs that full gate against clean committed HEAD and blocks publication
on failure. This requires local Docker, GNU timeout and network access. It catches
local dependency/build/interop failures before delivery; local success cannot
predict a later outage or a different regional response in CI.

The cold image build gets one retry if its terminal Maven invocation reports an
artifact-transfer HTTP 429, 502, 503, or 504 from a configured repository. The
mirror sequence above runs within each attempt. An earlier transient error does
not qualify a later missing artifact or other terminal failure. Generic
timeouts, DNS or TLS errors, Docker registry errors, compilation failures, and
unclear diagnostics fail without a retry. Both attempts retain their diagnostics.
After provisioning succeeds, the fixture starts and its independent assertions
run once. A failed assertion or an exhausted provisioning attempt fails the check.

Hosted CI allows 35 minutes total. Checkout, Go setup, and the custom k6 build
have deadlines of one, two, and five minutes. Each cold image attempt has ten
minutes, and fixture startup through cleanup has five minutes, including the
90-second Go assertion deadline. The remaining two minutes cover orchestration.

## Signed Timestamp freshness (PR-13)

`timestamp.js` exercises `/sig11`, `/sig12`, `/sigstale11`, `/sigstale12`,
`/sigfuture11` and `/sigfuture12` using real k6 and the server's exact public pin.
The new endpoints retain core incoming signature/coverage checks. Their outbound
Timestamp action uses a request-local Apache `WSSecTimestamp` builder with an offset
clock source: -600 seconds for stale responses and +120 seconds for future ones.
Apache generates Created/Expires, canonicalizes and signs the Timestamp normally.
The endpoint's shared WSSConfig is never mutated, and signed wire bytes are not
edited after signing. Production extension time/randomness remain unchanged.

For both SOAP versions, native k6 verifies signature math before rejecting stale
or future Timestamp content. A 180-second configured receive skew accepts the future
fixture; a one-second configured max age rejects a normal 300-second lifetime.
Signed service faults exercise freshness precedence and content withholding too.
Explicit Timestamp skip preserves a true signature flag with null Timestamp flag;
re-parsing a fresh response remains accepted because freshness is not replay detection.
Captured debug output must omit a synthetic private payload sentinel. Go tests
separately prove exact nanosecond/equality boundaries and malformed/unsigned/missing
Timestamp handling without depending on network delivery timing.

PR-16 adds `/sighdr11`, `/sighdr12` and intentionally uncovered response controls
`/sighdrweak11`, `/sighdrweak12`. `SignedHeaders` builds independent DOM blocks
before WSS4J signs responses/faults; Apache coverage checks require Trace plus
Action/To/MessageID/ReplyTo on requests. Native `headers.js` verifies final signed
responses, rejects uncovered/tampered headers and requires Apache rejection of
request-header and MessageID tampering. These endpoints use the same synthetic
identities, offline inputs, cold Maven/Docker gate and pinned dependencies.

`TestK6SignatureAlgorithms` exercises RSA-SHA384/512 and ECDSA P-256/SHA-256,
P-384/SHA-384 and P-521/SHA-512 in both directions between native k6 and WSS4J.
The RSA rows deliberately use different signature and reference hashes.
The EC keys are generated for the fixture at build time. Each client has its
own PKCS#12 identity, and k6 pins the corresponding server certificate.
The checks cover the fixed-width EC values on both sides, denied algorithm
and digest policies, and a pinned certificate on the wrong curve.

`TestK6SignatureKeyIdentifiers` exchanges BST direct references, issuer/serial,
X509v3 KeyIdentifier, SKI and thumbprint signatures with WSS4J. Each response
also runs through a client with an unrelated pin. The direct-reference case
substitutes the certificate carried by the BST to check that matching a pin
still requires verification of the signature with that key.

`TestK6EncryptedResponsesAndFaults` uses dedicated `stefault` and `etsfault` endpoints and sends
requests using the opposite order.
WSS4J signs and encrypts successful replies and SOAP service faults for both
SOAP versions and AES key sizes. Native k6 verifies then projects the replies
and faults, and withholds output for an altered wrapped key or signature.

`TestK6EncryptedHeaders` runs against `stehdr` and `etshdr` endpoints for
both SOAP versions. The fixture independently encrypts and signs the Trace
header or its wrapper according to the order. Each direction keeps the Body
and an unselected header clear. The native test also requires that header-only
encryption fails a required Body encryption policy.

### Encrypted request Echo fixture

The [encrypted request migration](https://github.com/stanimirivanov/xk6-soap/issues/175)
moves the 87-byte [success Echo](testdata/request-encryption/echo-success.xml)
from the former inline operation in `request-encryption.js`. Git pins LF.
The focused fixture test compares the exact bytes, including the absence of a
trailing newline. k6 loads the fixture at initialization and shares it between
plain and protected builds. The plaintext marker expectation is fixed
independently of the fixture.

One plain `Client.build()` per SOAP version compares the raw Body operation
with the fixture. A SOAP 1.2 control changes only the namespace declaration's
quote style and preserves the Echo value and byte length. The same comparator
accepts the changed bytes against the changed input and rejects them against
the checked-in fixture. The standalone checks send zero HTTP requests and omit
operation XML from failure diagnostics. Temporarily normalizing quotes on both
sides of the comparison must fail only the original-byte rejection check with
exit code 99.

`TestK6EncryptedRequests` retains 32 live SOAP POSTs across both SOAP versions,
both AES-GCM key sizes, both protection orders, and the Body content and
operation element targets. Each protected build checks the Body's ciphertext
placement and type and the absence of plaintext. WSS4J decrypts and verifies
each request and returns HTTP 200, then rejects the signature-tampered
counterpart with an HTTP 500 SOAP Fault. The suite checks log privacy.
A false plain check fails the k6 threshold while the live exchanges continue.

Run these checks from the repository root. The cold interop gate includes
`TestK6EncryptedRequests`.

```sh
go test ./test/interop -run '^TestInteropEncryptedRequestEchoFixture$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/request-encryption-inputs.js
make verify
make interop
```

### Dedicated Header encryption fixtures

The [dedicated fixture migration](https://github.com/stanimirivanov/xk6-soap/issues/161)
pins the [Echo operation](testdata/header-encryption/echo.xml) and the
[suite-specific Trace block](testdata/header-encryption/header-trace.xml) to
their former inline bytes. The suite reuses the
[matrix Other block](testdata/matrix/header-other.xml), which has the same
bytes as the former dedicated input. Git pins LF. The focused fixture test
compares all three files with their former inline bytes, including the absence
of trailing newlines.

k6 loads the files at initialization. Plain and protected builds use the same
Echo operation and ordered Trace and Other inputs. One plain build per SOAP
version compares the raw Body operation and entire raw Header with the
fixture bytes. A plain SOAP 1.2 control changes only the Trace namespace
declaration's quote style. It verifies that the raw Header preserves the
change at the same length, that the original Header comparison rejects it,
and that the Body operation is unchanged. The plain builds send zero HTTP
requests and omit XML from failure diagnostics.

The four live exchanges check that the request hides Trace and keeps Other
and the Body visible. The reply from WSS4J must pass signature and Timestamp
verification, the recovered signed Header policy, and the Body XPath check.
The second parse applies the stricter Body encryption policy and requires
`POLICY_VIOLATION` and a null Body. The suite checks log privacy.

Run the focused checks from the repository root before `make verify` and the
cold WSS4J `make interop` pre-push gate.

```sh
go test ./test/interop -run '^TestInteropHeaderEncryptionFixtures$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/header-encryption-inputs.js
```

### Signed Headers Echo and Trace fixtures

The [signed Headers fixture migration](https://github.com/stanimirivanov/xk6-soap/issues/181)
pins the [86-byte Echo operation](testdata/signed-headers/echo.xml) and the
[56-byte Trace block](testdata/signed-headers/header-trace.xml) with LF in Git.
The focused Go test compares both files with the former inline literals from
`headers.js`, including the absence of final newlines.

k6 loads both inputs at initialization and shares them between plain and signed
`Client.build()` calls. One plain build per SOAP version compares the raw Body
operation and the full raw Header with their respective fixtures. A plain SOAP
1.2 control changes only the Trace namespace declaration's quotes. The control
checks that Trace keeps its text and length, the Body retains its bytes, and the
same Header comparator accepts the changed Trace and rejects it against the
original. The standalone checks issue zero HTTP requests and keep XML out of
diagnostics.

To verify the negative control, temporarily normalize single quotes to double
quotes on both sides of `matchesPlainHeader` in
[`plain-echo.js`](plain-echo.js). The standalone run must
exit 99 with only the changed Trace comparison against the original failing.
Restore exact equality and rerun the standalone checks.

The signed builds supply structured WS-Addressing with the live endpoint as
`To`. A failed plain check trips the k6 threshold while the live iteration
continues. The four original requests must return HTTP 200, the four Trace
mutations must return HTTP 500 SOAP Faults, and the four MessageID mutations
must also return HTTP 500 SOAP Faults. The suite checks strong and weak
response coverage, local withholding after strong-response Trace tampering,
and log privacy. The cold interop gate includes `TestK6SignedHeaderExchanges`.

Run these checks from the repository root.

```sh
go test ./test/interop -run '^TestInteropSignedHeaderFixtures$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/signed-headers-inputs.js
make verify
make interop
```

### Signature algorithm and X.509 key identifier Echo fixtures

The two suites pin separate success operations with LF in Git. The focused Go
tests compare the [89-byte signature algorithm Echo](testdata/algorithms/echo-success.xml)
and the [94-byte X.509 key identifier Echo](testdata/key-identifiers/echo-success.xml)
with the former inline literals from `algorithms.js` and `key-identifiers.js`,
respectively. Both files end at the closing tag.

Each suite loads its fixture during k6 initialization and shares it between
plain and signed `Client.build()` calls. The standalone checks compare the raw
Body operation for SOAP 1.1 and 1.2. A SOAP 1.2 control changes only the
namespace declaration quotes, keeps the Echo value and byte length, and
checks that the comparator accepts the changed bytes and rejects them against
the original. The standalone checks send zero HTTP requests and omit operation
XML from diagnostics.

To exercise the negative control, temporarily normalize single quotes to
double quotes on both sides of `matchesPlainBody` in [`plain-echo.js`](plain-echo.js).
Run both standalone scripts separately. Each must exit 99 with only
`SOAP 1.2 changed Body fails the original byte comparison` failing, zero HTTP
requests, and no operation XML in diagnostics. Restore exact equality and
rerun both scripts to confirm all five checks pass in each.

A failed plain check trips the suite's k6 threshold while its live iteration
continues. `TestK6SignatureAlgorithms` retains 12 signed matrix exchanges and
the wrong-curve exchange. It checks Apache acceptance, reply authentication
and freshness, denied algorithms and digests, fixed-width ECDSA signatures,
and constructor and receive curve controls. `TestK6SignatureKeyIdentifiers`
retains 10 signed matrix exchanges. It checks wire representations in both
directions, authenticated and fresh replies, unrelated trust-pin rejection,
and direct certificate substitution. Both suites generate signatures and
replies at runtime and check log privacy independently.

Run these checks from the repository root.

```sh
go test ./test/interop -run '^TestInteropSignature(Algorithm|KeyIdentifier)EchoFixture$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/algorithms-inputs.js
bin/k6 run --quiet --no-usage-report test/interop/key-identifiers-inputs.js
make verify
make interop
```

### Signed receive Echo fixtures

The [signed receive migration](https://github.com/stanimirivanov/xk6-soap/issues/163)
pins the [success Echo](testdata/receive/echo-success.xml) with LF in Git and
reuses the [matrix Fault trigger](testdata/matrix/echo-fault.xml). The focused
fixture test compares both files with their former inline bytes, including
the absence of trailing newlines.

k6 loads both fixtures at initialization and shares them between plain and
signed builds. A plain build for each SOAP version and outcome compares the
raw Body operation with its fixture. A plain SOAP 1.2 control changes only
the success operation's namespace declaration quote style and keeps the Echo
value and byte length. The same comparator accepts the altered bytes as
supplied and rejects them against the original fixture. Plain builds send
zero HTTP requests and omit XML from failure diagnostics.

`TestK6VerifiedResponses` retains four live signed requests to `sig11` and
`sig12`. WSS4J independently signs both the HTTP 200 success and HTTP 500
Fault replies. The suite checks signatures, Timestamps, UTF-8 declaration
parity, and Body-scoped XPath. A wrong leaf pin or tampered content withholds
Body and Fault content. Explicitly skipping signature verification exposes
content with null verification flags. The suite checks log privacy.

Run the focused checks from the repository root before `make verify` and the
cold WSS4J `make interop` pre-push gate.

```sh
go test ./test/interop -run '^TestInteropSignedReceiveEchoFixtures$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/receive-inputs.js
```

### Encrypted response Echo fixtures

The [encrypted response migration](https://github.com/stanimirivanov/xk6-soap/issues/166)
pins the [success Echo](testdata/response-encryption/echo-success.xml) with
LF in Git. It preserves the synthetic `RESPONSE_PRIVATE_SENTINEL` value
and reuses the byte-identical [matrix Fault trigger](testdata/matrix/echo-fault.xml).
The focused fixture test compares both files with the former inline bytes,
including the absence of trailing newlines.

k6 loads both fixtures at initialization and shares them between plain and
protected builds. A plain `Client.build()` for each SOAP version and outcome
compares the raw Body operation with its fixture. A SOAP 1.2 success control
changes only the namespace declaration's quote style and preserves the Echo
value and byte length. The same comparator accepts the altered bytes against
the altered input and rejects them against the checked-in fixture. Plain
builds send zero HTTP requests and omit XML from failure diagnostics.

`TestK6EncryptedResponsesAndFaults` retains 16 live exchanges covering both
SOAP versions, both AES-GCM sizes, both opposite send and receive order
combinations, and both outcomes. The suite checks HTTP 200 and HTTP 500,
ciphertext visibility, signature and Timestamp verification, decrypted
projection, withholding after wrapped-key or signature tampering, and log
privacy. The expected response marker and Fault reason are fixed independently
of the fixture bytes.

Run these checks from the repository root. The cold interop gate includes
`TestK6EncryptedResponsesAndFaults`.

```sh
go test ./test/interop -run '^TestInteropEncryptedResponseEchoFixtures$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/response-encryption-inputs.js
make verify
make interop
```

### Signed Timestamp freshness Echo fixtures

The [Timestamp freshness migration](https://github.com/stanimirivanov/xk6-soap/issues/169)
pins the 89-byte [success Echo](testdata/timestamp/echo-success.xml) with LF in
Git. It preserves the synthetic `TIMESTAMP_PRIVATE_SENTINEL` value and reuses
the byte-identical 68-byte [matrix Fault trigger](testdata/matrix/echo-fault.xml).
The focused fixture test compares both files with the former inline bytes,
including the absence of trailing newlines.

k6 loads both fixtures at initialization and shares them between plain and
signed builds. A plain `Client.build()` for each SOAP version and outcome
compares the raw Body operation with its fixture. A SOAP 1.2 success control
changes only the namespace declaration's quote style and preserves the Echo
value and byte length. The same comparator accepts the changed bytes against
the changed input and rejects them against the checked-in fixture. The
standalone checks send zero HTTP requests and omit operation XML in diagnostics.

`TestK6TimestampFreshness` retains 12 live signed exchanges across both SOAP
versions, all three Timestamp modes, and both outcomes. WSS4J generates and
signs fresh, stale, and future Timestamps at runtime. The expected response
marker is fixed independently of the fixture bytes. A false plain check fails
the k6 threshold and still allows the live exchanges to run in the same iteration.

Run these checks from the repository root. The cold interop gate includes
`TestK6TimestampFreshness`.

```sh
go test ./test/interop -run '^TestInteropTimestampFreshnessEchoFixtures$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/timestamp-inputs.js
make verify
make interop
```

### UsernameToken and outbound Timestamp Echo fixture

The UsernameToken and outbound Timestamp suite reuses the 72-byte
[signed receive success Echo](testdata/receive/echo-success.xml), which Git pins
to LF. The focused fixture test compares it with the former inline operation,
including the absence of a trailing newline. k6 loads it at initialization and
shares it between plain and protected builds. The expected response marker is
fixed independently of the fixture bytes.

One plain `Client.build()` per SOAP version compares the raw Body operation
with the fixture. A SOAP 1.2 control changes only the namespace declaration's
quote style and preserves the Echo value and byte length. The same comparator
accepts the changed bytes against the changed input and rejects them against
the checked-in fixture. The standalone checks send zero HTTP requests and omit
operation XML from failure diagnostics. Temporarily normalizing quotes on both
sides of the comparison must fail the original-byte rejection check with exit
code 99.

`TestK6UsernameTokenExchanges` retains 26 live SOAP POSTs. Each SOAP version and
password form exercises configured credentials, exact-request replay, wrong
credentials, both per-call override directions, and configured defaults after
the override. The two Timestamp-only requests still generate a security header
at runtime. Successful requests return HTTP 200, and WSS4J rejects authentication
failures with HTTP 500 SOAP Faults. Both response verification flags stay null
on every exchange. A false plain check fails the k6 threshold and still allows
the live exchanges to run in the same iteration.

Run these checks from the repository root. The cold interop gate includes
`TestK6UsernameTokenExchanges`.

```sh
go test ./test/interop -run '^TestInteropUsernameTokenEchoFixture$'
make build-k6
bin/k6 run --quiet --no-usage-report test/interop/username-inputs.js
make verify
make interop
```

## Independent evidence matrix

[matrix.json](matrix.json) records the CP-T3 cases. The core has 24 rows:
two SOAP versions, two protection orders, two AES-GCM sizes, and three
encryption targets. Each row runs a native k6 exchange for a successful reply
and a service fault. WSS4J decrypts and verifies the request and independently
signs and encrypts its reply. The test checks the target on both wires,
checks the public result, and requires a changed signature to withhold
Body, Fault, and XPath. A failed check causes the k6 process to fail.

The algorithm and identifier tests consume the same manifest. They cover every
listed method and identifier in both SOAP versions using a fixed key identifier
for the algorithm tests and the default signature method for the identifier
tests. The `direct` entry exercises the alias for the default BST wire form.
The named profiles link to existing native tests for UsernameToken Digest/Text,
Timestamp freshness, signed headers and WS-Addressing, plain signed faults, and
mixed send/receive orders.

The manifest separates unsupported configurations from combinations for which
this matrix claims no independent evidence. It does not claim the full product
of algorithms, digests, identifiers, tokens and encryption settings.

`TestInteropMatrixManifest` runs in ordinary Go tests and checks the required
dimensions and evidence names. The existing CI interop job runs all tagged
native exchanges through `make interop`. The same command runs in the
pre-push hook on an uncached fixture build.

### Matrix Echo fixtures

The [matrix Echo migration](https://github.com/stanimirivanov/xk6-soap/issues/157)
moved the [success](testdata/matrix/echo-success.xml) and
[Fault-triggering](testdata/matrix/echo-fault.xml) Echo operations from inline
strings to literal XML files. The fixtures preserve the former bytes, including
the absence of trailing newlines. Git pins LF. k6 loads the files at
initialization and passes them unchanged to the protected `Client.build()`
calls. The Fault-triggering Echo operation makes the CXF service raise a
Fault, which the Apache fixture returns with WSS4J protection.

For each SOAP version and outcome, an unprotected companion build compares
the raw Body operation with the fixture bytes before WS-Security. One control
changes only the namespace declaration's quotes, keeping the Echo value and
byte length, and verifies that the raw operation differs from the original
fixture. These builds run in-process and issue zero HTTP requests. Failed
checks identify the case without logging the XML.

The matrix sends 48 protected exchanges with live signing, encryption, and
independent peer replies. The existing wire, authentication, tampering, and
log privacy checks apply to those exchanges. Run the focused fixture and
manifest checks with
`go test ./test/interop -run '^TestInteropMatrix(EchoFixtures|Manifest)$'`,
then `make verify` and the cold WSS4J `make interop` pre-push gate.

### Matrix Header fixtures

The [Trace and Other migration](https://github.com/stanimirivanov/xk6-soap/issues/159)
moved the [Trace](testdata/matrix/header-trace.xml) and
[Other](testdata/matrix/header-other.xml) blocks from inline strings to files
beside the Echo fixtures. Both preserve the former bytes and omit trailing
newlines. Git pins LF. k6 loads them at initialization and reuses the ordered
`trace`, `other` inputs in plain and protected builds.

One plain build per SOAP version compares the full raw Header with the two
fixtures concatenated in order. A plain SOAP 1.2 control changes only the
namespace declaration's quote style in Trace. It preserves the selector,
namespace, text, and byte length and keeps Other unchanged. The same raw
Header comparison accepts the altered bytes and rejects them against the
original fixtures. These checks send zero HTTP requests and omit XML from
diagnostics.

The matrix retains all 48 protected exchanges, including 16 Header cases.
The request wire must hide Trace and keep Other and the Body visible.
Checks on independent replies verify wire visibility and authentication.
The matrix also checks signature tampering and log privacy. Run the focused
fixture byte and manifest tests with
`go test ./test/interop -run '^TestInteropMatrix(EchoFixtures|HeaderFixtures|Manifest)$'`,
then `make verify` and the cold WSS4J `make interop` pre-push gate, which
also runs the plain builds.
