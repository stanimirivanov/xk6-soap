package interop

import "testing"

func TestInteropEncryptedRequestEchoFixture(t *testing.T) {
	// This literal records the former inline request-encryption.js input.
	fixtures := map[string]string{
		"request-encryption/echo-success.xml": `<m:echo xmlns:m="urn:xk6-soap:fixture"><value>REQUEST_PRIVATE_SENTINEL</value></m:echo>`,
	}
	checkInteropFixtureBytes(t, "testdata", fixtures)
}
