package interop

import "testing"

func TestInteropSignatureKeyIdentifierEchoFixture(t *testing.T) {
	fixtures := map[string]string{
		"key-identifiers/echo-success.xml": `<m:echo xmlns:m="urn:xk6-soap:fixture"><value>KEY_IDENTIFIER_PRIVATE_SENTINEL</value></m:echo>`,
	}
	checkInteropFixtureBytes(t, "testdata", fixtures)
}
