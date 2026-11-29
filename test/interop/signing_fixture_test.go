package interop

import "testing"

func TestInteropSignedRequestEchoFixture(t *testing.T) {
	fixtures := map[string]string{
		"signing/echo-success.xml": `<m:echo xmlns:m="urn:xk6-soap:fixture"><value>SIGN_PRIVATE_SENTINEL</value></m:echo>`,
	}
	checkInteropFixtureBytes(t, "testdata", fixtures)
}
