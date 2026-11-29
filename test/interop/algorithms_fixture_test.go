package interop

import "testing"

func TestInteropSignatureAlgorithmEchoFixture(t *testing.T) {
	fixtures := map[string]string{
		"algorithms/echo-success.xml": `<m:echo xmlns:m="urn:xk6-soap:fixture"><value>ALGORITHM_PRIVATE_SENTINEL</value></m:echo>`,
	}
	checkInteropFixtureBytes(t, "testdata", fixtures)
}
