package interop

import "testing"

func TestInteropSignedHeaderFixtures(t *testing.T) {
	// These literals record the former inline headers.js inputs.
	fixtures := map[string]string{
		"signed-headers/echo.xml":         `<m:echo xmlns:m="urn:xk6-soap:fixture"><value>HEADER_PRIVATE_SENTINEL</value></m:echo>`,
		"signed-headers/header-trace.xml": `<h:Trace xmlns:h="urn:trace">selected-original</h:Trace>`,
	}
	checkInteropFixtureBytes(t, "testdata", fixtures)
}
