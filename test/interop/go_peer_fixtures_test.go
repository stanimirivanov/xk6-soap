package interop

import "testing"

const goPeerFixtureDir = "testdata/go-peer"

func TestInteropGoPeerRequestFixtures(t *testing.T) {
	// Keep independent expectations for the former request literals.
	fixtures := map[string]string{
		"unsigned-11.xml":  `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:echo xmlns:m="urn:xk6-soap:fixture"><value>synthetic</value></m:echo></s:Body></s:Envelope>`,
		"unsigned-12.xml":  `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><m:echo xmlns:m="urn:xk6-soap:fixture"><value>synthetic</value></m:echo></s:Body></s:Envelope>`,
		"plaintext-11.xml": `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="urn:xk6-soap:fixture"><s:Body><m:echo><value>synthetic</value></m:echo></s:Body></s:Envelope>`,
		"plaintext-12.xml": `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:m="urn:xk6-soap:fixture"><s:Body><m:echo><value>synthetic</value></m:echo></s:Body></s:Envelope>`,
	}
	checkInteropFixtureBytes(t, goPeerFixtureDir, fixtures)
}
