package e2e

import (
	"os"
	"testing"
)

const plainExampleEcho = "../../examples/testdata/plain-echo.xml"
const exampleFaultReply = "testdata/example-fault-reply.xml"

func TestDocumentedSOAPExampleFixtures(t *testing.T) {
	t.Run("plain Echo", func(t *testing.T) {
		const want = `<Echo xmlns="urn:example">hello</Echo>`
		if got := readExampleFixture(t, plainExampleEcho); string(got) != want {
			t.Errorf("fixture bytes differ from the former inline payload (got %d bytes, want %d)", len(got), len(want))
		}
	})
	t.Run("SOAP Fault reply", func(t *testing.T) {
		const want = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text xml:lang="en">Synthetic fault</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`
		if got := readExampleFixture(t, exampleFaultReply); string(got) != want {
			t.Errorf("fixture bytes differ from the former inline payload (got %d bytes, want %d)", len(got), len(want))
		}
	})
}

func readExampleFixture(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
