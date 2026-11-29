//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stanimirivanov/xk6-soap/test/fixture"
)

func TestDocumentedSOAPExamples(t *testing.T) {
	binary, err := filepath.Abs("../../bin/k6")
	if err != nil {
		t.Fatal(err)
	}
	echo := fixture.Start(t)
	fault := startExampleFaultServer(t)
	for _, example := range []string{"plain", "object"} {
		t.Run(example, func(t *testing.T) {
			path := "../../examples/" + example + ".js"
			args := []string{"run", "--quiet", "--no-usage-report", path}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if output, err := Run(ctx, binary, args, []string{"SOAP_URL=" + echo.URL + "/echo"}); err != nil {
				t.Fatalf("example failed: %v\n%s", err, output)
			}
			if example == "plain" {
				assertPlainExampleEcho(t, echo.Captures())
			}
			output, err := Run(ctx, binary, args, []string{"SOAP_URL=" + fault.URL})
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 99 || !strings.Contains(output, "soap_req_failed") {
				t.Fatalf("HTTP 200 SOAP Fault must fail the SOAP threshold: %v\n%s", err, output)
			}
		})
	}
	if captures := echo.Captures(); len(captures) != 2 {
		t.Fatalf("expected both examples to send requests, got %d", len(captures))
	}
}

func assertPlainExampleEcho(t *testing.T, captures []fixture.Capture) {
	t.Helper()
	if len(captures) != 1 {
		t.Fatalf("plain example sent %d Echo requests, want 1", len(captures))
	}
	var envelope echoEnvelope
	if err := xml.Unmarshal([]byte(captures[0].Body), &envelope); err != nil {
		t.Fatal("captured plain example request is not valid XML")
	}
	if envelope.XMLName != (xml.Name{Space: soap12Envelope, Local: "Envelope"}) ||
		envelope.Body.XMLName.Space != soap12Envelope {
		t.Fatal("captured plain example request is missing the SOAP 1.2 Envelope or Body")
	}
	want := readExampleFixture(t, plainExampleEcho)
	if envelope.Body.InnerXML != string(want) {
		t.Errorf("plain Echo operation bytes differ (got %d bytes, want %d)", len(envelope.Body.InnerXML), len(want))
	}
}

func TestDocumentedSOAPExampleFaultReply(t *testing.T) {
	want := readExampleFixture(t, exampleFaultReply)
	fault := startExampleFaultServer(t)
	client := fault.Client()
	client.Timeout = 2 * time.Second
	response, err := client.Post(fault.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Errorf("Fault reply status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if got := response.Header.Values("Content-Type"); len(got) != 1 || got[0] != "application/soap+xml" {
		t.Errorf("Fault reply Content-Type = %q, want application/soap+xml", got)
	}
	if !bytes.Equal(body, want) {
		t.Errorf("Fault reply bytes differ (got %d bytes, want %d)", len(body), len(want))
	}
}

func startExampleFaultServer(t *testing.T) *httptest.Server {
	t.Helper()
	reply := readExampleFixture(t, exampleFaultReply)
	fault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/soap+xml")
		_, _ = w.Write(reply)
	}))
	t.Cleanup(fault.Close)
	return fault
}
