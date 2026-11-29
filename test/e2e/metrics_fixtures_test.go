package e2e

import (
	"os"
	"testing"
)

const metricsFaultReply = "testdata/metrics-fault-reply.xml"

func TestK6SOAPMetricFixtureBytes(t *testing.T) {
	fixtures := map[string]string{
		"testdata/metrics-echo.xml":       `<Echo>METRIC_PRIVATE_SENTINEL</Echo>`,
		"testdata/metrics-build-only.xml": `<Echo>build-only</Echo>`,
		metricsFaultReply:                 `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>Synthetic fault</faultstring></s:Fault></s:Body></s:Envelope>`,
	}
	for path, want := range fixtures {
		t.Run(path, func(t *testing.T) {
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("fixture bytes differ from the former inline payload (got %d bytes, want %d)", len(got), len(want))
			}
		})
	}
}
