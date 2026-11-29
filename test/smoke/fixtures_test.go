package smoke

import (
	"os"
	"testing"
)

func TestSmokeEchoFixtures(t *testing.T) {
	// These literals record the former inline smoke inputs.
	fixtures := map[string]string{
		"testdata/echo-empty.xml":     `<Echo/>`,
		"testdata/echo-policy.xml":    `<Echo>POLICY_PRIVATE_SENTINEL</Echo>`,
		"testdata/echo-synthetic.xml": `<Echo>synthetic</Echo>`,
	}
	for path, want := range fixtures {
		t.Run(path, func(t *testing.T) {
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("fixture bytes differ (got %d bytes, want %d)", len(got), len(want))
			}
		})
	}
}
