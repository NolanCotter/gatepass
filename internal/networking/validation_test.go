package networking

import "testing"

func TestRejectsMetadata(t *testing.T) {
	if _, e := ValidateUpstream("http://169.254.169.254/", true, true); e == nil {
		t.Fatal("metadata accepted")
	}
}
func TestAllowsPrivateExplicitly(t *testing.T) {
	if _, e := ValidateUpstream("http://10.0.0.2:3000", true, false); e != nil {
		t.Fatal(e)
	}
}
