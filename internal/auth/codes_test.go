package auth

import "testing"

func TestCodeRoundTrip(t *testing.T) {
	c, e := NewCode()
	if e != nil {
		t.Fatal(e)
	}
	h, e := HashCode(c)
	if e != nil {
		t.Fatal(e)
	}
	if !VerifyCode(h, c) || VerifyCode(h, "XXXX-XXXX") {
		t.Fatal("unexpected verification")
	}
}
