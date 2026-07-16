package config

import "testing"

func TestDefaultValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}
func TestInvalidTrustedProxy(t *testing.T) {
	c := Default()
	c.Security.TrustedProxies = []string{"wat"}
	if c.Validate() == nil {
		t.Fatal("expected validation error")
	}
}
