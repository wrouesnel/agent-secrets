package config

import (
	"testing"
	"time"
)

func TestFractionalDays(t *testing.T) {
	cfg, err := Parse("version: 1\nstore: {quarantine_ttl: 1.5d}\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(cfg.Store.QuarantineTTL); got != 36*time.Hour {
		t.Fatal(got)
	}
}
