package main

import (
	"testing"

	"github.com/go-piv/piv-go/piv"
)

func TestParseSlots(t *testing.T) {
	retired, _ := piv.RetiredKeyManagementSlot(0x82)
	got, err := parseSlots("82, 0x9A")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != retired || got[1] != piv.SlotAuthentication {
		t.Errorf("unexpected slots: %v", got)
	}
	for _, bad := range []string{"", "81", "96", "9b", "zz", "9a,9a"} {
		if _, err := parseSlots(bad); err == nil {
			t.Errorf("parseSlots(%q) succeeded, want error", bad)
		}
	}
}
