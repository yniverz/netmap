package probe

import (
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

func TestSlotAfter(t *testing.T) {
	c := checks.Spec{Interval: 60, Slot: 31} // second 30 of each minute
	base := time.Unix(1_000_020, 0)          // second 0 of a minute (1_000_020 % 60 == 0)
	if got := slotAfter(base, c); got.Unix() != 1_000_050 {
		t.Errorf("from second 0: %d", got.Unix()-1_000_020)
	}
	if got := slotAfter(base.Add(30*time.Second), c); got.Unix() != 1_000_110 {
		t.Errorf("on the slot itself: the next one, got +%d", got.Unix()-1_000_020)
	}
	if !onSlot(time.Unix(1_000_052, 0), c) || onSlot(time.Unix(1_000_060, 0), c) {
		t.Error("onSlot tolerance 3 s")
	}
}
