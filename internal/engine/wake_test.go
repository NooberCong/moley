package engine

import (
	"testing"
	"time"
)

func TestSlept(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		gap  time.Duration
		want bool
	}{
		{wakeTick, false},
		{wakeTick + 5*time.Second, false}, // a busy machine, a late tick
		{time.Minute, true},
		{8 * time.Hour, true},
		{-time.Hour, false}, // the clock was set back
	} {
		if got := slept(now, now.Add(c.gap)); got != c.want {
			t.Errorf("gap %v: slept = %v, want %v", c.gap, got, c.want)
		}
	}
}
