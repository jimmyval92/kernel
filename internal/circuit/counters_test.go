package circuit

import (
	"testing"
	"time"
)

func TestWindowCounter_Increment(t *testing.T) {
	c := NewWindowCounter(60 * time.Second)
	c.Increment()
	c.Increment()
	c.Increment()
	if got := c.Count(); got != 3 {
		t.Errorf("Count() = %d, want 3", got)
	}
}

func TestWindowCounter_StartsAtZero(t *testing.T) {
	c := NewWindowCounter(60 * time.Second)
	if got := c.Count(); got != 0 {
		t.Errorf("Count() = %d, want 0", got)
	}
}

func TestWindowCounter_Cleanup(t *testing.T) {
	c := NewWindowCounter(1 * time.Second)
	c.Increment()
	c.Increment()

	// Window is 1s, cleanup threshold is now - 1. Need to wait >2s for
	// entries at time T to be < (T+2) - 1 = T+1.
	time.Sleep(2100 * time.Millisecond)

	if got := c.Count(); got != 0 {
		t.Errorf("Count() after window = %d, want 0", got)
	}
}

func TestSpendCounter_Add(t *testing.T) {
	c := NewSpendCounter(60 * time.Second)
	c.Add(10.5)
	c.Add(20.3)
	total := c.Total()
	if total < 30.7 || total > 30.9 {
		t.Errorf("Total() = %f, want ~30.8", total)
	}
}

func TestSpendCounter_Cleanup(t *testing.T) {
	c := NewSpendCounter(1 * time.Second)
	c.Add(100.0)

	time.Sleep(2100 * time.Millisecond)

	if got := c.Total(); got != 0 {
		t.Errorf("Total() after window = %f, want 0", got)
	}
}

func TestSpendCounter_StartsAtZero(t *testing.T) {
	c := NewSpendCounter(60 * time.Second)
	if got := c.Total(); got != 0 {
		t.Errorf("Total() = %f, want 0", got)
	}
}
