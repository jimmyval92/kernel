package circuit

import (
	"sync"
	"time"
)

type WindowCounter struct {
	mu      sync.Mutex
	buckets map[int64]int
	window  time.Duration
}

func NewWindowCounter(window time.Duration) *WindowCounter {
	return &WindowCounter{
		buckets: make(map[int64]int),
		window:  window,
	}
}

func (c *WindowCounter) Increment() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	c.buckets[now]++
	c.cleanup(now)
}

func (c *WindowCounter) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	c.cleanup(now)
	total := 0
	for _, count := range c.buckets {
		total += count
	}
	return total
}

func (c *WindowCounter) cleanup(now int64) {
	threshold := now - int64(c.window.Seconds())
	for ts := range c.buckets {
		if ts < threshold {
			delete(c.buckets, ts)
		}
	}
}

type SpendCounter struct {
	mu      sync.Mutex
	buckets map[int64]float64
	window  time.Duration
}

func NewSpendCounter(window time.Duration) *SpendCounter {
	return &SpendCounter{
		buckets: make(map[int64]float64),
		window:  window,
	}
}

func (c *SpendCounter) Add(amount float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	c.buckets[now] += amount
	c.cleanup(now)
}

func (c *SpendCounter) Total() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	c.cleanup(now)
	total := 0.0
	for _, amt := range c.buckets {
		total += amt
	}
	return total
}

func (c *SpendCounter) cleanup(now int64) {
	threshold := now - int64(c.window.Seconds())
	for ts := range c.buckets {
		if ts < threshold {
			delete(c.buckets, ts)
		}
	}
}
