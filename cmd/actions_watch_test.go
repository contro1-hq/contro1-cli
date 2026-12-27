package cmd

import "testing"

func TestWatchSaysABlockAgainWhenItReturns(t *testing.T) {
	blocked := map[string]any{"state": "ready", "blocked": map[string]any{"code": "paused", "message": "Paused."}}
	clear := map[string]any{"state": "ready"}
	running := map[string]any{"state": "executing", "blocked": blocked["blocked"]}
	last := ""
	for i, step := range []struct {
		invocation map[string]any
		said       bool
	}{{blocked, true}, {blocked, false}, {clear, false}, {blocked, true}, {running, false}, {blocked, true}} {
		var note string
		last, note = blockedNow(step.invocation, last)
		if (note != "") != step.said {
			t.Fatalf("step %d: said %q", i, note)
		}
	}
}
