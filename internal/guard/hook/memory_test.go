// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/eventlog"
)

// TestPipelineMemoryLimit: the resident set of a hook is the memory of the Go runtime, which the limit bounds,
// and the pages of the binary that a call touches, about 19 MiB, which it does not. Both have to fit into the
// 40 MiB of guard-runtime §2.4, also on a call that compiles the policy or carries a 2 MiB payload. The limit is
// soft: only on one processor can the call not allocate far past it while a collection waits for a busy machine.
func TestPipelineMemoryLimit(t *testing.T) {
	const budget, binaryPages = 40 << 20, 19 << 20
	old, procs := debug.SetMemoryLimit(memoryLimit), runtime.GOMAXPROCS(2)
	defer debug.SetMemoryLimit(old)
	defer runtime.GOMAXPROCS(procs)
	timings := &stepTimes{now: time.Now, last: time.Now()}
	pipeline(Invocation{Client: "claude-code", Event: "PreToolUse", Home: privateDir(t)}, func(string) string { return "" }, "0.1.0", timings, &failures{}, nil, nil)
	if got := debug.SetMemoryLimit(-1); got+binaryPages > budget {
		t.Errorf("memory limit in the pipeline = %d MiB; with %d MiB of binary pages it exceeds %d MiB", got>>20, binaryPages>>20, budget>>20)
	}
	if got := runtime.GOMAXPROCS(0); got != 1 {
		t.Errorf("the pipeline runs on %d processors, want 1", got)
	}
}

// TestWatchdogAnswersWhileThePipelineSpins: the pipeline has one processor, and a step that never gives it up does
// not keep the watchdog from its answer.
func TestWatchdogAnswersWhileThePipelineSpins(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	rec, out := newRecorder()
	deadline, done := make(chan time.Time, 1), make(chan struct{})
	var stop atomic.Bool
	go func() {
		defer close(done)
		run(validArgs(), out, deadline, func(Invocation) answer {
			deadline <- time.Time{}
			for n := 0; !stop.Load(); {
				n++ // a step that never yields
			}
			return answer{stdout: "{}\n"}
		})
	}()
	code := <-rec.exits
	stop.Store(true)
	<-done
	if code != exitFailClosed || rec.stdout.Len() != 0 || rec.stderr.String() != deadlineMessage() {
		t.Errorf("exit code %d, output (%q, %q); want one watchdog answer", code, rec.stdout.String(), rec.stderr.String())
	}
}

// TestPipelineDecodesPolicyOnce: the failure rule and the evaluation of one call load the same policy file, and
// its decoded form is the largest allocation of the call, so they share it.
func TestPipelineDecodesPolicyOnce(t *testing.T) {
	t.Parallel()
	const version = "0.0.0-test"
	home := permissiveHome(t)
	var known *failures
	for id := range 2 { // the first call compiles the policy, the second one finds it
		payload := strings.NewReader(fmt.Sprintf(envOutboundPayload, id))
		known = &failures{}
		in := pipelineInputs{failures: known, env: testNowEnv(""), version: version, now: realNow, newID: eventlog.NewEventID}
		runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, payload, in)
	}
	if known.policy == nil || known.repo == nil {
		t.Fatal("the call loaded no policy")
	}
	last, err := (&runtimecache.Cache{Home: home, Version: version, Decoded: &known.decoded}).LastGood(t.Context(), *known.repo)
	if err != nil {
		t.Fatal(err)
	}
	if &last.Layers[0] != &known.policy.Layers[0] {
		t.Error("the evaluation decoded a policy of its own")
	}
}
