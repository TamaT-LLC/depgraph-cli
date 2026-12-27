package worker

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// mapInParallel returns the results in the order of the items. It panics with
// what compute panicked with.
func mapInParallel[Item, Result any](items []Item, compute func(Item) Result) []Result {
	const itemsPerStep = 64
	results := make([]Result, len(items))
	var next atomic.Int64
	var group sync.WaitGroup
	// After a failure, other goroutines can wait for what the failed one was to
	// finish, so they are left alone.
	workers := min(runtime.GOMAXPROCS(0), len(items))
	failures := make(chan any, workers)
	for range workers {
		group.Go(func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					failures <- recovered
				}
			}()
			for len(failures) == 0 {
				end := int(next.Add(itemsPerStep))
				start := end - itemsPerStep
				if start >= len(items) {
					return
				}
				for index := start; index < min(end, len(items)); index++ {
					results[index] = compute(items[index])
				}
			}
		})
	}
	finished := make(chan struct{})
	go func() {
		group.Wait()
		close(finished)
	}()
	select {
	case failure := <-failures:
		panic(failure)
	case <-finished:
	}
	if len(failures) > 0 {
		panic(<-failures)
	}
	return results
}
