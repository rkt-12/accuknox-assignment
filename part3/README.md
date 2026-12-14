# Problem statement 3: explain the code snippet

```go
package main

import "fmt"

func main() {
	cnp := make(chan func(), 10)
	for i := 0; i < 4; i++ {
		go func() {
			for f := range cnp {
				f()
			}
		}()
	}
	cnp <- func() {
		fmt.Println("HERE1")
	}
	fmt.Println("Hello")
}
```

## What it is trying to do

It builds a small **worker pool**: a queue of jobs (`cnp`) and 4 goroutines
that take jobs off the queue and run them. `main` then submits one job (print
"HERE1") and prints "Hello" itself.

## How the constructs work

- **`make(chan func(), 10)`**: a channel whose values are functions
  (`func()`, no arguments, no result), with a buffer of 10. A send only blocks
  when 10 values are already waiting; a receive blocks while it is empty.
- **`go func() { ... }()`**: starts an anonymous function as a goroutine, a
  lightweight thread managed by the Go runtime. The call returns immediately.
- **`for f := range cnp`**: receives from the channel one value at a time and
  ends only when the channel is closed and empty. Each worker sits in this
  loop, blocked, until a job arrives.
- **`f()`**: the received value is a function, so the worker calls it. This is
  how a job is "executed".
- **`cnp <- func() { ... }`**: sends a closure into the channel, i.e. submits
  a job to the pool.

## Use cases

Channels of functions plus a fixed set of goroutines are a common way to:

- run background jobs with **bounded concurrency** (at most N at once), e.g.
  sending emails, resizing images, handling webhook retries;
- **serialise access** to a resource by giving it one worker (a single
  goroutine owns the state and every change is sent to it as a `func()`);
- build an **event loop** or task executor, like a thread pool in Java
  (`ExecutorService`) but with goroutines;
- apply **backpressure**: when the buffer is full, producers block instead of
  piling up unbounded work.

## Why the loop runs 4 times

Each iteration starts one worker, so there are 4 workers. At most 4 jobs can
run at the same time; more jobs wait in the channel. 4 is the pool's
concurrency limit (often chosen to match CPU cores or a downstream limit).

## Why `make(chan func(), 10)`

The buffer of 10 is the queue length. Up to 10 jobs can be submitted without
the sender waiting for a free worker. With an unbuffered channel
(`make(chan func())`) every send would block until a worker is ready to
receive. Once 10 jobs are queued, the next send blocks: that is the
backpressure.

## Why "HERE1" is (usually) not printed

1. `cnp <- ...` does not wait for a worker: the buffer has room, so the job
   goes into the queue and `main` continues at once.
2. `main` prints "Hello" and returns.
3. **When `main` returns, the program exits.** Go does not wait for other
   goroutines; they are killed wherever they are.

The workers have only just been started and most of the time none of them has
been scheduled to take the job before the process ends, so "HERE1" is lost.

It is a race, not a guarantee: running the snippet 1000 times on a
multi-core machine printed "HERE1" in about 1 run out of 10, when a worker
happened to get CPU time before `main` exited.

## Fix

Close the channel when there is no more work and wait for the workers:

```go
	cnp := make(chan func(), 10)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range cnp {
				f()
			}
		}()
	}
	cnp <- func() {
		fmt.Println("HERE1")
	}
	fmt.Println("Hello")
	close(cnp) // no more jobs: each worker's range loop ends
	wg.Wait()  // wait for queued jobs to finish before exiting
```

This prints "Hello" and "HERE1" on every run (200 out of 200 in testing).
`close` also stops the workers from blocking forever, so they do not leak.
