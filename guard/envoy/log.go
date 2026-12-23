package envoy

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"pramaan/guard"
	"pramaan/lab/capture"
)

type entry struct {
	event    *capture.Event
	decision guard.Decision
}

type Log struct {
	queue         chan entry
	recorder      *capture.Recorder
	out           *bufio.Writer
	flush         func() error
	Written, Lost atomic.Int64
	done          sync.WaitGroup
}

func NewLog(size int, recorder *capture.Recorder, decisions io.Writer, flushEvents func() error) *Log {
	l := &Log{queue: make(chan entry, size), recorder: recorder, out: bufio.NewWriter(decisions), flush: flushEvents}
	l.done.Go(l.run)
	return l
}

// never make a request wait for the disk
func (l *Log) Add(e *capture.Event, d guard.Decision) {
	select {
	case l.queue <- entry{e, d}:
	default:
		if n := l.Lost.Add(1); n == 1 || n%1000 == 0 {
			log.Printf("guard: ALERT %d decisions lost, the log queue is full", n)
		}
	}
}

func (l *Log) run() {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	sync := func() {
		if err := l.out.Flush(); err != nil {
			log.Print("guard: ", err)
		}
		if err := l.flush(); err != nil {
			log.Print("guard: ", err)
		}
	}
	defer sync()
	encoder := json.NewEncoder(l.out)
	for {
		select {
		case e, open := <-l.queue:
			if !open {
				return
			}
			l.recorder.Write(e.event)
			if err := encoder.Encode(e.decision); err != nil {
				l.Lost.Add(1)
				continue
			}
			l.Written.Add(1)
		case <-tick.C:
			sync()
		}
	}
}

func (l *Log) Close() {
	close(l.queue)
	l.done.Wait()
}
