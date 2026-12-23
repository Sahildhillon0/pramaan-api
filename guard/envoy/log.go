package envoy

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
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

// a crash can leave half a line, which would spoil the next one
func OpenLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	end, err := file.Seek(0, io.SeekEnd)
	for one := make([]byte, 1); err == nil && end > 0; end-- {
		if _, err = file.ReadAt(one, end-1); err == nil && one[0] == '\n' {
			break
		}
	}
	if err == nil {
		err = file.Truncate(end)
	}
	if err == nil {
		_, err = file.Seek(end, io.SeekStart)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func (l *Log) Close() {
	close(l.queue)
	l.done.Wait()
}
