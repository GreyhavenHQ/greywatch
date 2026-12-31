package main

import (
	"bufio"
	"bytes"
	"encoding/json"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// The extensions hand the host app their captured frames as NDJSON batches.
// Every frame goes to the local store. A build can also install a sink per
// frame kind (fsSink, netSink, httpSink): it then gets each frame after the
// local store has it.

// frameSink takes the frames of one drained batch.
type frameSink[F any] struct {
	open  func() error                  // before the first frame
	frame func(fr F, line []byte) error // one frame and its JSON line; an error stops the batch
	close func()                        // after the last frame
}

func (s *frameSink[F]) begin() error {
	if s == nil || s.open == nil {
		return nil
	}
	return s.open()
}

func (s *frameSink[F]) put(fr F, line []byte) error {
	if s == nil || s.frame == nil {
		return nil
	}
	return s.frame(fr, line)
}

func (s *frameSink[F]) end() {
	if s != nil && s.close != nil {
		s.close()
	}
}

// scanFrames calls each for every frame of an NDJSON batch. A blank line is
// skipped; a line that does not parse is skipped and logged. An error from
// each stops the batch.
func scanFrames[F any](ndjson []byte, what string, each func(fr F, line []byte) error) error {
	sc := bufio.NewScanner(bytes.NewReader(ndjson))
	sc.Buffer(make([]byte, 0, 64*1024), endpointwire.MaxFrameBytes+1) // and the newline
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var fr F
		if err := json.Unmarshal(line, &fr); err != nil {
			endpointLogf("%s ingest: skipping unparseable frame: %v", what, err)
			continue
		}
		if err := each(fr, line); err != nil {
			return err
		}
	}
	return sc.Err()
}
