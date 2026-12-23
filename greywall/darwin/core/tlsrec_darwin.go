package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// Record the raw TLS bytes of a
// flow the local layer wants bodies for but that is not intercepted (a
// pinned client on the learned or static bypass, or MITM off). The host
// decrypts them with the app's key log. Nothing changes on the wire.

// keylogOn is the global key-log switch the host pushes (off by
// default).
var keylogOn atomic.Bool

// gw_set_keylog turns key-log recording on or off. Off also stops the
// flows being recorded and drops what the host has not drained: the host's
// collector is gone, and a later "on" could not decrypt mid-flow anyway.
//
//export gw_set_keylog
func gw_set_keylog(on C.int) { setKeylog(on != 0) }

func setKeylog(on bool) {
	keylogOn.Store(on)
	if on {
		return
	}
	recMu.Lock()
	for r := range recActive {
		r.ended, r.pending = true, [2][]byte{}
		delete(recActive, r)
	}
	recBuf, recBufSize = nil, 0
	recMu.Unlock()
}

// Bounds: a flow records at most recFlowMax bytes; the buffer the host has
// not drained yet holds at most recBufMax. Chunks are cut at recChunk. An
// end frame counts as recEndCost toward recBufMax.
const (
	recFlowMax = 64 << 20
	recBufMax  = 32 << 20
	recChunk   = 64 << 10
	recEndCost = 256
)

var (
	recMu      sync.Mutex
	recBuf     []endpointwire.TLSChunkFrame
	recBufSize int
	recActive  = map[*tlsRecorder]struct{}{}
	recSeq     atomic.Uint64
)

// tlsRecorder records one flow.
type tlsRecorder struct {
	head    endpointwire.TLSChunkFrame // the frame fields every chunk shares
	uid     uint32
	pending [2][]byte
	seq     [2]int
	total   int
	lost    bool
	ended   bool
}

// startRecording returns a recorder for the flow, or nil when the key log is
// off or the local layer does not want this host's bodies.
func (fs *flowState) startRecording(host, proto string, ld profile.FlowDecision) *tlsRecorder {
	if !keylogOn.Load() || proto != "tls" || !ld.Matched || !ld.CaptureBodies {
		return nil
	}
	id := fs.getProfile().engineIdentity()
	r := &tlsRecorder{uid: fs.uid, head: endpointwire.TLSChunkFrame{
		ConnID:    fmt.Sprintf("%s/%d/%d", sessionID(fs.pid, fs.pidVersion), fs.id, recSeq.Add(1)),
		SessionID: sessionID(fs.pid, fs.pidVersion), Host: host, DestIP: fs.dstIP, DestPort: fs.dstPort,
		Local: verifiedTag(profile.Tag(ld.ProfileID, id), fs.getProfileCdhash() != ""),
	}}
	r.head.Local.UID = fs.uid // The host keeps only its own user's chunks
	recMu.Lock()
	recActive[r] = struct{}{}
	recMu.Unlock()
	return r
}

// add records bytes of one direction (0 client->server, 1 server->client).
func (r *tlsRecorder) add(dir int, data []byte) {
	if r == nil || len(data) == 0 {
		return
	}
	recMu.Lock()
	defer recMu.Unlock()
	if r.lost || r.ended {
		return
	}
	if r.total+len(data) > recFlowMax {
		r.loseLocked("flow passed the recording bound")
		return
	}
	r.total += len(data)
	r.pending[dir] = append(r.pending[dir], data...)
	if len(r.pending[dir]) >= recChunk {
		r.flushLocked(dir)
	}
}

// end flushes what is left and marks the flow closed.
func (r *tlsRecorder) end() {
	if r == nil {
		return
	}
	recMu.Lock()
	defer recMu.Unlock()
	if r.ended {
		return
	}
	if !r.lost {
		r.flushLocked(0)
		r.flushLocked(1)
	}
	r.ended = true
	delete(recActive, r)
	if recBufSize+recEndCost > recBufMax {
		// Nobody drains (the host is gone): end frames must not pile up
		// either. The host sweeps the connection as idle.
		return
	}
	f := r.head
	f.TS, f.End, f.Lost, f.Chunks = time.Now().UnixMilli(), true, r.lost, r.seq
	recBuf = append(recBuf, f)
	recBufSize += recEndCost
}

func (r *tlsRecorder) flushLocked(dir int) {
	data := r.pending[dir]
	if len(data) == 0 || r.lost {
		return
	}
	if recBufSize+len(data) > recBufMax {
		r.loseLocked("recording buffer full (host not draining)")
		return
	}
	f := r.head
	f.TS, f.Dir, f.Seq, f.Data = time.Now().UnixMilli(), dir, r.seq[dir], data
	r.seq[dir]++
	r.pending[dir] = nil
	recBuf = append(recBuf, f)
	recBufSize += len(data)
}

// loseLocked stops the recording: a gap makes the rest undecryptable.
func (r *tlsRecorder) loseLocked(why string) {
	r.lost = true
	r.pending = [2][]byte{}
	id := r.head.Local
	exe := ""
	if id != nil {
		exe = id.Exe
	}
	if l := localLayers.Get(r.uid); l != nil {
		auditBuf.Add(audit.Event{Reason: audit.KeylogDropped, Exe: exe, Host: r.head.Host, Detail: why})
	}
}

// drainTLSChunks returns the recorded chunks as NDJSON. Partial chunks of
// live flows are flushed first, so a streaming response reaches the host
// without waiting for a full chunk.
func drainTLSChunks() []byte {
	recMu.Lock()
	for r := range recActive {
		r.flushLocked(0)
		r.flushLocked(1)
	}
	frames := recBuf
	recBuf, recBufSize = nil, 0
	recMu.Unlock()
	if len(frames) == 0 {
		return nil
	}
	var b bytes.Buffer
	for _, f := range frames {
		if line, err := json.Marshal(f); err == nil {
			b.Write(line)
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// gw_drain_tls_chunks returns the recorded TLS chunks as NDJSON, or NULL.
// Free with gw_free.
//
//export gw_drain_tls_chunks
func gw_drain_tls_chunks() *C.char {
	b := drainTLSChunks()
	if len(b) == 0 {
		return nil
	}
	return C.CString(string(b))
}
