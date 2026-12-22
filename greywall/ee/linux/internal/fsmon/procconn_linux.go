package fsmon

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"

	"golang.org/x/sys/unix"
)

// The proc connector (CONFIG_PROC_EVENTS) multicasts fork/exec/exit events
// over NETLINK_CONNECTOR. It is the process-tree source: EXEC re-evaluates a
// pid's identity, FORK inherits the parent's app, EXIT prunes. Needs
// CAP_NET_ADMIN (the daemon is root).
const (
	cnIdxProc         = 1
	cnValProc         = 1
	procCnMcastListen = 1
	procCnMcastIgnore = 2

	procEventFork = 0x00000001
	procEventExec = 0x00000002
	procEventExit = 0x80000000

	sizeofCnMsg = 20 // id(8) seq(4) ack(4) len(2) flags(2)
)

type procEvent struct {
	what        uint32
	at          uint64
	pid, tgid   int32
	ppid, ptgid int32 // fork only
	// start and uid are set by the eBPF source (exec); 0 from the connector.
	start uint64
	uid   uint32
}

type procConnector struct {
	fd   int
	stop chan struct{}
	done chan struct{}
}

func openProcConnector() (*procConnector, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_CONNECTOR)
	if err != nil {
		return nil, fmt.Errorf("connector socket: %w", err)
	}
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc, Pid: uint32(os.Getpid())} //nolint:gosec // pid fits
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("connector bind: %w", err)
	}
	// A larger buffer reduces loss; ENOBUFS still requires reconciliation.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20)
	pc := &procConnector{fd: fd, stop: make(chan struct{})}
	if err := pc.send(procCnMcastListen); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return pc, nil
}

func (pc *procConnector) send(op uint32) error {
	hdr := unix.NlMsghdr{
		Len:  uint32(unix.NLMSG_HDRLEN + sizeofCnMsg + 4),
		Type: unix.NLMSG_DONE,
		Pid:  uint32(os.Getpid()), //nolint:gosec // pid fits
	}
	msg := make([]byte, 0, hdr.Len)
	msg = append(msg, (*[unix.NLMSG_HDRLEN]byte)(unsafe.Pointer(&hdr))[:]...) //nolint:gosec // netlink header serialization
	cn := make([]byte, sizeofCnMsg)
	binary.NativeEndian.PutUint32(cn[0:4], cnIdxProc)
	binary.NativeEndian.PutUint32(cn[4:8], cnValProc)
	binary.NativeEndian.PutUint16(cn[16:18], 4)
	msg = append(msg, cn...)
	msg = binary.NativeEndian.AppendUint32(msg, op)
	if err := unix.Sendto(pc.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("connector subscribe: %w", err)
	}
	return nil
}

func (pc *procConnector) close() {
	close(pc.stop)
	if pc.done != nil {
		<-pc.done
	}
	_ = pc.send(procCnMcastIgnore)
	_ = unix.Close(pc.fd)
}

// run delivers events until stop. Nonblocking socket + poll so close() can
// interrupt a blocked reader.
func (pc *procConnector) run(m *Monitor) {
	defer close(pc.done)
	buf := make([]byte, 64<<10)
	fds := []unix.PollFd{{Fd: int32(pc.fd), Events: unix.POLLIN}} //nolint:gosec // fd fits
	for {
		select {
		case <-pc.stop:
			return
		default:
		}
		n, err := unix.Poll(fds, 500)
		if err != nil && err != unix.EINTR {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if n == 0 {
			continue
		}
		nr, _, err := unix.Recvfrom(pc.fd, buf, 0)
		if err != nil {
			if err == unix.ENOBUFS {
				m.statOverflow.Add(1)
				m.sweep()
				m.seedTree()
				continue
			}
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			logx.Logf(logx.FS, "proc connector failed, using /proc sweep: %v", err)
			m.setPhase(Phase{State: "active", Reason: "proc connector failed; using /proc sweep"})
			m.sweepLoop(pc.stop)
			return
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:nr])
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			if ev, ok := parseProcEvent(msg.Data); ok {
				m.handleProcEvent(ev)
			}
		}
	}
}

// parseProcEvent decodes cn_msg + proc_event. proc_event: what(4) cpu(4)
// timestamp(8) then the union.
func parseProcEvent(data []byte) (procEvent, bool) {
	if len(data) < sizeofCnMsg+16 {
		return procEvent{}, false
	}
	ev := data[sizeofCnMsg:]
	what := binary.NativeEndian.Uint32(ev[0:4])
	body := ev[16:]
	switch what {
	case procEventFork:
		if len(body) < 16 {
			return procEvent{}, false
		}
		return procEvent{
			what: what, at: binary.NativeEndian.Uint64(ev[8:16]),
			ppid:  int32(binary.NativeEndian.Uint32(body[0:4])),   //nolint:gosec // pid_t
			ptgid: int32(binary.NativeEndian.Uint32(body[4:8])),   //nolint:gosec // pid_t
			pid:   int32(binary.NativeEndian.Uint32(body[8:12])),  //nolint:gosec // pid_t
			tgid:  int32(binary.NativeEndian.Uint32(body[12:16])), //nolint:gosec // pid_t
		}, true
	case procEventExec, procEventExit:
		if len(body) < 8 {
			return procEvent{}, false
		}
		return procEvent{
			what: what, at: binary.NativeEndian.Uint64(ev[8:16]),
			pid:  int32(binary.NativeEndian.Uint32(body[0:4])), //nolint:gosec // pid_t
			tgid: int32(binary.NativeEndian.Uint32(body[4:8])), //nolint:gosec // pid_t
		}, true
	}
	return procEvent{}, false
}
