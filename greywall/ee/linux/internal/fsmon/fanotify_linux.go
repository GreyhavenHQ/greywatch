package fsmon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

// fanotify capture in FID mode: every marked filesystem reports open /
// close-write / create / delete / move / attrib events with a file
// handle (plus the entry name for directory-entry events), resolved to a path
// with open_by_handle_at. Filesystem-wide marks need CAP_SYS_ADMIN.

const (
	fanEventInfoHeaderLen = 4 // info_type(1) pad(1) len(2)
	fanFileHandleHdrLen   = 8 // handle_bytes(4) handle_type(4)
	fanotifyMetadataLen   = 24
)

// baseMask is what we always subscribe to. FAN_OPEN_EXEC is the exec source:
// it carries the image about to run and is ordered before the new program's
// own file events in this queue. FAN_RENAME (5.17+) replaces MOVED_FROM/TO
// with one event carrying both names; it's added when the kernel accepts it.
// FAN_OPEN is optional
// (optionalMask), on only while a local layer reports reads.
const baseMask = unix.FAN_OPEN_EXEC | unix.FAN_CLOSE_WRITE |
	unix.FAN_CREATE | unix.FAN_DELETE | unix.FAN_ATTRIB | unix.FAN_ONDIR

// optionalMask is what setOptional switches.
const optionalMask = unix.FAN_OPEN

type fsid [2]int32

type fanotify struct {
	fd      int
	mounts  map[fsid]int // fsid -> O_PATH fd of the mount root (for open_by_handle_at)
	rename  bool
	stop    chan struct{}
	done    chan struct{}
	dropped uint64 // kernel-reported overflow
	// optional is the subset of optionalMask marked now;
	// guarded by optMu. markRoot adds it to new marks.
	optMu    sync.Mutex
	optional uint64
}

// setOptional marks want (a subset of optionalMask) on every marked
// filesystem, adding and removing bits as needed.
func (f *fanotify) setOptional(want uint64) error {
	want &= optionalMask
	f.optMu.Lock()
	defer f.optMu.Unlock()
	add, rm := want&^f.optional, f.optional&^want
	var firstErr error
	for _, mfd := range f.mounts {
		if add != 0 {
			if err := unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, add, mfd, ""); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if rm != 0 {
			if err := unix.FanotifyMark(f.fd, unix.FAN_MARK_REMOVE|unix.FAN_MARK_FILESYSTEM, rm, mfd, ""); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	f.optional = want
	return firstErr
}

func openFanotify() (*fanotify, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_DFID_NAME, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		switch {
		case errors.Is(err, unix.EPERM):
			return nil, fmt.Errorf("fanotify: needs CAP_SYS_ADMIN: %w", err)
		case errors.Is(err, unix.EINVAL):
			return nil, fmt.Errorf("fanotify: kernel lacks FAN_REPORT_DFID_NAME (need 5.9+): %w", err)
		}
		return nil, fmt.Errorf("fanotify_init: %w", err)
	}
	return &fanotify{fd: fd, mounts: map[fsid]int{}, stop: make(chan struct{})}, nil
}

// markRoot watches the whole filesystem mounted at root.
func (f *fanotify) markRoot(root string) error {
	mfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", root, err)
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(mfd, &st); err != nil {
		_ = unix.Close(mfd)
		return fmt.Errorf("statfs %s: %w", root, err)
	}
	id := fsid{st.Fsid.Val[0], st.Fsid.Val[1]}
	f.optMu.Lock()
	mask := uint64(baseMask) | f.optional
	f.optMu.Unlock()
	if !f.rename {
		// Probe FAN_RENAME on the first root; older kernels reject it with EINVAL.
		if err := unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, mask|unix.FAN_RENAME, unix.AT_FDCWD, root); err == nil {
			f.rename = true
			f.mounts[id] = mfd
			return nil
		}
	}
	if f.rename {
		mask |= unix.FAN_RENAME
	} else {
		mask |= unix.FAN_MOVED_FROM
	}
	if err := unix.FanotifyMark(f.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, mask, unix.AT_FDCWD, root); err != nil {
		_ = unix.Close(mfd)
		return fmt.Errorf("fanotify_mark %s: %w", root, err)
	}
	f.mounts[id] = mfd
	return nil
}

func (f *fanotify) close() {
	close(f.stop)
	if f.done != nil {
		<-f.done
	}
	_ = unix.Close(f.fd)
	for _, mfd := range f.mounts {
		_ = unix.Close(mfd)
	}
}

// run reads events until stop, calling handle for each. Path resolution is
// deferred to the callback via resolve so the hot path can drop untracked
// pids before paying for open_by_handle_at.
func (f *fanotify) run(handle func(mask uint64, pid int32, resolve func() (path, target string, ok bool))) {
	defer close(f.done)
	buf := make([]byte, 256<<10)
	fds := []unix.PollFd{{Fd: int32(f.fd), Events: unix.POLLIN}} //nolint:gosec // fd fits
	for {
		select {
		case <-f.stop:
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
		nr, err := unix.Read(f.fd, buf)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			if err == unix.EBADF {
				return
			}
			logx.Logf(logx.FS, "fanotify read: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		f.dispatch(buf[:nr], handle)
	}
}

func (f *fanotify) dispatch(data []byte, handle func(uint64, int32, func() (string, string, bool))) {
	for len(data) >= fanotifyMetadataLen {
		md := (*unix.FanotifyEventMetadata)(unsafe.Pointer(&data[0])) //nolint:gosec // kernel ABI struct, length checked below
		if md.Event_len < fanotifyMetadataLen || int(md.Event_len) > len(data) {
			return
		}
		rec := data[:md.Event_len]
		data = data[md.Event_len:]
		if md.Vers != unix.FANOTIFY_METADATA_VERSION {
			continue
		}
		if md.Fd >= 0 {
			_ = unix.Close(int(md.Fd)) // FID mode never gives fds, but be safe
		}
		if md.Mask&unix.FAN_Q_OVERFLOW != 0 {
			f.dropped++
			handle(unix.FAN_Q_OVERFLOW, 0, func() (string, string, bool) { return "", "", false })
			continue
		}
		info := rec[fanotifyMetadataLen:]
		mask, pid := md.Mask, md.Pid
		handle(mask, pid, func() (string, string, bool) { return f.resolve(mask, info) })
	}
}

// resolve turns the event's info records into (path, target).
func (f *fanotify) resolve(mask uint64, info []byte) (path, target string, ok bool) {
	var (
		fidPath                          string
		oldDir, oldName, newDir, newName string
		dirPath, name                    string
		gotFID, gotDir, gotOld, gotNew   bool
	)
	for len(info) >= fanEventInfoHeaderLen {
		typ := info[0]
		l := int(binary.NativeEndian.Uint16(info[2:4]))
		if l < fanEventInfoHeaderLen || l > len(info) {
			break
		}
		rec := info[fanEventInfoHeaderLen:l]
		info = info[l:]
		switch typ {
		case unix.FAN_EVENT_INFO_TYPE_FID, unix.FAN_EVENT_INFO_TYPE_DFID, unix.FAN_EVENT_INFO_TYPE_DFID_NAME,
			unix.FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, unix.FAN_EVENT_INFO_TYPE_NEW_DFID_NAME:
			p, nm, err := f.pathFromFID(rec, typ != unix.FAN_EVENT_INFO_TYPE_FID && typ != unix.FAN_EVENT_INFO_TYPE_DFID)
			if err != nil {
				continue
			}
			switch typ {
			case unix.FAN_EVENT_INFO_TYPE_FID:
				fidPath, gotFID = p, true
			case unix.FAN_EVENT_INFO_TYPE_DFID:
				dirPath, gotDir = p, true
			case unix.FAN_EVENT_INFO_TYPE_DFID_NAME:
				dirPath, name, gotDir = p, nm, true
			case unix.FAN_EVENT_INFO_TYPE_OLD_DFID_NAME:
				oldDir, oldName, gotOld = p, nm, true
			case unix.FAN_EVENT_INFO_TYPE_NEW_DFID_NAME:
				newDir, newName, gotNew = p, nm, true
			}
		}
	}
	switch {
	case mask&unix.FAN_RENAME != 0 && gotOld:
		path = join(oldDir, oldName)
		if gotNew {
			target = join(newDir, newName)
		}
		return path, target, true
	case gotDir && name != "":
		// Directory-entry event (create/delete/move): dir + name.
		return join(dirPath, name), "", true
	case gotFID:
		return fidPath, "", true
	case gotDir:
		// A FID event on a watched directory itself (e.g. open of a dir) is
		// reported as DFID_NAME with name "." on some kernels.
		return dirPath, "", true
	}
	return "", "", false
}

func join(dir, name string) string {
	if name == "" || name == "." {
		return dir
	}
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

// pathFromFID resolves a fanotify_event_info_fid record: fsid(8) then
// file_handle{handle_bytes(4), handle_type(4), f_handle[]} and, for *_NAME
// records, a NUL-terminated name.
func (f *fanotify) pathFromFID(rec []byte, withName bool) (path, name string, err error) {
	if len(rec) < 8+fanFileHandleHdrLen {
		return "", "", errors.New("short fid record")
	}
	id := fsid{int32(binary.NativeEndian.Uint32(rec[0:4])), int32(binary.NativeEndian.Uint32(rec[4:8]))} //nolint:gosec // fsid words
	hb := int(binary.NativeEndian.Uint32(rec[8:12]))
	ht := int32(binary.NativeEndian.Uint32(rec[12:16])) //nolint:gosec // handle_type
	if 16+hb > len(rec) {
		return "", "", errors.New("short handle")
	}
	handle := rec[16 : 16+hb]
	if withName {
		rest := rec[16+hb:]
		if i := strings.IndexByte(string(rest), 0); i >= 0 {
			name = string(rest[:i])
		} else {
			name = string(rest)
		}
	}
	mfd, ok := f.mounts[id]
	if !ok {
		return "", "", errors.New("unknown fsid")
	}
	fd, err := unix.OpenByHandleAt(mfd, unix.NewFileHandle(ht, handle), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC)
	if err != nil {
		return "", "", err // ESTALE: already gone
	}
	defer func() { _ = unix.Close(fd) }()
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return "", "", err
	}
	p = strings.TrimSuffix(p, " (deleted)")
	return p, name, nil
}
