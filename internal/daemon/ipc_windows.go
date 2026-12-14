package daemon

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"golang.org/x/sys/windows"
)

func detached() *syscall.SysProcAttr {
	flags := uint32(windows.CREATE_NO_WINDOW)
	// Request breakaway only when the enclosing job explicitly permits it.
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil) == nil && limits.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK != 0 {
		flags |= windows.CREATE_BREAKAWAY_FROM_JOB
	}
	return &syscall.SysProcAttr{CreationFlags: flags}
}
func absent(err error) bool               { return err == windows.ERROR_FILE_NOT_FOUND }
func busy(err error) bool                 { return err == windows.ERROR_PIPE_BUSY }
func directOnly(string, os.FileInfo) bool { return false }

func pipeName(home string) *uint16 {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(home))))
	return windows.StringToUTF16Ptr(fmt.Sprintf(`\\.\pipe\agy-approve-for-me-%x`, sum[:8]))
}

func dial(home string, _ time.Time) (conn, error) {
	if home == "" {
		return nil, os.ErrPermission
	}
	h, err := windows.CreateFile(pipeName(home), windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		return nil, err
	}
	if !evidence.TrustedPipe(h) {
		windows.CloseHandle(h)
		return nil, os.ErrPermission
	}
	return &pipe{h: h}, nil
}

type listener struct {
	mu      sync.Mutex
	pending *pipe
	name    *uint16
	sa      *windows.SecurityAttributes
}

func listen(home string) (*listener, error) {
	if home == "" {
		return nil, os.ErrPermission
	}
	if _, err := evidence.Stat(filepath.Join(home, config.Dir), evidence.ConfigDir); err != nil {
		return nil, os.ErrPermission
	}
	sa, err := evidence.PipeAttributes()
	if err != nil {
		return nil, err
	}
	l := &listener{name: pipeName(home), sa: sa}
	err = l.create(windows.FILE_FLAG_FIRST_PIPE_INSTANCE)
	if err == windows.ERROR_ACCESS_DENIED {
		return nil, ErrAlreadyRunning
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (l *listener) create(flags uint32) error {
	h, err := windows.CreateNamedPipe(l.name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|flags,
		windows.PIPE_REJECT_REMOTE_CLIENTS, windows.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, l.sa)
	if err == nil {
		l.pending = &pipe{h: h}
	}
	return err
}

func (l *listener) Accept() (conn, error) {
	for {
		l.mu.Lock()
		p := l.pending
		l.mu.Unlock()
		if p == nil {
			return nil, os.ErrClosed
		}
		_, err := p.operation(nil, nil)
		l.mu.Lock()
		if l.pending == nil {
			l.mu.Unlock()
			return nil, os.ErrClosed
		}
		// Keep at least one instance alive while handing off the connected one.
		nextErr := l.create(0)
		l.mu.Unlock()
		if nextErr != nil {
			return nil, nextErr
		}
		if err == nil || err == windows.ERROR_PIPE_CONNECTED {
			return p, nil
		}
		p.Close()
		if err != windows.ERROR_NO_DATA && err != windows.ERROR_BROKEN_PIPE {
			return nil, err
		}
	}
}

func (l *listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending != nil {
		l.pending.Close()
		l.pending = nil
	}
	return nil
}

type pipe struct {
	h        windows.Handle
	mu       sync.Mutex
	closed   bool
	pending  sync.WaitGroup
	deadline time.Time
}

func (p *pipe) SetDeadline(end time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deadline = end
	return nil
}
func (p *pipe) Read(b []byte) (int, error)  { return p.operation(b, windows.ReadFile) }
func (p *pipe) Write(b []byte) (int, error) { return p.operation(b, windows.WriteFile) }

func waitMillis(left time.Duration) uint32 {
	if left <= 0 {
		return 0
	}
	return uint32(max(1, left.Milliseconds()))
}

type transfer func(windows.Handle, []byte, *uint32, *windows.Overlapped) error

// The disconnect reader can overlap a reply. Each operation has its own
// event. Serialize submission with cancellation, not the wait.
func (p *pipe) operation(b []byte, fn transfer) (int, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	var n uint32
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, os.ErrClosed
	}
	deadline := p.deadline
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		p.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	p.pending.Add(1)
	defer p.pending.Done()
	if fn == nil {
		err = windows.ConnectNamedPipe(p.h, ov)
	} else {
		err = fn(p.h, b, &n, ov)
	}
	p.mu.Unlock()
	if err == windows.ERROR_IO_PENDING {
		timeout := uint32(windows.INFINITE)
		if !deadline.IsZero() {
			timeout = waitMillis(time.Until(deadline))
		}
		state, waitErr := windows.WaitForSingleObject(event, timeout)
		if waitErr != nil || state != windows.WAIT_OBJECT_0 {
			windows.CancelIoEx(p.h, ov)
		}
		err = windows.GetOverlappedResult(p.h, ov, &n, true)
		if waitErr != nil || state != windows.WAIT_OBJECT_0 {
			err = os.ErrDeadlineExceeded
		}
	}
	runtime.KeepAlive(b)
	return int(n), err
}

func (p *pipe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	windows.CancelIoEx(p.h, nil)
	p.pending.Wait()
	return windows.CloseHandle(p.h)
}
