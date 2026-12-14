package daemon

import (
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRejectSharedPipe(t *testing.T) {
	home, _ := fixture(t)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;WD)")
	must(t, err)
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	h, err := windows.CreateNamedPipe(pipeName(home), windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, sa)
	must(t, err)
	defer windows.CloseHandle(h)
	if c, err := dial(home, time.Now().Add(time.Second)); err != os.ErrPermission {
		if c != nil {
			c.Close()
		}
		t.Fatal("trusted a shared pipe", err)
	}
}

func TestCloseCancelsPendingRead(t *testing.T) {
	home, _ := fixture(t)
	l, err := listen(home)
	must(t, err)
	defer l.Close()
	client := connect(t, home)
	defer client.Close()
	c, err := l.Accept()
	must(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 32))
		if err == nil {
			t.Error("unexpected read")
		}
		done <- nil
	}()
	time.Sleep(10 * time.Millisecond)
	must(t, c.Close())
	wait(t, done)
}

func TestDaemonCreationFlags(t *testing.T) {
	flags := detached().CreationFlags
	if flags&windows.CREATE_NO_WINDOW == 0 || flags&windows.DETACHED_PROCESS != 0 {
		t.Fatal(flags)
	}
}

func TestPipeDeadlines(t *testing.T) {
	if waitMillis(time.Nanosecond) != 1 || waitMillis(0) != 0 {
		t.Fatal("incorrect wait rounding")
	}
	p := new(pipe)
	must(t, p.SetDeadline(time.Now().Add(-time.Second)))
	for _, op := range []func([]byte) (int, error){p.Read, p.Write} {
		if _, err := op([]byte("x")); err != os.ErrDeadlineExceeded {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			p.SetDeadline(time.Now().Add(-time.Second))
		}
	}()
	for range 100 {
		if _, err := p.Read([]byte{0}); err != os.ErrDeadlineExceeded {
			t.Fatal(err)
		}
	}
	<-done
}
