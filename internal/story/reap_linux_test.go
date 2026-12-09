package story_test

import (
	"syscall"
	"time"
)

// setSubreaper makes this process the subreaper of its descendants
// (PR_SET_CHILD_SUBREAPER).
func setSubreaper() error {
	_, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, 36, 1, 0) // PR_SET_CHILD_SUBREAPER
	if e != 0 {
		return e
	}
	return nil
}

// reapGroup reaps the processes of group pgid that ended (it was killed),
// waiting at most 2 s for the last ones.
func reapGroup(pgid int) {
	end := time.Now().Add(2 * time.Second)
	for time.Now().Before(end) {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-pgid, &ws, syscall.WNOHANG, nil)
		if err != nil { // ECHILD: none left
			return
		}
		if pid == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
}
