//go:build linux

package runtime

import "syscall"

// Linux prctl constant PR_SET_THP_DISABLE (41) disables Transparent Huge Pages for this process.
const prSetTHPDisable = 41

// DisableTHP invokes prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) via pure-Go syscall (CGO_ENABLED=0).
func DisableTHP() (bool, error) {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetTHPDisable, 1, 0, 0, 0, 0)
	if errno != 0 {
		return false, errno
	}
	return true, nil
}
