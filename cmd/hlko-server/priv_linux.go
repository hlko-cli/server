//go:build linux

package main

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// dropToServiceUser switches from root to the "hlko" service user, if that
// user exists, so files created while administering are owned by the service.
func dropToServiceUser() error {
	if os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup("hlko")
	if err != nil {
		return nil // not installed as a service: stay as the current user
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}
