package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func openPilotSecret(path string) (*os.File, error) {
	invalid := errors.New("pilot secret must be an owner-only regular Linux file owned by the service user")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, invalid
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, invalid
	}
	var status unix.Stat_t
	if unix.Fstat(fd, &status) != nil || status.Mode&unix.S_IFMT != unix.S_IFREG || status.Mode&0o077 != 0 ||
		status.Mode&0o400 == 0 || status.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return nil, invalid
	}
	return os.NewFile(uintptr(fd), "pilot secret"), nil
}
