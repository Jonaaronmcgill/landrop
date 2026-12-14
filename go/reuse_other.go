//go:build !windows && !linux && !darwin

package main

import "syscall"

func setSockOpts(fd uintptr) error {
	f := int(fd)
	if err := syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}
