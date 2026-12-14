//go:build darwin

package main

import "syscall"

func setSockOpts(fd uintptr) error {
	f := int(fd)
	if err := syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, 512, 1) // SO_REUSEPORT, best effort
	return syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
}
