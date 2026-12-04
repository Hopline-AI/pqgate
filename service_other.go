//go:build !windows

package main

import "errors"

var errNotWindows = errors.New("Windows services are Windows-only")

func isService() bool             { return false }
func runService(string) error     { return errNotWindows }
func installService(string) error { return errNotWindows }
func uninstallService() error     { return errNotWindows }
