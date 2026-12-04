//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "pqgate"

func isService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// runService runs pqgate under the service control manager until it is stopped.
func runService(configPath string) error {
	h := &handler{configPath: configPath}
	if err := svc.Run(serviceName, h); err != nil {
		return err
	}
	return h.err
}

type handler struct {
	configPath string
	err        error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reload := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, h.configPath, reload) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptParamChange}

	// Keep reading requests while run drains: the control manager blocks until each one is taken.
	for {
		select {
		case err := <-done:
			if err != nil {
				h.err = err
				// A service has no console, so the reason goes to the Application event log.
				if l, lerr := eventlog.Open(serviceName); lerr == nil {
					l.Error(1, err.Error())
					l.Close()
				}
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 40000}
				cancel()
			case svc.ParamChange:
				select {
				case reload <- struct{}{}:
				default:
				}
			}
		}
	}
}

func installService(configPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	config, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", serviceName)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "pqgate post-quantum TLS gateway",
		Description: "Adds post-quantum TLS to software that can't be upgraded.",
		StartType:   mgr.StartAutomatic,
	}, "run", "-config", config)
	if err != nil {
		return err
	}
	defer s.Close()

	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	err = s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, uint32((24 * time.Hour).Seconds()))
	if err == nil {
		// Also restart when run fails and the service stops with an exit code, not only on a crash.
		err = s.SetRecoveryActionsOnNonCrashFailures(true)
	}
	if err == nil {
		eventlog.Remove(serviceName) // left over from an earlier install
		err = eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	}
	if err != nil {
		s.Delete()
		return err
	}
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s: %w", serviceName, err)
	}
	defer s.Close()

	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped && st.State != svc.StopPending {
		if st, err = s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stopping %s: %w", serviceName, err)
		}
	}
	deadline := time.Now().Add(40 * time.Second)
	for st.State != svc.Stopped {
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for the service to stop")
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	eventlog.Remove(serviceName)
	return nil
}
