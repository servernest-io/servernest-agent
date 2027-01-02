// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

// execWaitDelay is how long a finished or cancelled command may keep its output pipes open (a
// child it left behind) before the helper stops waiting for them.
const execWaitDelay = 10 * time.Second

// contain runs cmd in its own process group and, when its context ends, kills the whole group,
// not only the program it started. WaitDelay then closes the pipes, so a grandchild that keeps
// stdout open (`sh -c 'sleep 600 & echo x'`) can't hold the helper's one change slot until it is
// restarted (servernest.io#520).
func contain(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// The group id is the child's pid (Setpgid). Kill the group; if it is already gone, the
		// child itself still gets the usual kill.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = execWaitDelay
}

// runContained starts a command set up with contain and waits for it. exec only calls Cancel while
// the program it started still runs; when that program has exited but a child it left keeps the
// output open, the end of ctx kills the whole group here as well, so a timeout always frees the
// helper within seconds (servernest.io#520).
func runContained(ctx context.Context, cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	pgid := cmd.Process.Pid
	stop := context.AfterFunc(ctx, func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) })
	err := cmd.Wait()
	if !stop() && err == nil {
		// The time ran out and the group was killed: never report that as done.
		return ctx.Err()
	}
	return err
}

// tailBuffer keeps only the last max bytes written to it, so a chatty command can't make the
// helper buffer all of its output (servernest.io#520). Writes never fail.
type tailBuffer struct {
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) >= t.max {
		t.b = append(t.b[:0], p[len(p)-t.max:]...)
		return n, nil
	}
	t.b = append(t.b, p...)
	if len(t.b) > 2*t.max { // trim now and then, not on every write
		t.b = append(t.b[:0], t.b[len(t.b)-t.max:]...)
	}
	return n, nil
}

func (t *tailBuffer) String() string {
	if len(t.b) > t.max {
		return string(t.b[len(t.b)-t.max:])
	}
	return string(t.b)
}
