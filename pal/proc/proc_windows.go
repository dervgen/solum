//go:build windows

package proc

import (
	"log/slog"
	"os/exec"
	"syscall"
	"unsafe"

	coreprocgroup "github.com/dervgen/solum/core/procgroup"
)

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = modKernel32.NewProc("AssignProcessToJobObject")
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func ConfigureWorkerCmd(cmd *exec.Cmd) {
	coreprocgroup.SetProcessGroup(cmd)
}

// AttachWorkerJob binds the spawned worker PID to a Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so supervisor crashes never orphan child workers.
func AttachWorkerJob(cmd *exec.Cmd) func() {
	if cmd == nil || cmd.Process == nil {
		return func() {}
	}
	job, _, err := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		slog.Warn("pal/proc: CreateJobObjectW failed", "pid", cmd.Process.Pid, "error", err)
		return func() {}
	}
	info := jobObjectExtendedLimitInfo{}
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	if r1, _, setErr := procSetInformationJobObject.Call(
		job,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	); r1 == 0 {
		slog.Warn("pal/proc: SetInformationJobObject failed", "pid", cmd.Process.Pid, "error", setErr)
	}
	procHandle, openErr := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if openErr != nil {
		slog.Warn("pal/proc: OpenProcess failed for Job Object attachment", "pid", cmd.Process.Pid, "error", openErr)
	} else {
		if r1, _, assignErr := procAssignProcessToJobObj.Call(job, uintptr(procHandle)); r1 == 0 {
			slog.Warn("pal/proc: AssignProcessToJobObject failed", "pid", cmd.Process.Pid, "error", assignErr)
		}
		_ = syscall.CloseHandle(procHandle)
	}
	return func() {
		_ = syscall.CloseHandle(syscall.Handle(job))
	}
}
