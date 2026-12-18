package main

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	seccomp "github.com/elastic/go-seccomp-bpf"
	"github.com/elastic/go-seccomp-bpf/arch"
	"github.com/landlock-lsm/go-landlock/landlock"
	"golang.org/x/sys/unix"
)

// The helper starts with clean stdio and three private descriptors. Only
// exec inherits the policy. No untrusted environment reaches Go startup.
func child(c command) error {
	runtime.LockOSThread()
	unix.CloseOnExec(3) // startup failures go to the parent, never to task output
	if err := unix.Fchdir(5); err != nil {
		return err
	}
	unix.Close(5)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	// Clear effective, permitted and inheritable caps, including for UID 0 in a task container.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	caps := [2]unix.CapUserData{}
	if err := unix.Capset(&hdr, &caps[0]); err != nil {
		return fmt.Errorf("drop capabilities: %w", err)
	}
	if err := landlock.V3.RestrictPaths(
		landlock.RWDirs("/proc/self/fd/4").WithRefer(),
		landlock.RODirs("/bin", "/usr", "/lib", "/lib64", "/sbin").IgnoreIfMissing(),
		landlock.ROFiles("/etc/ld.so.cache", "/etc/localtime", "/dev/urandom", "/dev/zero").IgnoreIfMissing(),
		landlock.RWFiles("/dev/null"),
	); err != nil {
		return fmt.Errorf("Landlock ABI 3: %w", err)
	}
	unix.Close(4)
	if err := syscalls(); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	// Exercise the installed policy even when no command has run yet.
	if c.Program == "" {
		_, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != unix.EPERM {
			return fmt.Errorf("network policy check failed: %v", err)
		}
		return nil
	}
	env := map[string]string{"HOME": c.Home, "TMPDIR": c.Home, "LANG": "C.UTF-8", "PATH": searchPath}
	for k, v := range c.Env {
		env[k] = v
	}
	var vars []string
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	return unix.Exec(c.Program, append([]string{filepath.Base(c.Program)}, c.Args...), vars)
}

// Allow ordinary file, memory, thread and pipe operations. There is no
// socket(), io_uring, ptrace, mount, namespace or process-group escape.
// Path-based chmod/chown and timestamp changes aren't mediated by Landlock.
func syscalls() error {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return fmt.Errorf("unsupported architecture %s", runtime.GOARCH)
	}
	info, err := arch.GetInfo("")
	if err != nil {
		return err
	}
	var names []string
	for _, name := range strings.Fields(`
 read write readv writev pread64 pwrite64 preadv pwritev preadv2 pwritev2
 open openat openat2 creat close close_range lseek access faccessat faccessat2
 stat fstat statx lstat newfstatat fstatat fstatat64 statfs fstatfs getdents getdents64
 chdir fchdir getcwd readlink readlinkat mkdir mkdirat rmdir unlink unlinkat
 rename renameat renameat2 link linkat symlink symlinkat truncate ftruncate fallocate
 getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr
 fcntl flock fsync fdatasync sync_file_range fadvise64 copy_file_range sendfile
 pipe pipe2 dup dup2 dup3 splice vmsplice tee poll ppoll select pselect6
 epoll_create epoll_create1 epoll_wait epoll_pwait epoll_pwait2 epoll_ctl
 eventfd eventfd2 timerfd_create timerfd_settime timerfd_gettime
 inotify_init inotify_init1 inotify_add_watch inotify_rm_watch
 brk mmap munmap mremap mprotect madvise msync mincore membarrier
 arch_prctl set_tid_address set_robust_list get_robust_list rseq futex futex_waitv
 getpid getppid gettid getpgrp getpgid getsid getuid getgid geteuid getegid getgroups
 uname sysinfo getcpu sched_yield sched_getaffinity sched_getparam sched_getscheduler
 clock_gettime clock_getres gettimeofday time times clock_nanosleep nanosleep
 getrusage getrlimit getrandom getpriority umask capget
 sigaltstack rt_sigaction rt_sigprocmask rt_sigreturn rt_sigpending rt_sigtimedwait
 rt_sigsuspend restart_syscall alarm getitimer setitimer
 fork vfork execve execveat wait4 waitid exit exit_group
 `) {
		if _, ok := info.SyscallNames[name]; ok {
			names = append(names, name)
		}
	}
	const namespaces = unix.CLONE_NEWNS | unix.CLONE_NEWUSER | unix.CLONE_NEWCGROUP | unix.CLONE_NEWNET | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWPID | unix.CLONE_PARENT
	return seccomp.LoadFilter(seccomp.Filter{NoNewPrivs: true, Flag: seccomp.FilterFlagTSync, Policy: seccomp.Policy{
		DefaultAction: seccomp.ActionErrno,
		Syscalls: []seccomp.SyscallGroup{
			{Action: seccomp.ActionAllow, Names: names},
			// Tell libc to retry with clone, whose flags the filter can inspect.
			{Action: seccomp.ActionErrno | seccomp.Action(unix.ENOSYS), Names: []string{"clone3"}},
			{Action: seccomp.ActionAllow, NamesWithCondtions: []seccomp.NameWithConditions{
				{Name: "prlimit64", Conditions: seccomp.ArgumentConditions{{Argument: 0, Operation: seccomp.Equal, Value: 0}, {Argument: 2, Operation: seccomp.Equal, Value: 0}}},
				{Name: "clone", Conditions: seccomp.ArgumentConditions{{Argument: 0, Operation: seccomp.BitsNotSet, Value: namespaces}}},
			}},
		},
	}})
}
