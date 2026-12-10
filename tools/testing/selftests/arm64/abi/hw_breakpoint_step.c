// SPDX-License-Identifier: GPL-2.0
/*
 * arm64 hardware breakpoints and watchpoints trigger before the instruction
 * executes, so the kernel steps a task over the instruction that hit a perf
 * breakpoint or watchpoint, with the task's breakpoints or watchpoints
 * disabled. Check that ptrace requests made while that step is pending don't
 * cancel it, and that the step isn't reported as a single-step.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>
#include <linux/elf.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>

#include "kselftest_harness.h"

#ifndef TRAP_PERF
#define TRAP_PERF	6
#endif

#define CALLS		3ULL

#define __stringify_1(x)	#x
#define __stringify(x)		__stringify_1(x)

/* EL0, all four bytes, enabled */
#define BP_CTRL		((0xf << 5) | (2 << 1) | 1)
/* EL0, store, all eight bytes, enabled */
#define WP_CTRL		((0xff << 5) | (2 << 3) | (2 << 1) | 1)

/*
 * The breakpoints are on these, so they are in assembly: bp_target and
 * bp_target2 return, getpid_svc() makes a getpid() system call with the SVC
 * instruction at svc_insn.
 */
void bp_target(void);
void bp_target2(void);
long getpid_svc(void);
extern const char svc_insn[];
asm(".pushsection .text\n"
"	.balign	4\n"
"	.global	bp_target, bp_target2, getpid_svc, svc_insn\n"
"	.type	bp_target, %function\n"
"bp_target:\n"
"	ret\n"
"	.type	bp_target2, %function\n"
"bp_target2:\n"
"	ret\n"
"	.type	getpid_svc, %function\n"
"getpid_svc:\n"
"	mov	x8, #" __stringify(__NR_getpid) "\n"
"svc_insn:\n"
"	svc	#0\n"
"	ret\n"
"	.popsection\n");

static uint64_t wvar, wvar2;

static void child_calls(void)
{
	for (unsigned int i = 0; i < CALLS; i++)
		bp_target();
	bp_target2();
}

static void child_writes(void)
{
	for (unsigned int i = 0; i < CALLS; i++)
		__atomic_store_n(&wvar, i, __ATOMIC_RELAXED);
	__atomic_store_n(&wvar2, 1, __ATOMIC_RELAXED);
}

static void child_syscalls(void)
{
	for (unsigned int i = 0; i < CALLS; i++)
		getpid_svc();
	bp_target2();
}

static void on_sigusr1(int sig)
{
}

static void child_calls_with_handler(void)
{
	struct sigaction sa = { .sa_handler = on_sigusr1 };

	if (sigaction(SIGUSR1, &sa, NULL))
		_exit(1);
	child_calls();
}

/* Returns a perf breakpoint fd, or -1 with errno set. */
static int perf_bp(pid_t pid, unsigned int type, const void *addr, int len,
		   bool sigtrap)
{
	struct perf_event_attr attr = {
		.type		= PERF_TYPE_BREAKPOINT,
		.size		= sizeof(attr),
		.bp_type	= type,
		.bp_addr	= (uintptr_t)addr,
		.bp_len		= len,
		.sample_period	= 1,
		.exclude_kernel	= 1,
		.exclude_hv	= 1,
		.sigtrap	= sigtrap,
		.remove_on_exec	= sigtrap,
	};

	return syscall(__NR_perf_event_open, &attr, pid, -1, -1,
		       PERF_FLAG_FD_CLOEXEC);
}

static uint64_t perf_count(int fd)
{
	uint64_t count;

	if (read(fd, &count, sizeof(count)) != sizeof(count))
		return -1;
	return count;
}

/* Sets ptrace breakpoint or watchpoint 0 of @pid. */
static int ptrace_bp(pid_t pid, int note, const void *addr, uint32_t ctrl)
{
	struct user_hwdebug_state state;
	struct iovec iov = {
		.iov_base = &state,
		.iov_len = offsetof(struct user_hwdebug_state, dbg_regs) +
			   sizeof(state.dbg_regs[0]),
	};

	memset(&state, 0, sizeof(state));
	state.dbg_regs[0].addr = (uintptr_t)addr;
	state.dbg_regs[0].ctrl = ctrl;
	return ptrace(PTRACE_SETREGSET, pid, note, &iov);
}

static uint64_t get_pc(pid_t pid)
{
	struct user_pt_regs regs;
	struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };

	if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov))
		return 0;
	return regs.pc;
}

/*
 * Returns the stop signal of @pid with its siginfo in @si, 0 if it exited
 * normally, or -1 otherwise.
 */
static int wait_stop(pid_t pid, siginfo_t *si)
{
	int status;

	if (waitpid(pid, &status, __WALL) != pid)
		return -1;
	if (WIFEXITED(status))
		return WEXITSTATUS(status) ? -1 : 0;
	if (!WIFSTOPPED(status))
		return -1;
	memset(si, 0, sizeof(*si));
	if (ptrace(PTRACE_GETSIGINFO, pid, NULL, si))
		return -1;
	return WSTOPSIG(status);
}

static void kill_child(pid_t pid)
{
	kill(pid, SIGKILL);
	waitpid(pid, NULL, __WALL);
}

/* Forks a traced child that stops before it runs @fn. */
static pid_t start_child(void (*fn)(void))
{
	siginfo_t si;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL))
			_exit(1);
		raise(SIGSTOP);
		fn();
		_exit(0);
	}
	if (pid > 0 &&
	    (wait_stop(pid, &si) != SIGSTOP ||
	     ptrace(PTRACE_SETOPTIONS, pid, NULL, PTRACE_O_EXITKILL))) {
		kill_child(pid);
		return -1;
	}
	return pid;
}

/* Returns a perf breakpoint fd for @pid, or kills @pid and returns -1. */
static int child_perf_bp(pid_t pid, unsigned int type, const void *addr,
			 int len, bool sigtrap)
{
	int fd = perf_bp(pid, type, addr, len, sigtrap);

	if (fd < 0) {
		int err = errno;

		kill_child(pid);
		errno = err;
	}
	return fd;
}

static int perf_bp_target(pid_t pid, bool watch, bool sigtrap)
{
	if (watch)
		return child_perf_bp(pid, HW_BREAKPOINT_W, &wvar,
				     HW_BREAKPOINT_LEN_8, sigtrap);
	return child_perf_bp(pid, HW_BREAKPOINT_X, bp_target,
			     HW_BREAKPOINT_LEN_4, sigtrap);
}

/*
 * The signal a perf breakpoint (watchpoint) with sigtrap sends stops the
 * task before the step over the instruction. PTRACE_CONT must not keep the
 * breakpoint (watchpoint) from triggering again.
 */
static void sigtrap_cont(struct __test_metadata *_metadata, bool watch)
{
	pid_t pid = start_child(watch ? child_writes : child_calls);
	unsigned long long hits = 0;
	siginfo_t si;
	int fd, sig;

	ASSERT_GT(pid, 0);
	fd = perf_bp_target(pid, watch, true);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	while ((sig = wait_stop(pid, &si)) > 0) {
		EXPECT_EQ(sig, SIGTRAP);
		EXPECT_EQ(si.si_code, TRAP_PERF);
		hits++;
		ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	}
	EXPECT_EQ(sig, 0);
	EXPECT_EQ(hits, CALLS);
	EXPECT_EQ(perf_count(fd), CALLS);
	close(fd);
}

TEST(perf_bp_sigtrap_cont)
{
	sigtrap_cont(_metadata, false);
}

TEST(perf_wp_sigtrap_cont)
{
	sigtrap_cont(_metadata, true);
}

/*
 * At the stop for a perf breakpoint (watchpoint), the tracer removes it,
 * sets a ptrace breakpoint (watchpoint) and continues: that one must be hit.
 */
static void then_ptrace(struct __test_metadata *_metadata, bool watch)
{
	pid_t pid = start_child(watch ? child_writes : child_calls);
	siginfo_t si;
	int fd, ret;

	ASSERT_GT(pid, 0);
	fd = perf_bp_target(pid, watch, true);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP);
	ASSERT_EQ(si.si_code, TRAP_PERF);
	close(fd);

	if (watch)
		ret = ptrace_bp(pid, NT_ARM_HW_WATCH, &wvar2, WP_CTRL);
	else
		ret = ptrace_bp(pid, NT_ARM_HW_BREAK, bp_target2, BP_CTRL);
	ASSERT_EQ(ret, 0);
	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP) {
		TH_LOG("ptrace %s not hit",
		       watch ? "watchpoint" : "breakpoint");
	}
	EXPECT_EQ(si.si_code, TRAP_HWBKPT);
	EXPECT_TRUE(watch || get_pc(pid) == (uintptr_t)bp_target2);
	kill_child(pid);
}

TEST(perf_bp_then_ptrace_bp)
{
	then_ptrace(_metadata, false);
}

TEST(perf_wp_then_ptrace_wp)
{
	then_ptrace(_metadata, true);
}

/* PTRACE_SINGLESTEP at the stop for a perf breakpoint must be reported. */
TEST(perf_bp_singlestep)
{
	pid_t pid = start_child(child_calls);
	siginfo_t si;
	int fd;

	ASSERT_GT(pid, 0);
	fd = perf_bp_target(pid, false, true);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP);
	ASSERT_EQ(si.si_code, TRAP_PERF);
	ASSERT_EQ(get_pc(pid), (uintptr_t)bp_target);

	ASSERT_EQ(ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP) {
		TH_LOG("single-step not reported");
	}
	EXPECT_EQ(si.si_code, TRAP_TRACE);
	EXPECT_NE(get_pc(pid), (uintptr_t)bp_target);
	kill_child(pid);
	close(fd);
}

/*
 * A counting perf breakpoint and a ptrace breakpoint on one instruction:
 * the SIGTRAP for the ptrace breakpoint stops the task before the step over
 * the instruction. The tracer moves its breakpoint and continues.
 */
TEST(perf_bp_and_ptrace_bp)
{
	pid_t pid = start_child(child_calls);
	siginfo_t si;
	int fd;

	ASSERT_GT(pid, 0);
	fd = perf_bp_target(pid, false, false);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	ASSERT_EQ(ptrace_bp(pid, NT_ARM_HW_BREAK, bp_target, BP_CTRL), 0);
	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP);
	ASSERT_EQ(si.si_code, TRAP_HWBKPT);

	ASSERT_EQ(ptrace_bp(pid, NT_ARM_HW_BREAK, bp_target2, BP_CTRL), 0);
	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP) {
		TH_LOG("ptrace breakpoint not hit");
	}
	EXPECT_EQ(si.si_code, TRAP_HWBKPT);
	EXPECT_EQ(get_pc(pid), (uintptr_t)bp_target2);
	EXPECT_EQ(perf_count(fd), CALLS);
	kill_child(pid);
	close(fd);
}

/*
 * A counting perf breakpoint on an SVC instruction: the step over it spans
 * the system call, which must not send SIGTRAP.
 */
TEST(perf_bp_svc)
{
	int fd;

	fd = perf_bp(0, HW_BREAKPOINT_X, svc_insn, HW_BREAKPOINT_LEN_4, false);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	child_syscalls();
	EXPECT_EQ(perf_count(fd), CALLS);
	close(fd);
}

/*
 * The same, traced: the system call must not stop the task, and a ptrace
 * breakpoint set before must be hit.
 */
TEST(perf_bp_svc_traced)
{
	pid_t pid = start_child(child_syscalls);
	siginfo_t si;
	int fd;

	ASSERT_GT(pid, 0);
	fd = child_perf_bp(pid, HW_BREAKPOINT_X, svc_insn,
			   HW_BREAKPOINT_LEN_4, false);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	ASSERT_EQ(ptrace_bp(pid, NT_ARM_HW_BREAK, bp_target2, BP_CTRL), 0);
	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP) {
		TH_LOG("ptrace breakpoint not hit");
	}
	EXPECT_EQ(si.si_code, TRAP_HWBKPT);
	EXPECT_EQ(get_pc(pid), (uintptr_t)bp_target2);
	EXPECT_EQ(perf_count(fd), CALLS);
	kill_child(pid);
	close(fd);
}

/*
 * The tracer delivers a signal to a handler at the stop for a perf
 * breakpoint: the handler entry must not be reported as a single-step, and
 * the breakpoint must keep triggering. (When the handler returns, the
 * instruction triggers the breakpoint again, so there may be an extra hit.)
 */
TEST(perf_bp_signal_handler)
{
	pid_t pid = start_child(child_calls_with_handler);
	unsigned long long hits = 0;
	siginfo_t si;
	int fd, sig;

	ASSERT_GT(pid, 0);
	fd = perf_bp_target(pid, false, true);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));

	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP);
	ASSERT_EQ(si.si_code, TRAP_PERF);
	hits++;
	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, SIGUSR1), 0);
	while ((sig = wait_stop(pid, &si)) > 0) {
		EXPECT_EQ(sig, SIGTRAP);
		EXPECT_EQ(si.si_code, TRAP_PERF);
		hits++;
		ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	}
	EXPECT_EQ(sig, 0);
	EXPECT_GE(hits, CALLS);
	close(fd);
}

/*
 * PTRACE_DETACH at the stop for a perf breakpoint: another breakpoint must
 * still trigger after that.
 */
TEST(perf_bp_detach)
{
	pid_t pid = start_child(child_calls);
	siginfo_t si;
	int fd, fd2;

	ASSERT_GT(pid, 0);
	fd = perf_bp_target(pid, false, true);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));
	fd2 = child_perf_bp(pid, HW_BREAKPOINT_X, bp_target2,
			    HW_BREAKPOINT_LEN_4, false);
	ASSERT_GE(fd2, 0);

	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP);
	ASSERT_EQ(si.si_code, TRAP_PERF);
	close(fd);	/* no SIGTRAP once detached */
	ASSERT_EQ(ptrace(PTRACE_DETACH, pid, NULL, NULL), 0);
	EXPECT_EQ(wait_stop(pid, &si), 0);
	EXPECT_EQ(perf_count(fd2), 1);
	close(fd2);
}

/*
 * A perf breakpoint on an SVC instruction with PTRACE_SYSCALL: the syscall
 * stops must be the usual ones, and PTRACE_SINGLESTEP at the exit stop must
 * execute an instruction.
 */
TEST(perf_bp_svc_syscall_stops)
{
	pid_t pid = start_child(child_syscalls);
	siginfo_t si;
	int fd;

	ASSERT_GT(pid, 0);
	fd = child_perf_bp(pid, HW_BREAKPOINT_X, svc_insn,
			   HW_BREAKPOINT_LEN_4, false);
	if (fd < 0)
		SKIP(return, "perf breakpoints unavailable: %s", strerror(errno));
	ASSERT_EQ(ptrace(PTRACE_SETOPTIONS, pid, NULL,
			 PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD), 0);

	/* getpid() entry and exit */
	for (int i = 0; i < 2; i++) {
		ASSERT_EQ(ptrace(PTRACE_SYSCALL, pid, NULL, NULL), 0);
		ASSERT_EQ(wait_stop(pid, &si), SIGTRAP | 0x80);
		ASSERT_EQ(get_pc(pid), (uintptr_t)svc_insn + 4);
	}

	ASSERT_EQ(ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL), 0);
	ASSERT_EQ(wait_stop(pid, &si), SIGTRAP) {
		TH_LOG("single-step not reported");
	}
	EXPECT_EQ(si.si_code, TRAP_TRACE);
	EXPECT_NE(get_pc(pid), (uintptr_t)svc_insn + 4);

	ASSERT_EQ(ptrace(PTRACE_CONT, pid, NULL, NULL), 0);
	EXPECT_EQ(wait_stop(pid, &si), 0);
	EXPECT_EQ(perf_count(fd), CALLS);
	close(fd);
}

TEST_HARNESS_MAIN
