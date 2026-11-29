#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static sigset_t signals;

static void fail(const char *name)
{
    perror(name);
    exit(2);
}

static timer_t expire_timer(int value)
{
    struct sigevent ev = {
        .sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1,
        .sigev_value.sival_int = value,
    };
    struct itimerspec ts = { .it_value.tv_nsec = 1000000 };
    struct timespec pause = { .tv_nsec = 50000000 };
    timer_t timer;
    if (timer_create(CLOCK_MONOTONIC, &ev, &timer)) fail("timer_create");
    if (timer_settime(timer, 0, &ts, NULL)) fail("timer_settime");
    while (nanosleep(&pause, &pause)) {
        if (errno != EINTR) fail("nanosleep");
    }
    sigset_t pending;
    if (sigpending(&pending)) fail("sigpending");
    if (sigismember(&pending, SIGUSR1) != 1) {
        fputs("missing blocked timer signal\n", stderr);
        exit(1);
    }
    return timer;
}

static int take(void)
{
    const struct timespec timeout = { .tv_sec = 1 };
    siginfo_t info;
    int sig = sigtimedwait(&signals, &info, &timeout);
    if (sig == -1 && errno == EAGAIN) return 0;
    if (sig != SIGUSR1 || info.si_code != SI_TIMER) return -1;
    return info.si_value.sival_int;
}

int main(void)
{
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &signals, NULL)) fail("sigprocmask");

    /* Distinct timers retain distinct records for a conventional signal. */
    timer_t first = expire_timer(11);
    timer_t second = expire_timer(22);
    int a = take();
    int b = take();
    int live = (a == 11 && b == 22) || (a == 22 && b == 11);
    if (timer_delete(first) || timer_delete(second)) fail("timer_delete");

    /* A deleted timer's queued record must not consume its successor's slot. */
    first = expire_timer(33);
    if (timer_delete(first)) fail("timer_delete");
    second = expire_timer(44);
    int successor = take();
    if (timer_delete(second)) fail("timer_delete");

    printf("two_live=%d successor_value=%d\n", live, successor);
    return !(live && successor == 44);
}
