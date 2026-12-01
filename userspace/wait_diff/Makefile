CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Werror -pthread
LDLIBS += -pthread -lrt

TARGET := wait_diff
OBJS := main.o common.o sleep.o locks.o fdwait.o readiness.o readiness_out.o \
        jobctl.o cputime.o latency.o mqueue.o mqueue_api.o syslog.o inotify.o \
        sigfpu.o spinsig.o abortsig.o groupsig.o sysv_sem.o sysv_msg.o sysv_shm.o shm_share.o \
        openat2_resolve.o

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

%.o: %.c probe.h
	$(CC) $(CFLAGS) -c -o $@ $<

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET) $(OBJS)
