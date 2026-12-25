/* Time for daemons under test, controlled by the test (LD_PRELOAD).
 *
 * The file $FROZEN_CLOCK contains two numbers of nanoseconds: monotonic and real time.
 * They are read whenever the daemon asks, so hours pass in a moment, and two daemons always
 * have the same time. A daemon which sleeps does not notice a change until something, like a
 * command, wakes it up. */

#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static volatile int64_t *clocks;

__attribute__((constructor)) static void
init(void)
{
  const char *name = getenv("FROZEN_CLOCK");
  int fd = name ? open(name, O_RDONLY | O_CLOEXEC) : -1;
  if (fd < 0)
    return;

  void *m = mmap(NULL, 2 * sizeof(int64_t), PROT_READ, MAP_SHARED, fd, 0);
  if (m != MAP_FAILED)
    clocks = m;
  close(fd);
}

int
clock_gettime(clockid_t id, struct timespec *ts)
{
  if (!clocks)
    return syscall(SYS_clock_gettime, id, ts);

  int64_t t = clocks[id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE];
  ts->tv_sec = t / 1000000000;
  ts->tv_nsec = t % 1000000000;
  return 0;
}

time_t
time(time_t *p)
{
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  if (p)
    *p = ts.tv_sec;
  return ts.tv_sec;
}

int
gettimeofday(struct timeval *restrict tv, void *restrict zone)
{
  struct timespec ts;
  (void) zone;
  clock_gettime(CLOCK_REALTIME, &ts);
  tv->tv_sec = ts.tv_sec;
  tv->tv_usec = ts.tv_nsec / 1000;
  return 0;
}
