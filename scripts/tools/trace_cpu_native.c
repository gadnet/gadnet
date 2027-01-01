#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TASKS 8192
#define CPUS 256
#define SECONDS 300
struct task {
  int pid, used;
  char name[32], role[32];
  double total;
};
static struct task tasks[TASKS];
static double buckets[SECONDS][TASKS];
static double last_time[CPUS];
static int last_pid[CPUS];
static volatile sig_atomic_t stop;
static void interrupted(int sig) {
  (void)sig;
  stop = 1;
}
static double clock_seconds(clockid_t clock) {
  struct timespec t;
  clock_gettime(clock, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}
static int write_file(const char *path, const char *value) {
  int f = open(path, O_WRONLY);
  if (f < 0)
    return -1;
  int result = write(f, value, strlen(value)) < 0 ? -1 : 0;
  close(f);
  return result;
}
static int task_index(int pid, const char *name) {
  unsigned slot = ((unsigned)pid * 2654435761u) % TASKS;
  unsigned first = slot;
  while (tasks[slot].used && tasks[slot].pid != pid) {
    slot = (slot + 1) % TASKS;
    if (slot == first)
      return -1;
  }
  struct task *t = &tasks[slot];
  if (!t->used) {
    t->used = 1;
    t->pid = pid;
    snprintf(t->role, sizeof(t->role), "other");
    if (pid == 0)
      snprintf(t->role, sizeof(t->role), "idle");
    else if (pid == getpid())
      snprintf(t->role, sizeof(t->role), "diagnostic_collector");
    else {
      char path[128], line[256], argv[8192];
      int tgid = pid;
      snprintf(path, sizeof(path), "/proc/%d/status", pid);
      FILE *f = fopen(path, "r");
      if (f) {
        while (fgets(line, sizeof(line), f))
          if (sscanf(line, "Tgid: %d", &tgid) == 1)
            break;
        fclose(f);
      }
      snprintf(path, sizeof(path), "/proc/%d/cmdline", tgid);
      f = fopen(path, "r");
      if (f) {
        size_t n = fread(argv, 1, sizeof(argv) - 1, f);
        fclose(f);
        argv[n] = 0;
        for (size_t i = 0; i < n; i++)
          if (argv[i] == 0)
            argv[i] = ' ';
        const char *roles[] = {"api.main", "api.worker", "api.enforcer"};
        for (int i = 0; i < 3; i++)
          if (strstr(argv, roles[i]))
            snprintf(t->role, sizeof(t->role), "%s", roles[i]);
      }
    }
  }
  snprintf(t->name, sizeof(t->name), "%s", name);
  return slot;
}
static void quoted(const char *s) {
  putchar('"');
  for (; *s; s++) {
    unsigned char c = *s;
    if (c == '"' || c == '\\')
      putchar('\\');
    if (c >= 32)
      putchar(c);
  }
  putchar('"');
}
int main(int argc, char **argv) {
  int seconds = argc == 2 ? atoi(argv[1]) : 120;
  if (seconds < 5 || seconds > SECONDS)
    return 2;
  char root[256], path[512], buffer[262144], line[2048];
  size_t length = 0;
  unsigned long events = 0, gaps = 0, overruns = 0;
  int fd = -1, result = 1;
  snprintf(root, sizeof(root), "/sys/kernel/tracing/instances/gadnet-native-%d",
           getpid());
  if (mkdir(root, 0700)) {
    perror("trace instance");
    return 1;
  }
  signal(SIGTERM, interrupted);
  signal(SIGINT, interrupted);
  signal(SIGHUP, interrupted);
  snprintf(path, sizeof(path), "%s/trace_clock", root);
  if (write_file(path, "mono"))
    goto cleanup;
  snprintf(path, sizeof(path), "%s/buffer_size_kb", root);
  if (write_file(path, "4096"))
    goto cleanup;
  snprintf(path, sizeof(path), "%s/events/sched/sched_switch/enable", root);
  if (write_file(path, "1"))
    goto cleanup;
  snprintf(path, sizeof(path), "%s/trace_pipe", root);
  fd = open(path, O_RDONLY | O_NONBLOCK);
  if (fd < 0)
    goto cleanup;
  double origin = clock_seconds(CLOCK_MONOTONIC),
         cpu_start = clock_seconds(CLOCK_PROCESS_CPUTIME_ID);
  time_t wall = time(NULL);
  struct tm utc;
  gmtime_r(&wall, &utc);
  char stamp[64];
  strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
  snprintf(path, sizeof(path), "%s/tracing_on", root);
  if (write_file(path, "1"))
    goto cleanup;
  while (!stop && clock_seconds(CLOCK_MONOTONIC) - origin < seconds) {
    struct timespec delay = {0, 100000000};
    nanosleep(&delay, NULL);
    for (int batch = 0; batch < 1024; batch++) {
      ssize_t count = read(fd, buffer, sizeof(buffer));
      if (count < 0) {
        if (errno == EAGAIN)
          break;
        stop = 1;
        break;
      }
      if (!count)
        break;
      for (ssize_t i = 0; i < count; i++) {
        if (buffer[i] != '\n') {
          if (length + 1 < sizeof(line))
            line[length++] = buffer[i];
          continue;
        }
        line[length] = 0;
        length = 0;
        char *bracket = strchr(line, '['),
             *marker = strstr(line, ": sched_switch: ");
        if (!bracket || !marker)
          continue;
        int cpu = atoi(bracket + 1);
        if (cpu < 0 || cpu >= CPUS)
          continue;
        char *time_start = marker;
        while (time_start > line && !isspace((unsigned char)time_start[-1]))
          time_start--;
        double now = strtod(time_start, NULL);
        char *prev = strstr(marker, "prev_comm="),
             *next = strstr(marker, "next_comm="),
             *pp = strstr(marker, "prev_pid="),
             *np = strstr(marker, "next_pid=");
        if (!prev || !next || !pp || !np)
          continue;
        int pid = atoi(pp + 9), following = atoi(np + 9);
        char name[32];
        size_t size = (size_t)(pp - (prev + 10));
        while (size && isspace((unsigned char)prev[10 + size - 1]))
          size--;
        if (size >= sizeof(name))
          size = sizeof(name) - 1;
        memcpy(name, prev + 10, size);
        name[size] = 0;
        if (last_time[cpu] > 0) {
          if (last_pid[cpu] == pid && now >= last_time[cpu]) {
            int slot = task_index(pid, name);
            double start = last_time[cpu] - origin, end = now - origin;
            if (start < 0)
              start = 0;
            if (end > seconds)
              end = seconds;
            if (slot < 0) {
              gaps++;
            } else
              while (start < end) {
                int b = (int)start;
                if (b >= seconds)
                  break;
                double edge = end < b + 1.0 ? end : b + 1.0;
                tasks[slot].total += edge - start;
                buckets[b][slot] += edge - start;
                start = edge;
              }
          } else
            gaps++;
        }
        last_time[cpu] = now;
        last_pid[cpu] = following;
        events++;
      }
    }
  }
  double own_cpu = clock_seconds(CLOCK_PROCESS_CPUTIME_ID) - cpu_start;
  snprintf(path, sizeof(path), "%s/tracing_on", root);
  write_file(path, "0");
  for (int cpu = 0; cpu < CPUS; cpu++) {
    snprintf(path, sizeof(path), "%s/per_cpu/cpu%d/stats", root, cpu);
    FILE *f = fopen(path, "r");
    if (!f)
      continue;
    while (fgets(line, sizeof(line), f)) {
      unsigned long value;
      if (sscanf(line, "overrun: %lu", &value) == 1)
        overruns += value;
    }
    fclose(f);
  }
  printf("{\"started_utc\":\"%s\",\"seconds\":%d,\"collector_cpu_seconds\":%."
         "6f,\"switch_events\":%lu,\"trace_overruns\":%lu,\"accounting_gaps\":%"
         "lu,\"interrupted\":%s,\"tasks\":[",
         stamp, seconds, own_cpu, events, overruns, gaps,
         stop ? "true" : "false");
  int comma = 0;
  for (int i = 0; i < TASKS; i++)
    if (tasks[i].used && tasks[i].pid != 0) {
      if (comma++)
        putchar(',');
      printf("{\"tid\":%d,\"name\":", tasks[i].pid);
      quoted(tasks[i].name);
      printf(",\"role\":");
      quoted(tasks[i].role);
      printf(",\"scheduled_seconds\":%.6f}", tasks[i].total);
    }
  printf("],\"samples\":[");
  long cpus = sysconf(_SC_NPROCESSORS_ONLN);
  for (int b = 0; b < seconds; b++) {
    double busy = 0;
    if (b)
      putchar(',');
    for (int i = 0; i < TASKS; i++)
      if (tasks[i].used && tasks[i].pid != 0)
        busy += buckets[b][i];
    printf("{\"offset_seconds\":%d,\"busy_percent\":%.4f,\"top\":[", b,
           100 * busy / cpus);
    int used[8], printed = 0;
    for (int k = 0; k < 8; k++) {
      int best = -1;
      double value = 0;
      for (int i = 0; i < TASKS; i++) {
        int already = 0;
        for (int j = 0; j < printed; j++)
          if (used[j] == i)
            already = 1;
        if (!already && tasks[i].used && tasks[i].pid != 0 &&
            buckets[b][i] > value) {
          best = i;
          value = buckets[b][i];
        }
      }
      if (best < 0)
        break;
      if (printed)
        putchar(',');
      used[printed++] = best;
      printf("{\"tid\":%d,\"name\":", tasks[best].pid);
      quoted(tasks[best].name);
      printf(",\"role\":");
      quoted(tasks[best].role);
      printf(",\"scheduled_seconds\":%.6f}", value);
    }
    printf("]}");
  }
  printf("]}\n");
  result = 0;
cleanup:
  snprintf(path, sizeof(path), "%s/tracing_on", root);
  write_file(path, "0");
  if (fd >= 0)
    close(fd);
  snprintf(path, sizeof(path), "%s/events/sched/sched_switch/enable", root);
  write_file(path, "0");
  rmdir(root);
  return result;
}
