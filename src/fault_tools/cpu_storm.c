/*
 * cpu_storm — Low-Priority CPU Load Generator (QNX OS 8.0)
 * Spawns N low-priority SCHED_RR (priority 5) worker threads for T seconds
 * to generate background CPU load during the demo.
 *
 * SPDX-License-Identifier: MIT
 */

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static volatile int g_stop = 0;

static void *burn_thread(void *arg) {
    (void)arg;
    struct sched_param sp = { .sched_priority = 5 }; /* Lower than med_safetyd (30) */
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    volatile unsigned long acc = 0;
    while (!g_stop) {
        acc += 3;
    }
    return NULL;
}

int main(int argc, char **argv) {
    int nthreads = (argc > 1) ? atoi(argv[1]) : 4;
    int secs = (argc > 2) ? atoi(argv[2]) : 3;
    if (nthreads < 1) nthreads = 1;
    if (nthreads > 8) nthreads = 8;
    if (secs < 1) secs = 1;
    if (secs > 10) secs = 10;

    printf("[cpu_storm] launching %d low-priority SCHED_RR threads for %ds...\n", nthreads, secs);
    fflush(stdout);

    pthread_t th[8];
    for (int i = 0; i < nthreads; ++i) pthread_create(&th[i], NULL, burn_thread, NULL);
    sleep((unsigned)secs);
    g_stop = 1;
    for (int i = 0; i < nthreads; ++i) pthread_join(th[i], NULL);

    printf("[cpu_storm] completed cleanly.\n");
    return 0;
}
