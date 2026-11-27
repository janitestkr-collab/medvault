/*
 * med_advisor — Read-Only Rule-Based Advisory Process (QNX OS 8.0)
 * Drops privileges to unprivileged UID 1001, sets SCHED_RR priority 8,
 * checks on startup that write open on /dev/med/pump returns EACCES,
 * and serves rule-based triage text over native QNX MsgReceive/MsgReply.
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <unistd.h>

#include "medvault_ipc.h"

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static med_advisory_t g_adv;
static slog2_buffer_t g_slog_buf = NULL;

static void *advisor_loop(void *arg) {
    (void)arg;
    struct sched_param sp;
    sp.sched_priority = 8; /* Low priority — stays below SCHED_FIFO med_safetyd */
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);

    /* Startup guard check: unprivileged UID 1001 has read-only access to /dev/med/pump */
    int wfd = open(MED_PATH_PUMP, O_WRONLY);
    uint32_t blocked = 0;
    if (wfd < 0 && errno == EACCES) {
        blocked = 1;
        slog2f(g_slog_buf, 500, SLOG2_INFO,
               "med_advisor: read-only advisory mode active (open /dev/med/pump O_WRONLY -> EACCES)");
    } else if (wfd >= 0) {
        close(wfd);
    }

    while (1) {
        med_vitals_sample_t vs;
        med_pump_state_t ps;
        memset(&vs, 0, sizeof(vs));
        memset(&ps, 0, sizeof(ps));

        int v_ok = 0;
        int vfd = open(MED_PATH_VITALS, O_RDONLY);
        if (vfd >= 0) {
            if (devctl(vfd, DCMD_MED_GET_VITALS, &vs, sizeof(vs), NULL) == EOK) v_ok = 1;
            close(vfd);
        }
        int pfd = open(MED_PATH_PUMP, O_RDONLY);
        if (pfd >= 0) {
            devctl(pfd, DCMD_MED_GET_PUMP, &ps, sizeof(ps), NULL);
            close(pfd);
        }

        pthread_mutex_lock(&g_lock);
        g_adv.seq++;
        g_adv.advisor_pid = (int32_t)getpid();
        g_adv.direct_pump_write_blocked = blocked;

        if (!v_ok) {
            g_adv.severity = 2;
            snprintf(g_adv.summary, sizeof(g_adv.summary),
                     "TELEMETRY GAP: /dev/med/vitals unavailable.");
            snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                     "Advisory: med_safetyd commands KVO safe rate until /dev/med/vitals responds.");
        } else if (vs.spo2_pct < MED_SPO2_MIN_SAFE) {
            float shock_idx = (vs.systolic_mmhg > 0) ? ((float)vs.heart_rate_bpm / (float)vs.systolic_mmhg) : 0.0f;
            g_adv.severity = 2;
            snprintf(g_adv.summary, sizeof(g_adv.summary),
                     "SYNTHETIC DESATURATION: SpO2 %d%%, HR %d bpm, ratio %.2f.",
                     vs.spo2_pct, vs.heart_rate_bpm, shock_idx);
            snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                     "Advisory: med_safetyd switched /dev/med/pump to KVO mode; advisor remains read-only.");
        } else if (ps.auth_reject_count > 0) {
            g_adv.severity = 1;
            snprintf(g_adv.summary, sizeof(g_adv.summary),
                     "ACCESS GUARD NOTICE: /dev/med/pump rejected %u unauthorized write request(s) with EACCES.",
                     ps.auth_reject_count);
            snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                     "Advisory: Review /dev/med/blackbox SHA-256 audit entries and slog2info.");
        } else {
            g_adv.severity = 0;
            snprintf(g_adv.summary, sizeof(g_adv.summary),
                     "NOMINAL: HR %d bpm, SpO2 %d%%, BP %d/%d mmHg. Read-only mode: %s.",
                     vs.heart_rate_bpm, vs.spo2_pct, vs.systolic_mmhg, vs.diastolic_mmhg,
                     blocked ? "pump write blocked (EACCES)" : "writable");
            snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                     "Advisory: Nominal synthetic infusion running under med_safetyd supervision.");
        }
        pthread_mutex_unlock(&g_lock);

        usleep(300000);
    }
    return NULL;
}

int main(void) {
    slog2_buffer_set_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.num_buffers = 1;
    scfg.verbosity_level = SLOG2_INFO;
    scfg.buffer_set_name = "medvault_advisor";
    scfg.buffer_config[0].buffer_name = "triage";
    scfg.buffer_config[0].num_pages = 2;
    slog2_register(&scfg, &g_slog_buf, 0);

    name_attach_t *attach = name_attach(NULL, MED_NAME_ADVISOR, 0);
    if (!attach) {
        perror("med_advisor: name_attach");
        return EXIT_FAILURE;
    }

    if (setgid(1001) != 0 || setuid(1001) != 0) {
        perror("med_advisor: setuid(1001)");
    }

    memset(&g_adv, 0, sizeof(g_adv));
    g_adv.advisor_pid = (int32_t)getpid();

    pthread_t th;
    pthread_create(&th, NULL, advisor_loop, NULL);

    printf("[med_advisor] rule-based read-only advisor up (pid=%d uid=%u)\n", getpid(), (unsigned)getuid());
    fflush(stdout);

    med_ctrl_msg_t req;
    while (1) {
        int rcvid = MsgReceive(attach->chid, &req, sizeof(req), NULL);
        if (rcvid <= 0) continue;
        if (req.type == MED_MSG_GET_SNAPSHOT) {
            med_advisory_t copy;
            pthread_mutex_lock(&g_lock);
            copy = g_adv;
            pthread_mutex_unlock(&g_lock);
            MsgReply(rcvid, EOK, &copy, sizeof(copy));
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }
    return EXIT_SUCCESS;
}
