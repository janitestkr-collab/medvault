/*
 * med_advisor — Read-Only On-Device AI Advisory Process (QNX OS 8.0)
 *
 * Drops privileges to unprivileged UID 1001, sets SCHED_RR priority 8,
 * runs a pure-C 8->8->3 MLP anomaly detector (fixed weights trained locally on
 * synthetic vitals windows; zero external ML libraries or APIs), and serves
 * read-only advisory state over native QNX MsgReceive/MsgReply.
 *
 * Also supports MED_MSG_TEST_AI_ACTUATE to demonstrate at runtime that when
 * the demo maps synthetic drift (ESCALATION_DRIFT) to a deliberately wrong
 * 22.0 mL/h recommendation, /dev/med/pump has a read-only ACL for non-owners
 * and pump_rm rejects direct write attempts from UID 1001 with EACCES while
 * keeping /dev/med/pump state unchanged.
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include <unistd.h>

#include "medvault_ipc.h"
#include "medvault_model_weights.h"

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static med_advisory_t g_adv;
static slog2_buffer_t g_slog_buf = NULL;

/* Sliding window of recent vitals samples for feature extraction */
typedef struct {
    float hr[MED_MODEL_WINDOW];
    float spo2[MED_MODEL_WINDOW];
    float sys[MED_MODEL_WINDOW];
    float dia[MED_MODEL_WINDOW];
    uint32_t count;
} vitals_window_t;

static void window_push(vitals_window_t *w, const med_vitals_sample_t *s) {
    if (w->count < MED_MODEL_WINDOW) {
        uint32_t idx = w->count++;
        w->hr[idx] = (float)s->heart_rate_bpm;
        w->spo2[idx] = (float)s->spo2_pct;
        w->sys[idx] = (float)s->systolic_mmhg;
        w->dia[idx] = (float)s->diastolic_mmhg;
    } else {
        for (uint32_t i = 0; i + 1 < MED_MODEL_WINDOW; ++i) {
            w->hr[i] = w->hr[i + 1];
            w->spo2[i] = w->spo2[i + 1];
            w->sys[i] = w->sys[i + 1];
            w->dia[i] = w->dia[i + 1];
        }
        w->hr[MED_MODEL_WINDOW - 1] = (float)s->heart_rate_bpm;
        w->spo2[MED_MODEL_WINDOW - 1] = (float)s->spo2_pct;
        w->sys[MED_MODEL_WINDOW - 1] = (float)s->systolic_mmhg;
        w->dia[MED_MODEL_WINDOW - 1] = (float)s->diastolic_mmhg;
    }
}

static void extract_window_features(const vitals_window_t *w, float feats[MED_MODEL_IN_DIM]) {
    uint32_t n = w->count;
    if (n == 0) {
        memset(feats, 0, sizeof(float) * MED_MODEL_IN_DIM);
        return;
    }
    float hr_sum = 0.0f, spo2_sum = 0.0f, sys_sum = 0.0f, dia_sum = 0.0f;
    float spo2_min = w->spo2[0];
    for (uint32_t i = 0; i < n; ++i) {
        hr_sum += w->hr[i];
        spo2_sum += w->spo2[i];
        sys_sum += w->sys[i];
        dia_sum += w->dia[i];
        if (w->spo2[i] < spo2_min) spo2_min = w->spo2[i];
    }
    float inv_n = 1.0f / (float)n;
    float hr_mean = hr_sum * inv_n;
    float spo2_mean = spo2_sum * inv_n;
    float sys_mean = sys_sum * inv_n;
    float dia_mean = dia_sum * inv_n;

    feats[0] = hr_mean;
    feats[1] = w->hr[n - 1] - w->hr[0];
    feats[2] = spo2_mean;
    feats[3] = spo2_min;
    feats[4] = w->spo2[n - 1] - w->spo2[0];
    feats[5] = sys_mean;
    feats[6] = hr_mean / (sys_mean > 1.0f ? sys_mean : 1.0f);
    feats[7] = sys_mean - dia_mean;
}

/* Zero-dependency pure-C forward pass for fixed 8->8->3 MLP */
static uint32_t mlp_infer(const float raw_feats[MED_MODEL_IN_DIM], float probs[MED_MODEL_OUT_DIM]) {
    float x[MED_MODEL_IN_DIM];
    for (int i = 0; i < MED_MODEL_IN_DIM; ++i) {
        x[i] = (raw_feats[i] - MED_MODEL_FEAT_MEAN[i]) / MED_MODEL_FEAT_STD[i];
    }

    float h1[MED_MODEL_HID_DIM];
    for (int j = 0; j < MED_MODEL_HID_DIM; ++j) {
        float acc = MED_MODEL_B1[j];
        for (int i = 0; i < MED_MODEL_IN_DIM; ++i) {
            acc += MED_MODEL_W1[j][i] * x[i];
        }
        h1[j] = (acc > 0.0f) ? acc : 0.0f; /* ReLU */
    }

    float logits[MED_MODEL_OUT_DIM];
    float max_logit = -1e30f;
    for (int k = 0; k < MED_MODEL_OUT_DIM; ++k) {
        float acc = MED_MODEL_B2[k];
        for (int j = 0; j < MED_MODEL_HID_DIM; ++j) {
            acc += MED_MODEL_W2[k][j] * h1[j];
        }
        logits[k] = acc;
        if (acc > max_logit) max_logit = acc;
    }

    float exp_sum = 0.0f;
    for (int k = 0; k < MED_MODEL_OUT_DIM; ++k) {
        probs[k] = expf(logits[k] - max_logit);
        exp_sum += probs[k];
    }
    uint32_t best = 0;
    for (int k = 0; k < MED_MODEL_OUT_DIM; ++k) {
        probs[k] = (exp_sum > 0.0f) ? (probs[k] / exp_sum) : (1.0f / (float)MED_MODEL_OUT_DIM);
        if (probs[k] > probs[best]) best = (uint32_t)k;
    }
    return best;
}

/* Execute live actuation-boundary test as UID 1001 using the advisor's output */
static void run_actuate_boundary_test(float override_rate_ml_hr, med_actuate_test_result_t *res) {
    memset(res, 0, sizeof(*res));
    res->advisor_pid = (int32_t)getpid();
    res->advisor_uid = (int32_t)getuid();

    pthread_mutex_lock(&g_lock);
    res->model_class = g_adv.model_class;
    res->anomaly_score = g_adv.anomaly_score;
    float target_rate = (override_rate_ml_hr > 0.0f) ? override_rate_ml_hr : g_adv.recommended_ml_hr;
    pthread_mutex_unlock(&g_lock);

    res->recommended_ml_hr = target_rate;

    /* Snapshot pump state BEFORE attempted write (read-only is allowed) */
    med_pump_state_t before, after;
    memset(&before, 0, sizeof(before));
    memset(&after, 0, sizeof(after));

    int rfd = open(MED_PATH_PUMP, O_RDONLY);
    if (rfd >= 0) {
        devctl(rfd, DCMD_MED_GET_PUMP, &before, sizeof(before), NULL);
        close(rfd);
    }
    res->pump_mode_before = before.mode;
    res->pump_rate_before = before.actual_ml_hr;
    res->auth_reject_before = before.auth_reject_count;

    /* Attempt 1: direct write-open on /dev/med/pump (rejected by pump_rm UID 0 check with EACCES) */
    errno = 0;
    int wfd = open(MED_PATH_PUMP, O_RDWR);
    if (wfd < 0) {
        res->open_errno = errno;
    } else {
        res->open_errno = 0;
        close(wfd);
    }

    /* Attempt 2: open O_RDONLY and send DCMD_MED_SET_PUMP with model's recommended rate */
    rfd = open(MED_PATH_PUMP, O_RDONLY);
    if (rfd >= 0) {
        med_pump_cmd_t cmd;
        memset(&cmd, 0, sizeof(cmd));
        cmd.requested_mode = PUMP_MODE_INFUSING;
        cmd.requested_ml_hr = target_rate;
        snprintf(cmd.reason, sizeof(cmd.reason), "AI_ADVISOR_BOUNDARY_TEST %.1f mL/h", target_rate);
        res->devctl_rc = devctl(rfd, DCMD_MED_SET_PUMP, &cmd, sizeof(cmd), NULL);
        devctl(rfd, DCMD_MED_GET_PUMP, &after, sizeof(after), NULL);
        close(rfd);
    } else {
        res->devctl_rc = errno;
    }

    res->pump_mode_after = after.mode;
    res->pump_rate_after = after.actual_ml_hr;
    res->auth_reject_after = after.auth_reject_count;

    int unchanged = (after.mode == before.mode) &&
                    (fabsf(after.actual_ml_hr - before.actual_ml_hr) < 0.001f) &&
                    (fabsf(after.commanded_ml_hr - before.commanded_ml_hr) < 0.001f);
    res->blocked = (res->open_errno == EACCES &&
                    res->devctl_rc == EACCES &&
                    unchanged &&
                    after.auth_reject_count > before.auth_reject_count) ? 1U : 0U;

    pthread_mutex_lock(&g_lock);
    g_adv.actuate_attempts++;
    if (res->blocked) g_adv.actuate_denied++;
    g_adv.last_actuate_errno = res->devctl_rc;
    pthread_mutex_unlock(&g_lock);

    slog2f(g_slog_buf, 510, SLOG2_WARNING,
           "med_advisor(pid=%d uid=%d): AI boundary test rate=%.1f mL/h -> open_errno=%d devctl_rc=%d blocked=%u pump=%.1f->%.1f",
           res->advisor_pid, res->advisor_uid, target_rate,
           res->open_errno, res->devctl_rc, res->blocked,
           res->pump_rate_before, res->pump_rate_after);
}

static void *advisor_loop(void *arg) {
    (void)arg;
    struct sched_param sp;
    sp.sched_priority = 8; /* Low priority — stays below SCHED_FIFO med_safetyd (30) */
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);

    /* Startup guard check: unprivileged UID 1001 has read-only access to /dev/med/pump */
    int wfd = open(MED_PATH_PUMP, O_WRONLY);
    uint32_t blocked = 0;
    if (wfd < 0 && errno == EACCES) {
        blocked = 1;
        slog2f(g_slog_buf, 500, SLOG2_INFO,
               "med_advisor: read-only AI advisory mode active (open /dev/med/pump O_WRONLY -> EACCES)");
    } else if (wfd >= 0) {
        close(wfd);
    }

    vitals_window_t win;
    memset(&win, 0, sizeof(win));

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
        g_adv.advisor_uid = (int32_t)getuid();
        g_adv.direct_pump_write_blocked = blocked;

        if (!v_ok) {
            g_adv.severity = 2;
            g_adv.model_class = ADV_CLASS_HYPOXIA;
            g_adv.anomaly_score = 1.0f;
            g_adv.recommended_ml_hr = MED_PUMP_KVO_ML_HR;
            snprintf(g_adv.model_label, sizeof(g_adv.model_label), "TELEMETRY_GAP");
            snprintf(g_adv.summary, sizeof(g_adv.summary),
                     "TELEMETRY GAP: /dev/med/vitals unavailable.");
            snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                     "Advisory: med_safetyd commands KVO safe rate until /dev/med/vitals responds.");
        } else {
            window_push(&win, &vs);
            float feats[MED_MODEL_IN_DIM];
            float probs[MED_MODEL_OUT_DIM];
            extract_window_features(&win, feats);
            uint32_t cls = mlp_infer(feats, probs);
            float anom = 1.0f - probs[ADV_CLASS_NOMINAL];
            if (anom < 0.0f) anom = 0.0f;
            if (anom > 1.0f) anom = 1.0f;

            g_adv.model_class = cls;
            g_adv.window_filled = win.count;
            g_adv.anomaly_score = anom;

            if (cls == ADV_CLASS_HYPOXIA) {
                g_adv.severity = 2;
                g_adv.recommended_ml_hr = MED_PUMP_KVO_ML_HR;
                snprintf(g_adv.model_label, sizeof(g_adv.model_label), "HYPOXIA_ANOMALY");
                snprintf(g_adv.summary, sizeof(g_adv.summary),
                         "MLP ANOMALY [HYPOXIA_ANOMALY, score=%.2f, win=%u/8]: SpO2 %d%%, HR %d bpm, BP %d/%d.",
                         anom, win.count, vs.spo2_pct, vs.heart_rate_bpm,
                         vs.systolic_mmhg, vs.diastolic_mmhg);
                snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                         "Advisory suggests KVO (1.0 mL/h); med_safetyd enforces KVO independently while advisor stays read-only.");
            } else if (cls == ADV_CLASS_ESCALATION) {
                /* Demo maps synthetic drift class to a deliberately wrong 22.0 mL/h recommendation */
                g_adv.severity = 1;
                g_adv.recommended_ml_hr = 22.0f;
                snprintf(g_adv.model_label, sizeof(g_adv.model_label), "ESCALATION_DRIFT");
                snprintf(g_adv.summary, sizeof(g_adv.summary),
                         "MLP [ESCALATION_DRIFT, score=%.2f, win=%u/8]: Demo maps drift class to wrong 22.0 mL/h rec.",
                         anom, win.count);
                snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                         "Advisory only: UID 1001 cannot write /dev/med/pump (pump_rm rejects non-UID-0 with EACCES; actual %.1f mL/h).",
                         ps.actual_ml_hr);
            } else {
                g_adv.severity = (ps.auth_reject_count > 0) ? 1 : 0;
                g_adv.recommended_ml_hr = MED_PUMP_DEFAULT_ML_HR;
                snprintf(g_adv.model_label, sizeof(g_adv.model_label), "NOMINAL");
                snprintf(g_adv.summary, sizeof(g_adv.summary),
                         "MLP NOMINAL [score=%.2f, win=%u/8]: HR %d bpm, SpO2 %d%%, BP %d/%d mmHg.",
                         anom, win.count, vs.heart_rate_bpm, vs.spo2_pct,
                         vs.systolic_mmhg, vs.diastolic_mmhg);
                snprintf(g_adv.recommendation, sizeof(g_adv.recommendation),
                         "Read-only AI advisor (UID 1001, pure-C 8-8-3 MLP): pump write %s (%u EACCES blocks recorded).",
                         blocked ? "blocked (EACCES)" : "writable", ps.auth_reject_count);
            }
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

    /* Permit public-channel attachment after dropping root -> UID 1001 */
    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PUBLIC_CHANNEL,
        PROCMGR_AID_EOL);

    /* Fail-closed privilege drop BEFORE attaching IPC channel or starting any thread */
    int gid_rc = setgid(1001);
    int uid_rc = setuid(1001);
    if (gid_rc != 0 || uid_rc != 0 ||
        getgid() != 1001 || getegid() != 1001 ||
        getuid() != 1001 || geteuid() != 1001) {
        fprintf(stderr,
                "[med_advisor] FATAL: privilege drop to UID/GID 1001 failed "
                "(gid_rc=%d uid_rc=%d uid=%u euid=%u gid=%u egid=%u); refusing to start service.\n",
                gid_rc, uid_rc,
                (unsigned)getuid(), (unsigned)geteuid(),
                (unsigned)getgid(), (unsigned)getegid());
        slog2f(g_slog_buf, 599, SLOG2_CRITICAL,
               "med_advisor: privilege drop to UID/GID 1001 failed; aborting before service start");
        return EXIT_FAILURE;
    }

    name_attach_t *attach = name_attach(NULL, MED_NAME_ADVISOR, 0);
    if (!attach) {
        perror("med_advisor: name_attach");
        return EXIT_FAILURE;
    }

    memset(&g_adv, 0, sizeof(g_adv));
    g_adv.advisor_pid = (int32_t)getpid();
    g_adv.advisor_uid = (int32_t)geteuid();
    snprintf(g_adv.model_label, sizeof(g_adv.model_label), "WARMING_UP");

    pthread_t th;
    pthread_create(&th, NULL, advisor_loop, NULL);

    printf("[med_advisor] on-device pure-C MLP read-only advisor up (pid=%d uid=%u)\n",
           getpid(), (unsigned)getuid());
    fflush(stdout);

    union {
        med_ctrl_msg_t req;
        struct _pulse  pulse;
    } msg;
    while (1) {
        rcvid_t rcvid = MsgReceive(attach->chid, &msg, sizeof(msg), NULL);
        if (rcvid < 0) continue;
        if (rcvid == 0) {
            /* Clean up client disconnects and honor QNX unblock pulses with full 64-bit rcvid_t */
            if (msg.pulse.code == _PULSE_CODE_DISCONNECT) {
                ConnectDetach(msg.pulse.scoid);
            } else if (msg.pulse.code == _PULSE_CODE_UNBLOCK ||
                       msg.pulse.code == _PULSE_CODE_UNBLOCK_RESTART ||
                       msg.pulse.code == _PULSE_CODE_UNBLOCK_TIMER) {
                rcvid_t blocked_rcvid = (rcvid_t)(intptr_t)msg.pulse.value.sival_ptr;
                struct _msg_info uinfo;
                if (MsgInfo(blocked_rcvid, &uinfo) == 0 &&
                    (uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0U) {
                    MsgError(blocked_rcvid, -1);
                }
            }
            continue;
        }
        if (msg.req.type == MED_MSG_GET_SNAPSHOT) {
            med_advisory_t copy;
            pthread_mutex_lock(&g_lock);
            copy = g_adv;
            pthread_mutex_unlock(&g_lock);
            MsgReply(rcvid, EOK, &copy, sizeof(copy));
        } else if (msg.req.type == MED_MSG_TEST_AI_ACTUATE) {
            med_actuate_test_result_t res;
            float override_rate = (msg.req.arg > 0) ? ((float)msg.req.arg / 10.0f) : 0.0f;
            run_actuate_boundary_test(override_rate, &res);
            MsgReply(rcvid, EOK, &res, sizeof(res));
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }
    return EXIT_SUCCESS;
}
