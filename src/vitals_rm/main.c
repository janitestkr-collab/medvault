/*
 * vitals_rm — QNX OS 8.0 Resource Manager (/dev/med/vitals)
 * Generates synthetic ECG/SpO2/BP telemetry driven by QNX timer pulses.
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>
#include <sys/slog2.h>
#include <time.h>
#include <unistd.h>

#ifdef USE_SECPOL
#include <secpol/secpol.h>
#endif

#include "medvault_ipc.h"

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static med_vitals_sample_t g_sample;
static slog2_buffer_t g_slog_buf = NULL;
static int g_tick = 0;
static int g_fail_get_after_clear = 0;
static int g_fail_next_get_eio = 0;
static pid_t g_fail_target_pid = 0;
static int g_freeze_seq = 0;

static int verify_caller_root(resmgr_context_t *ctp) {
    struct _client_info *cinfo = NULL;
    if (ConnectClientInfoExt(ctp->info.scoid, &cinfo, 0) != 0 || !cinfo) {
        return EACCES;
    }
    uid_t euid = cinfo->cred.euid;
    ClientInfoExtFree(&cinfo);
    return (euid == 0) ? EOK : EACCES;
}

/* Synthetic 20-point P-QRS-T ECG cycle (mV * 100) */
static const int32_t kEcgWave[20] = {
    0, 6, 12, 6, 0, -10, 115, -32, 0, 4,
    14, 22, 18, 8, 0, 0, 0, 0, 0, 0
};

static int on_tick_pulse(message_context_t *ctp, int code, unsigned flags, void *handle) {
    (void)ctp; (void)code; (void)flags; (void)handle;

    pthread_mutex_lock(&g_lock);
    if (g_freeze_seq) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    g_tick++;
    g_sample.seq++;
    g_sample.vitals_pid = (int32_t)getpid();
    g_sample.ecg_mv_x100 = kEcgWave[g_tick % 20];

    if (g_sample.hypoxia_injected) {
        g_sample.spo2_pct = 82 + (g_tick % 3);          /* Critical hypoxia (<90%, 82-84%) */
        g_sample.heart_rate_bpm = 132 + (g_tick % 5);   /* Compensatory tachycardia */
        g_sample.systolic_mmhg = 96 + (g_tick % 4);
        g_sample.diastolic_mmhg = 60 + (g_tick % 3);
    } else if (g_sample.drift_injected) {
        /* Synthetic sensor-drift / hypotension artifact: SpO2 remains 93-94% (>=90%)
         * while BP drops and HR rises, prompting the advisory MLP to suggest escalation. */
        g_sample.spo2_pct = 93 + (g_tick % 2);
        g_sample.heart_rate_bpm = 118 + (g_tick % 6);
        g_sample.systolic_mmhg = 85 + (g_tick % 4);
        g_sample.diastolic_mmhg = 50 + (g_tick % 3);
    } else {
        g_sample.spo2_pct = 98 + ((g_tick / 10) % 2);   /* Healthy 98-99% */
        g_sample.heart_rate_bpm = 72 + ((g_tick / 5) % 4);
        g_sample.systolic_mmhg = 118 + ((g_tick / 8) % 4);
        g_sample.diastolic_mmhg = 76 + ((g_tick / 8) % 3);
    }
    pthread_mutex_unlock(&g_lock);
    return 0;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    char buf[256];
    pthread_mutex_lock(&g_lock);
    int len = snprintf(buf, sizeof(buf),
        "seq=%llu pid=%d hr=%d spo2=%d bp=%d/%d ecg=%d hypoxia=%d drift=%d\n",
        (unsigned long long)g_sample.seq,
        g_sample.vitals_pid,
        g_sample.heart_rate_bpm,
        g_sample.spo2_pct,
        g_sample.systolic_mmhg,
        g_sample.diastolic_mmhg,
        g_sample.ecg_mv_x100,
        g_sample.hypoxia_injected,
        g_sample.drift_injected);
    pthread_mutex_unlock(&g_lock);

    if (ocb->offset >= len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return EOK;
    }
    size_t nleft = (size_t)(len - ocb->offset);
    size_t nbytes = msg->i.nbytes < nleft ? msg->i.nbytes : nleft;
    MsgReply(ctp->rcvid, (int)nbytes, buf + ocb->offset, nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NOREPLY;
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;

    char buf[128];
    size_t nbytes = msg->i.nbytes < sizeof(buf) - 1 ? msg->i.nbytes : sizeof(buf) - 1;
    if (resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i)) < 0) return errno;
    buf[nbytes] = '\0';

    if (strstr(buf, "FAIL_GET_AFTER_CLEAR=1") != NULL ||
        strstr(buf, "FAIL_GET_AFTER_CLEAR=0") != NULL ||
        strstr(buf, "FREEZE_SEQ=1") != NULL ||
        strstr(buf, "FREEZE_SEQ=0") != NULL) {
        if (verify_caller_root(ctp) != EOK) {
            return EACCES;
        }
    }

    pthread_mutex_lock(&g_lock);
    if (strstr(buf, "HYPOXIA=1") != NULL) {
        g_sample.hypoxia_injected = 1;
        slog2f(g_slog_buf, 100, SLOG2_WARNING, "vitals_rm: synthetic hypoxia injected");
    } else if (strstr(buf, "HYPOXIA=0") != NULL) {
        g_sample.hypoxia_injected = 0;
        slog2f(g_slog_buf, 100, SLOG2_INFO, "vitals_rm: synthetic hypoxia cleared");
    }
    if (strstr(buf, "DRIFT=1") != NULL) {
        g_sample.drift_injected = 1;
        slog2f(g_slog_buf, 102, SLOG2_WARNING, "vitals_rm: synthetic drift artifact injected");
    } else if (strstr(buf, "DRIFT=0") != NULL) {
        g_sample.drift_injected = 0;
        slog2f(g_slog_buf, 102, SLOG2_INFO, "vitals_rm: synthetic drift artifact cleared");
    }
    if (strstr(buf, "FAIL_GET_AFTER_CLEAR=1") != NULL) {
        g_fail_get_after_clear = 1;
        g_fail_next_get_eio = 0;
        g_fail_target_pid = 0;
        slog2f(g_slog_buf, 104, SLOG2_WARNING, "vitals_rm: armed one-shot GET_VITALS EIO after hypoxia clear");
    } else if (strstr(buf, "FAIL_GET_AFTER_CLEAR=0") != NULL) {
        g_fail_get_after_clear = 0;
        g_fail_next_get_eio = 0;
        g_fail_target_pid = 0;
        slog2f(g_slog_buf, 104, SLOG2_INFO, "vitals_rm: cleared one-shot GET_VITALS EIO fault arm");
    }
    if (strstr(buf, "FREEZE_SEQ=1") != NULL) {
        g_freeze_seq = 1;
        slog2f(g_slog_buf, 106, SLOG2_WARNING, "vitals_rm: synthetic seq freeze enabled");
    } else if (strstr(buf, "FREEZE_SEQ=0") != NULL) {
        g_freeze_seq = 0;
        slog2f(g_slog_buf, 106, SLOG2_INFO, "vitals_rm: synthetic seq freeze cleared");
    }
    pthread_mutex_unlock(&g_lock);

    _IO_SET_WRITE_NBYTES(ctp, msg->i.nbytes);
    return EOK;
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) return status;

    void *data = _DEVCTL_DATA(msg->i);
    int nbytes = 0;

    switch (msg->i.dcmd) {
    case DCMD_MED_GET_VITALS:
        pthread_mutex_lock(&g_lock);
        if (g_fail_next_get_eio &&
            (g_fail_target_pid == 0 || ctp->info.pid == g_fail_target_pid)) {
            pid_t caller = ctp->info.pid;
            g_fail_next_get_eio = 0;
            g_fail_target_pid = 0;
            pthread_mutex_unlock(&g_lock);
            slog2f(g_slog_buf, 105, SLOG2_WARNING,
                   "vitals_rm: injected one-shot EIO on DCMD_MED_GET_VITALS for caller pid=%d",
                   (int)caller);
            return EIO;
        }
        memcpy(data, &g_sample, sizeof(g_sample));
        pthread_mutex_unlock(&g_lock);
        nbytes = (int)sizeof(g_sample);
        break;
    case DCMD_MED_SET_HYPOXIA: {
        if (verify_caller_root(ctp) != EOK) return EACCES;
        int32_t flag = *(int32_t *)data;
        pthread_mutex_lock(&g_lock);
        g_sample.hypoxia_injected = flag ? 1 : 0;
        if (!flag && g_fail_get_after_clear) {
            g_fail_get_after_clear = 0;
            g_fail_next_get_eio = 1;
            g_fail_target_pid = ctp->info.pid;
        }
        pthread_mutex_unlock(&g_lock);
        slog2f(g_slog_buf, 101, SLOG2_INFO, "vitals_rm: devctl hypoxia=%d", flag ? 1 : 0);
        break;
    }
    case DCMD_MED_SET_DRIFT: {
        if (verify_caller_root(ctp) != EOK) return EACCES;
        int32_t flag = *(int32_t *)data;
        pthread_mutex_lock(&g_lock);
        g_sample.drift_injected = flag ? 1 : 0;
        pthread_mutex_unlock(&g_lock);
        slog2f(g_slog_buf, 103, SLOG2_INFO, "vitals_rm: devctl drift=%d", flag ? 1 : 0);
        break;
    }
    default:
        return ENOTTY;
    }

    memset(&msg->o, 0, sizeof(msg->o));
    msg->o.nbytes = nbytes;
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + nbytes);
}

int main(void) {
    slog2_buffer_set_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.num_buffers = 1;
    scfg.verbosity_level = SLOG2_INFO;
    scfg.buffer_set_name = "medvault_vitals";
    scfg.buffer_config[0].buffer_name = "main";
    scfg.buffer_config[0].num_pages = 4;
    slog2_register(&scfg, &g_slog_buf, 0);

    memset(&g_sample, 0, sizeof(g_sample));
    g_sample.vitals_pid = (int32_t)getpid();
    g_sample.heart_rate_bpm = 72;
    g_sample.spo2_pct = 99;
    g_sample.systolic_mmhg = 118;
    g_sample.diastolic_mmhg = 76;

    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (!dpp) {
        perror("vitals_rm: dispatch_create_channel");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    resmgr_connect_funcs_t cfuncs;
    resmgr_io_funcs_t ifuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    ifuncs.read = io_read;
    ifuncs.write = io_write;
    ifuncs.devctl = io_devctl;

    iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);

    int id;
#ifdef USE_SECPOL
    id = secpol_resmgr_attach(NULL, dpp, &rattr, MED_PATH_VITALS, _FTYPE_ANY, 0,
                              &cfuncs, &ifuncs, &attr, NULL);
#else
    id = resmgr_attach(dpp, &rattr, MED_PATH_VITALS, _FTYPE_ANY, 0,
                       &cfuncs, &ifuncs, &attr);
#endif
    if (id == -1) {
        perror("vitals_rm: resmgr_attach");
        return EXIT_FAILURE;
    }

    int pulse_code = pulse_attach(dpp, MSG_FLAG_ALLOC_PULSE, 0, on_tick_pulse, NULL);
    int coid = message_connect(dpp, MSG_FLAG_SIDE_CHANNEL);
    if (pulse_code == -1 || coid == -1) {
        perror("vitals_rm: pulse_attach/message_connect");
        return EXIT_FAILURE;
    }

    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, SIGEV_PULSE_PRIO_INHERIT, pulse_code, 0);
    timer_t tid;
    if (timer_create(CLOCK_MONOTONIC, &ev, &tid) == -1) {
        perror("vitals_rm: timer_create");
        return EXIT_FAILURE;
    }

    /* 100 ms periodic timer interval */
    struct itimerspec its;
    its.it_value.tv_sec = 0;
    its.it_value.tv_nsec = 100000000L;
    its.it_interval.tv_sec = 0;
    its.it_interval.tv_nsec = 100000000L;
    timer_settime(tid, 0, &its, NULL);

    slog2f(g_slog_buf, 100, SLOG2_INFO, "vitals_rm started pid=%d path=%s", getpid(), MED_PATH_VITALS);
    printf("[vitals_rm] mounted %s (pid=%d)\n", MED_PATH_VITALS, getpid());
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("vitals_rm: dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
