/*
 * pump_rm — QNX OS 8.0 Resource Manager (/dev/med/pump)
 * Enforces hardware-style hard dose bounds, Keep-Vein-Open (KVO) fail-safe mode,
 * and strict caller credential verification (UID/secpol) to block rogue writes.
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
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
static med_pump_state_t g_pump;
static slog2_buffer_t g_slog_buf = NULL;
static uid_t g_allowed_writer_uid = 0; /* Required effective UID (0) for pump write requests */
static uint32_t g_cmd_seq = 0;
static uint32_t g_infuse_cmd_count = 0;
static uint32_t g_kvo_cmd_count = 0;

static void audit_log(const char *ev_type, const char *detail) {
    int fd = open(MED_PATH_BLACKBOX, O_RDWR);
    if (fd < 0) return;
    med_audit_entry_t e;
    memset(&e, 0, sizeof(e));
    e.source_pid = (int32_t)getpid();
    snprintf(e.event_type, sizeof(e.event_type), "%s", ev_type);
    snprintf(e.detail, sizeof(e.detail), "%s", detail);
    devctl(fd, DCMD_MED_AUDIT_APPEND, &e, sizeof(e), NULL);
    close(fd);
}

static int verify_authorized_writer(resmgr_context_t *ctp, pid_t *out_pid, uid_t *out_uid) {
    struct _client_info *cinfo = NULL;
    if (ConnectClientInfoExt(ctp->info.scoid, &cinfo, 0) != 0 || !cinfo) {
        return EACCES;
    }
    uid_t euid = cinfo->cred.euid;
    pid_t pid = ctp->info.pid;
    ClientInfoExtFree(&cinfo);

    if (out_pid) *out_pid = pid;
    if (out_uid) *out_uid = euid;

    if (euid != g_allowed_writer_uid) {
        return EACCES;
    }
    return EOK;
}

static int on_tick_pulse(message_context_t *ctp, int code, unsigned flags, void *handle) {
    (void)ctp; (void)code; (void)flags; (void)handle;
    pthread_mutex_lock(&g_lock);
    /* Accumulate delivered volume over 200ms (0.2s / 3600s) */
    g_pump.total_infused_ml += g_pump.actual_ml_hr * (0.2f / 3600.0f);
    pthread_mutex_unlock(&g_lock);
    return 0;
}

static int io_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra) {
    /* If caller requests write permission, verify credentials immediately */
    if ((msg->connect.ioflag & _IO_FLAG_WR) != 0) {
        pid_t pid = 0;
        uid_t uid = 0;
        if (verify_authorized_writer(ctp, &pid, &uid) != EOK) {
            pthread_mutex_lock(&g_lock);
            g_pump.auth_reject_count++;
            pthread_mutex_unlock(&g_lock);
            char d[120];
            snprintf(d, sizeof(d), "Blocked unauthorized write-open on /dev/med/pump from pid=%d uid=%u", (int)pid, (unsigned)uid);
            slog2f(g_slog_buf, 200, SLOG2_ERROR, "%s", d);
            audit_log("AUTH_DENY", d);
            return EACCES;
        }
    }
    return iofunc_open_default(ctp, msg, handle, extra);
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    static const char *kModes[] = { "INFUSING", "KVO_SAFE", "ESTOP" };
    char buf[384];
    pthread_mutex_lock(&g_lock);
    const char *mstr = (g_pump.mode <= PUMP_MODE_ESTOP) ? kModes[g_pump.mode] : "UNKNOWN";
    int len = snprintf(buf, sizeof(buf),
        "mode=%s actual=%.2f cmd=%.2f total=%.4f pid=%d writer=%d auth_deny=%u kvo=%u clamp=%u cmds=%u infuse_cmds=%u kvo_cmds=%u reason=\"%s\"\n",
        mstr, g_pump.actual_ml_hr, g_pump.commanded_ml_hr, g_pump.total_infused_ml,
        g_pump.pump_pid, g_pump.last_writer_pid, g_pump.auth_reject_count,
        g_pump.kvo_transition_count, g_pump.clamp_reject_count,
        g_cmd_seq, g_infuse_cmd_count, g_kvo_cmd_count, g_pump.last_reason);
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

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) return status;

    void *data = _DEVCTL_DATA(msg->i);
    int nbytes = 0;

    switch (msg->i.dcmd) {
    case DCMD_MED_GET_PUMP:
        pthread_mutex_lock(&g_lock);
        memcpy(data, &g_pump, sizeof(g_pump));
        pthread_mutex_unlock(&g_lock);
        nbytes = (int)sizeof(g_pump);
        break;

    case DCMD_MED_SET_PUMP: {
        pid_t caller_pid = 0;
        uid_t caller_uid = 0;
        if (verify_authorized_writer(ctp, &caller_pid, &caller_uid) != EOK) {
            pthread_mutex_lock(&g_lock);
            g_pump.auth_reject_count++;
            pthread_mutex_unlock(&g_lock);
            char d[120];
            snprintf(d, sizeof(d), "Blocked unauthorized DCMD_MED_SET_PUMP from pid=%d uid=%u", (int)caller_pid, (unsigned)caller_uid);
            slog2f(g_slog_buf, 201, SLOG2_ERROR, "%s", d);
            audit_log("AUTH_DENY", d);
            return EACCES;
        }

        med_pump_cmd_t *cmd = (med_pump_cmd_t *)data;
        pthread_mutex_lock(&g_lock);

        if (cmd->requested_ml_hr < MED_PUMP_MIN_ML_HR || cmd->requested_ml_hr > MED_PUMP_MAX_ML_HR) {
            g_pump.clamp_reject_count++;
            snprintf(g_pump.last_reason, sizeof(g_pump.last_reason),
                     "CLAMP REJECT: %.1f mL/h exceeds %.1f mL/h safety ceiling",
                     cmd->requested_ml_hr, MED_PUMP_MAX_ML_HR);
            pthread_mutex_unlock(&g_lock);
            audit_log("CLAMP_BLOCK", g_pump.last_reason);
            return EINVAL;
        }

        uint32_t prev_mode = g_pump.mode;
        g_pump.mode = cmd->requested_mode;
        g_pump.commanded_ml_hr = cmd->requested_ml_hr;
        g_pump.last_writer_pid = (int32_t)caller_pid;
        snprintf(g_pump.last_reason, sizeof(g_pump.last_reason), "%s", cmd->reason);

        if (cmd->requested_mode == PUMP_MODE_ESTOP) {
            g_pump.actual_ml_hr = 0.0f;
            if (prev_mode != PUMP_MODE_ESTOP) g_pump.estop_count++;
        } else if (cmd->requested_mode == PUMP_MODE_KVO_SAFE) {
            g_pump.actual_ml_hr = MED_PUMP_KVO_ML_HR;
            if (prev_mode != PUMP_MODE_KVO_SAFE) g_pump.kvo_transition_count++;
            g_kvo_cmd_count++;
        } else {
            g_pump.actual_ml_hr = cmd->requested_ml_hr;
            g_infuse_cmd_count++;
        }
        g_cmd_seq++;
        uint32_t cseq = g_cmd_seq;
        float arate = g_pump.actual_ml_hr;
        uint32_t amode = g_pump.mode;
        char creason[96];
        snprintf(creason, sizeof(creason), "%s", g_pump.last_reason);
        pthread_mutex_unlock(&g_lock);
        {
            static const char *kModeStrs[] = { "INFUSING", "KVO_SAFE", "ESTOP" };
            const char *ms = (amode <= PUMP_MODE_ESTOP) ? kModeStrs[amode] : "UNKNOWN";
            slog2f(g_slog_buf, 202, SLOG2_INFO,
                   "PUMP_CMD seq=%u mode=%s rate=%.1f pid=%d reason=%s",
                   cseq, ms, arate, (int)caller_pid, creason);
        }
        nbytes = (int)sizeof(*cmd);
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
    scfg.buffer_set_name = "medvault_pump";
    scfg.buffer_config[0].buffer_name = "main";
    scfg.buffer_config[0].num_pages = 4;
    slog2_register(&scfg, &g_slog_buf, 0);

    memset(&g_pump, 0, sizeof(g_pump));
    g_pump.mode = PUMP_MODE_INFUSING;
    g_pump.commanded_ml_hr = MED_PUMP_DEFAULT_ML_HR;
    g_pump.actual_ml_hr = MED_PUMP_DEFAULT_ML_HR;
    g_pump.pump_pid = (int32_t)getpid();
    snprintf(g_pump.last_reason, sizeof(g_pump.last_reason), "Nominal infusion started");

    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (!dpp) {
        perror("pump_rm: dispatch_create_channel");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    resmgr_connect_funcs_t cfuncs;
    resmgr_io_funcs_t ifuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    cfuncs.open = io_open;
    ifuncs.read = io_read;
    ifuncs.devctl = io_devctl;

    iofunc_attr_t attr;
    /* Owner-writable (0644): unprivileged processes get read-only access */
    iofunc_attr_init(&attr, S_IFCHR | 0644, NULL, NULL);

    int id;
#ifdef USE_SECPOL
    id = secpol_resmgr_attach(NULL, dpp, &rattr, MED_PATH_PUMP, _FTYPE_ANY, 0,
                              &cfuncs, &ifuncs, &attr, NULL);
#else
    id = resmgr_attach(dpp, &rattr, MED_PATH_PUMP, _FTYPE_ANY, 0,
                       &cfuncs, &ifuncs, &attr);
#endif
    if (id == -1) {
        perror("pump_rm: resmgr_attach");
        return EXIT_FAILURE;
    }

    int pulse_code = pulse_attach(dpp, MSG_FLAG_ALLOC_PULSE, 0, on_tick_pulse, NULL);
    int coid = message_connect(dpp, MSG_FLAG_SIDE_CHANNEL);
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, SIGEV_PULSE_PRIO_INHERIT, pulse_code, 0);
    timer_t tid;
    timer_create(CLOCK_MONOTONIC, &ev, &tid);
    struct itimerspec its = { .it_value = {0, 200000000L}, .it_interval = {0, 200000000L} };
    timer_settime(tid, 0, &its, NULL);

    slog2f(g_slog_buf, 200, SLOG2_INFO, "pump_rm started pid=%d path=%s", getpid(), MED_PATH_PUMP);
    printf("[pump_rm] mounted %s (pid=%d, mode=0644, hard_max=%.1f mL/h)\n",
           MED_PATH_PUMP, getpid(), MED_PUMP_MAX_ML_HR);
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) break;
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
