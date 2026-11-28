/*
 * pump_rm — QNX OS 8.0 Resource Manager (/dev/med/pump)
 * Boots in KVO_SAFE (1.0 mL/h), enforces hard dose bounds, caller credential
 * verification (UID 0), and strict monotonic generation + CLOCK_MONOTONIC
 * apply-point deadline guards on every INFUSING command.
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

/* Root-only fault-injection hooks for automated timeout & GET-verify failure tests */
static uint32_t g_delay_next_infuse_ms = 0;
static int      g_fail_get_after_infuse = 0;
static int      g_fail_next_get_eio = 0;
static pid_t    g_fail_get_target_pid = 0;

static int monotonic_ns(uint64_t *out_ns) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    *out_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return 0;
}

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
    /* Accumulate simulated delivered volume over 200ms (0.2s / 3600s) */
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
    char buf[448];
    pthread_mutex_lock(&g_lock);
    const char *mstr = (g_pump.mode <= PUMP_MODE_ESTOP) ? kModes[g_pump.mode] : "UNKNOWN";
    int len = snprintf(buf, sizeof(buf),
        "mode=%s actual=%.2f cmd=%.2f total=%.4f pid=%d writer=%d auth_deny=%u kvo=%u clamp=%u cmds=%u infuse_cmds=%u kvo_cmds=%u gen=%u active_gen=%u reason=\"%s\"\n",
        mstr, g_pump.actual_ml_hr, g_pump.commanded_ml_hr, g_pump.total_infused_ml,
        g_pump.pump_pid, g_pump.last_writer_pid, g_pump.auth_reject_count,
        g_pump.kvo_transition_count, g_pump.clamp_reject_count,
        g_cmd_seq, g_infuse_cmd_count, g_kvo_cmd_count,
        g_pump.last_applied_gen, g_pump.active_gen, g_pump.last_reason);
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

    pid_t pid = 0;
    uid_t uid = 0;
    if (verify_authorized_writer(ctp, &pid, &uid) != EOK) {
        return EACCES;
    }

    char buf[128];
    size_t nbytes = msg->i.nbytes < sizeof(buf) - 1 ? msg->i.nbytes : sizeof(buf) - 1;
    if (resmgr_msgget(ctp, buf, nbytes, sizeof(msg->i)) < 0) return errno;
    buf[nbytes] = '\0';

    pthread_mutex_lock(&g_lock);
    const char *p_delay = strstr(buf, "DELAY_NEXT_INFUSE_MS=");
    if (p_delay != NULL) {
        long ms = strtol(p_delay + 21, NULL, 10);
        if (ms < 0) ms = 0;
        if (ms > 5000) ms = 5000;
        g_delay_next_infuse_ms = (uint32_t)ms;
        slog2f(g_slog_buf, 204, SLOG2_WARNING,
               "pump_rm: armed one-shot INFUSING delay=%u ms (by pid=%d)",
               g_delay_next_infuse_ms, (int)pid);
    }
    if (strstr(buf, "FAIL_GET_AFTER_INFUSE=1") != NULL) {
        g_fail_get_after_infuse = 1;
        g_fail_next_get_eio = 0;
        g_fail_get_target_pid = 0;
        slog2f(g_slog_buf, 204, SLOG2_WARNING,
               "pump_rm: armed one-shot GET_PUMP EIO after INFUSING (by pid=%d)", (int)pid);
    } else if (strstr(buf, "FAIL_GET_AFTER_INFUSE=0") != NULL) {
        g_fail_get_after_infuse = 0;
        g_fail_next_get_eio = 0;
        g_fail_get_target_pid = 0;
        slog2f(g_slog_buf, 204, SLOG2_INFO,
               "pump_rm: cleared GET_PUMP EIO fault arm (by pid=%d)", (int)pid);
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
    case DCMD_MED_GET_PUMP:
        pthread_mutex_lock(&g_lock);
        if (g_fail_next_get_eio &&
            (g_fail_get_target_pid == 0 || ctp->info.pid == g_fail_get_target_pid)) {
            pid_t caller = ctp->info.pid;
            g_fail_next_get_eio = 0;
            g_fail_get_target_pid = 0;
            pthread_mutex_unlock(&g_lock);
            slog2f(g_slog_buf, 205, SLOG2_WARNING,
                   "pump_rm: injected one-shot EIO on DCMD_MED_GET_PUMP for caller pid=%d",
                   (int)caller);
            return EIO;
        }
        memcpy(data, &g_pump, sizeof(g_pump));
        pthread_mutex_unlock(&g_lock);
        nbytes = (int)sizeof(g_pump);
        break;

    case DCMD_MED_CANCEL_GEN: {
        pid_t caller_pid = 0;
        uid_t caller_uid = 0;
        if (verify_authorized_writer(ctp, &caller_pid, &caller_uid) != EOK) {
            pthread_mutex_lock(&g_lock);
            g_pump.auth_reject_count++;
            pthread_mutex_unlock(&g_lock);
            char d[120];
            snprintf(d, sizeof(d), "Blocked unauthorized DCMD_MED_CANCEL_GEN from pid=%d uid=%u",
                     (int)caller_pid, (unsigned)caller_uid);
            slog2f(g_slog_buf, 201, SLOG2_ERROR, "%s", d);
            audit_log("AUTH_DENY", d);
            return EACCES;
        }
        uint32_t cancel_gen = *(uint32_t *)data;
        uint32_t reverted = 0;
        uint32_t cseq = 0;
        uint32_t active_g = 0;
        uint32_t cur_mode = 0;

        pthread_mutex_lock(&g_lock);
        if (cancel_gen > g_pump.active_gen) {
            g_pump.active_gen = cancel_gen;
        }
        active_g = g_pump.active_gen;
        if (g_pump.mode == PUMP_MODE_INFUSING && g_pump.last_applied_gen <= g_pump.active_gen) {
            g_pump.mode = PUMP_MODE_KVO_SAFE;
            g_pump.commanded_ml_hr = MED_PUMP_KVO_ML_HR;
            g_pump.actual_ml_hr = MED_PUMP_KVO_ML_HR;
            g_pump.last_writer_pid = (int32_t)caller_pid;
            g_pump.last_applied_gen = g_pump.active_gen;
            g_pump.kvo_transition_count++;
            snprintf(g_pump.last_reason, sizeof(g_pump.last_reason),
                     "CANCEL_GEN %u -> KVO_SAFE", cancel_gen);
            g_kvo_cmd_count++;
            g_cmd_seq++;
            cseq = g_cmd_seq;
            reverted = 1;
        }
        cur_mode = g_pump.mode;
        pthread_mutex_unlock(&g_lock);

        if (reverted) {
            slog2f(g_slog_buf, 202, SLOG2_WARNING,
                   "PUMP_CMD seq=%u gen=%u mode=KVO_SAFE rate=%.1f pid=%d reason=CANCEL_GEN %u -> KVO_SAFE",
                   cseq, active_g, MED_PUMP_KVO_ML_HR, (int)caller_pid, cancel_gen);
        }
        slog2f(g_slog_buf, 203, SLOG2_INFO,
               "PUMP_CANCEL cancel_gen=%u active_gen=%u reverted=%u mode=%u pid=%d",
               cancel_gen, active_g, reverted, cur_mode, (int)caller_pid);
        break;
    }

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

        med_pump_cmd_t cmd_copy;
        memcpy(&cmd_copy, data, sizeof(cmd_copy));
        cmd_copy.reason[sizeof(cmd_copy.reason) - 1] = '\0';

        if (cmd_copy.requested_mode > PUMP_MODE_ESTOP) {
            return EINVAL;
        }
        /* Reject NaN, +/-Inf, negative, and >25.0 mL/h values */
        if (!(cmd_copy.requested_ml_hr >= MED_PUMP_MIN_ML_HR &&
              cmd_copy.requested_ml_hr <= MED_PUMP_MAX_ML_HR)) {
            pthread_mutex_lock(&g_lock);
            g_pump.clamp_reject_count++;
            snprintf(g_pump.last_reason, sizeof(g_pump.last_reason),
                     "CLAMP REJECT: %.1f mL/h exceeds %.1f mL/h safety ceiling",
                     cmd_copy.requested_ml_hr, MED_PUMP_MAX_ML_HR);
            char r_copy[96];
            snprintf(r_copy, sizeof(r_copy), "%s", g_pump.last_reason);
            pthread_mutex_unlock(&g_lock);
            audit_log("CLAMP_BLOCK", r_copy);
            return EINVAL;
        }

        /* Every INFUSING command MUST carry a non-zero generation and non-zero deadline */
        if (cmd_copy.requested_mode == PUMP_MODE_INFUSING) {
            if (cmd_copy.request_gen == 0 || cmd_copy.deadline_ns == 0) {
                slog2f(g_slog_buf, 203, SLOG2_WARNING,
                       "PUMP_REJECT gen=%u reason=MISSING_GEN_OR_DEADLINE pid=%d",
                       cmd_copy.request_gen, (int)caller_pid);
                return EINVAL;
            }
            uint32_t delay_ms = 0;
            pthread_mutex_lock(&g_lock);
            if (g_delay_next_infuse_ms > 0) {
                delay_ms = g_delay_next_infuse_ms;
                g_delay_next_infuse_ms = 0;
            }
            pthread_mutex_unlock(&g_lock);
            if (delay_ms > 0) {
                slog2f(g_slog_buf, 204, SLOG2_WARNING,
                       "pump_rm: delaying INFUSING gen=%u by %u ms before apply-point check",
                       cmd_copy.request_gen, delay_ms);
                usleep((useconds_t)delay_ms * 1000U);
            }
        }

        pthread_mutex_lock(&g_lock);

        /* Apply-point deadline and strict monotonic generation guards for INFUSING.
         * KVO_SAFE and ESTOP are safety fallbacks and are NEVER rejected for expiry/gen. */
        if (cmd_copy.requested_mode == PUMP_MODE_INFUSING) {
            uint64_t now_ns = 0;
            if (monotonic_ns(&now_ns) != 0) {
                pthread_mutex_unlock(&g_lock);
                slog2f(g_slog_buf, 203, SLOG2_ERROR,
                       "PUMP_REJECT gen=%u reason=CLOCK_ERR pid=%d",
                       cmd_copy.request_gen, (int)caller_pid);
                return EIO;
            }
            if (now_ns > cmd_copy.deadline_ns) {
                pthread_mutex_unlock(&g_lock);
                slog2f(g_slog_buf, 203, SLOG2_WARNING,
                       "PUMP_REJECT gen=%u reason=EXPIRED pid=%d",
                       cmd_copy.request_gen, (int)caller_pid);
                return ETIMEDOUT;
            }
            if (cmd_copy.request_gen <= g_pump.active_gen ||
                cmd_copy.request_gen <= g_pump.last_applied_gen) {
                uint32_t active_g = g_pump.active_gen;
                uint32_t last_g = g_pump.last_applied_gen;
                pthread_mutex_unlock(&g_lock);
                slog2f(g_slog_buf, 203, SLOG2_WARNING,
                       "PUMP_REJECT gen=%u reason=STALE_GEN active_gen=%u last_gen=%u pid=%d",
                       cmd_copy.request_gen, active_g, last_g, (int)caller_pid);
                return ESTALE;
            }
        } else if (cmd_copy.request_gen > g_pump.active_gen) {
            /* Safety fallback with newer generation advances floor to invalidate older INFUSING */
            g_pump.active_gen = cmd_copy.request_gen;
        }

        uint32_t prev_mode = g_pump.mode;
        g_pump.mode = cmd_copy.requested_mode;
        g_pump.commanded_ml_hr = cmd_copy.requested_ml_hr;
        g_pump.last_writer_pid = (int32_t)caller_pid;
        if (cmd_copy.request_gen > g_pump.last_applied_gen) {
            g_pump.last_applied_gen = cmd_copy.request_gen;
        }
        snprintf(g_pump.last_reason, sizeof(g_pump.last_reason), "%s", cmd_copy.reason);

        if (cmd_copy.requested_mode == PUMP_MODE_ESTOP) {
            g_pump.actual_ml_hr = 0.0f;
            if (prev_mode != PUMP_MODE_ESTOP) g_pump.estop_count++;
        } else if (cmd_copy.requested_mode == PUMP_MODE_KVO_SAFE) {
            g_pump.actual_ml_hr = MED_PUMP_KVO_ML_HR;
            if (prev_mode != PUMP_MODE_KVO_SAFE) g_pump.kvo_transition_count++;
            g_kvo_cmd_count++;
        } else {
            g_pump.actual_ml_hr = cmd_copy.requested_ml_hr;
            g_infuse_cmd_count++;
            if (g_fail_get_after_infuse) {
                g_fail_get_after_infuse = 0;
                g_fail_next_get_eio = 1;
                g_fail_get_target_pid = caller_pid;
            }
        }
        g_cmd_seq++;
        uint32_t cseq = g_cmd_seq;
        uint32_t cgen = cmd_copy.request_gen;
        float arate = g_pump.actual_ml_hr;
        uint32_t amode = g_pump.mode;
        char creason[96];
        snprintf(creason, sizeof(creason), "%s", g_pump.last_reason);
        pthread_mutex_unlock(&g_lock);
        {
            static const char *kModeStrs[] = { "INFUSING", "KVO_SAFE", "ESTOP" };
            const char *ms = (amode <= PUMP_MODE_ESTOP) ? kModeStrs[amode] : "UNKNOWN";
            slog2f(g_slog_buf, 202, SLOG2_INFO,
                   "PUMP_CMD seq=%u gen=%u mode=%s rate=%.1f pid=%d reason=%s",
                   cseq, cgen, ms, arate, (int)caller_pid, creason);
        }
        nbytes = (int)sizeof(cmd_copy);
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

    /* Boot safe in KVO_SAFE (1.0 mL/h); never start in nominal INFUSING on restart */
    memset(&g_pump, 0, sizeof(g_pump));
    g_pump.mode = PUMP_MODE_KVO_SAFE;
    g_pump.commanded_ml_hr = MED_PUMP_KVO_ML_HR;
    g_pump.actual_ml_hr = MED_PUMP_KVO_ML_HR;
    g_pump.pump_pid = (int32_t)getpid();
    snprintf(g_pump.last_reason, sizeof(g_pump.last_reason),
             "Pump initialized in KVO_SAFE awaiting safety supervisor");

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
    ifuncs.write = io_write;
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
    if (pulse_code == -1 || coid == -1) {
        perror("pump_rm: pulse_attach/message_connect");
        return EXIT_FAILURE;
    }
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, SIGEV_PULSE_PRIO_INHERIT, pulse_code, 0);
    timer_t tid;
    if (timer_create(CLOCK_MONOTONIC, &ev, &tid) == -1) {
        perror("pump_rm: timer_create");
        return EXIT_FAILURE;
    }
    struct itimerspec its = { .it_value = {0, 200000000L}, .it_interval = {0, 200000000L} };
    if (timer_settime(tid, 0, &its, NULL) == -1) {
        perror("pump_rm: timer_settime");
        return EXIT_FAILURE;
    }

    slog2f(g_slog_buf, 200, SLOG2_INFO, "pump_rm started safe (KVO_SAFE) pid=%d path=%s", getpid(), MED_PATH_PUMP);
    printf("[pump_rm] mounted %s in KVO_SAFE (pid=%d, mode=0644, hard_max=%.1f mL/h)\n",
           MED_PATH_PUMP, getpid(), MED_PUMP_MAX_ML_HR);
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) break;
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
