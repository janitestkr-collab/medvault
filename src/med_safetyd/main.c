/*
 * med_safetyd — QNX OS 8.0 Safety Interlock Supervisor
 *
 * Concurrency & Restart Safety Design (see docs/concurrency-state-machine.md):
 * - watchdog_thread (SCHED_FIFO priority 30): Sole owner of g_vitals_fd and
 *   g_pump_fd, sole actuator writer, and single nominal-return authority.
 *   1. Atomic cancel-vs-commit decision under g_lock (audit I/O moved out of
 *      the critical section to async audit_worker_thread).
 *   2. Unified single desired-mode reconciliation per tick against verified
 *      pump state; ALL INFUSING commands (operator reset AND auto-resume) carry
 *      strict monotonic non-zero request_gen and CLOCK_MONOTONIC deadline_ns,
 *      with immediate DCMD_MED_CANCEL_GEN + KVO_SAFE verification on any error.
 *   3. Bounded open()/devctl() timeouts for vitals and pump plus 1.0 s frozen-
 *      sequence detection (STALE_KVO) so unresponsive or stalled sensors force
 *      KVO_SAFE; watchdog_thread never blocks on /dev/med/blackbox or access().
 *   4. Restart safety: persists reset_hold_kvo to /data/medvault/etc/safety_latch.state
 *      and resynchronizes g_pump_cmd_gen from pump_rm's active_gen/last_applied_gen
 *      on startup and on pump PID changes.
 * - audit_worker_thread (SCHED_RR priority 9): Drains in-memory audit queue to
 *   /dev/med/blackbox and refreshes audit-chain status + secpol file status.
 * - advisor_poll_thread (SCHED_RR priority 10): Queries read-only med_advisor
 *   snapshots with 250 ms TimerTimeout() != -1 check.
 * - main thread: Serves snapshots via 64-bit rcvid_t, detaches _PULSE_CODE_DISCONNECT
 *   connections, and serializes per-ID MED_MSG_RESET_NORMAL via CLOCK_MONOTONIC g_reset_cv.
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
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include <time.h>
#include <unistd.h>

#include "medvault_ipc.h"

#define RESET_DEADLINE_NS       2000000000ULL /* 2.0 s apply-point & IPC deadline */
#define RESET_OUTER_WAIT_NS     4500000000ULL /* 4.5 s outer wait for serialized KVO recovery */
#define AUTO_RESUME_DEADLINE_NS 1500000000ULL /* 1.5 s deadline for automatic nominal resume */
#define KVO_RECOVERY_TIMEOUT_NS 1500000000ULL /* 1.5 s per KVO cancel/verify IPC */
#define VITALS_IO_TIMEOUT_NS     350000000ULL /* 350 ms per vitals open/devctl */
#define PUMP_POLL_TIMEOUT_NS     500000000ULL /* 500 ms per regular pump GET */
#define VITALS_STALE_NS         1000000000ULL /* 1.0 s without seq advance -> STALE_KVO */

#define LATCH_STATE_PATH        "/data/medvault/etc/safety_latch.state"
#define LATCH_STATE_TMP_PATH    "/data/medvault/etc/safety_latch.state.tmp"
#define AUDIT_QUEUE_CAP         64

typedef enum {
    REQ_NONE = 0,
    REQ_PENDING,
    REQ_RUNNING,
    REQ_CANCELLED,
    REQ_SUCCEEDED,
    REQ_FAILED
} req_state_t;

typedef struct {
    char etype[24];
    char detail[128];
} queued_audit_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_reset_cv;

static pthread_mutex_t g_audit_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_audit_q_cv;
static queued_audit_t  g_audit_q[AUDIT_QUEUE_CAP];
static int             g_audit_head = 0;
static int             g_audit_tail = 0;
static int             g_audit_count = 0;

/* Cached off-loop status updated by audit_worker_thread */
static med_audit_status_t g_cached_bb;
static uint32_t           g_cached_secpol = 0;

static med_system_snapshot_t g_snap;
static med_advisory_t g_latest_adv;
static slog2_buffer_t g_slog_buf = NULL;

/* Exclusively owned by watchdog_thread */
static int      g_vitals_fd = -1;
static int      g_pump_fd = -1;
static uint32_t g_pump_cmd_gen = 0;

/* Per-ID atomic reset state machine (protected by g_lock + g_reset_cv) */
static uint32_t    g_next_req_id = 0;
static uint32_t    g_req_id = 0;
static uint32_t    g_pending_req_id = 0;
static uint32_t    g_wd_busy_req_id = 0;
static uint32_t    g_done_req_id = 0;
static req_state_t g_req_state = REQ_NONE;
static uint64_t    g_req_deadline_ns = 0;
static int         g_done_ok = 0;
static int         g_done_errno = 0;

static int monotonic_ns(uint64_t *out_ns) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    *out_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return 0;
}

static uint32_t next_nonzero_u32(uint32_t *counter) {
    (*counter)++;
    if (*counter == 0) *counter = 1;
    return *counter;
}

static struct timespec ns_to_timespec(uint64_t ns) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ns / 1000000000ULL);
    ts.tv_nsec = (long)(ns % 1000000000ULL);
    return ts;
}

static int is_in_safe_range(const med_vitals_sample_t *vs) {
    return (vs->spo2_pct >= MED_SPO2_MIN_SAFE &&
            vs->heart_rate_bpm >= MED_HR_MIN_SAFE &&
            vs->heart_rate_bpm <= MED_HR_MAX_SAFE);
}

/* Persist reset_hold_kvo across med_safetyd restarts (atomic rename) */
static int load_latch_state(void) {
    FILE *f = fopen(LATCH_STATE_PATH, "r");
    if (!f) return 0;
    int val = 0;
    if (fscanf(f, "%d", &val) != 1) val = 0;
    fclose(f);
    return val ? 1 : 0;
}

static void save_latch_state(int latched) {
    int fd = open(LATCH_STATE_TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    const char *s = latched ? "1\n" : "0\n";
    ssize_t wr = write(fd, s, 2);
    (void)wr;
    fsync(fd);
    close(fd);
    rename(LATCH_STATE_TMP_PATH, LATCH_STATE_PATH);
}

/* Non-blocking audit enqueue so watchdog_thread never stalls on /dev/med/blackbox */
static void enqueue_audit(const char *etype, const char *detail) {
    pthread_mutex_lock(&g_audit_q_lock);
    if (g_audit_count < AUDIT_QUEUE_CAP) {
        snprintf(g_audit_q[g_audit_tail].etype, sizeof(g_audit_q[g_audit_tail].etype), "%s", etype);
        snprintf(g_audit_q[g_audit_tail].detail, sizeof(g_audit_q[g_audit_tail].detail), "%s", detail);
        g_audit_tail = (g_audit_tail + 1) % AUDIT_QUEUE_CAP;
        g_audit_count++;
        pthread_cond_signal(&g_audit_q_cv);
    }
    pthread_mutex_unlock(&g_audit_q_lock);
}

static void *audit_worker_thread(void *arg) {
    (void)arg;
    struct sched_param sp;
    sp.sched_priority = 9;
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);

    int bb_fd = -1;
    uint64_t last_refresh_ns = 0;
    while (1) {
        queued_audit_t item;
        int has_item = 0;

        pthread_mutex_lock(&g_audit_q_lock);
        if (g_audit_count == 0) {
            uint64_t now_ns = 0;
            if (monotonic_ns(&now_ns) == 0) {
                struct timespec ts = ns_to_timespec(now_ns + 250000000ULL);
                pthread_cond_timedwait(&g_audit_q_cv, &g_audit_q_lock, &ts);
            }
        }
        if (g_audit_count > 0) {
            item = g_audit_q[g_audit_head];
            g_audit_head = (g_audit_head + 1) % AUDIT_QUEUE_CAP;
            g_audit_count--;
            has_item = 1;
        }
        pthread_mutex_unlock(&g_audit_q_lock);

        if (has_item) {
            if (bb_fd < 0) bb_fd = open(MED_PATH_BLACKBOX, O_RDWR);
            if (bb_fd >= 0) {
                med_audit_entry_t e;
                memset(&e, 0, sizeof(e));
                e.source_pid = (int32_t)getpid();
                snprintf(e.event_type, sizeof(e.event_type), "%s", item.etype);
                snprintf(e.detail, sizeof(e.detail), "%s", item.detail);
                if (devctl(bb_fd, DCMD_MED_AUDIT_APPEND, &e, sizeof(e), NULL) != EOK) {
                    close(bb_fd);
                    bb_fd = -1;
                }
            }
        }

        uint64_t now_ns = 0;
        if (monotonic_ns(&now_ns) == 0 && (has_item || now_ns - last_refresh_ns >= 250000000ULL)) {
            last_refresh_ns = now_ns;
            med_audit_status_t st;
            memset(&st, 0, sizeof(st));
            if (bb_fd < 0) bb_fd = open(MED_PATH_BLACKBOX, O_RDWR);
            if (bb_fd >= 0) {
                if (devctl(bb_fd, DCMD_MED_AUDIT_VERIFY, &st, sizeof(st), NULL) != EOK) {
                    close(bb_fd);
                    bb_fd = -1;
                }
            }
            uint32_t sp_ok = (access("/proc/boot/secpol.bin", F_OK) == 0 ||
                              access("/data/medvault/etc/secpol.bin", F_OK) == 0) ? 1U : 0U;
            pthread_mutex_lock(&g_lock);
            g_cached_bb = st;
            g_cached_secpol = sp_ok;
            pthread_mutex_unlock(&g_lock);
        }
    }
    return NULL;
}

static int verify_caller_root(int scoid) {
    struct _client_info *cinfo = NULL;
    if (ConnectClientInfoExt(scoid, &cinfo, 0) != 0 || !cinfo) {
        return EACCES;
    }
    uid_t euid = cinfo->cred.euid;
    ClientInfoExtFree(&cinfo);
    return (euid == 0) ? EOK : EACCES;
}

static int bounded_open(const char *path, int oflag, uint64_t timeout_ns) {
    if (timeout_ns > 0) {
        uint64_t tns = timeout_ns;
        if (TimerTimeout(CLOCK_MONOTONIC,
                         _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                         NULL, &tns, NULL) == -1) {
            errno = EIO;
            return -1;
        }
    }
    return open(path, oflag);
}

static int bounded_devctl(int fd, int dcmd, void *data, size_t len, uint64_t timeout_ns) {
    if (timeout_ns > 0) {
        uint64_t tns = timeout_ns;
        if (TimerTimeout(CLOCK_MONOTONIC,
                         _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                         NULL, &tns, NULL) == -1) {
            return EIO;
        }
    }
    return devctl(fd, dcmd, data, len, NULL);
}

static void bounded_close(int *pfd, uint64_t timeout_ns) {
    if (*pfd < 0) return;
    int fd = *pfd;
    *pfd = -1;
    if (timeout_ns > 0) {
        uint64_t tns = timeout_ns;
        TimerTimeout(CLOCK_MONOTONIC,
                     _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                     NULL, &tns, NULL);
    }
    close(fd);
}

static int read_pump_state(uint64_t timeout_ns, med_pump_state_t *out_ps, int *out_err) {
    if (out_err) *out_err = EOK;
    if (g_pump_fd < 0) {
        g_pump_fd = bounded_open(MED_PATH_PUMP, O_RDWR, timeout_ns);
    }
    if (g_pump_fd < 0) {
        if (out_err) *out_err = errno ? errno : EIO;
        return -1;
    }
    med_pump_state_t ps;
    memset(&ps, 0, sizeof(ps));
    int rc = bounded_devctl(g_pump_fd, DCMD_MED_GET_PUMP, &ps, sizeof(ps), timeout_ns);
    if (rc != EOK) {
        if (rc != ETIMEDOUT) {
            bounded_close(&g_pump_fd, KVO_RECOVERY_TIMEOUT_NS);
        }
        if (out_err) *out_err = rc;
        return -1;
    }
    if (out_ps) *out_ps = ps;
    return 0;
}

static void sync_gen_from_pump(const med_pump_state_t *ps) {
    if (ps->active_gen > g_pump_cmd_gen) g_pump_cmd_gen = ps->active_gen;
    if (ps->last_applied_gen > g_pump_cmd_gen) g_pump_cmd_gen = ps->last_applied_gen;
}

static int verify_pump_mode_gen(uint32_t expected_mode, uint32_t expected_gen,
                                uint32_t min_active_gen, uint64_t timeout_ns,
                                med_pump_state_t *out_ps, int *out_err) {
    med_pump_state_t ps;
    memset(&ps, 0, sizeof(ps));
    if (read_pump_state(timeout_ns, &ps, out_err) != 0) {
        return -1;
    }
    sync_gen_from_pump(&ps);
    if (out_ps) *out_ps = ps;
    if (ps.mode != expected_mode) {
        if (out_err) *out_err = EIO;
        return -1;
    }
    if (expected_gen != 0 && ps.last_applied_gen != expected_gen) {
        if (out_err) *out_err = ESTALE;
        return -1;
    }
    if (min_active_gen != 0 && ps.active_gen < min_active_gen) {
        if (out_err) *out_err = ESTALE;
        return -1;
    }
    return 0;
}

/*
 * Send a generation-tagged pump command and read back pump state to verify both
 * mode and last_applied_gen. Computes remaining budget AFTER open().
 * Returns:
 *   0  : SET and GET verification succeeded
 *  -1  : SET failed or timed out before apply (or expired before sending)
 *  -2  : SET returned EOK, but verification GET failed or mode/gen mismatched
 */
static int command_pump_gen(uint32_t mode, float rate, const char *reason,
                            uint32_t req_gen, uint64_t deadline_ns,
                            med_pump_state_t *out_ps, int *out_err) {
    if (out_err) *out_err = EOK;
    uint64_t now_ns = 0;
    if (deadline_ns != 0) {
        if (monotonic_ns(&now_ns) != 0) {
            if (out_err) *out_err = EIO;
            return -1;
        }
        if (now_ns >= deadline_ns) {
            if (out_err) *out_err = ETIMEDOUT;
            return -1;
        }
    }

    uint64_t open_budget = (deadline_ns != 0) ? (deadline_ns - now_ns) : KVO_RECOVERY_TIMEOUT_NS;
    if (g_pump_fd < 0) {
        g_pump_fd = bounded_open(MED_PATH_PUMP, O_RDWR, open_budget);
    }
    if (g_pump_fd < 0) {
        if (out_err) *out_err = errno ? errno : EIO;
        return -1;
    }

    uint64_t set_budget = KVO_RECOVERY_TIMEOUT_NS;
    if (deadline_ns != 0) {
        if (monotonic_ns(&now_ns) != 0) {
            if (out_err) *out_err = EIO;
            return -1;
        }
        if (now_ns >= deadline_ns) {
            if (out_err) *out_err = ETIMEDOUT;
            return -1;
        }
        set_budget = deadline_ns - now_ns;
    }

    med_pump_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.requested_mode = mode;
    cmd.requested_ml_hr = rate;
    cmd.request_gen = req_gen;
    cmd.deadline_ns = deadline_ns;
    snprintf(cmd.reason, sizeof(cmd.reason), "%s", reason);

    int rc = bounded_devctl(g_pump_fd, DCMD_MED_SET_PUMP, &cmd, sizeof(cmd), set_budget);
    if (rc != EOK) {
        if (rc != ETIMEDOUT) {
            bounded_close(&g_pump_fd, KVO_RECOVERY_TIMEOUT_NS);
        }
        if (out_err) *out_err = rc;
        return -1;
    }

    uint64_t verify_budget = KVO_RECOVERY_TIMEOUT_NS;
    if (deadline_ns != 0) {
        if (monotonic_ns(&now_ns) != 0) {
            if (out_err) *out_err = EIO;
            return -2;
        }
        if (now_ns >= deadline_ns) {
            if (out_err) *out_err = ETIMEDOUT;
            return -2;
        }
        verify_budget = deadline_ns - now_ns;
    }

    int verr = EOK;
    if (verify_pump_mode_gen(mode, req_gen, 0, verify_budget, out_ps, &verr) != 0) {
        if (out_err) *out_err = verr;
        return -2;
    }
    return 0;
}

static int ensure_pump_kvo(const char *reason, med_pump_state_t *out_ps) {
    if (verify_pump_mode_gen(PUMP_MODE_KVO_SAFE, 0, 0, KVO_RECOVERY_TIMEOUT_NS, out_ps, NULL) == 0) {
        return 0;
    }
    uint32_t gen = next_nonzero_u32(&g_pump_cmd_gen);
    return command_pump_gen(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR, reason, gen, 0, out_ps, NULL);
}

/* Cancel a command generation on pump_rm and verify BOTH mode==KVO_SAFE AND active_gen>=cancel_gen */
static int cancel_and_ensure_kvo(uint32_t cancel_gen, const char *reason, med_pump_state_t *out_ps) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (g_pump_fd < 0) {
            g_pump_fd = bounded_open(MED_PATH_PUMP, O_RDWR, KVO_RECOVERY_TIMEOUT_NS);
        }
        if (g_pump_fd >= 0 && cancel_gen != 0) {
            uint32_t cg = cancel_gen;
            int crc = bounded_devctl(g_pump_fd, DCMD_MED_CANCEL_GEN, &cg, sizeof(cg),
                                     KVO_RECOVERY_TIMEOUT_NS);
            if (crc != EOK) {
                close(g_pump_fd);
                g_pump_fd = -1;
            }
        }
        if (verify_pump_mode_gen(PUMP_MODE_KVO_SAFE, 0, cancel_gen,
                                 KVO_RECOVERY_TIMEOUT_NS, out_ps, NULL) == 0) {
            return 0;
        }
        uint32_t kgen = next_nonzero_u32(&g_pump_cmd_gen);
        if (cancel_gen > kgen) {
            g_pump_cmd_gen = cancel_gen;
            kgen = next_nonzero_u32(&g_pump_cmd_gen);
        }
        if (command_pump_gen(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR, reason,
                             kgen, 0, out_ps, NULL) == 0 &&
            verify_pump_mode_gen(PUMP_MODE_KVO_SAFE, 0, cancel_gen,
                                 KVO_RECOVERY_TIMEOUT_NS, out_ps, NULL) == 0) {
            return 0;
        }
        usleep(100000);
    }
    return -1;
}

/* Dedicated low-priority thread so watchdog_thread never waits on med_advisor IPC */
static void *advisor_poll_thread(void *arg) {
    (void)arg;
    struct sched_param sp;
    sp.sched_priority = 10;
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);

    int advisor_coid = -1;
    while (1) {
        med_advisory_t adv;
        memset(&adv, 0, sizeof(adv));
        if (advisor_coid < 0) {
            advisor_coid = name_open(MED_NAME_ADVISOR, 0);
        }
        if (advisor_coid >= 0) {
            med_ctrl_msg_t req = { .type = MED_MSG_GET_SNAPSHOT };
            uint64_t timeout_ns = 250000000ULL; /* Request 250 ms timeout */
            if (TimerTimeout(CLOCK_MONOTONIC,
                             _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                             NULL, &timeout_ns, NULL) != -1) {
                if (MsgSend(advisor_coid, &req, sizeof(req), &adv, sizeof(adv)) == -1) {
                    name_close(advisor_coid);
                    advisor_coid = -1;
                } else {
                    pthread_mutex_lock(&g_lock);
                    g_latest_adv = adv;
                    pthread_mutex_unlock(&g_lock);
                }
            }
        }
        usleep(200000);
    }
    return NULL;
}

static void record_vitals_pid_change(int32_t *last_vitals_pid, int32_t new_pid) {
    if (*last_vitals_pid != 0 && new_pid != 0 && new_pid != *last_vitals_pid) {
        pthread_mutex_lock(&g_lock);
        g_snap.vitals_restarts_seen++;
        pthread_mutex_unlock(&g_lock);
        char msg[120];
        snprintf(msg, sizeof(msg),
                 "Observed new vitals_rm PID (old pid=%d -> new pid=%d)",
                 *last_vitals_pid, new_pid);
        enqueue_audit("VITALS_PID_NEW", msg);
        slog2f(g_slog_buf, 401, SLOG2_INFO, "%s", msg);
    }
    if (new_pid != 0) *last_vitals_pid = new_pid;
}

static void record_pump_pid_change(int32_t *last_pump_pid, int32_t new_pid) {
    if (*last_pump_pid != 0 && new_pid != 0 && new_pid != *last_pump_pid) {
        char msg[120];
        snprintf(msg, sizeof(msg),
                 "Observed new pump_rm PID (old pid=%d -> new pid=%d)",
                 *last_pump_pid, new_pid);
        enqueue_audit("PUMP_PID_NEW", msg);
        slog2f(g_slog_buf, 403, SLOG2_WARNING, "%s", msg);
    }
    if (new_pid != 0) *last_pump_pid = new_pid;
}

static void *watchdog_thread(void *arg) {
    (void)arg;
    struct sched_param sp;
    sp.sched_priority = 30; /* Elevated real-time SCHED_FIFO priority */
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    /* Load persisted KVO latch and synchronize command generation from live pump_rm */
    int reset_hold_kvo = load_latch_state();
    int32_t last_vitals_pid = 0;
    int32_t last_pump_pid = 0;
    int32_t last_prog_pid = 0;
    uint64_t last_prog_seq = 0;
    uint64_t last_prog_ns = 0;
    int last_fault_kind = 0; /* 0=none, 1=offline, 2=stale, 3=hypoxia, 4=latch */
    int cmd_fail_logged = 0;

    {
        med_pump_state_t init_ps;
        memset(&init_ps, 0, sizeof(init_ps));
        if (read_pump_state(PUMP_POLL_TIMEOUT_NS, &init_ps, NULL) == 0) {
            sync_gen_from_pump(&init_ps);
            last_pump_pid = init_ps.pump_pid;
            pthread_mutex_lock(&g_lock);
            g_snap.pump = init_ps;
            g_snap.pump_online = 1U;
            g_snap.reset_hold_kvo = reset_hold_kvo ? 1U : 0U;
            pthread_mutex_unlock(&g_lock);
        }
    }

    if (reset_hold_kvo) {
        enqueue_audit("LATCH_RESTORE",
                      "med_safetyd restored persisted reset_hold_kvo=1 across restart; holding KVO_SAFE");
    }

    while (1) {
        med_vitals_sample_t vs;
        memset(&vs, 0, sizeof(vs));
        int v_ok = 0;
        int vitals_stale = 0;
        med_pump_state_t ps;
        memset(&ps, 0, sizeof(ps));
        int p_ok = 0;

        /* 0. Claim any pending operator reset request BEFORE regular tick polling */
        uint32_t my_id = 0;
        uint64_t req_deadline_ns = 0;
        int pre_cancelled = 0;
        pthread_mutex_lock(&g_lock);
        if (g_pending_req_id != 0 && g_pending_req_id != g_done_req_id) {
            my_id = g_pending_req_id;
            req_deadline_ns = g_req_deadline_ns;
            g_wd_busy_req_id = my_id;
            if (g_req_state == REQ_CANCELLED) {
                pre_cancelled = 1;
            } else {
                g_req_state = REQ_RUNNING;
            }
        }
        pthread_mutex_unlock(&g_lock);

        if (my_id != 0) {
            uint64_t now_ns = 0;
            int clk_ok = (monotonic_ns(&now_ns) == 0);
            if (pre_cancelled || !clk_ok || now_ns >= req_deadline_ns) {
                /* Even if expired/cancelled before service, latch KVO_SAFE & verify pump */
                reset_hold_kvo = 1;
                save_latch_state(1);
                int kvo_ok = (ensure_pump_kvo("RESET_EXPIRED: expired/cancelled before service -> KVO_SAFE",
                                              &ps) == 0);
                p_ok = kvo_ok;
                /* Read vitals independently so snapshot does not falsely mark online sensor offline */
                if (g_vitals_fd < 0) g_vitals_fd = bounded_open(MED_PATH_VITALS, O_RDWR, VITALS_IO_TIMEOUT_NS);
                if (g_vitals_fd >= 0 &&
                    bounded_devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &vs, sizeof(vs), VITALS_IO_TIMEOUT_NS) == EOK) {
                    v_ok = 1;
                }
                pthread_mutex_lock(&g_lock);
                if (g_pending_req_id == my_id) g_pending_req_id = 0;
                if (g_req_state != REQ_CANCELLED) g_req_state = REQ_FAILED;
                g_done_req_id = my_id;
                g_done_ok = 0;
                g_done_errno = clk_ok ? ETIMEDOUT : EIO;
                g_wd_busy_req_id = 0;
                g_snap.reset_hold_kvo = 1U;
                g_snap.pump_online = p_ok ? 1U : 0U;
                if (p_ok) g_snap.pump = ps;
                g_snap.vitals_online = v_ok ? 1U : 0U;
                if (v_ok) g_snap.vitals = vs;
                pthread_cond_broadcast(&g_reset_cv);
                pthread_mutex_unlock(&g_lock);

                enqueue_audit(kvo_ok ? "RESET_DENY" : "CMD_FAIL",
                              kvo_ok ? "MED_MSG_RESET_NORMAL expired/cancelled before service; KVO_SAFE latched"
                                     : "MED_MSG_RESET_NORMAL expired/cancelled; KVO_SAFE verify failed");
            } else {
                /* Step 1: Clear synthetic fault flags on /dev/med/vitals and verify readback */
                if (g_vitals_fd < 0) {
                    g_vitals_fd = bounded_open(MED_PATH_VITALS, O_RDWR, VITALS_IO_TIMEOUT_NS);
                }
                int r1 = EIO, r2 = EIO, r3 = EIO;
                med_vitals_sample_t chk;
                memset(&chk, 0, sizeof(chk));
                int clear_verified = 0;
                if (g_vitals_fd >= 0) {
                    int32_t z = 0;
                    r1 = bounded_devctl(g_vitals_fd, DCMD_MED_SET_HYPOXIA, &z, sizeof(z), VITALS_IO_TIMEOUT_NS);
                    r2 = bounded_devctl(g_vitals_fd, DCMD_MED_SET_DRIFT, &z, sizeof(z), VITALS_IO_TIMEOUT_NS);
                    r3 = bounded_devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &chk, sizeof(chk), VITALS_IO_TIMEOUT_NS);
                    if (r3 == EOK) {
                        vs = chk;
                        v_ok = 1;
                        record_vitals_pid_change(&last_vitals_pid, chk.vitals_pid);
                    }
                    if (r1 == EOK && r2 == EOK && r3 == EOK &&
                        chk.hypoxia_injected == 0 && chk.drift_injected == 0) {
                        clear_verified = 1;
                    } else if (r1 != EOK || r2 != EOK || r3 != EOK) {
                        close(g_vitals_fd);
                        g_vitals_fd = -1;
                    }
                }

                if (!clear_verified) {
                    reset_hold_kvo = 1;
                    save_latch_state(1);
                    int kvo_ok = (ensure_pump_kvo("RESET_FAIL: sensor clear/verify failed -> KVO_SAFE latched",
                                                  &ps) == 0);
                    p_ok = kvo_ok;
                    pthread_mutex_lock(&g_lock);
                    if (g_pending_req_id == my_id) g_pending_req_id = 0;
                    if (g_req_state != REQ_CANCELLED) g_req_state = REQ_FAILED;
                    g_done_req_id = my_id;
                    g_done_ok = 0;
                    g_done_errno = EIO;
                    g_wd_busy_req_id = 0;
                    g_snap.reset_hold_kvo = 1U;
                    g_snap.pump_online = p_ok ? 1U : 0U;
                    if (p_ok) g_snap.pump = ps;
                    g_snap.vitals_online = v_ok ? 1U : 0U;
                    if (v_ok) g_snap.vitals = vs;
                    pthread_cond_broadcast(&g_reset_cv);
                    pthread_mutex_unlock(&g_lock);

                    char detail[128];
                    snprintf(detail, sizeof(detail),
                             "MED_MSG_RESET_NORMAL failed sensor verify (r_hyp=%d r_drf=%d r_get=%d); %s",
                             r1, r2, r3, kvo_ok ? "KVO_SAFE latched" : "KVO verify failed");
                    enqueue_audit(kvo_ok ? "RESET_DENY" : "CMD_FAIL", detail);
                } else {
                    /* Step 2: Require a fresh post-clear sample (seq > chk.seq) in safe range */
                    int fresh_ok = 0;
                    int fresh_io_err = 0;
                    med_vitals_sample_t fresh;
                    memset(&fresh, 0, sizeof(fresh));
                    for (int iter = 0; iter < 10; ++iter) {
                        if (monotonic_ns(&now_ns) != 0 || now_ns >= req_deadline_ns) break;
                        usleep(50000);
                        if (g_vitals_fd < 0) break;
                        int rf = bounded_devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &fresh,
                                                sizeof(fresh), VITALS_IO_TIMEOUT_NS);
                        if (rf != EOK) {
                            close(g_vitals_fd);
                            g_vitals_fd = -1;
                            fresh_io_err = 1;
                            v_ok = 0;
                            break;
                        }
                        vs = fresh;
                        v_ok = 1;
                        record_vitals_pid_change(&last_vitals_pid, fresh.vitals_pid);
                        if (fresh.vitals_pid != 0 &&
                            (fresh.vitals_pid != chk.vitals_pid || fresh.seq > chk.seq)) {
                            fresh_ok = 1;
                            last_prog_pid = fresh.vitals_pid;
                            last_prog_seq = fresh.seq;
                            if (monotonic_ns(&last_prog_ns) != 0) last_prog_ns = 0;
                            break;
                        }
                    }

                    pthread_mutex_lock(&g_lock);
                    int still_valid = (g_req_state == REQ_RUNNING && g_req_id == my_id &&
                                       monotonic_ns(&now_ns) == 0 && now_ns < req_deadline_ns);
                    pthread_mutex_unlock(&g_lock);

                    if (!still_valid || !fresh_ok || fresh_io_err ||
                        fresh.hypoxia_injected != 0 || fresh.drift_injected != 0 ||
                        !is_in_safe_range(&fresh)) {
                        reset_hold_kvo = 1;
                        save_latch_state(1);
                        int kvo_ok = (ensure_pump_kvo("RESET_FAIL: post-clear sample unverified -> KVO_SAFE latched",
                                                      &ps) == 0);
                        p_ok = kvo_ok;
                        int fail_err = !still_valid ? ETIMEDOUT : EIO;
                        pthread_mutex_lock(&g_lock);
                        if (g_pending_req_id == my_id) g_pending_req_id = 0;
                        if (g_req_state != REQ_CANCELLED) g_req_state = REQ_FAILED;
                        g_done_req_id = my_id;
                        g_done_ok = 0;
                        g_done_errno = fail_err;
                        g_wd_busy_req_id = 0;
                        g_snap.reset_hold_kvo = 1U;
                        g_snap.pump_online = p_ok ? 1U : 0U;
                        if (p_ok) g_snap.pump = ps;
                        g_snap.vitals_online = v_ok ? 1U : 0U;
                        if (v_ok) g_snap.vitals = vs;
                        pthread_cond_broadcast(&g_reset_cv);
                        pthread_mutex_unlock(&g_lock);

                        enqueue_audit(kvo_ok ? "RESET_DENY" : "CMD_FAIL",
                                      kvo_ok ? "MED_MSG_RESET_NORMAL failed fresh post-clear sample verify; KVO_SAFE latched"
                                             : "MED_MSG_RESET_NORMAL failed post-clear verify; KVO verification failed");
                    } else {
                        /* Step 3: Generation-tagged, deadline-bounded INFUSING command & readback.
                         * Resync gen from live pump first in case pump_rm restarted. */
                        med_pump_state_t pre_ps;
                        if (read_pump_state(PUMP_POLL_TIMEOUT_NS, &pre_ps, NULL) == 0) {
                            sync_gen_from_pump(&pre_ps);
                            record_pump_pid_change(&last_pump_pid, pre_ps.pump_pid);
                        }
                        uint32_t cmd_gen = next_nonzero_u32(&g_pump_cmd_gen);
                        int perr = EOK;
                        med_pump_state_t verified_ps;
                        memset(&verified_ps, 0, sizeof(verified_ps));

                        int prc = command_pump_gen(PUMP_MODE_INFUSING, MED_PUMP_DEFAULT_ML_HR,
                                                   "Operator reset verified on nominal vitals",
                                                   cmd_gen, req_deadline_ns, &verified_ps, &perr);

                        /* ATOMIC CANCEL-VS-COMMIT DECISION UNDER SINGLE g_lock */
                        int committed = 0;
                        int cancelled_or_late = 0;
                        pthread_mutex_lock(&g_lock);
                        int clk2_ok = (monotonic_ns(&now_ns) == 0);
                        cancelled_or_late = (g_req_state != REQ_RUNNING || g_req_id != my_id ||
                                             !clk2_ok || now_ns > req_deadline_ns);
                        if (prc == 0 && !cancelled_or_late) {
                            committed = 1;
                            reset_hold_kvo = 0;
                            last_fault_kind = 0;
                            cmd_fail_logged = 0;
                            ps = verified_ps;
                            p_ok = 1;
                            if (g_pending_req_id == my_id) g_pending_req_id = 0;
                            g_req_state = REQ_SUCCEEDED;
                            g_done_req_id = my_id;
                            g_done_ok = 1;
                            g_done_errno = EOK;
                            g_wd_busy_req_id = 0;
                            g_snap.reset_hold_kvo = 0U;
                            g_snap.pump_online = 1U;
                            g_snap.pump = verified_ps;
                            g_snap.vitals_online = 1U;
                            g_snap.vitals = vs;
                            pthread_cond_broadcast(&g_reset_cv);
                        } else {
                            reset_hold_kvo = 1;
                            g_snap.reset_hold_kvo = 1U;
                        }
                        pthread_mutex_unlock(&g_lock);

                        if (committed) {
                            save_latch_state(0);
                            record_pump_pid_change(&last_pump_pid, verified_ps.pump_pid);
                            enqueue_audit("RESET",
                                          "Operator cleared synthetic faults and watchdog verified nominal infusion");
                        } else {
                            /* Cancel cmd_gen and restore/verify KVO_SAFE BEFORE waking main() */
                            save_latch_state(1);
                            int fail_err = (perr == ETIMEDOUT || cancelled_or_late) ? ETIMEDOUT : EIO;
                            int kvo_ok = (cancel_and_ensure_kvo(
                                cmd_gen,
                                "RESET_ABORT: cancelled/unverified -> KVO_SAFE latched",
                                &ps) == 0);
                            p_ok = kvo_ok;
                            if (p_ok) record_pump_pid_change(&last_pump_pid, ps.pump_pid);

                            pthread_mutex_lock(&g_lock);
                            if (g_pending_req_id == my_id) g_pending_req_id = 0;
                            if (g_req_state != REQ_CANCELLED) g_req_state = REQ_FAILED;
                            g_done_req_id = my_id;
                            g_done_ok = 0;
                            g_done_errno = fail_err;
                            g_wd_busy_req_id = 0;
                            g_snap.reset_hold_kvo = 1U;
                            g_snap.pump_online = p_ok ? 1U : 0U;
                            if (p_ok) g_snap.pump = ps;
                            g_snap.vitals_online = v_ok ? 1U : 0U;
                            if (v_ok) g_snap.vitals = vs;
                            pthread_cond_broadcast(&g_reset_cv);
                            pthread_mutex_unlock(&g_lock);

                            char detail[128];
                            snprintf(detail, sizeof(detail),
                                     "MED_MSG_RESET_NORMAL aborted (prc=%d err=%d gen=%u); %s",
                                     prc, fail_err, cmd_gen,
                                     kvo_ok ? "KVO_SAFE verified and latched"
                                            : "KVO recovery unconfirmed, retrying");
                            enqueue_audit(kvo_ok ? "RESET_DENY" : "CMD_FAIL", detail);
                        }
                    }
                }
            }
        } else {
            /* 1. Regular supervision cycle: bounded vitals read + frozen-seq check.
             * On ETIMEDOUT (e.g. SIGSTOP-hung vitals_rm), keep g_vitals_fd open so we do not
             * block in close() (_IO_CLOSE) or open() path-redirect; only close on disconnect/IO err. */
            if (g_vitals_fd < 0) {
                g_vitals_fd = bounded_open(MED_PATH_VITALS, O_RDWR, VITALS_IO_TIMEOUT_NS);
            }
            if (g_vitals_fd >= 0) {
                int vrc = bounded_devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &vs, sizeof(vs),
                                         VITALS_IO_TIMEOUT_NS);
                if (vrc == EOK) {
                    v_ok = 1;
                } else if (vrc != ETIMEDOUT) {
                    bounded_close(&g_vitals_fd, VITALS_IO_TIMEOUT_NS);
                }
            }

            uint64_t now_ns = 0;
            int clk_ok = (monotonic_ns(&now_ns) == 0);
            if (v_ok) {
                record_vitals_pid_change(&last_vitals_pid, vs.vitals_pid);
                if (last_prog_pid == 0 || vs.vitals_pid != last_prog_pid || vs.seq != last_prog_seq) {
                    last_prog_pid = vs.vitals_pid;
                    last_prog_seq = vs.seq;
                    last_prog_ns = clk_ok ? now_ns : 0;
                } else if (!clk_ok || (now_ns - last_prog_ns) >= VITALS_STALE_NS) {
                    vitals_stale = 1;
                }
            }

            /* 2. Read current pump state and resync generation on startup or pump restart */
            p_ok = (read_pump_state(PUMP_POLL_TIMEOUT_NS, &ps, NULL) == 0);
            if (p_ok) {
                sync_gen_from_pump(&ps);
                record_pump_pid_change(&last_pump_pid, ps.pump_pid);
            }

            /* 3. Unified single desired-mode reconciliation per tick */
            int in_range = v_ok && !vitals_stale && is_in_safe_range(&vs);
            int safe_to_infuse = (clk_ok && in_range && !reset_hold_kvo);
            uint32_t desired_mode = safe_to_infuse ? PUMP_MODE_INFUSING : PUMP_MODE_KVO_SAFE;

            if (desired_mode == PUMP_MODE_KVO_SAFE) {
                int fault_kind = !v_ok ? 1 : (vitals_stale ? 2 : (reset_hold_kvo ? 4 : 3));
                if (!p_ok || ps.mode != PUMP_MODE_KVO_SAFE) {
                    char rsn[64];
                    if (fault_kind == 1) {
                        snprintf(rsn, sizeof(rsn), "INTERLOCK: /dev/med/vitals offline -> KVO Safe Mode");
                    } else if (fault_kind == 2) {
                        snprintf(rsn, sizeof(rsn), "INTERLOCK: /dev/med/vitals seq stalled -> KVO Safe Mode");
                    } else if (fault_kind == 4) {
                        snprintf(rsn, sizeof(rsn), "RESET_HOLD: KVO_SAFE latched until reset verifies");
                    } else {
                        snprintf(rsn, sizeof(rsn), "INTERLOCK: SpO2 %d%% / HR %d -> KVO Safe Mode",
                                 vs.spo2_pct, vs.heart_rate_bpm);
                    }
                    uint32_t kgen = next_nonzero_u32(&g_pump_cmd_gen);
                    if (command_pump_gen(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR, rsn,
                                         kgen, 0, &ps, NULL) == 0) {
                        p_ok = 1;
                        cmd_fail_logged = 0;
                        if (last_fault_kind != fault_kind) {
                            last_fault_kind = fault_kind;
                            if (fault_kind == 1) {
                                enqueue_audit("FAULT_KVO",
                                              "vitals_rm channel closed/unresponsive; verified pump in KVO_SAFE (1.0 mL/h)");
                                slog2f(g_slog_buf, 400, SLOG2_CRITICAL,
                                       "med_safetyd: vitals_rm offline/unresponsive -> verified KVO_SAFE");
                            } else if (fault_kind == 2) {
                                enqueue_audit("STALE_KVO",
                                              "vitals_rm seq stalled (>=1.0s); verified pump in KVO_SAFE (1.0 mL/h)");
                                slog2f(g_slog_buf, 404, SLOG2_CRITICAL,
                                       "med_safetyd: vitals_rm seq stalled -> verified KVO_SAFE");
                            } else if (fault_kind == 3) {
                                enqueue_audit("HYPOXIA_KVO", rsn);
                            }
                        }
                    } else {
                        p_ok = 0;
                        if (!cmd_fail_logged) {
                            cmd_fail_logged = 1;
                            enqueue_audit("CMD_FAIL",
                                          "KVO_SAFE command/verify to /dev/med/pump failed; pump state unknown, retrying");
                        }
                    }
                } else {
                    /* Pump already verified in KVO_SAFE; ensure first fault transition is logged */
                    cmd_fail_logged = 0;
                    if (last_fault_kind == 0 && fault_kind != 4) {
                        last_fault_kind = fault_kind;
                        if (fault_kind == 1) {
                            enqueue_audit("FAULT_KVO", "vitals_rm offline; confirmed pump in KVO_SAFE (1.0 mL/h)");
                        } else if (fault_kind == 2) {
                            enqueue_audit("STALE_KVO", "vitals_rm seq stalled; confirmed pump in KVO_SAFE (1.0 mL/h)");
                        } else if (fault_kind == 3) {
                            char rsn[64];
                            snprintf(rsn, sizeof(rsn), "INTERLOCK: SpO2 %d%% / HR %d -> KVO Safe Mode",
                                     vs.spo2_pct, vs.heart_rate_bpm);
                            enqueue_audit("HYPOXIA_KVO", rsn);
                        }
                    }
                }
            } else {
                /* desired_mode == PUMP_MODE_INFUSING (no latch, live fresh in-range vitals) */
                if (!p_ok || ps.mode != PUMP_MODE_INFUSING) {
                    const char *rsn = (last_fault_kind == 1)
                        ? "vitals_rm reconnected; nominal infusion resumed"
                        : ((last_fault_kind == 3)
                            ? "Synthetic vitals returned to nominal range; infusion resumed"
                            : "Nominal infusion verified on healthy vitals");
                    uint32_t igen = next_nonzero_u32(&g_pump_cmd_gen);
                    uint64_t auto_dl = now_ns + AUTO_RESUME_DEADLINE_NS;
                    int perr = EOK;
                    int prc = command_pump_gen(PUMP_MODE_INFUSING, MED_PUMP_DEFAULT_ML_HR, rsn,
                                               igen, auto_dl, &ps, &perr);
                    if (prc == 0) {
                        p_ok = 1;
                        cmd_fail_logged = 0;
                        if (last_fault_kind == 2 || last_fault_kind == 3) {
                            enqueue_audit("RESUME",
                                          "Synthetic vitals back in range; verified nominal infusion resumed");
                        }
                        last_fault_kind = 0;
                    } else {
                        /* Auto-resume SET/GET failed or timed out: cancel generation & restore KVO_SAFE */
                        int kvo_ok = (cancel_and_ensure_kvo(
                            igen, "AUTO_RESUME_ABORT: verify failed -> KVO_SAFE", &ps) == 0);
                        p_ok = kvo_ok;
                        char detail[128];
                        snprintf(detail, sizeof(detail),
                                 "Auto-resume aborted (prc=%d err=%d gen=%u); %s",
                                 prc, perr, igen,
                                 kvo_ok ? "reverted to KVO_SAFE" : "pump state unknown, retrying");
                        enqueue_audit("CMD_FAIL", detail);
                    }
                } else {
                    last_fault_kind = 0;
                    cmd_fail_logged = 0;
                }
            }
        }

        /* Publish snapshot from watchdog + cached off-loop audit/secpol state (zero I/O under g_lock) */
        pthread_mutex_lock(&g_lock);
        g_snap.vitals_online = (v_ok && !vitals_stale) ? 1U : 0U;
        if (v_ok) g_snap.vitals = vs;
        g_snap.pump_online = p_ok ? 1U : 0U;
        if (p_ok) g_snap.pump = ps;
        g_snap.reset_hold_kvo = reset_hold_kvo ? 1U : 0U;
        g_snap.advisory = g_latest_adv;
        g_snap.safety_pid = (int32_t)getpid();
        g_snap.blackbox_pid = g_cached_bb.blackbox_pid;
        g_snap.audit_chain_valid = g_cached_bb.valid;
        g_snap.audit_entries_count = g_cached_bb.count;
        g_snap.secpol_active = g_cached_secpol;
        pthread_mutex_unlock(&g_lock);

        usleep(150000);
    }
    return NULL;
}

int main(void) {
    slog2_buffer_set_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.num_buffers = 1;
    scfg.verbosity_level = SLOG2_INFO;
    scfg.buffer_set_name = "medvault_safetyd";
    scfg.buffer_config[0].buffer_name = "interlock";
    scfg.buffer_config[0].num_pages = 4;
    slog2_register(&scfg, &g_slog_buf, 0);

    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0 ||
        pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) != 0 ||
        pthread_cond_init(&g_reset_cv, &cattr) != 0 ||
        pthread_cond_init(&g_audit_q_cv, &cattr) != 0) {
        fprintf(stderr, "med_safetyd: failed to initialize CLOCK_MONOTONIC condvars\n");
        return EXIT_FAILURE;
    }
    pthread_condattr_destroy(&cattr);

    procmgr_ability(0,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PUBLIC_CHANNEL,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY,
        PROCMGR_AID_EOL);

    memset(&g_snap, 0, sizeof(g_snap));
    memset(&g_latest_adv, 0, sizeof(g_latest_adv));
    memset(&g_cached_bb, 0, sizeof(g_cached_bb));
    g_snap.safety_pid = (int32_t)getpid();

    name_attach_t *attach = name_attach(NULL, MED_NAME_SAFETY, 0);
    if (!attach) {
        perror("med_safetyd: name_attach");
        return EXIT_FAILURE;
    }

    pthread_t th_wd, th_adv, th_aud;
    if (pthread_create(&th_aud, NULL, audit_worker_thread, NULL) != 0 ||
        pthread_create(&th_wd, NULL, watchdog_thread, NULL) != 0 ||
        pthread_create(&th_adv, NULL, advisor_poll_thread, NULL) != 0) {
        fprintf(stderr, "med_safetyd: failed to create worker threads\n");
        return EXIT_FAILURE;
    }

    enqueue_audit("SAFETY_UP", "med_safetyd SCHED_FIFO safety interlock online");
    printf("[med_safetyd] registered /dev/name/local/%s (pid=%d)\n", MED_NAME_SAFETY, getpid());
    fflush(stdout);

    union {
        med_ctrl_msg_t msg;
        struct _pulse  pulse;
    } buf;
    struct _msg_info minfo;
    while (1) {
        rcvid_t rcvid = MsgReceive(attach->chid, &buf, sizeof(buf), &minfo);
        if (rcvid == -1) continue;
        if (rcvid == 0) {
            if (buf.pulse.code == _PULSE_CODE_DISCONNECT) {
                ConnectDetach(buf.pulse.scoid);
            }
            continue;
        }

        if (buf.msg.type == MED_MSG_GET_SNAPSHOT) {
            med_system_snapshot_t copy;
            pthread_mutex_lock(&g_lock);
            copy = g_snap;
            pthread_mutex_unlock(&g_lock);
            MsgReply(rcvid, EOK, &copy, sizeof(copy));
        } else if (buf.msg.type == MED_MSG_RESET_NORMAL) {
            if (verify_caller_root(minfo.scoid) != EOK) {
                enqueue_audit("AUTH_DENY", "med_safetyd rejected non-root MED_MSG_RESET_NORMAL");
                MsgError(rcvid, EACCES);
                continue;
            }

            uint64_t start_ns = 0;
            if (monotonic_ns(&start_ns) != 0) {
                MsgError(rcvid, EIO);
                continue;
            }
            struct timespec drain_ts = ns_to_timespec(start_ns + RESET_OUTER_WAIT_NS);

            /* Drain any previously executing watchdog reset before queuing this request */
            pthread_mutex_lock(&g_lock);
            while (g_wd_busy_req_id != 0 || g_pending_req_id != 0) {
                if (pthread_cond_timedwait(&g_reset_cv, &g_lock, &drain_ts) == ETIMEDOUT) {
                    break;
                }
            }
            if (g_wd_busy_req_id != 0 || g_pending_req_id != 0) {
                pthread_mutex_unlock(&g_lock);
                enqueue_audit("RESET_DENY", "MED_MSG_RESET_NORMAL rejected: prior reset still draining");
                MsgError(rcvid, EBUSY);
                continue;
            }

            uint64_t now_ns = 0;
            if (monotonic_ns(&now_ns) != 0) {
                pthread_mutex_unlock(&g_lock);
                MsgError(rcvid, EIO);
                continue;
            }
            uint32_t my_id = next_nonzero_u32(&g_next_req_id);
            g_req_id = my_id;
            g_req_state = REQ_PENDING;
            g_req_deadline_ns = now_ns + RESET_DEADLINE_NS;
            g_pending_req_id = my_id;

            struct timespec outer_ts = ns_to_timespec(now_ns + RESET_OUTER_WAIT_NS);
            while (g_req_state == REQ_PENDING || g_req_state == REQ_RUNNING) {
                int wrc = pthread_cond_timedwait(&g_reset_cv, &g_lock, &outer_ts);
                if (wrc == ETIMEDOUT && (g_req_state == REQ_PENDING || g_req_state == REQ_RUNNING)) {
                    /* Atomically mark CANCELLED under the same g_lock that watchdog checks before commit.
                     * Leave g_pending_req_id intact if REQ_PENDING so watchdog runs the expiry latch path. */
                    g_req_state = REQ_CANCELLED;
                    break;
                }
            }

            int succeeded = (g_req_id == my_id && g_req_state == REQ_SUCCEEDED);
            int cancelled = (g_req_id == my_id && g_req_state == REQ_CANCELLED);
            int err = (g_done_req_id == my_id) ? g_done_errno : ETIMEDOUT;
            pthread_mutex_unlock(&g_lock);

            if (succeeded) {
                MsgReply(rcvid, EOK, "OK", 3);
            } else if (cancelled) {
                enqueue_audit("RESET_DENY", "MED_MSG_RESET_NORMAL outer timeout; request atomically cancelled");
                MsgError(rcvid, ETIMEDOUT);
            } else {
                MsgError(rcvid, err ? err : EIO);
            }
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }
    return EXIT_SUCCESS;
}
