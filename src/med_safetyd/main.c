/*
 * med_safetyd — QNX OS 8.0 Safety Interlock Supervisor
 *
 * Architecture & Concurrency Model (see docs/concurrency-state-machine.md):
 * - watchdog_thread (SCHED_FIFO priority 30): Sole owner of g_vitals_fd and
 *   g_pump_fd, sole actuator control loop, and single nominal-return authority.
 *   Assigns monotonic command generation IDs (request_gen) and CLOCK_MONOTONIC
 *   deadlines to INFUSING commands; verifies DCMD_MED_GET_PUMP mode AND
 *   last_applied_gen == request_gen; cancels generation (DCMD_MED_CANCEL_GEN)
 *   and restores/verifies KVO_SAFE BEFORE signalling failure on any timeout,
 *   cancellation, partial sensor failure, or post-SET pump verification error.
 *   Publishes vitals_online strictly from actual /dev/med/vitals reads.
 * - advisor_poll_thread (SCHED_RR priority 10): Separate low-priority thread
 *   querying med_advisor via MsgSend() with TimerTimeout(250 ms) != -1 check.
 * - main thread: Serves live snapshots via 64-bit rcvid_t, validates caller
 *   euid == 0 on MED_MSG_RESET_NORMAL, serializes per-ID reset requests via
 *   g_reset_cv (draining any busy watchdog request before accepting the next),
 *   and never clobbers another request's state.
 * - post_audit(): Protected by dedicated g_audit_lock (separate from g_lock)
 *   so main() and watchdog_thread never race on g_bb_fd.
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
#define RESET_OUTER_WAIT_NS     4500000000ULL /* 4.5 s outer wait so KVO recovery completes before reply */
#define KVO_RECOVERY_TIMEOUT_NS 1500000000ULL /* 1.5 s per KVO cancel/verify IPC */

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_audit_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_reset_cv;

static med_system_snapshot_t g_snap;
static med_advisory_t g_latest_adv;
static slog2_buffer_t g_slog_buf = NULL;

/* Exclusively owned by watchdog_thread (zero cross-thread FD sharing) */
static int g_vitals_fd = -1;
static int g_pump_fd = -1;
static uint32_t g_pump_cmd_gen = 0;

/* Exclusively protected by g_audit_lock (never acquired while holding g_lock) */
static int g_bb_fd = -1;

/* Per-ID serialized reset handshake state (protected by g_lock + g_reset_cv) */
static uint32_t g_next_req_id = 0;
static uint32_t g_pending_req_id = 0;
static uint32_t g_wd_busy_req_id = 0;
static uint32_t g_done_req_id = 0;
static uint32_t g_cancelled_req_id = 0;
static uint64_t g_req_deadline_ns = 0;
static int      g_done_ok = 0;
static int      g_done_errno = 0;

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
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

static void post_audit(const char *etype, const char *detail) {
    pthread_mutex_lock(&g_audit_lock);
    if (g_bb_fd < 0) g_bb_fd = open(MED_PATH_BLACKBOX, O_RDWR);
    if (g_bb_fd >= 0) {
        med_audit_entry_t e;
        memset(&e, 0, sizeof(e));
        e.source_pid = (int32_t)getpid();
        snprintf(e.event_type, sizeof(e.event_type), "%s", etype);
        snprintf(e.detail, sizeof(e.detail), "%s", detail);
        if (devctl(g_bb_fd, DCMD_MED_AUDIT_APPEND, &e, sizeof(e), NULL) != EOK) {
            close(g_bb_fd);
            g_bb_fd = -1;
        }
    }
    pthread_mutex_unlock(&g_audit_lock);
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

static int verify_pump_mode_gen(uint32_t expected_mode, uint32_t expected_gen,
                                uint64_t timeout_ns, med_pump_state_t *out_ps, int *out_err) {
    if (out_err) *out_err = EOK;
    if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
    if (g_pump_fd < 0) {
        if (out_err) *out_err = errno ? errno : EIO;
        return -1;
    }
    med_pump_state_t ps;
    memset(&ps, 0, sizeof(ps));
    int rc = bounded_devctl(g_pump_fd, DCMD_MED_GET_PUMP, &ps, sizeof(ps), timeout_ns);
    if (rc != EOK) {
        close(g_pump_fd);
        g_pump_fd = -1;
        if (out_err) *out_err = rc;
        return -1;
    }
    if (out_ps) *out_ps = ps;
    if (ps.mode != expected_mode) {
        if (out_err) *out_err = EIO;
        return -1;
    }
    if (expected_gen != 0 && ps.last_applied_gen != expected_gen) {
        if (out_err) *out_err = ESTALE;
        return -1;
    }
    return 0;
}

/*
 * Send a generation-tagged pump command and read back pump state to verify both
 * mode and last_applied_gen.
 * Returns:
 *   0  : SET and GET verification succeeded
 *  -1  : SET failed or timed out before apply (or expired before sending)
 *  -2  : SET returned EOK, but verification GET failed or mode/gen mismatched
 */
static int command_pump_gen(uint32_t mode, float rate, const char *reason,
                            uint32_t req_gen, uint64_t deadline_ns,
                            med_pump_state_t *out_ps, int *out_err) {
    if (out_err) *out_err = EOK;
    uint64_t rem_ns = KVO_RECOVERY_TIMEOUT_NS;
    if (deadline_ns != 0) {
        uint64_t now = monotonic_ns();
        if (now >= deadline_ns) {
            if (out_err) *out_err = ETIMEDOUT;
            return -1;
        }
        rem_ns = deadline_ns - now;
    }

    if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
    if (g_pump_fd < 0) {
        if (out_err) *out_err = errno ? errno : EIO;
        return -1;
    }

    med_pump_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.requested_mode = mode;
    cmd.requested_ml_hr = rate;
    cmd.request_gen = req_gen;
    cmd.deadline_ns = deadline_ns;
    snprintf(cmd.reason, sizeof(cmd.reason), "%s", reason);

    int rc = bounded_devctl(g_pump_fd, DCMD_MED_SET_PUMP, &cmd, sizeof(cmd), rem_ns);
    if (rc != EOK) {
        close(g_pump_fd);
        g_pump_fd = -1;
        if (out_err) *out_err = rc;
        return -1;
    }

    uint64_t verify_ns = KVO_RECOVERY_TIMEOUT_NS;
    if (deadline_ns != 0) {
        uint64_t now = monotonic_ns();
        if (now >= deadline_ns) {
            if (out_err) *out_err = ETIMEDOUT;
            return -2;
        }
        verify_ns = deadline_ns - now;
    }
    int verr = EOK;
    if (verify_pump_mode_gen(mode, req_gen, verify_ns, out_ps, &verr) != 0) {
        if (out_err) *out_err = verr;
        return -2;
    }
    return 0;
}

static int command_pump(uint32_t mode, float rate, const char *reason) {
    uint32_t gen = ++g_pump_cmd_gen;
    return command_pump_gen(mode, rate, reason, gen, 0, NULL, NULL);
}

static int ensure_pump_kvo(const char *reason) {
    if (verify_pump_mode_gen(PUMP_MODE_KVO_SAFE, 0, KVO_RECOVERY_TIMEOUT_NS, NULL, NULL) == 0) {
        return 0;
    }
    return command_pump(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR, reason);
}

/* Cancel a command generation on pump_rm and verify pump is in KVO_SAFE */
static int cancel_and_ensure_kvo(uint32_t cancel_gen, const char *reason) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
        if (g_pump_fd >= 0 && cancel_gen != 0) {
            uint32_t cg = cancel_gen;
            int crc = bounded_devctl(g_pump_fd, DCMD_MED_CANCEL_GEN, &cg, sizeof(cg),
                                     KVO_RECOVERY_TIMEOUT_NS);
            if (crc != EOK) {
                close(g_pump_fd);
                g_pump_fd = -1;
            }
        }
        if (ensure_pump_kvo(reason) == 0) {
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
    if (*last_vitals_pid != 0 && new_pid != *last_vitals_pid) {
        pthread_mutex_lock(&g_lock);
        g_snap.vitals_restarts_seen++;
        pthread_mutex_unlock(&g_lock);
        char msg[120];
        snprintf(msg, sizeof(msg),
                 "Observed new vitals_rm PID (old pid=%d -> new pid=%d)",
                 *last_vitals_pid, new_pid);
        post_audit("VITALS_PID_NEW", msg);
        slog2f(g_slog_buf, 401, SLOG2_INFO, "%s", msg);
    }
    if (new_pid != 0) *last_vitals_pid = new_pid;
}

static void *watchdog_thread(void *arg) {
    (void)arg;
    struct sched_param sp;
    sp.sched_priority = 30; /* Elevated real-time SCHED_FIFO priority */
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    int32_t last_vitals_pid = 0;
    int vitals_lost = 0;
    int hypoxia_tripped = 0;
    int reset_hold_kvo = 0;
    int kvo_cmd_fail_logged = 0;

    while (1) {
        med_vitals_sample_t vs;
        memset(&vs, 0, sizeof(vs));
        int v_ok = 0;

        /* 0. Claim any pending operator reset request BEFORE reading a regular tick sample */
        uint32_t my_id = 0;
        uint64_t req_deadline_ns = 0;
        pthread_mutex_lock(&g_lock);
        if (g_pending_req_id != 0 && g_pending_req_id != g_done_req_id) {
            my_id = g_pending_req_id;
            req_deadline_ns = g_req_deadline_ns;
            g_wd_busy_req_id = my_id;
        }
        pthread_mutex_unlock(&g_lock);

        if (my_id != 0) {
            int ok = 0;
            int err = EIO;

            pthread_mutex_lock(&g_lock);
            int pre_cancelled = (g_cancelled_req_id == my_id);
            pthread_mutex_unlock(&g_lock);

            if (pre_cancelled || monotonic_ns() >= req_deadline_ns) {
                err = ETIMEDOUT;
                reset_hold_kvo = 1;
                ensure_pump_kvo("RESET_EXPIRED: request expired before service -> KVO_SAFE");
                post_audit("RESET_DENY", "MED_MSG_RESET_NORMAL discarded: expired or cancelled before service");
            } else {
                /* Step 1: Clear synthetic fault flags on /dev/med/vitals and verify readback */
                if (g_vitals_fd < 0) {
                    g_vitals_fd = open(MED_PATH_VITALS, O_RDWR);
                }
                int r1 = EIO, r2 = EIO, r3 = EIO;
                med_vitals_sample_t chk;
                memset(&chk, 0, sizeof(chk));
                int clear_verified = 0;
                if (g_vitals_fd >= 0) {
                    int32_t z = 0;
                    r1 = devctl(g_vitals_fd, DCMD_MED_SET_HYPOXIA, &z, sizeof(z), NULL);
                    r2 = devctl(g_vitals_fd, DCMD_MED_SET_DRIFT, &z, sizeof(z), NULL);
                    r3 = devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &chk, sizeof(chk), NULL);
                    if (r3 == EOK) {
                        /* Publish actual sensor online state independently of reset outcome */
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
                    /* Any partial or full clear/readback failure latches KVO_SAFE until
                     * a subsequent reset succeeds completely. NEVER command INFUSING. */
                    reset_hold_kvo = 1;
                    char detail[128];
                    if (ensure_pump_kvo("RESET_FAIL: sensor clear/verify failed -> KVO_SAFE latched") == 0) {
                        snprintf(detail, sizeof(detail),
                                 "MED_MSG_RESET_NORMAL failed sensor verify (r_hyp=%d r_drf=%d r_get=%d); KVO_SAFE latched",
                                 r1, r2, r3);
                        post_audit("RESET_DENY", detail);
                    } else {
                        snprintf(detail, sizeof(detail),
                                 "MED_MSG_RESET_NORMAL failed sensor verify (r_hyp=%d r_drf=%d r_get=%d); KVO verify failed",
                                 r1, r2, r3);
                        post_audit("CMD_FAIL", detail);
                    }
                } else {
                    /* Step 2: Require a fresh post-clear sample (seq > chk.seq) in safe range */
                    int fresh_ok = 0;
                    int fresh_io_err = 0;
                    med_vitals_sample_t fresh;
                    memset(&fresh, 0, sizeof(fresh));
                    for (int iter = 0; iter < 10; ++iter) {
                        if (monotonic_ns() >= req_deadline_ns) break;
                        usleep(50000);
                        if (g_vitals_fd < 0) break;
                        int rf = devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &fresh, sizeof(fresh), NULL);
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
                            break;
                        }
                    }

                    pthread_mutex_lock(&g_lock);
                    int still_valid = (g_cancelled_req_id != my_id && monotonic_ns() < req_deadline_ns);
                    pthread_mutex_unlock(&g_lock);

                    if (!still_valid || !fresh_ok || fresh_io_err ||
                        fresh.hypoxia_injected != 0 || fresh.drift_injected != 0 ||
                        !is_in_safe_range(&fresh)) {
                        reset_hold_kvo = 1;
                        err = !still_valid ? ETIMEDOUT : EIO;
                        if (ensure_pump_kvo("RESET_FAIL: post-clear sample unverified -> KVO_SAFE latched") == 0) {
                            post_audit("RESET_DENY",
                                       "MED_MSG_RESET_NORMAL failed fresh post-clear sample verify; KVO_SAFE latched");
                        } else {
                            post_audit("CMD_FAIL",
                                       "MED_MSG_RESET_NORMAL failed post-clear verify; KVO_SAFE verification failed");
                        }
                    } else {
                        /* Step 3: Generation-tagged, deadline-bounded INFUSING command & readback */
                        uint32_t cmd_gen = ++g_pump_cmd_gen;
                        int perr = EOK;
                        med_pump_state_t verified_ps;
                        memset(&verified_ps, 0, sizeof(verified_ps));

                        int prc = command_pump_gen(PUMP_MODE_INFUSING, MED_PUMP_DEFAULT_ML_HR,
                                                   "Operator reset verified on nominal vitals",
                                                   cmd_gen, req_deadline_ns, &verified_ps, &perr);

                        /* Re-check cancellation & deadline AFTER pump IPC completes.
                         * Never commit success or clear reset_hold_kvo for a cancelled/late reply. */
                        pthread_mutex_lock(&g_lock);
                        int cancelled_or_late = (g_cancelled_req_id == my_id ||
                                                 monotonic_ns() > req_deadline_ns);
                        pthread_mutex_unlock(&g_lock);

                        if (prc == 0 && !cancelled_or_late) {
                            ok = 1;
                            err = EOK;
                            reset_hold_kvo = 0;
                            hypoxia_tripped = 0;
                            vitals_lost = 0;
                            post_audit("RESET",
                                       "Operator cleared synthetic faults and watchdog verified nominal infusion");
                        } else {
                            /* Cancel this generation on pump_rm and revert/verify KVO_SAFE
                             * BEFORE waking main() so error reply never precedes KVO recovery. */
                            reset_hold_kvo = 1;
                            err = (perr == ETIMEDOUT || cancelled_or_late) ? ETIMEDOUT : EIO;
                            int kvo_ok = cancel_and_ensure_kvo(
                                cmd_gen,
                                "RESET_ABORT: cancelled/unverified -> KVO_SAFE latched");
                            char detail[128];
                            if (kvo_ok == 0) {
                                snprintf(detail, sizeof(detail),
                                         "MED_MSG_RESET_NORMAL aborted (prc=%d err=%d gen=%u); KVO_SAFE verified and latched",
                                         prc, err, cmd_gen);
                                post_audit("RESET_DENY", detail);
                            } else {
                                snprintf(detail, sizeof(detail),
                                         "MED_MSG_RESET_NORMAL aborted (prc=%d err=%d gen=%u); KVO recovery unconfirmed, retrying",
                                         prc, err, cmd_gen);
                                post_audit("CMD_FAIL", detail);
                            }
                        }
                    }
                }
            }

            /* Complete ONLY my_id without touching any newer queued request */
            pthread_mutex_lock(&g_lock);
            if (g_pending_req_id == my_id) {
                g_pending_req_id = 0;
            }
            g_done_req_id = my_id;
            g_done_ok = ok;
            g_done_errno = err;
            g_wd_busy_req_id = 0;
            pthread_cond_broadcast(&g_reset_cv);
            pthread_mutex_unlock(&g_lock);
        } else {
            /* 1. Regular supervision cycle: read synthetic vitals via devctl() */
            if (g_vitals_fd < 0) {
                g_vitals_fd = open(MED_PATH_VITALS, O_RDWR);
            }
            if (g_vitals_fd >= 0) {
                if (devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &vs, sizeof(vs), NULL) == EOK) {
                    v_ok = 1;
                } else {
                    close(g_vitals_fd);
                    g_vitals_fd = -1;
                }
            }

            if (!v_ok) {
                /* Keep or enter KVO_SAFE; retry if command fails */
                if (!vitals_lost) {
                    if (command_pump(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR,
                                     "INTERLOCK: /dev/med/vitals offline -> KVO Safe Mode") == 0) {
                        vitals_lost = 1;
                        kvo_cmd_fail_logged = 0;
                        post_audit("FAULT_KVO", "vitals_rm channel closed; verified pump in KVO_SAFE (1.0 mL/h)");
                        slog2f(g_slog_buf, 400, SLOG2_CRITICAL, "med_safetyd: vitals_rm offline -> verified KVO_SAFE");
                    } else if (!kvo_cmd_fail_logged) {
                        kvo_cmd_fail_logged = 1;
                        post_audit("CMD_FAIL", "vitals_rm offline; KVO_SAFE command to /dev/med/pump failed; retrying");
                        slog2f(g_slog_buf, 402, SLOG2_ERROR, "med_safetyd: KVO_SAFE command failed while vitals_rm offline; retrying");
                    }
                } else {
                    if (ensure_pump_kvo("INTERLOCK: /dev/med/vitals offline -> KVO Safe Mode") != 0 &&
                        !kvo_cmd_fail_logged) {
                        kvo_cmd_fail_logged = 1;
                        post_audit("CMD_FAIL", "vitals_rm offline; failed to verify KVO_SAFE on /dev/med/pump");
                    }
                }
            } else {
                kvo_cmd_fail_logged = 0;
                record_vitals_pid_change(&last_vitals_pid, vs.vitals_pid);

                if (reset_hold_kvo) {
                    /* A prior reset failed/timed out/cancelled: hold KVO_SAFE and suppress
                     * automatic nominal resume until a subsequent reset verifies cleanly. */
                    if (ensure_pump_kvo("RESET_HOLD: KVO_SAFE latched until reset verifies") != 0) {
                        post_audit("CMD_FAIL", "RESET_HOLD: failed to verify KVO_SAFE on /dev/med/pump");
                    }
                } else {
                    int in_safe_range = is_in_safe_range(&vs);

                    if (vitals_lost) {
                        if (in_safe_range) {
                            if (command_pump(PUMP_MODE_INFUSING, MED_PUMP_DEFAULT_ML_HR,
                                             "vitals_rm reconnected; nominal infusion resumed") == 0) {
                                vitals_lost = 0;
                            }
                        } else {
                            vitals_lost = 0;
                        }
                    }

                    /* Check synthetic safety thresholds */
                    if (!in_safe_range) {
                        if (!hypoxia_tripped) {
                            char rsn[64];
                            snprintf(rsn, sizeof(rsn), "INTERLOCK: SpO2 %d%% / HR %d -> KVO Safe Mode",
                                     vs.spo2_pct, vs.heart_rate_bpm);
                            if (command_pump(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR, rsn) == 0) {
                                hypoxia_tripped = 1;
                                post_audit("HYPOXIA_KVO", rsn);
                            } else {
                                post_audit("CMD_FAIL", "Hypoxia detected; KVO_SAFE command to /dev/med/pump failed; retrying");
                            }
                        }
                    } else if (hypoxia_tripped) {
                        if (command_pump(PUMP_MODE_INFUSING, MED_PUMP_DEFAULT_ML_HR,
                                         "Synthetic vitals returned to nominal range; infusion resumed") == 0) {
                            hypoxia_tripped = 0;
                            post_audit("RESUME", "Synthetic vitals back in range; verified nominal infusion resumed");
                        }
                    }
                }
            }
        }

        /* 2. Refresh pump state independently (with bounded timeout) */
        med_pump_state_t ps;
        memset(&ps, 0, sizeof(ps));
        int p_ok = 0;
        if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
        if (g_pump_fd >= 0) {
            if (bounded_devctl(g_pump_fd, DCMD_MED_GET_PUMP, &ps, sizeof(ps),
                               KVO_RECOVERY_TIMEOUT_NS) == EOK) {
                p_ok = 1;
            } else {
                close(g_pump_fd);
                g_pump_fd = -1;
            }
        }

        /* 3. Read blackbox audit chain status (protected by g_audit_lock) */
        med_audit_status_t bb_st;
        memset(&bb_st, 0, sizeof(bb_st));
        pthread_mutex_lock(&g_audit_lock);
        if (g_bb_fd < 0) g_bb_fd = open(MED_PATH_BLACKBOX, O_RDWR);
        if (g_bb_fd >= 0) {
            if (devctl(g_bb_fd, DCMD_MED_AUDIT_VERIFY, &bb_st, sizeof(bb_st), NULL) != EOK) {
                close(g_bb_fd);
                g_bb_fd = -1;
            }
        }
        pthread_mutex_unlock(&g_audit_lock);

        pthread_mutex_lock(&g_lock);
        g_snap.vitals_online = v_ok ? 1U : 0U;
        if (v_ok) g_snap.vitals = vs;
        g_snap.pump_online = p_ok ? 1U : 0U;
        if (p_ok) g_snap.pump = ps;
        g_snap.reset_hold_kvo = reset_hold_kvo ? 1U : 0U;
        g_snap.advisory = g_latest_adv;
        g_snap.safety_pid = (int32_t)getpid();
        g_snap.blackbox_pid = bb_st.blackbox_pid;
        g_snap.audit_chain_valid = bb_st.valid;
        g_snap.audit_entries_count = bb_st.count;
        g_snap.secpol_active = (access("/proc/boot/secpol.bin", F_OK) == 0 ||
                                access("/data/medvault/etc/secpol.bin", F_OK) == 0) ? 1 : 0;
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
    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    pthread_cond_init(&g_reset_cv, &cattr);
    pthread_condattr_destroy(&cattr);

    procmgr_ability(0,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PUBLIC_CHANNEL,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY,
        PROCMGR_AID_EOL);

    memset(&g_snap, 0, sizeof(g_snap));
    memset(&g_latest_adv, 0, sizeof(g_latest_adv));
    g_snap.safety_pid = (int32_t)getpid();

    name_attach_t *attach = name_attach(NULL, MED_NAME_SAFETY, 0);
    if (!attach) {
        perror("med_safetyd: name_attach");
        return EXIT_FAILURE;
    }

    pthread_t th_wd, th_adv;
    pthread_create(&th_wd, NULL, watchdog_thread, NULL);
    pthread_create(&th_adv, NULL, advisor_poll_thread, NULL);

    post_audit("SAFETY_UP", "med_safetyd SCHED_FIFO safety interlock online");
    printf("[med_safetyd] registered /dev/name/local/%s (pid=%d)\n", MED_NAME_SAFETY, getpid());
    fflush(stdout);

    med_ctrl_msg_t msg;
    struct _msg_info minfo;
    while (1) {
        rcvid_t rcvid = MsgReceive(attach->chid, &msg, sizeof(msg), &minfo);
        if (rcvid == -1) continue;
        if (rcvid == 0) continue;

        if (msg.type == MED_MSG_GET_SNAPSHOT) {
            med_system_snapshot_t copy;
            pthread_mutex_lock(&g_lock);
            copy = g_snap;
            pthread_mutex_unlock(&g_lock);
            MsgReply(rcvid, EOK, &copy, sizeof(copy));
        } else if (msg.type == MED_MSG_RESET_NORMAL) {
            if (verify_caller_root(minfo.scoid) != EOK) {
                post_audit("AUTH_DENY", "med_safetyd rejected non-root MED_MSG_RESET_NORMAL");
                MsgError(rcvid, EACCES);
                continue;
            }

            uint64_t start_ns = monotonic_ns();
            uint64_t outer_limit_ns = start_ns + RESET_OUTER_WAIT_NS;
            struct timespec outer_ts = ns_to_timespec(outer_limit_ns);

            /* Drain any previously executing watchdog reset before queuing this request */
            pthread_mutex_lock(&g_lock);
            while (g_wd_busy_req_id != 0) {
                if (pthread_cond_timedwait(&g_reset_cv, &g_lock, &outer_ts) == ETIMEDOUT) {
                    break;
                }
            }
            if (g_wd_busy_req_id != 0) {
                pthread_mutex_unlock(&g_lock);
                post_audit("RESET_DENY", "MED_MSG_RESET_NORMAL rejected: prior reset still draining");
                MsgError(rcvid, EBUSY);
                continue;
            }

            uint32_t my_id = ++g_next_req_id;
            uint64_t now_ns = monotonic_ns();
            g_req_deadline_ns = now_ns + RESET_DEADLINE_NS;
            g_pending_req_id = my_id;

            outer_limit_ns = now_ns + RESET_OUTER_WAIT_NS;
            outer_ts = ns_to_timespec(outer_limit_ns);

            while (g_done_req_id != my_id) {
                int wrc = pthread_cond_timedwait(&g_reset_cv, &g_lock, &outer_ts);
                if (wrc == ETIMEDOUT && g_done_req_id != my_id) {
                    /* Mark ONLY my_id cancelled so watchdog_thread never commits it late */
                    g_cancelled_req_id = my_id;
                    if (g_pending_req_id == my_id && g_wd_busy_req_id != my_id) {
                        g_pending_req_id = 0;
                    }
                    break;
                }
            }

            int completed = (g_done_req_id == my_id);
            int ok = completed ? g_done_ok : 0;
            int err = completed ? g_done_errno : ETIMEDOUT;
            pthread_mutex_unlock(&g_lock);

            if (completed && ok) {
                MsgReply(rcvid, EOK, "OK", 3);
            } else if (!completed) {
                post_audit("RESET_DENY", "MED_MSG_RESET_NORMAL outer timeout; request marked cancelled");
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
