/*
 * med_safetyd — QNX OS 8.0 Safety Interlock Supervisor
 *
 * Architecture:
 * - watchdog_thread (SCHED_FIFO priority 30): Sole actuator control loop and
 *   single nominal-return authority in med_safetyd. Monitors /dev/med/vitals
 *   via devctl(), executes and verifies operator MED_MSG_RESET_NORMAL requests
 *   (including post-clear readback and a fresh in-range sample check), latches
 *   KVO_SAFE on any partial or full reset failure until a subsequent reset
 *   verifies cleanly, verifies command_pump() transitions via DCMD_MED_GET_PUMP
 *   (retrying on persistent faults), and does NOT wait on med_advisor IPC.
 * - advisor_poll_thread (SCHED_RR priority 10): Separate low-priority thread
 *   that queries read-only med_advisor snapshots via MsgSend(), requesting a
 *   250 ms TimerTimeout() (checking != -1) and skipping the query on error.
 * - main thread: Serves live snapshots via name_attach()/MsgReceive()/MsgReply()
 *   using 64-bit rcvid_t, validates caller euid == 0 on MED_MSG_RESET_NORMAL,
 *   and hands off bounded-deadline reset requests to watchdog_thread.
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

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static med_system_snapshot_t g_snap;
static med_advisory_t g_latest_adv;
static slog2_buffer_t g_slog_buf = NULL;
static int g_vitals_fd = -1;
static int g_pump_fd = -1;
static int g_bb_fd = -1;

/* Bounded-deadline handshake so ONLY watchdog_thread executes reset & nominal return */
static uint32_t g_reset_req_seq = 0;
static uint32_t g_reset_done_seq = 0;
static uint64_t g_reset_deadline_ns = 0;
static int      g_reset_active = 0;
static int      g_reset_ok = 0;

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int is_in_safe_range(const med_vitals_sample_t *vs) {
    return (vs->spo2_pct >= MED_SPO2_MIN_SAFE &&
            vs->heart_rate_bpm >= MED_HR_MIN_SAFE &&
            vs->heart_rate_bpm <= MED_HR_MAX_SAFE);
}

static void post_audit(const char *etype, const char *detail) {
    if (g_bb_fd < 0) g_bb_fd = open(MED_PATH_BLACKBOX, O_RDWR);
    if (g_bb_fd < 0) return;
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

static int verify_caller_root(int scoid) {
    struct _client_info *cinfo = NULL;
    if (ConnectClientInfoExt(scoid, &cinfo, 0) != 0 || !cinfo) {
        return EACCES;
    }
    uid_t euid = cinfo->cred.euid;
    ClientInfoExtFree(&cinfo);
    return (euid == 0) ? EOK : EACCES;
}

static int verify_pump_mode(uint32_t expected_mode, med_pump_state_t *out_ps) {
    if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
    if (g_pump_fd < 0) return -1;
    med_pump_state_t ps;
    memset(&ps, 0, sizeof(ps));
    if (devctl(g_pump_fd, DCMD_MED_GET_PUMP, &ps, sizeof(ps), NULL) != EOK) {
        close(g_pump_fd);
        g_pump_fd = -1;
        return -1;
    }
    if (out_ps) *out_ps = ps;
    return (ps.mode == expected_mode) ? 0 : -1;
}

static int command_pump(uint32_t mode, float rate, const char *reason) {
    if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
    if (g_pump_fd < 0) return -1;
    med_pump_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.requested_mode = mode;
    cmd.requested_ml_hr = rate;
    snprintf(cmd.reason, sizeof(cmd.reason), "%s", reason);
    int rc = devctl(g_pump_fd, DCMD_MED_SET_PUMP, &cmd, sizeof(cmd), NULL);
    if (rc != EOK) {
        close(g_pump_fd);
        g_pump_fd = -1;
        return -1;
    }
    return verify_pump_mode(mode, NULL);
}

static int ensure_pump_kvo(const char *reason) {
    if (verify_pump_mode(PUMP_MODE_KVO_SAFE, NULL) == 0) return 0;
    return command_pump(PUMP_MODE_KVO_SAFE, MED_PUMP_KVO_ML_HR, reason);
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

        /* 0. Check for a pending operator reset request BEFORE reading a tick sample */
        uint32_t req_id = 0;
        uint64_t req_deadline_ns = 0;
        pthread_mutex_lock(&g_lock);
        if (g_reset_active && g_reset_req_seq != g_reset_done_seq) {
            req_id = g_reset_req_seq;
            req_deadline_ns = g_reset_deadline_ns;
        }
        pthread_mutex_unlock(&g_lock);

        if (req_id != 0) {
            int ok = 0;
            if (monotonic_ns() > req_deadline_ns) {
                /* Request already expired; discard without commanding INFUSING */
                post_audit("RESET_DENY", "MED_MSG_RESET_NORMAL discarded: deadline expired before service");
            } else {
                if (g_vitals_fd < 0) {
                    g_vitals_fd = open(MED_PATH_VITALS, O_RDWR);
                }
                int clear_verified = 0;
                med_vitals_sample_t chk;
                memset(&chk, 0, sizeof(chk));
                if (g_vitals_fd >= 0) {
                    int32_t z = 0;
                    int r1 = devctl(g_vitals_fd, DCMD_MED_SET_HYPOXIA, &z, sizeof(z), NULL);
                    int r2 = devctl(g_vitals_fd, DCMD_MED_SET_DRIFT, &z, sizeof(z), NULL);
                    int r3 = devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &chk, sizeof(chk), NULL);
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
                    if (ensure_pump_kvo("RESET_FAIL: sensor clear/verify failed -> KVO_SAFE latched") == 0) {
                        post_audit("RESET_DENY",
                                   "MED_MSG_RESET_NORMAL failed sensor clear/verify; KVO_SAFE verified and latched");
                    } else {
                        post_audit("CMD_FAIL",
                                   "MED_MSG_RESET_NORMAL failed sensor verify; KVO_SAFE verification on /dev/med/pump failed");
                    }
                } else {
                    /* Clear & readback succeeded; now require a fresh post-clear in-range sample */
                    int fresh_ok = 0;
                    int fresh_io_err = 0;
                    med_vitals_sample_t fresh;
                    memset(&fresh, 0, sizeof(fresh));
                    for (int iter = 0; iter < 10; ++iter) {
                        if (monotonic_ns() > req_deadline_ns) break;
                        usleep(50000);
                        if (g_vitals_fd < 0) break;
                        int rf = devctl(g_vitals_fd, DCMD_MED_GET_VITALS, &fresh, sizeof(fresh), NULL);
                        if (rf != EOK) {
                            close(g_vitals_fd);
                            g_vitals_fd = -1;
                            fresh_io_err = 1;
                            break;
                        }
                        if (fresh.vitals_pid != 0 &&
                            (fresh.vitals_pid != chk.vitals_pid || fresh.seq > chk.seq)) {
                            fresh_ok = 1;
                            break;
                        }
                    }

                    /* Confirm request is still active and within deadline before commanding INFUSING */
                    int still_valid = 0;
                    pthread_mutex_lock(&g_lock);
                    if (g_reset_active && g_reset_req_seq == req_id &&
                        monotonic_ns() <= req_deadline_ns) {
                        still_valid = 1;
                    }
                    pthread_mutex_unlock(&g_lock);

                    if (still_valid && fresh_ok && !fresh_io_err &&
                        fresh.hypoxia_injected == 0 && fresh.drift_injected == 0 &&
                        is_in_safe_range(&fresh)) {
                        if (command_pump(PUMP_MODE_INFUSING, MED_PUMP_DEFAULT_ML_HR,
                                         "Operator reset verified on nominal vitals") == 0) {
                            ok = 1;
                            reset_hold_kvo = 0;
                            hypoxia_tripped = 0;
                            vitals_lost = 0;
                            if (last_vitals_pid != 0 && fresh.vitals_pid != last_vitals_pid) {
                                pthread_mutex_lock(&g_lock);
                                g_snap.vitals_restarts_seen++;
                                pthread_mutex_unlock(&g_lock);
                                char msg[120];
                                snprintf(msg, sizeof(msg),
                                         "Observed new vitals_rm PID (old pid=%d -> new pid=%d)",
                                         last_vitals_pid, fresh.vitals_pid);
                                post_audit("VITALS_PID_NEW", msg);
                                slog2f(g_slog_buf, 401, SLOG2_INFO, "%s", msg);
                            }
                            last_vitals_pid = fresh.vitals_pid;
                            vs = fresh;
                            v_ok = 1;
                            post_audit("RESET", "Operator cleared synthetic faults and watchdog verified nominal infusion");
                        } else {
                            reset_hold_kvo = 1;
                            post_audit("CMD_FAIL", "MED_MSG_RESET_NORMAL: nominal INFUSING command or verify failed");
                        }
                    } else {
                        reset_hold_kvo = 1;
                        if (ensure_pump_kvo("RESET_FAIL: post-clear sample unverified -> KVO_SAFE latched") == 0) {
                            post_audit("RESET_DENY",
                                       "MED_MSG_RESET_NORMAL failed fresh post-clear sample verify; KVO_SAFE latched");
                        } else {
                            post_audit("CMD_FAIL",
                                       "MED_MSG_RESET_NORMAL failed post-clear verify; KVO_SAFE verification failed");
                        }
                    }
                }
            }

            pthread_mutex_lock(&g_lock);
            g_reset_ok = ok;
            g_reset_done_seq = req_id;
            g_reset_active = 0;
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
                /* Log observed change in vitals_rm PID */
                if (last_vitals_pid != 0 && vs.vitals_pid != last_vitals_pid) {
                    pthread_mutex_lock(&g_lock);
                    g_snap.vitals_restarts_seen++;
                    pthread_mutex_unlock(&g_lock);
                    char msg[120];
                    snprintf(msg, sizeof(msg),
                             "Observed new vitals_rm PID (old pid=%d -> new pid=%d)",
                             last_vitals_pid, vs.vitals_pid);
                    post_audit("VITALS_PID_NEW", msg);
                    slog2f(g_slog_buf, 401, SLOG2_INFO, "%s", msg);
                }
                last_vitals_pid = vs.vitals_pid;

                if (reset_hold_kvo) {
                    /* A prior reset failed partially or fully: hold KVO_SAFE and suppress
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

        /* 2. Refresh pump state */
        med_pump_state_t ps;
        memset(&ps, 0, sizeof(ps));
        if (g_pump_fd < 0) g_pump_fd = open(MED_PATH_PUMP, O_RDWR);
        if (g_pump_fd >= 0) {
            if (devctl(g_pump_fd, DCMD_MED_GET_PUMP, &ps, sizeof(ps), NULL) != EOK) {
                close(g_pump_fd);
                g_pump_fd = -1;
            }
        }

        /* 3. Read blackbox audit chain status */
        med_audit_status_t bb_st;
        memset(&bb_st, 0, sizeof(bb_st));
        if (g_bb_fd < 0) g_bb_fd = open(MED_PATH_BLACKBOX, O_RDWR);
        if (g_bb_fd >= 0) {
            if (devctl(g_bb_fd, DCMD_MED_AUDIT_VERIFY, &bb_st, sizeof(bb_st), NULL) != EOK) {
                close(g_bb_fd);
                g_bb_fd = -1;
            }
        }

        pthread_mutex_lock(&g_lock);
        g_snap.vitals_online = v_ok ? 1U : 0U;
        if (v_ok) g_snap.vitals = vs;
        g_snap.pump = ps;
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

            /* Hand off the entire clear + verify + nominal-return sequence to
             * watchdog_thread with an explicit monotonic deadline (2.5 s) and a
             * 3.0 s caller wait ceiling so expired requests are never applied late. */
            uint64_t now_ns = monotonic_ns();
            uint64_t deadline_ns = now_ns + 2500000000ULL;
            uint64_t wait_limit_ns = now_ns + 3000000000ULL;

            pthread_mutex_lock(&g_lock);
            uint32_t req_id = ++g_reset_req_seq;
            g_reset_deadline_ns = deadline_ns;
            g_reset_active = 1;
            pthread_mutex_unlock(&g_lock);

            int done = 0, ok = 0;
            while (monotonic_ns() < wait_limit_ns) {
                usleep(25000);
                pthread_mutex_lock(&g_lock);
                if (g_reset_done_seq == req_id) {
                    done = 1;
                    ok = g_reset_ok;
                }
                pthread_mutex_unlock(&g_lock);
                if (done) break;
            }

            if (!done) {
                pthread_mutex_lock(&g_lock);
                if (g_reset_done_seq == req_id) {
                    done = 1;
                    ok = g_reset_ok;
                } else {
                    g_reset_active = 0;
                }
                pthread_mutex_unlock(&g_lock);
            }

            if (done && ok) {
                MsgReply(rcvid, EOK, "OK", 3);
            } else if (!done) {
                post_audit("RESET_DENY", "MED_MSG_RESET_NORMAL timed out before watchdog completion; request cancelled");
                MsgError(rcvid, ETIMEDOUT);
            } else {
                MsgError(rcvid, EIO);
            }
        } else {
            MsgError(rcvid, ENOSYS);
        }
    }
    return EXIT_SUCCESS;
}
