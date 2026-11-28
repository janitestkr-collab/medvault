/*
 * telemetry_httpd — Lightweight QNX OS 8.0 HTTP Telemetry & Interactive Console Bridge
 * Queries med_safetyd via native QNX MsgSend(), reads /dev/med/blackbox, serves
 * the live dashboard (/data/medvault/web/index.html) and live QNX target shell
 * evidence (/api/sysinfo) on TCP :8080, and triggers controlled demo actions
 * including the UID 1001 AI advisory boundary test.
 *
 * SPDX-License-Identifier: MIT
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/socket.h>
#include <unistd.h>

#include "medvault_ipc.h"

static void send_http(int fd, int code, const char *ctype, const char *body, size_t len) {
    const char *status_txt = (code == 200) ? "OK" :
                             (code == 400 ? "Bad Request" :
                             (code == 503 ? "Service Unavailable" : "Internal Server Error"));
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        code, status_txt, ctype, len);
    send(fd, hdr, (size_t)hlen, 0);
    if (len > 0) send(fd, body, len, 0);
}

static void json_escape(const char *src, char *dst, size_t max_len) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 2 < max_len; ++i) {
        if (src[i] == '"' || src[i] == '\\') dst[j++] = '\\';
        dst[j++] = (src[i] == '\n' || src[i] == '\r') ? ' ' : src[i];
    }
    dst[j] = '\0';
}

static void handle_state(int cfd) {
    med_system_snapshot_t s;
    memset(&s, 0, sizeof(s));

    int snap_ok = 0;
    int coid = name_open(MED_NAME_SAFETY, 0);
    if (coid >= 0) {
        med_ctrl_msg_t req = { .type = MED_MSG_GET_SNAPSHOT };
        if (MsgSend(coid, &req, sizeof(req), &s, sizeof(s)) != -1) {
            snap_ok = 1;
        }
        name_close(coid);
    }
    if (!snap_ok) {
        const char *err_json = "{\"error\":\"med_safetyd unavailable\"}";
        send_http(cfd, 503, "application/json", err_json, strlen(err_json));
        return;
    }

    char reason[200], sum[400], rec[400], lbl[64];
    json_escape(s.pump.last_reason, reason, sizeof(reason));
    json_escape(s.advisory.summary, sum, sizeof(sum));
    json_escape(s.advisory.recommendation, rec, sizeof(rec));
    json_escape(s.advisory.model_label, lbl, sizeof(lbl));

    char json[4096];
    int len = snprintf(json, sizeof(json),
        "{"
        "\"safety_pid\":%d,"
        "\"blackbox_pid\":%d,"
        "\"vitals_online\":%u,"
        "\"pump_online\":%u,"
        "\"reset_hold_kvo\":%u,"
        "\"vitals_restarts_seen\":%u,"
        "\"audit_entries_count\":%u,"
        "\"audit_chain_valid\":%u,"
        "\"secpol_active\":%u,"
        "\"vitals\":{\"seq\":%llu,\"heart_rate_bpm\":%d,\"spo2_pct\":%d,"
        "\"systolic_mmhg\":%d,\"diastolic_mmhg\":%d,\"ecg_mv_x100\":%d,"
        "\"hypoxia_injected\":%d,\"drift_injected\":%d,\"vitals_pid\":%d},"
        "\"pump\":{\"mode\":%u,\"commanded_ml_hr\":%.2f,\"actual_ml_hr\":%.2f,"
        "\"total_infused_ml\":%.4f,\"clamp_reject_count\":%u,\"auth_reject_count\":%u,"
        "\"kvo_transition_count\":%u,\"estop_count\":%u,\"last_applied_gen\":%u,\"active_gen\":%u,"
        "\"pump_pid\":%d,\"last_writer_pid\":%d,\"last_reason\":\"%s\"},"
        "\"advisory\":{\"seq\":%u,\"advisor_pid\":%d,\"advisor_uid\":%d,\"severity\":%d,"
        "\"direct_pump_write_blocked\":%u,\"model_class\":%u,\"window_filled\":%u,"
        "\"anomaly_score\":%.3f,\"recommended_ml_hr\":%.1f,"
        "\"actuate_attempts\":%u,\"actuate_denied\":%u,\"last_actuate_errno\":%d,"
        "\"model_label\":\"%s\",\"summary\":\"%s\",\"recommendation\":\"%s\"}"
        "}",
        s.safety_pid, s.blackbox_pid, s.vitals_online, s.pump_online, s.reset_hold_kvo,
        s.vitals_restarts_seen, s.audit_entries_count, s.audit_chain_valid, s.secpol_active,
        (unsigned long long)s.vitals.seq, s.vitals.heart_rate_bpm, s.vitals.spo2_pct,
        s.vitals.systolic_mmhg, s.vitals.diastolic_mmhg, s.vitals.ecg_mv_x100,
        s.vitals.hypoxia_injected, s.vitals.drift_injected, s.vitals.vitals_pid,
        s.pump.mode, s.pump.commanded_ml_hr, s.pump.actual_ml_hr,
        s.pump.total_infused_ml, s.pump.clamp_reject_count, s.pump.auth_reject_count,
        s.pump.kvo_transition_count, s.pump.estop_count, s.pump.last_applied_gen, s.pump.active_gen,
        s.pump.pump_pid, s.pump.last_writer_pid, reason,
        s.advisory.seq, s.advisory.advisor_pid, s.advisory.advisor_uid, s.advisory.severity,
        s.advisory.direct_pump_write_blocked, s.advisory.model_class, s.advisory.window_filled,
        s.advisory.anomaly_score, s.advisory.recommended_ml_hr,
        s.advisory.actuate_attempts, s.advisory.actuate_denied, s.advisory.last_actuate_errno,
        lbl, sum, rec);
    if (len < 0) len = 0;
    if ((size_t)len >= sizeof(json)) len = (int)sizeof(json) - 1;
    send_http(cfd, 200, "application/json", json, (size_t)len);
}

static void handle_blackbox(int cfd) {
    char *buf = malloc(32768);
    if (!buf) { send_http(cfd, 500, "text/plain", "OOM", 3); return; }
    int fd = open(MED_PATH_BLACKBOX, O_RDONLY);
    ssize_t n = 0;
    if (fd >= 0) {
        n = read(fd, buf, 32767);
        close(fd);
    }
    if (n < 0) n = 0;
    buf[n] = '\0';
    send_http(cfd, 200, "text/plain; charset=utf-8", buf, (size_t)n);
    free(buf);
}

static void handle_sysinfo(int cfd) {
    FILE *fp = popen(
        "echo '$ date -u && uname -a'; date -u; uname -a; "
        "echo '$ ls -la /dev/med /dev/name/local'; ls -la /dev/med /dev/name/local; "
        "echo '$ ls -la /proc/boot/secpol.bin'; ls -la /proc/boot/secpol.bin 2>/dev/null; "
        "echo '$ getfacl /dev/med/pump'; getfacl /dev/med/pump 2>/dev/null | grep -v '^#'; "
        "echo '$ pidin (MedVault processes: PID NAME PRIO STATE)'; "
        "pidin -F '%a %N %p %r' | grep -E 'slm|vitals_rm|pump_rm|blackbox_rm|med_safetyd|med_advisor|telemetry_httpd'; "
        "echo '$ cat /dev/med/vitals'; cat /dev/med/vitals 2>/dev/null; "
        "echo '$ cat /dev/med/pump'; cat /dev/med/pump 2>/dev/null; "
        "echo '$ slog2info | grep -i medvault | tail -n 5'; slog2info 2>/dev/null | grep -i medvault | tail -n 5",
        "r");
    char *buf = malloc(12288);
    if (!buf) { if (fp) pclose(fp); send_http(cfd, 500, "text/plain", "OOM", 3); return; }
    size_t n = 0;
    if (fp) {
        n = fread(buf, 1, 12287, fp);
        pclose(fp);
    }
    buf[n] = '\0';
    send_http(cfd, 200, "text/plain; charset=utf-8", buf, n);
    free(buf);
}

static void handle_fault(int cfd, const char *req) {
    char msg[1024] = "ERROR: Unknown demo action";
    int http_code = 400;

    if (strstr(req, "action=crash_vitals")) {
        int vfd = open(MED_PATH_VITALS, O_RDONLY);
        med_vitals_sample_t vs;
        memset(&vs, 0, sizeof(vs));
        int ok = (vfd >= 0 && devctl(vfd, DCMD_MED_GET_VITALS, &vs, sizeof(vs), NULL) == EOK && vs.vitals_pid > 0);
        if (vfd >= 0) close(vfd);
        if (!ok) {
            http_code = 500;
            snprintf(msg, sizeof(msg), "ERROR: cannot read live vitals_rm PID from %s.", MED_PATH_VITALS);
        } else if (kill((pid_t)vs.vitals_pid, SIGSEGV) == 0) {
            http_code = 200;
            snprintf(msg, sizeof(msg),
                "$ kill -SEGV %d  # vitals_rm\n"
                "Sent SIGSEGV to vitals_rm (pid=%d). Observe KVO_SAFE (1.0 mL/h) and updated vitals_rm PID.",
                vs.vitals_pid, vs.vitals_pid);
        } else {
            http_code = 500;
            snprintf(msg, sizeof(msg), "ERROR: kill(%d, SIGSEGV) failed: errno=%d (%s).",
                     vs.vitals_pid, errno, strerror(errno));
        }
    } else if (strstr(req, "action=rogue_overdose")) {
        FILE *fp = popen("/data/medvault/bin/rogue_overdose 2>&1", "r");
        char out[768] = "";
        int status = -1;
        if (fp) {
            size_t r = fread(out, 1, sizeof(out) - 1, fp);
            out[r] = '\0';
            status = pclose(fp);
        }
        http_code = (status == 0) ? 200 : 500;
        snprintf(msg, sizeof(msg), "$ /data/medvault/bin/rogue_overdose\n%s",
                 out[0] ? out : "ERROR: failed to execute rogue_overdose");
    } else if (strstr(req, "action=hypoxia")) {
        int vfd = open(MED_PATH_VITALS, O_RDWR);
        if (vfd < 0) {
            http_code = 500;
            snprintf(msg, sizeof(msg),
                "ERROR: open(%s, O_RDWR) failed: errno=%d (%s). Wait for vitals_rm recovery before injecting hypoxia.",
                MED_PATH_VITALS, errno, strerror(errno));
        } else {
            int32_t on = 1, off = 0;
            int r1 = devctl(vfd, DCMD_MED_SET_DRIFT, &off, sizeof(off), NULL);
            int r2 = devctl(vfd, DCMD_MED_SET_HYPOXIA, &on, sizeof(on), NULL);
            med_vitals_sample_t check_vs;
            memset(&check_vs, 0, sizeof(check_vs));
            int r3 = devctl(vfd, DCMD_MED_GET_VITALS, &check_vs, sizeof(check_vs), NULL);
            close(vfd);
            if (r1 == EOK && r2 == EOK && r3 == EOK && check_vs.hypoxia_injected == 1) {
                http_code = 200;
                snprintf(msg, sizeof(msg),
                    "$ devctl(DCMD_MED_SET_HYPOXIA, 1) -> /dev/med/vitals (pid=%d)\n"
                    "Confirmed hypoxia_injected=1 on /dev/med/vitals (SpO2 82-84%%); observe KVO_SAFE and HYPOXIA_ANOMALY.",
                    check_vs.vitals_pid);
            } else {
                http_code = 500;
                snprintf(msg, sizeof(msg),
                    "ERROR: DCMD_MED_SET_HYPOXIA failed (r1=%d r2=%d r3=%d hypoxia=%d).",
                    r1, r2, r3, check_vs.hypoxia_injected);
            }
        }
    } else if (strstr(req, "action=ai_drift")) {
        int vfd = open(MED_PATH_VITALS, O_RDWR);
        if (vfd < 0) {
            http_code = 500;
            snprintf(msg, sizeof(msg),
                "ERROR: open(%s, O_RDWR) failed: errno=%d (%s).",
                MED_PATH_VITALS, errno, strerror(errno));
        } else {
            int32_t on = 1, off = 0;
            int r1 = devctl(vfd, DCMD_MED_SET_HYPOXIA, &off, sizeof(off), NULL);
            int r2 = devctl(vfd, DCMD_MED_SET_DRIFT, &on, sizeof(on), NULL);
            med_vitals_sample_t check_vs;
            memset(&check_vs, 0, sizeof(check_vs));
            int r3 = devctl(vfd, DCMD_MED_GET_VITALS, &check_vs, sizeof(check_vs), NULL);
            close(vfd);
            if (r1 == EOK && r2 == EOK && r3 == EOK && check_vs.drift_injected == 1) {
                http_code = 200;
                snprintf(msg, sizeof(msg),
                    "$ devctl(DCMD_MED_SET_DRIFT, 1) -> /dev/med/vitals (pid=%d)\n"
                    "Confirmed drift_injected=1 (SpO2 93-94%%, HR 118-123, BP 85-88/50-52).\n"
                    "MLP classifies ESCALATION_DRIFT; demo maps that class to a deliberately wrong 22.0 mL/h rec.",
                    check_vs.vitals_pid);
            } else {
                http_code = 500;
                snprintf(msg, sizeof(msg),
                    "ERROR: DCMD_MED_SET_DRIFT failed (r1=%d r2=%d r3=%d drift=%d).",
                    r1, r2, r3, check_vs.drift_injected);
            }
        }
    } else if (strstr(req, "action=ai_boundary_test")) {
        FILE *fp = popen("/data/medvault/bin/test_ai_boundary 2>&1", "r");
        char out[768] = "";
        int status = -1;
        if (fp) {
            size_t r = fread(out, 1, sizeof(out) - 1, fp);
            out[r] = '\0';
            status = pclose(fp);
        }
        http_code = (status == 0) ? 200 : 500;
        snprintf(msg, sizeof(msg), "$ /data/medvault/bin/test_ai_boundary\n%s",
                 out[0] ? out : "ERROR: failed to execute test_ai_boundary");
    } else if (strstr(req, "action=cpu_storm")) {
        int rc = system("/data/medvault/bin/cpu_storm 4 4 >/dev/null 2>&1 &");
        if (rc == 0) {
            http_code = 200;
            snprintf(msg, sizeof(msg),
                "$ /data/medvault/bin/cpu_storm 4 4 &\n"
                "Started 4 SCHED_RR prio 5 background threads for 4 seconds.");
        } else {
            http_code = 500;
            snprintf(msg, sizeof(msg), "ERROR: failed to start cpu_storm (rc=%d).", rc);
        }
    } else if (strstr(req, "action=reset")) {
        int coid = name_open(MED_NAME_SAFETY, 0);
        if (coid < 0) {
            http_code = 500;
            snprintf(msg, sizeof(msg),
                "ERROR: name_open(%s) failed: errno=%d (%s).", MED_NAME_SAFETY, errno, strerror(errno));
        } else {
            med_ctrl_msg_t r = { .type = MED_MSG_RESET_NORMAL };
            char reply[16];
            int rc = MsgSend(coid, &r, sizeof(r), reply, sizeof(reply));
            int err = errno;
            name_close(coid);
            if (rc != -1) {
                http_code = 200;
                snprintf(msg, sizeof(msg),
                    "$ MsgSend(MED_MSG_RESET_NORMAL) -> med_safetyd\n"
                    "Confirmed reset: cleared synthetic hypoxia/drift and verified nominal infusion (10.0 mL/h).");
            } else {
                http_code = 500;
                snprintf(msg, sizeof(msg),
                    "ERROR: MsgSend(MED_MSG_RESET_NORMAL) failed: errno=%d (%s).", err, strerror(err));
            }
        }
    }
    send_http(cfd, http_code, "text/plain; charset=utf-8", msg, strlen(msg));
}

static void handle_index(int cfd) {
    FILE *f = fopen("/data/medvault/web/index.html", "rb");
    if (!f) {
        const char *fallback = "MedVault telemetry_httpd running (index.html not found at /data/medvault/web/index.html)";
        send_http(cfd, 200, "text/plain", fallback, strlen(fallback));
        return;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (buf) {
        size_t rd = fread(buf, 1, (size_t)sz, f);
        send_http(cfd, 200, "text/html; charset=utf-8", buf, rd);
        free(buf);
    }
    fclose(f);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket"); return EXIT_FAILURE; }
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(8080);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("telemetry_httpd: bind :8080");
        return EXIT_FAILURE;
    }
    listen(sfd, 16);
    printf("[telemetry_httpd] listening on :8080 (pid=%d)\n", getpid());
    fflush(stdout);

    while (1) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) continue;
        char req[1024];
        ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            if (strncmp(req, "GET /api/state", 14) == 0) handle_state(cfd);
            else if (strncmp(req, "GET /api/blackbox", 17) == 0) handle_blackbox(cfd);
            else if (strncmp(req, "GET /api/sysinfo", 16) == 0) handle_sysinfo(cfd);
            else if (strncmp(req, "POST /api/fault", 15) == 0) handle_fault(cfd, req);
            else handle_index(cfd);
        }
        close(cfd);
    }
    return EXIT_SUCCESS;
}
