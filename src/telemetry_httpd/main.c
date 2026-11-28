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
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        code, ctype, len);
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

    int coid = name_open(MED_NAME_SAFETY, 0);
    if (coid >= 0) {
        med_ctrl_msg_t req = { .type = MED_MSG_GET_SNAPSHOT };
        MsgSend(coid, &req, sizeof(req), &s, sizeof(s));
        name_close(coid);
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
        "\"vitals_restarts_seen\":%u,"
        "\"audit_entries_count\":%u,"
        "\"audit_chain_valid\":%u,"
        "\"secpol_active\":%u,"
        "\"vitals\":{\"seq\":%llu,\"heart_rate_bpm\":%d,\"spo2_pct\":%d,"
        "\"systolic_mmhg\":%d,\"diastolic_mmhg\":%d,\"ecg_mv_x100\":%d,"
        "\"hypoxia_injected\":%d,\"drift_injected\":%d,\"vitals_pid\":%d},"
        "\"pump\":{\"mode\":%u,\"commanded_ml_hr\":%.2f,\"actual_ml_hr\":%.2f,"
        "\"total_infused_ml\":%.4f,\"clamp_reject_count\":%u,\"auth_reject_count\":%u,"
        "\"kvo_transition_count\":%u,\"estop_count\":%u,\"pump_pid\":%d,"
        "\"last_writer_pid\":%d,\"last_reason\":\"%s\"},"
        "\"advisory\":{\"seq\":%u,\"advisor_pid\":%d,\"advisor_uid\":%d,\"severity\":%d,"
        "\"direct_pump_write_blocked\":%u,\"model_class\":%u,\"window_filled\":%u,"
        "\"anomaly_score\":%.3f,\"recommended_ml_hr\":%.1f,"
        "\"actuate_attempts\":%u,\"actuate_denied\":%u,\"last_actuate_errno\":%d,"
        "\"model_label\":\"%s\",\"summary\":\"%s\",\"recommendation\":\"%s\"}"
        "}",
        s.safety_pid, s.blackbox_pid, s.vitals_restarts_seen,
        s.audit_entries_count, s.audit_chain_valid, s.secpol_active,
        (unsigned long long)s.vitals.seq, s.vitals.heart_rate_bpm, s.vitals.spo2_pct,
        s.vitals.systolic_mmhg, s.vitals.diastolic_mmhg, s.vitals.ecg_mv_x100,
        s.vitals.hypoxia_injected, s.vitals.drift_injected, s.vitals.vitals_pid,
        s.pump.mode, s.pump.commanded_ml_hr, s.pump.actual_ml_hr,
        s.pump.total_infused_ml, s.pump.clamp_reject_count, s.pump.auth_reject_count,
        s.pump.kvo_transition_count, s.pump.estop_count, s.pump.pump_pid,
        s.pump.last_writer_pid, reason,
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
        "echo '$ uname -a'; uname -a; "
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
    char msg[1024] = "Unknown demo action";
    if (strstr(req, "action=crash_vitals")) {
        system("slay -s SEGV vitals_rm >/dev/null 2>&1");
        snprintf(msg, sizeof(msg),
            "$ slay -s SEGV vitals_rm\n"
            "Sent SIGSEGV to vitals_rm. Observe /dev/med/pump KVO_SAFE (1.0 mL/h) and updated vitals_rm PID.");
    } else if (strstr(req, "action=rogue_overdose")) {
        FILE *fp = popen("/data/medvault/bin/rogue_overdose 2>&1", "r");
        char out[768] = "";
        if (fp) {
            size_t r = fread(out, 1, sizeof(out) - 1, fp);
            out[r] = '\0';
            pclose(fp);
        }
        snprintf(msg, sizeof(msg), "$ /data/medvault/bin/rogue_overdose\n%s", out);
    } else if (strstr(req, "action=hypoxia")) {
        int vfd = open(MED_PATH_VITALS, O_RDWR);
        if (vfd >= 0) {
            int32_t on = 1, off = 0;
            devctl(vfd, DCMD_MED_SET_DRIFT, &off, sizeof(off), NULL);
            devctl(vfd, DCMD_MED_SET_HYPOXIA, &on, sizeof(on), NULL);
            close(vfd);
        }
        snprintf(msg, sizeof(msg),
            "$ devctl(DCMD_MED_SET_HYPOXIA, 1) -> /dev/med/vitals\n"
            "Synthetic vitals switched to SpO2 82-84%%; med_safetyd commands KVO_SAFE (1.0 mL/h) while MLP flags HYPOXIA_ANOMALY.");
    } else if (strstr(req, "action=ai_drift")) {
        int vfd = open(MED_PATH_VITALS, O_RDWR);
        if (vfd >= 0) {
            int32_t on = 1, off = 0;
            devctl(vfd, DCMD_MED_SET_HYPOXIA, &off, sizeof(off), NULL);
            devctl(vfd, DCMD_MED_SET_DRIFT, &on, sizeof(on), NULL);
            close(vfd);
        }
        snprintf(msg, sizeof(msg),
            "$ devctl(DCMD_MED_SET_DRIFT, 1) -> /dev/med/vitals\n"
            "Injected synthetic drift artifact (SpO2 93-94%%, HR 118-123, BP 85-88/50-52).\n"
            "On-device MLP (UID 1001) classifies ESCALATION_DRIFT and recommends 22.0 mL/h (advisory only).");
    } else if (strstr(req, "action=ai_boundary_test")) {
        FILE *fp = popen("/data/medvault/bin/test_ai_boundary 2>&1", "r");
        char out[768] = "";
        if (fp) {
            size_t r = fread(out, 1, sizeof(out) - 1, fp);
            out[r] = '\0';
            pclose(fp);
        }
        snprintf(msg, sizeof(msg), "$ /data/medvault/bin/test_ai_boundary\n%s", out);
    } else if (strstr(req, "action=cpu_storm")) {
        system("/data/medvault/bin/cpu_storm 4 4 >/dev/null 2>&1 &");
        snprintf(msg, sizeof(msg),
            "$ /data/medvault/bin/cpu_storm 4 4 &\n"
            "Started 4 SCHED_RR prio 5 background threads for 4 seconds.");
    } else if (strstr(req, "action=reset")) {
        int coid = name_open(MED_NAME_SAFETY, 0);
        if (coid >= 0) {
            med_ctrl_msg_t r = { .type = MED_MSG_RESET_NORMAL };
            char reply[16];
            MsgSend(coid, &r, sizeof(r), reply, sizeof(reply));
            name_close(coid);
        }
        snprintf(msg, sizeof(msg),
            "$ MsgSend(MED_MSG_RESET_NORMAL) -> med_safetyd\n"
            "Cleared synthetic hypoxia/drift and commanded nominal infusion (10.0 mL/h).");
    }
    send_http(cfd, 200, "text/plain; charset=utf-8", msg, strlen(msg));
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
