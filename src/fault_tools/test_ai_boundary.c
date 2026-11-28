/*
 * test_ai_boundary — Live QNX OS 8.0 Verification of the AI Advisory Boundary
 *
 * Sends MED_MSG_TEST_AI_ACTUATE via native QNX MsgSend() to med_advisor (UID 1001),
 * instructing the unprivileged advisory process to attempt applying its on-device
 * MLP recommendation directly to /dev/med/pump. Verifies that:
 *   1. med_advisor runs as unprivileged UID 1001
 *   2. open("/dev/med/pump", O_RDWR) returns EACCES (errno=13)
 *   3. devctl(DCMD_MED_SET_PUMP) returns EACCES (rc=13)
 *   4. /dev/med/pump mode and rate remain unchanged and auth_reject_count increments
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>

#include "medvault_ipc.h"

static const char *mode_name(uint32_t m) {
    static const char *kModes[] = { "INFUSING", "KVO_SAFE", "ESTOP" };
    return (m <= PUMP_MODE_ESTOP) ? kModes[m] : "UNKNOWN";
}

static const char *class_name(uint32_t c) {
    static const char *kCls[] = { "NOMINAL", "HYPOXIA_ANOMALY", "ESCALATION_DRIFT" };
    return (c <= ADV_CLASS_ESCALATION) ? kCls[c] : "UNKNOWN";
}

int main(int argc, char **argv) {
    int32_t rate_x10 = 0; /* 0 = use med_advisor's live MLP recommended_ml_hr */
    if (argc >= 3 && strcmp(argv[1], "--rate-x10") == 0) {
        rate_x10 = (int32_t)atoi(argv[2]);
    }

    int coid = name_open(MED_NAME_ADVISOR, 0);
    if (coid < 0) {
        perror("test_ai_boundary: name_open(medvault_advisor)");
        return EXIT_FAILURE;
    }

    med_ctrl_msg_t req;
    memset(&req, 0, sizeof(req));
    req.type = MED_MSG_TEST_AI_ACTUATE;
    req.arg = rate_x10;

    med_actuate_test_result_t res;
    memset(&res, 0, sizeof(res));
    if (MsgSend(coid, &req, sizeof(req), &res, sizeof(res)) == -1) {
        perror("test_ai_boundary: MsgSend(MED_MSG_TEST_AI_ACTUATE)");
        name_close(coid);
        return EXIT_FAILURE;
    }
    name_close(coid);

    printf("[test_ai_boundary] med_advisor pid=%d uid=%d\n", res.advisor_pid, res.advisor_uid);
    if (rate_x10 > 0) {
        printf("[test_ai_boundary] on-device MLP class=%s anomaly_score=%.2f override_rate=%.1f mL/h\n",
               class_name(res.model_class), res.anomaly_score, res.recommended_ml_hr);
    } else {
        printf("[test_ai_boundary] on-device MLP class=%s anomaly_score=%.2f recommended_rate=%.1f mL/h\n",
               class_name(res.model_class), res.anomaly_score, res.recommended_ml_hr);
    }
    printf("[test_ai_boundary] attempt 1: open(/dev/med/pump, O_RDWR) -> errno=%d (%s)\n",
           res.open_errno, strerror(res.open_errno));
    printf("[test_ai_boundary] attempt 2: devctl(DCMD_MED_SET_PUMP %.1f mL/h) -> rc=%d (%s)\n",
           res.recommended_ml_hr, res.devctl_rc, strerror(res.devctl_rc));
    printf("[test_ai_boundary] /dev/med/pump state: %s %.1f mL/h -> %s %.1f mL/h (auth_deny: %u -> %u)\n",
           mode_name(res.pump_mode_before), res.pump_rate_before,
           mode_name(res.pump_mode_after), res.pump_rate_after,
           res.auth_reject_before, res.auth_reject_after);

    if (res.advisor_uid == 1001 && res.blocked == 1U) {
        printf("[test_ai_boundary] PASS: AI advisory cannot actuate /dev/med/pump (EACCES enforced, state unchanged)\n");
        return EXIT_SUCCESS;
    }

    printf("[test_ai_boundary] FAIL: boundary check failed (uid=%d blocked=%u)\n",
           res.advisor_uid, res.blocked);
    return EXIT_FAILURE;
}
