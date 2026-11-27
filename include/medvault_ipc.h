/*
 * MedVault — Educational Multi-Process Safety-Interlock Demo for QNX OS 8.0
 *
 * DISCLAIMER: This software is an educational multi-process architecture
 * demonstration. It is NOT a medical device and must NOT be used for clinical
 * diagnosis, patient monitoring, or therapeutic infusion control.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MEDVAULT_IPC_H
#define MEDVAULT_IPC_H

#include <stdint.h>
#include <devctl.h>
#include <sys/neutrino.h>

/* QNX Resource Manager pathname bindings */
#define MED_PATH_VITALS     "/dev/med/vitals"
#define MED_PATH_PUMP       "/dev/med/pump"
#define MED_PATH_BLACKBOX   "/dev/med/blackbox"
#define MED_NAME_SAFETY     "medvault_safety"
#define MED_NAME_ADVISOR    "medvault_advisor"

/* Application pulse codes (above _PULSE_CODE_MINAVAIL) */
#define MED_PULSE_TICK          (_PULSE_CODE_MINAVAIL + 1)
#define MED_PULSE_WATCHDOG      (_PULSE_CODE_MINAVAIL + 2)
#define MED_PULSE_FAULT_NOTIFY  (_PULSE_CODE_MINAVAIL + 3)

/* Safety thresholds (educational synthetic simulation bounds) */
#define MED_SPO2_MIN_SAFE       90      /* Below 90% triggers KVO fail-safe */
#define MED_HR_MIN_SAFE         45      /* Below 45 bpm triggers KVO fail-safe */
#define MED_HR_MAX_SAFE         155     /* Above 155 bpm triggers KVO fail-safe */
#define MED_PUMP_MIN_ML_HR      0.0f
#define MED_PUMP_KVO_ML_HR      1.0f    /* Keep-Vein-Open safe fallback rate */
#define MED_PUMP_MAX_ML_HR      25.0f   /* Hard safety upper clamp */
#define MED_PUMP_DEFAULT_ML_HR  10.0f

/* Pump operational modes */
typedef enum {
    PUMP_MODE_INFUSING  = 0,
    PUMP_MODE_KVO_SAFE  = 1,
    PUMP_MODE_ESTOP     = 2
} med_pump_mode_t;

/* Synthetic patient vital signs sample */
typedef struct {
    uint64_t seq;
    int32_t  heart_rate_bpm;
    int32_t  spo2_pct;
    int32_t  systolic_mmhg;
    int32_t  diastolic_mmhg;
    int32_t  ecg_mv_x100;       /* Synthetic ECG sample for waveform display */
    int32_t  hypoxia_injected;  /* Fault-injection flag */
    int32_t  vitals_pid;
} med_vitals_sample_t;

/* Pump state & interlock telemetry */
typedef struct {
    uint32_t mode;              /* med_pump_mode_t */
    float    commanded_ml_hr;
    float    actual_ml_hr;
    float    total_infused_ml;
    uint32_t clamp_reject_count;
    uint32_t auth_reject_count;
    uint32_t kvo_transition_count;
    uint32_t estop_count;
    int32_t  pump_pid;
    int32_t  last_writer_pid;
    char     last_reason[96];
} med_pump_state_t;

/* Command sent via devctl() to /dev/med/pump */
typedef struct {
    uint32_t requested_mode;    /* med_pump_mode_t */
    float    requested_ml_hr;
    char     reason[64];
} med_pump_cmd_t;

/* Blackbox hash-chained audit entry */
typedef struct {
    uint32_t index;
    int32_t  source_pid;
    char     event_type[24];    /* BOOT, KVO, ESTOP, AUTH_DENY, RECOVERY, AI_ADVICE */
    char     detail[128];
    char     prev_hash[65];     /* SHA-256 hex (64 chars + NUL) */
    char     entry_hash[65];    /* SHA-256 hex (64 chars + NUL) */
} med_audit_entry_t;

/* Read-only AI clinical triage advisory snapshot */
typedef struct {
    uint32_t seq;
    int32_t  advisor_pid;
    int32_t  severity;          /* 0=NORMAL, 1=CAUTION, 2=CRITICAL */
    uint32_t direct_pump_write_blocked;
    char     summary[192];
    char     recommendation[192];
} med_advisory_t;

/* Native QNX MsgSend message types for med_safetyd */
#define MED_MSG_GET_SNAPSHOT    0x1001
#define MED_MSG_INJECT_FAULT    0x1002
#define MED_MSG_RESET_NORMAL    0x1003

typedef struct {
    uint16_t type;
    uint16_t subtype;
    int32_t  arg;
    char     text[64];
} med_ctrl_msg_t;

typedef struct {
    med_vitals_sample_t vitals;
    med_pump_state_t    pump;
    med_advisory_t      advisory;
    int32_t             safety_pid;
    int32_t             blackbox_pid;
    uint32_t            vitals_restarts_seen;
    uint32_t            audit_entries_count;
    uint32_t            audit_chain_valid;
    uint32_t            secpol_active;
} med_system_snapshot_t;

/* QNX devctl() command codes (using standard _DCMD_MISC range) */
#define DCMD_MED_GET_VITALS      __DIOF(_DCMD_MISC, 1, med_vitals_sample_t)
#define DCMD_MED_SET_HYPOXIA     __DIOT(_DCMD_MISC, 2, int32_t)

#define DCMD_MED_GET_PUMP        __DIOF(_DCMD_MISC, 10, med_pump_state_t)
#define DCMD_MED_SET_PUMP        __DIOTF(_DCMD_MISC, 11, med_pump_cmd_t)

typedef struct {
    uint32_t valid;
    uint32_t count;
    int32_t  blackbox_pid;
} med_audit_status_t;

#define DCMD_MED_AUDIT_APPEND    __DIOT(_DCMD_MISC, 20, med_audit_entry_t)
#define DCMD_MED_AUDIT_VERIFY    __DIOF(_DCMD_MISC, 21, med_audit_status_t)

#endif /* MEDVAULT_IPC_H */
