# MedVault — Cross-Compilation Makefile for QNX SDP 8.0 (x86_64)
# Usage on Windows:
#   call D:\qnx800\qnxsdp-env.bat
#   make all
# Usage on Linux:
#   source ~/qnx800/qnxsdp-env.sh
#   make all

CC      = qcc
TARGET  = gcc_ntox86_64
CFLAGS  = -V$(TARGET) -O2 -Wall -Wextra -Iinclude -DUSE_SECPOL
BUILD   = build

BINS = \
	$(BUILD)/vitals_rm \
	$(BUILD)/pump_rm \
	$(BUILD)/blackbox_rm \
	$(BUILD)/med_safetyd \
	$(BUILD)/med_advisor \
	$(BUILD)/telemetry_httpd \
	$(BUILD)/rogue_overdose \
	$(BUILD)/cpu_storm \
	$(BUILD)/test_ai_boundary

.PHONY: all clean policy

all: $(BUILD) $(BINS) policy

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/vitals_rm: src/vitals_rm/main.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@ -lsecpol -lslog2

$(BUILD)/pump_rm: src/pump_rm/main.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@ -lsecpol -lslog2

$(BUILD)/blackbox_rm: src/blackbox_rm/main.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@ -lsecpol -lslog2

$(BUILD)/med_safetyd: src/med_safetyd/main.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@ -lslog2

$(BUILD)/med_advisor: src/med_advisor/main.c include/medvault_ipc.h include/medvault_model_weights.h
	$(CC) $(CFLAGS) $< -o $@ -lslog2 -lm

$(BUILD)/telemetry_httpd: src/telemetry_httpd/main.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@ -lsocket

$(BUILD)/rogue_overdose: src/fault_tools/rogue_overdose.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/cpu_storm: src/fault_tools/cpu_storm.c
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/test_ai_boundary: src/fault_tools/test_ai_boundary.c include/medvault_ipc.h
	$(CC) $(CFLAGS) $< -o $@

policy: $(BUILD) qnx_config/medvault.secpol
	secpolcompile -o $(BUILD)/secpol.bin qnx_config/medvault.secpol

clean:
	rm -rf $(BUILD)
