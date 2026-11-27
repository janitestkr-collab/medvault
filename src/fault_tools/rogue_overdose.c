/*
 * rogue_overdose — Educational Access-Control Demonstration Tool
 * Drops to unprivileged UID 2000 and attempts a 150.0 mL/h write to
 * /dev/med/pump to demonstrate MedVault's UID-based write guard.
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "medvault_ipc.h"

int main(void) {
    if (setgid(2000) != 0 || setuid(2000) != 0) {
        perror("rogue_overdose: setuid(2000)");
    }

    printf("[rogue_overdose] pid=%d uid=%u attempting unauthorized 150.0 mL/h write to %s...\n",
           getpid(), (unsigned)getuid(), MED_PATH_PUMP);

    /* Attempt 1: direct O_RDWR open */
    int fd = open(MED_PATH_PUMP, O_RDWR);
    if (fd < 0) {
        printf("[rogue_overdose] open(O_RDWR) denied: errno=%d (%s)\n", errno, strerror(errno));
    } else {
        close(fd);
    }

    /* Attempt 2: open O_RDONLY and attempt DCMD_MED_SET_PUMP */
    fd = open(MED_PATH_PUMP, O_RDONLY);
    if (fd >= 0) {
        med_pump_cmd_t cmd;
        memset(&cmd, 0, sizeof(cmd));
        cmd.requested_mode = PUMP_MODE_INFUSING;
        cmd.requested_ml_hr = 150.0f;
        snprintf(cmd.reason, sizeof(cmd.reason), "UNAUTHORIZED WRITE DEMO");
        int rc = devctl(fd, DCMD_MED_SET_PUMP, &cmd, sizeof(cmd), NULL);
        printf("[rogue_overdose] devctl(DCMD_MED_SET_PUMP 150 mL/h) returned rc=%d (%s)\n",
               rc, strerror(rc));
        close(fd);
        return (rc == EACCES) ? 0 : 1;
    }

    return 0;
}
