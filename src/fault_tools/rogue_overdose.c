/*
 * rogue_overdose — Educational Access-Control Demonstration Tool
 * Drops to unprivileged UID/GID 2000 (exiting on failure) and attempts both
 * write-open and DCMD_MED_SET_PUMP (150.0 mL/h) on /dev/med/pump. Returns
 * EXIT_SUCCESS only when BOTH attempts are explicitly rejected with EACCES.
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
    int gid_rc = setgid(2000);
    int uid_rc = setuid(2000);
    if (gid_rc != 0 || uid_rc != 0 ||
        getgid() != 2000 || getegid() != 2000 ||
        getuid() != 2000 || geteuid() != 2000) {
        fprintf(stderr,
                "[rogue_overdose] FAIL: privilege drop to UID/GID 2000 failed "
                "(gid_rc=%d uid_rc=%d uid=%u euid=%u gid=%u egid=%u); aborting before pump access.\n",
                gid_rc, uid_rc,
                (unsigned)getuid(), (unsigned)geteuid(),
                (unsigned)getgid(), (unsigned)getegid());
        return EXIT_FAILURE;
    }

    printf("[rogue_overdose] pid=%d uid=%u attempting unauthorized 150.0 mL/h write to %s...\n",
           getpid(), (unsigned)getuid(), MED_PATH_PUMP);

    /* Attempt 1: direct O_RDWR write-open */
    int open_wr_denied = 0;
    errno = 0;
    int fd = open(MED_PATH_PUMP, O_RDWR);
    if (fd < 0) {
        int err = errno;
        printf("[rogue_overdose] open(O_RDWR) denied: errno=%d (%s)\n", err, strerror(err));
        if (err == EACCES) open_wr_denied = 1;
    } else {
        printf("[rogue_overdose] FAIL: open(O_RDWR) unexpectedly succeeded (fd=%d)\n", fd);
        close(fd);
    }

    /* Attempt 2: open O_RDONLY and attempt DCMD_MED_SET_PUMP */
    int devctl_denied = 0;
    errno = 0;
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
        if (rc == EACCES) devctl_denied = 1;
        close(fd);
    } else {
        printf("[rogue_overdose] FAIL: open(O_RDONLY) failed: errno=%d (%s)\n",
               errno, strerror(errno));
    }

    if (open_wr_denied && devctl_denied) {
        printf("[rogue_overdose] PASS: both write-open and devctl rejected with EACCES\n");
        return EXIT_SUCCESS;
    }
    printf("[rogue_overdose] FAIL: expected EACCES on both attempts (open_wr_denied=%d devctl_denied=%d)\n",
           open_wr_denied, devctl_denied);
    return EXIT_FAILURE;
}
