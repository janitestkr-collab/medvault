/*
 * blackbox_rm — QNX OS 8.0 Append-Only Tamper-Evident Audit Resource Manager
 * Mounts /dev/med/blackbox, maintains an in-memory SHA-256 hash chain,
 * and mirrors every safety event to QNX slog2.
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>
#include <sys/slog2.h>
#include <unistd.h>

#ifdef USE_SECPOL
#include <secpol/secpol.h>
#endif

#include "medvault_ipc.h"

/* Minimal self-contained SHA-256 (FIPS 180-4) — zero external dependencies */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} sha256_ctx_t;

static const uint32_t kSha256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t d[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i)
        m[i] = ((uint32_t)d[i*4] << 24) | ((uint32_t)d[i*4+1] << 16) | ((uint32_t)d[i*4+2] << 8) | d[i*4+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i-15], 7) ^ rotr32(m[i-15], 18) ^ (m[i-15] >> 3);
        uint32_t s1 = rotr32(m[i-2], 17) ^ rotr32(m[i-2], 19) ^ (m[i-2] >> 10);
        m[i] = m[i-16] + s0 + m[i-7] + s1;
    }
    uint32_t a=ctx->state[0], b=ctx->state[1], c=ctx->state[2], d0=ctx->state[3];
    uint32_t e=ctx->state[4], f=ctx->state[5], g=ctx->state[6], h=ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kSha256[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d0 + t1;
        d0 = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d0;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void sha256_hex(const char *msg, char out[65]) {
    sha256_ctx_t ctx;
    ctx.state[0]=0x6a09e667; ctx.state[1]=0xbb67ae85; ctx.state[2]=0x3c6ef372; ctx.state[3]=0xa54ff53a;
    ctx.state[4]=0x510e527f; ctx.state[5]=0x9b05688c; ctx.state[6]=0x1f83d9ab; ctx.state[7]=0x5be0cd19;
    ctx.datalen = 0; ctx.bitlen = 0;

    size_t len = strlen(msg);
    for (size_t i = 0; i < len; ++i) {
        ctx.data[ctx.datalen++] = (uint8_t)msg[i];
        if (ctx.datalen == 64) { sha256_transform(&ctx, ctx.data); ctx.bitlen += 512; ctx.datalen = 0; }
    }
    size_t i = ctx.datalen;
    if (ctx.datalen < 56) {
        ctx.data[i++] = 0x80;
        while (i < 56) ctx.data[i++] = 0;
    } else {
        ctx.data[i++] = 0x80;
        while (i < 64) ctx.data[i++] = 0;
        sha256_transform(&ctx, ctx.data);
        memset(ctx.data, 0, 56);
    }
    ctx.bitlen += (uint64_t)ctx.datalen * 8;
    for (int j = 0; j < 8; ++j) ctx.data[63 - j] = (uint8_t)(ctx.bitlen >> (j * 8));
    sha256_transform(&ctx, ctx.data);

    static const char hex[] = "0123456789abcdef";
    for (int j = 0; j < 8; ++j) {
        for (int k = 7; k >= 0; --k) {
            out[j*8 + (7-k)] = hex[(ctx.state[j] >> (k*4)) & 0xF];
        }
    }
    out[64] = '\0';
}

#define MAX_AUDIT_ENTRIES 128
static const char *GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static med_audit_entry_t g_entries[MAX_AUDIT_ENTRIES];
static uint32_t g_count = 0;
static slog2_buffer_t g_slog_buf = NULL;

static void compute_entry_hash(const med_audit_entry_t *e, char out[65]) {
    char payload[320];
    snprintf(payload, sizeof(payload), "%u|%d|%s|%s|%s",
             e->index, e->source_pid, e->event_type, e->detail, e->prev_hash);
    sha256_hex(payload, out);
}

static void append_entry_locked(int32_t pid, const char *etype, const char *detail) {
    if (g_count >= MAX_AUDIT_ENTRIES) {
        /* Keep genesis and roll buffer cleanly while preserving chain */
        memmove(&g_entries[0], &g_entries[1], sizeof(med_audit_entry_t) * (MAX_AUDIT_ENTRIES - 1));
        g_count = MAX_AUDIT_ENTRIES - 1;
    }
    med_audit_entry_t *e = &g_entries[g_count];
    memset(e, 0, sizeof(*e));
    e->index = (g_count == 0) ? 1 : (g_entries[g_count - 1].index + 1);
    e->source_pid = pid;
    snprintf(e->event_type, sizeof(e->event_type), "%s", etype);
    snprintf(e->detail, sizeof(e->detail), "%s", detail);
    snprintf(e->prev_hash, sizeof(e->prev_hash), "%s",
             (g_count == 0) ? GENESIS_HASH : g_entries[g_count - 1].entry_hash);
    compute_entry_hash(e, e->entry_hash);
    g_count++;

    slog2f(g_slog_buf, 300, SLOG2_INFO, "[#%u %s pid=%d] %s (sha256=%.12s)",
           e->index, e->event_type, e->source_pid, e->detail, e->entry_hash);
}

static uint32_t verify_chain_locked(void) {
    for (uint32_t i = 0; i < g_count; ++i) {
        const char *expected_prev = (i == 0) ? g_entries[0].prev_hash : g_entries[i - 1].entry_hash;
        if (strcmp(g_entries[i].prev_hash, expected_prev) != 0) return 0;
        char recomputed[65];
        compute_entry_hash(&g_entries[i], recomputed);
        if (strcmp(g_entries[i].entry_hash, recomputed) != 0) return 0;
    }
    return 1;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    char *buf = malloc(32768);
    if (!buf) return ENOMEM;
    size_t pos = 0;

    pthread_mutex_lock(&g_lock);
    for (uint32_t i = 0; i < g_count && pos < 32000; ++i) {
        const med_audit_entry_t *e = &g_entries[i];
        int n = snprintf(buf + pos, 32768 - pos,
                         "#%03u [%-12s] pid=%-6d sha256=%.12s.. | %s\n",
                         e->index, e->event_type, e->source_pid, e->entry_hash, e->detail);
        if (n > 0) pos += (size_t)n;
    }
    pthread_mutex_unlock(&g_lock);

    if ((size_t)ocb->offset >= pos) {
        free(buf);
        _IO_SET_READ_NBYTES(ctp, 0);
        return EOK;
    }
    size_t nleft = pos - (size_t)ocb->offset;
    size_t nbytes = msg->i.nbytes < nleft ? msg->i.nbytes : nleft;
    MsgReply(ctp->rcvid, (int)nbytes, buf + ocb->offset, nbytes);
    ocb->offset += (off_t)nbytes;
    free(buf);
    return _RESMGR_NOREPLY;
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) return status;

    void *data = _DEVCTL_DATA(msg->i);
    int nbytes = 0;

    switch (msg->i.dcmd) {
    case DCMD_MED_AUDIT_APPEND: {
        med_audit_entry_t *in = (med_audit_entry_t *)data;
        pthread_mutex_lock(&g_lock);
        /* Always attribute entry to the kernel-authenticated sender PID */
        append_entry_locked((int32_t)ctp->info.pid, in->event_type, in->detail);
        pthread_mutex_unlock(&g_lock);
        break;
    }
    case DCMD_MED_AUDIT_VERIFY: {
        med_audit_status_t st;
        pthread_mutex_lock(&g_lock);
        st.valid = verify_chain_locked();
        st.count = g_count;
        st.blackbox_pid = (int32_t)getpid();
        pthread_mutex_unlock(&g_lock);
        memcpy(data, &st, sizeof(st));
        nbytes = (int)sizeof(st);
        break;
    }
    default:
        return ENOTTY;
    }

    memset(&msg->o, 0, sizeof(msg->o));
    msg->o.nbytes = nbytes;
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + nbytes);
}

int main(void) {
    slog2_buffer_set_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.num_buffers = 1;
    scfg.verbosity_level = SLOG2_INFO;
    scfg.buffer_set_name = "medvault_blackbox";
    scfg.buffer_config[0].buffer_name = "audit";
    scfg.buffer_config[0].num_pages = 4;
    slog2_register(&scfg, &g_slog_buf, 0);

    pthread_mutex_lock(&g_lock);
    append_entry_locked((int32_t)getpid(), "BOOT", "MedVault blackbox SHA-256 ring (max 128) initialized");
    pthread_mutex_unlock(&g_lock);

    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (!dpp) {
        perror("blackbox_rm: dispatch_create_channel");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 4096;

    resmgr_connect_funcs_t cfuncs;
    resmgr_io_funcs_t ifuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    ifuncs.read = io_read;
    ifuncs.devctl = io_devctl;

    iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);

    int id;
#ifdef USE_SECPOL
    id = secpol_resmgr_attach(NULL, dpp, &rattr, MED_PATH_BLACKBOX, _FTYPE_ANY, 0,
                              &cfuncs, &ifuncs, &attr, NULL);
#else
    id = resmgr_attach(dpp, &rattr, MED_PATH_BLACKBOX, _FTYPE_ANY, 0,
                       &cfuncs, &ifuncs, &attr);
#endif
    if (id == -1) {
        perror("blackbox_rm: resmgr_attach");
        return EXIT_FAILURE;
    }

    printf("[blackbox_rm] mounted %s (pid=%d)\n", MED_PATH_BLACKBOX, getpid());
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) break;
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
