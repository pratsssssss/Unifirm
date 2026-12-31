/* pact.c: triage-only QEMU TCG plugin for ARM32 user-mode (qemuafl / QEMU 5.2 plugin API v0).
 * Load with: afl-qemu-trace -plugin pact.so[,arg=LIMIT] ...   (never used while fuzzing)
 *
 * What it records, without symbols or source:
 *  - Shadow call stack. A call (bl, blx, "mov lr, pc") pushes its return address; reaching that
 *    address pops it. It lives in the host, so a guest stack overflow cannot corrupt it.
 *  - Saved-LR watch (stack overflow pinning). When a function's prologue pushes lr
 *    (stmdb sp!, {..., lr} or str lr, [sp, #-4]!), the stack slot that holds lr is protected while the
 *    frame is live. Any other store to it is reported with the storing pc and the shadow stack:
 *    "PACT STACK_OOBW pc=... slot=... owner=..." (the first one is the root cause of a smashed return).
 *  - Fault pc: the last instruction started before the process died (reported at exit).
 *  - Loop oracle: if more than LIMIT guest instructions run, report the hottest translation block
 *    (the loop header) and stop the process with exit code 124 (CWE-835/CWE-400 evidence).
 *  - Module map: host /proc/self/maps lines for the rootfs, so addresses can be made module-relative.
 *  - Path (arg from=<handler entry>, plo/phi=<main binary range>): from the first time the handler entry runs, the
 *    start address of every main-binary basic block, in order of first execution, is recorded and printed as
 *    "PACT PATH n=<count> a b c ..." at the fault and at exit (used for the handler-to-sink path hash).
 * All output goes to stderr, one line per event, prefixed "PACT ". */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define DEPTH 512
#define MAXTB 65536

typedef struct { uint32_t ret, callsite, fn, slot; } Frame;
typedef struct { uint32_t pc; uint64_t n; } TbCount;
typedef struct { uint32_t pc; uint8_t kind; } Insn;   /* kind: 1 call, 2 mov-lr-pc, 3 push-lr */

static Frame st[DEPTH];
static int sp;                       /* shadow stack depth */
static uint32_t pendRet, pendSite;   /* call seen, not yet confirmed taken */
static int pendKind;
static uint32_t pushMax; static int pushOpen;  /* stores of the current push-lr instruction */
static uint32_t lastPc;
static uint64_t icount, limit = 400000000ULL;
static TbCount tbs[MAXTB]; static int nTb;
static int violations, reported, mapsDone;
static const char *rootTag = "/core";
static uint32_t pFrom, pLo = 0x8000, pHi = 0xf7000, pathOn, nPath, pathDone;
#define MAXPATH 16384
static uint32_t path[MAXPATH];
static uint8_t *seenBlk;

static void dumpPath(void)
{
    if (!pFrom || pathDone) return;
    pathDone = 1;
    fprintf(stderr, "PACT PATH n=%u", nPath);
    for (uint32_t i = 0; i < nPath; i++) fprintf(stderr, " %x", path[i]);
    fprintf(stderr, "\n");
}

static void dumpStack(const char *tag)
{
    fprintf(stderr, "PACT %s depth=%d", tag, sp);
    for (int i = sp - 1, k = 0; i >= 0 && k < 16; i--, k++)
        fprintf(stderr, " %08x>%08x", st[i].callsite, st[i].fn);
    fprintf(stderr, "\n");
}

static void dumpMaps(void)
{
    if (mapsDone) return;
    mapsDone = 1;
    FILE *f = fopen("/proc/self/maps", "r");
    char l[512];
    if (!f) return;
    while (fgets(l, sizeof l, f))
        if (strstr(l, rootTag)) fprintf(stderr, "PACT MAP %s", l);
    fclose(f);
}

static void closePush(void)
{
    if (pushOpen && sp > 0 && pushMax) st[sp - 1].slot = pushMax; /* latest prologue wins (tail calls) */
    pushOpen = 0;
}

/* every instruction: confirm/pop calls, count, remember pc */
static void onInsn(unsigned int vcpu, void *u)
{
    (void)vcpu;
    Insn *in = u;
    uint32_t pc = in->pc;
    closePush();
    if (pendKind) {
        /* a conditional call that was not taken falls through to the next instruction */
        if (pc != pendSite + 4 && pc != pendRet && sp < DEPTH) {
            st[sp].ret = pendRet; st[sp].callsite = pendSite; st[sp].fn = pc; st[sp].slot = 0; sp++;
        }
        pendKind = 0;
    }
    /* returns: pop to the matching frame (handles tail calls and longjmp-like unwinds) */
    for (int i = sp - 1; i >= 0 && i >= sp - 8; i--)
        if (st[i].ret == pc) { sp = i; break; }
    if (in->kind == 1 || in->kind == 2) {
        pendKind = in->kind; pendSite = pc; pendRet = pc + (in->kind == 2 ? 8 : 4);
    }
    if (in->kind == 3) { pushOpen = 1; pushMax = 0; }
    lastPc = pc;
    if (++icount > limit) {
        int best = 0;
        for (int i = 1; i < nTb; i++) if (tbs[i].n > tbs[best].n) best = i;
        fprintf(stderr, "PACT HANG icount=%llu loop_header=%08x hits=%llu\n", (unsigned long long)icount,
                nTb ? tbs[best].pc : 0, nTb ? (unsigned long long)tbs[best].n : 0ULL);
        dumpStack("STACK");
        dumpMaps();
        exit(124);
    }
}

static void onStore(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t va, void *u)
{
    (void)vcpu;
    Insn *in = u;
    if (!qemu_plugin_mem_is_store(info)) return;
    uint32_t a = (uint32_t)va, n = 1u << qemu_plugin_mem_size_shift(info);
    if (in->kind == 3 && pushOpen) { if (a > pushMax) pushMax = a; return; }
    for (int i = sp - 1; i >= 0; i--) {
        uint32_t s = st[i].slot;
        if (s && a <= s + 3 && a + n > s) {
            if (i == sp - 1) { st[i].slot = 0; break; } /* own frame reusing its slot: not a cross-frame write */
            violations++;
            if (reported < 16) {
                reported++;
                fprintf(stderr, "PACT STACK_OOBW pc=%08x addr=%08x slot=%08x owner=%08x owner_callsite=%08x frames_up=%d\n",
                        in->pc, a, s, st[i].fn, st[i].callsite, sp - 1 - i);
                dumpStack("STACK");
                dumpMaps();
            }
            st[i].slot = 0; /* report each smashed slot once */
            break;
        }
    }
}

static void onSys(qemu_plugin_id_t id, unsigned int vcpu, int64_t num, uint64_t a1, uint64_t a2, uint64_t a3,
                  uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8)
{
    (void)id; (void)vcpu; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    if (num != 0x1f00) return; /* marker from fault.so: the guest just faulted */
    fprintf(stderr, "PACT FAULT_SEEN icount=%llu stack_oobw=%d\n", (unsigned long long)icount, violations);
    dumpStack("FAULTSTACK");
    dumpPath();
    dumpMaps();
}

static void onTb(unsigned int vcpu, void *u)
{
    (void)vcpu;
    TbCount *t = u;
    t->n++;
    if (!pFrom) return;
    uint32_t pc = t->pc;
    if (pc == pFrom) pathOn = 1;
    if (pathOn && pc >= pLo && pc < pHi && nPath < MAXPATH) {
        uint32_t k = (pc - pLo) >> 1;
        if (!(seenBlk[k >> 3] & (1u << (k & 7)))) { seenBlk[k >> 3] |= (uint8_t)(1u << (k & 7)); path[nPath++] = pc; }
    }
}

static int classify(uint32_t w, size_t sz)
{
    if (sz != 4) return 0;                                   /* Thumb: not handled */
    uint32_t cond = w >> 28;
    if (cond != 0xF && (w & 0x0F000000) == 0x0B000000) return 1;   /* bl */
    if (cond == 0xF && (w & 0x0E000000) == 0x0A000000) return 1;   /* blx imm */
    if ((w & 0x0FFFFFF0) == 0x012FFF30) return 1;                  /* blx reg */
    if ((w & 0x0FFFFFFF) == 0x01A0E00F) return 2;                  /* mov lr, pc */
    if ((w & 0x0FFF4000) == 0x092D4000) return 3;                  /* stmdb sp!, {..., lr} */
    if ((w & 0x0FFFFFFF) == 0x052DE004) return 3;                  /* str lr, [sp, #-4]! */
    return 0;
}

static void onTrans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    if (nTb < MAXTB) {
        TbCount *t = &tbs[nTb++];
        t->pc = (uint32_t)qemu_plugin_tb_vaddr(tb); t->n = 0;
        qemu_plugin_register_vcpu_tb_exec_cb(tb, onTb, QEMU_PLUGIN_CB_NO_REGS, t);
    }
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *q = qemu_plugin_tb_get_insn(tb, i);
        Insn *in = malloc(sizeof *in);
        uint32_t w = 0;
        size_t sz = qemu_plugin_insn_size(q);
        memcpy(&w, qemu_plugin_insn_data(q), sz < 4 ? sz : 4);
        in->pc = (uint32_t)qemu_plugin_insn_vaddr(q);
        in->kind = (uint8_t)classify(w, sz);
        qemu_plugin_register_vcpu_insn_exec_cb(q, onInsn, QEMU_PLUGIN_CB_NO_REGS, in);
        qemu_plugin_register_vcpu_mem_cb(q, onStore, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_W, in);
    }
}

static void onExit(qemu_plugin_id_t id, void *u)
{
    (void)id; (void)u;
    fprintf(stderr, "PACT EXIT last_pc=%08x icount=%llu stack_oobw=%d\n", lastPc, (unsigned long long)icount, violations);
    dumpStack("STACK");
    dumpPath();
    dumpMaps();
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv)
{
    (void)info;
    for (int i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "limit=", 6)) limit = strtoull(argv[i] + 6, 0, 0);
        if (!strncmp(argv[i], "root=", 5)) rootTag = argv[i] + 5;
        if (!strncmp(argv[i], "from=", 5)) pFrom = (uint32_t)strtoul(argv[i] + 5, 0, 0);
        if (!strncmp(argv[i], "plo=", 4)) pLo = (uint32_t)strtoul(argv[i] + 4, 0, 0);
        if (!strncmp(argv[i], "phi=", 4)) pHi = (uint32_t)strtoul(argv[i] + 4, 0, 0);
    }
    if (pFrom) seenBlk = calloc(((pHi - pLo) >> 4) + 1, 1);
    qemu_plugin_register_vcpu_tb_trans_cb(id, onTrans);
    qemu_plugin_register_vcpu_syscall_cb(id, onSys);
    qemu_plugin_register_atexit_cb(id, onExit, 0);
    return 0;
}
