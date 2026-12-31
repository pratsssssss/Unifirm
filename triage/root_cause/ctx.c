/* ctx.so: crash-context collector for triage replays (successor of harness/web_harness/segloc.c, which stays unchanged).
 * Preloaded LAST (after the harness). On SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT it prints one line
 *   TRI-CTX sig=<n> pc=<pc> lr=<lr> sp=<sp> addr=<fault address> r0=.. r1=.. r2=.. r3=..
 * (r0-r3 are the argument registers: destination / source pointers and lengths when the fault is inside a copy
 * routine), asks model.so (if loaded) for the crash-time configuration/auth state (TRI-STATE line), then makes a
 * marker syscall (0x1f00) so the pact.so plugin prints its shadow call stack and executed path, and finally dies
 * with the same signal (exit status unchanged, so 139 still means SIGSEGV).
 * The faulting instruction is read by the triage script from the binary file (no guest read at a bad pc). */
typedef unsigned long ul;
extern long write(int fd, const void *b, ul n);
extern long syscall(long n, ...);
extern int raise(int s);
extern void *dlsym(void *h, const char *s);
/* kernel ARM rt_sigaction layout: handler, flags, restorer, 64-bit mask */
struct ksa { void (*h)(int, void *, void *); ul flags; void (*restorer)(void); ul mask[2]; };

static void put(const char *m) { ul n = 0; while (m[n]) n++; write(2, m, n); }
static void putx(const char *k, ul v)
{
    char b[16]; int i = 15;
    b[i] = 0;
    do { b[--i] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    put(k); put(b + i);
}

static void onFault(int sig, void *info, void *uc)
{
    ul addr = ((ul *)info)[3];   /* siginfo: si_signo, si_errno, si_code, si_addr */
    /* ucontext: uc_flags, uc_link, uc_stack(3 words), then sigcontext:
     * trap_no, error_code, oldmask, r0..r10, fp, ip, sp, lr, pc, cpsr, fault_address */
    ul *sc = (ul *)uc + 5;
    put("TRI-CTX"); putx(" sig=", (ul)sig); putx(" pc=", sc[18]); putx(" lr=", sc[17]); putx(" sp=", sc[16]);
    putx(" addr=", addr); putx(" r0=", sc[3]); putx(" r1=", sc[4]); putx(" r2=", sc[5]); putx(" r3=", sc[6]);
    put("\n");
    /* guard.so (heap oracle replay only): is the fault address in one of its blocks or guard pages? */
    int (*explain)(ul) = (int (*)(ul))dlsym(0, "guard_explain");
    if (explain) explain(addr);
    void (*state)(void) = (void (*)(void))dlsym(0, "tri_state");
    if (state) state();
    syscall(0x1f00);
    raise(sig); /* SA_RESETHAND|SA_NODEFER: default action now, same exit status */
}

__attribute__((constructor)) static void init(void)
{
    static const int sigs[] = {11, 7, 4, 8, 6};
    struct ksa a = {0};
    a.h = onFault;
    a.flags = 4 | 0x40000000UL | 0x80000000UL; /* SA_SIGINFO | SA_NODEFER | SA_RESETHAND */
    for (int i = 0; i < 5; i++) syscall(174, sigs[i], &a, 0, 8); /* rt_sigaction */
}
