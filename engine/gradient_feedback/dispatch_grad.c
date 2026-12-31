/*
 * Layer 4 - Patch-Free Overflow-Gradient Signal   (ARMv7-A LD_PRELOAD shim)
 *
 * Gives the fuzzer a reward for *growing a copied value toward overflow* by turning a
 * copy length into a synthetic coverage edge -- with ZERO bitmap/TCG surgery. It maps
 * len -> magnitude bucket  b = (len==0)?0:min(31,floor(log2(len)))  and branches into
 * one of NSINK*NBUCK = 160 DISTINCT non-inlined dummy basic blocks -- a SEPARATE
 * 32-bucket bank PER SINK, indexed  blk = sink*32 + b. Because this .so is inside
 * Layer-1's AFL_QEMU_INST_RANGES, stock qemuafl edge coverage records "block blk ran"
 * as a distinct edge. (Per-sink banks = P1: a single shared bank collapsed every sink
 * onto 32 edges, losing sink identity.)
 *
 * TWO entry points feed the gradient:
 *   1. grad_observe(sink, len)  -- the PUBLIC entry. The desock harness calls it from
 *      the GetValue sink (harness.c getval), which is where the real Family-B overflow
 *      copy happens on uClibc httpd and which actually interposes. THIS is the path that
 *      fires on the real target.
 *   2. the libc interposers (strcpy/strcat/memcpy/sprintf) -- observe-then-passthrough.
 *      These fire on glibc targets (the smoke test) and on any handler libc-copy that is
 *      actually interposable; on uClibc httpd most copies route through getval instead.
 *
 * This layer only SHAPES COVERAGE; it is NOT a crash oracle (the over-long-copy oracle
 * lives in the shared harness getval, env HARNESS_OVERFLOW_ORACLE). Ablation:
 * UNIFIRM_GRAD_DISABLE=1 keeps everything running but emits no gradient edges.
 *
 * SINK_TUPLE (bank 6, added for the "state-aware AFL feedback" suggestion): one more
 * 32-bucket bank, fed by grad_observe_tuple() -- a single call per completed fuzzed
 * sub-request, keyed by a hash the harness folds from the FULL state tuple
 * {endpoint, method, auth-class, firmware NVRAM-write-set, response-class}, not just a
 * key-class like SINK_STATE. This is the main-engine (qemuafl) counterpart of the
 * separate state-feedback map proven in engine_libafl -- same tuple design, delivered
 * here as more synthetic edges in the shared bitmap (no second feedback map needed,
 * since afl-fuzz only tracks one). See harness.c's emit_state_tuple().
 *
 * Freestanding: compiles with clang, no libc headers. dlsym(RTLD_NEXT,...) resolves the
 * real libc symbols at runtime; recursion-guarded.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

#ifndef LAYER4_TEST
extern void   *dlsym(void *handle, const char *name);
extern long    write(int fd, const void *buf, unsigned long n);  /* debug only */
extern char   *getenv(const char *name);
#define RTLD_NEXT ((void *)-1L)
#endif

/* ---- per-sink gradient banks: NSINK sinks x NBUCK buckets = NBLK blocks ---- */
#define NSINK 7
#define NBUCK 32
#define NBLK  (NSINK * NBUCK)          /* 224 (5 overflow sinks + 1 state-novelty bank
                                        + 1 state-TUPLE bank) */

/* sink identity -> bank base (sink*NBUCK). GETVALUE is the harness-driven sink that
 * fires on the real uClibc target; the four libc sinks fire where interposable. */
enum { SINK_STRCPY = 0, SINK_STRCAT = 1, SINK_MEMCPY = 2, SINK_SPRINTF = 3, SINK_GETVALUE = 4,
       SINK_STATE = 5,    /* bank 5: state-transition novelty (Set*->Get* propagation) */
       SINK_TUPLE = 6 };  /* bank 6: full state-tuple novelty (endpoint, method, auth-class,
                             firmware NVRAM-write-set, response-class) -- see grad_observe_tuple */

volatile unsigned long g_bucket_hits[NBLK];

/* Ablation gate, set by the harness (whose getenv works) -- grad.so's own getenv does
 * not read the guest env under uClibc, so we cannot self-gate here. 1 = gradient on. */
int grad_enabled = 1;

#define GEN_BUCKET(n) \
  __attribute__((noinline, used)) static void bucket_##n(void){ \
      g_bucket_hits[n] += 1UL; \
      __asm__ __volatile__("" : : "r"(&g_bucket_hits[n]) : "memory"); }

GEN_BUCKET(0)  GEN_BUCKET(1)  GEN_BUCKET(2)  GEN_BUCKET(3)  GEN_BUCKET(4)  GEN_BUCKET(5)  GEN_BUCKET(6)  GEN_BUCKET(7)
GEN_BUCKET(8)  GEN_BUCKET(9)  GEN_BUCKET(10) GEN_BUCKET(11) GEN_BUCKET(12) GEN_BUCKET(13) GEN_BUCKET(14) GEN_BUCKET(15)
GEN_BUCKET(16) GEN_BUCKET(17) GEN_BUCKET(18) GEN_BUCKET(19) GEN_BUCKET(20) GEN_BUCKET(21) GEN_BUCKET(22) GEN_BUCKET(23)
GEN_BUCKET(24) GEN_BUCKET(25) GEN_BUCKET(26) GEN_BUCKET(27) GEN_BUCKET(28) GEN_BUCKET(29) GEN_BUCKET(30) GEN_BUCKET(31)
GEN_BUCKET(32) GEN_BUCKET(33) GEN_BUCKET(34) GEN_BUCKET(35) GEN_BUCKET(36) GEN_BUCKET(37) GEN_BUCKET(38) GEN_BUCKET(39)
GEN_BUCKET(40) GEN_BUCKET(41) GEN_BUCKET(42) GEN_BUCKET(43) GEN_BUCKET(44) GEN_BUCKET(45) GEN_BUCKET(46) GEN_BUCKET(47)
GEN_BUCKET(48) GEN_BUCKET(49) GEN_BUCKET(50) GEN_BUCKET(51) GEN_BUCKET(52) GEN_BUCKET(53) GEN_BUCKET(54) GEN_BUCKET(55)
GEN_BUCKET(56) GEN_BUCKET(57) GEN_BUCKET(58) GEN_BUCKET(59) GEN_BUCKET(60) GEN_BUCKET(61) GEN_BUCKET(62) GEN_BUCKET(63)
GEN_BUCKET(64) GEN_BUCKET(65) GEN_BUCKET(66) GEN_BUCKET(67) GEN_BUCKET(68) GEN_BUCKET(69) GEN_BUCKET(70) GEN_BUCKET(71)
GEN_BUCKET(72) GEN_BUCKET(73) GEN_BUCKET(74) GEN_BUCKET(75) GEN_BUCKET(76) GEN_BUCKET(77) GEN_BUCKET(78) GEN_BUCKET(79)
GEN_BUCKET(80) GEN_BUCKET(81) GEN_BUCKET(82) GEN_BUCKET(83) GEN_BUCKET(84) GEN_BUCKET(85) GEN_BUCKET(86) GEN_BUCKET(87)
GEN_BUCKET(88) GEN_BUCKET(89) GEN_BUCKET(90) GEN_BUCKET(91) GEN_BUCKET(92) GEN_BUCKET(93) GEN_BUCKET(94) GEN_BUCKET(95)
GEN_BUCKET(96) GEN_BUCKET(97) GEN_BUCKET(98) GEN_BUCKET(99) GEN_BUCKET(100) GEN_BUCKET(101) GEN_BUCKET(102) GEN_BUCKET(103)
GEN_BUCKET(104) GEN_BUCKET(105) GEN_BUCKET(106) GEN_BUCKET(107) GEN_BUCKET(108) GEN_BUCKET(109) GEN_BUCKET(110) GEN_BUCKET(111)
GEN_BUCKET(112) GEN_BUCKET(113) GEN_BUCKET(114) GEN_BUCKET(115) GEN_BUCKET(116) GEN_BUCKET(117) GEN_BUCKET(118) GEN_BUCKET(119)
GEN_BUCKET(120) GEN_BUCKET(121) GEN_BUCKET(122) GEN_BUCKET(123) GEN_BUCKET(124) GEN_BUCKET(125) GEN_BUCKET(126) GEN_BUCKET(127)
GEN_BUCKET(128) GEN_BUCKET(129) GEN_BUCKET(130) GEN_BUCKET(131) GEN_BUCKET(132) GEN_BUCKET(133) GEN_BUCKET(134) GEN_BUCKET(135)
GEN_BUCKET(136) GEN_BUCKET(137) GEN_BUCKET(138) GEN_BUCKET(139) GEN_BUCKET(140) GEN_BUCKET(141) GEN_BUCKET(142) GEN_BUCKET(143)
GEN_BUCKET(144) GEN_BUCKET(145) GEN_BUCKET(146) GEN_BUCKET(147) GEN_BUCKET(148) GEN_BUCKET(149) GEN_BUCKET(150) GEN_BUCKET(151)
GEN_BUCKET(152) GEN_BUCKET(153) GEN_BUCKET(154) GEN_BUCKET(155) GEN_BUCKET(156) GEN_BUCKET(157) GEN_BUCKET(158) GEN_BUCKET(159)
/* SINK_STATE bank (160-191): state-transition novelty buckets */
GEN_BUCKET(160) GEN_BUCKET(161) GEN_BUCKET(162) GEN_BUCKET(163) GEN_BUCKET(164) GEN_BUCKET(165) GEN_BUCKET(166) GEN_BUCKET(167)
GEN_BUCKET(168) GEN_BUCKET(169) GEN_BUCKET(170) GEN_BUCKET(171) GEN_BUCKET(172) GEN_BUCKET(173) GEN_BUCKET(174) GEN_BUCKET(175)
GEN_BUCKET(176) GEN_BUCKET(177) GEN_BUCKET(178) GEN_BUCKET(179) GEN_BUCKET(180) GEN_BUCKET(181) GEN_BUCKET(182) GEN_BUCKET(183)
GEN_BUCKET(184) GEN_BUCKET(185) GEN_BUCKET(186) GEN_BUCKET(187) GEN_BUCKET(188) GEN_BUCKET(189) GEN_BUCKET(190) GEN_BUCKET(191)
/* SINK_TUPLE bank (192-223): full state-tuple novelty buckets */
GEN_BUCKET(192) GEN_BUCKET(193) GEN_BUCKET(194) GEN_BUCKET(195) GEN_BUCKET(196) GEN_BUCKET(197) GEN_BUCKET(198) GEN_BUCKET(199)
GEN_BUCKET(200) GEN_BUCKET(201) GEN_BUCKET(202) GEN_BUCKET(203) GEN_BUCKET(204) GEN_BUCKET(205) GEN_BUCKET(206) GEN_BUCKET(207)
GEN_BUCKET(208) GEN_BUCKET(209) GEN_BUCKET(210) GEN_BUCKET(211) GEN_BUCKET(212) GEN_BUCKET(213) GEN_BUCKET(214) GEN_BUCKET(215)
GEN_BUCKET(216) GEN_BUCKET(217) GEN_BUCKET(218) GEN_BUCKET(219) GEN_BUCKET(220) GEN_BUCKET(221) GEN_BUCKET(222) GEN_BUCKET(223)

/* explicit switch -> distinct blocks (no table-collapse to a single block) */
__attribute__((noinline, used))
void dispatch_grad_block(unsigned blk){
    if (blk >= NBLK) blk = NBLK - 1;
    switch (blk){
        case   0: bucket_0(); break;  case   1: bucket_1(); break;  case   2: bucket_2(); break;  case   3: bucket_3(); break;
        case   4: bucket_4(); break;  case   5: bucket_5(); break;  case   6: bucket_6(); break;  case   7: bucket_7(); break;
        case   8: bucket_8(); break;  case   9: bucket_9(); break;  case  10: bucket_10(); break;  case  11: bucket_11(); break;
        case  12: bucket_12(); break;  case  13: bucket_13(); break;  case  14: bucket_14(); break;  case  15: bucket_15(); break;
        case  16: bucket_16(); break;  case  17: bucket_17(); break;  case  18: bucket_18(); break;  case  19: bucket_19(); break;
        case  20: bucket_20(); break;  case  21: bucket_21(); break;  case  22: bucket_22(); break;  case  23: bucket_23(); break;
        case  24: bucket_24(); break;  case  25: bucket_25(); break;  case  26: bucket_26(); break;  case  27: bucket_27(); break;
        case  28: bucket_28(); break;  case  29: bucket_29(); break;  case  30: bucket_30(); break;  case  31: bucket_31(); break;
        case  32: bucket_32(); break;  case  33: bucket_33(); break;  case  34: bucket_34(); break;  case  35: bucket_35(); break;
        case  36: bucket_36(); break;  case  37: bucket_37(); break;  case  38: bucket_38(); break;  case  39: bucket_39(); break;
        case  40: bucket_40(); break;  case  41: bucket_41(); break;  case  42: bucket_42(); break;  case  43: bucket_43(); break;
        case  44: bucket_44(); break;  case  45: bucket_45(); break;  case  46: bucket_46(); break;  case  47: bucket_47(); break;
        case  48: bucket_48(); break;  case  49: bucket_49(); break;  case  50: bucket_50(); break;  case  51: bucket_51(); break;
        case  52: bucket_52(); break;  case  53: bucket_53(); break;  case  54: bucket_54(); break;  case  55: bucket_55(); break;
        case  56: bucket_56(); break;  case  57: bucket_57(); break;  case  58: bucket_58(); break;  case  59: bucket_59(); break;
        case  60: bucket_60(); break;  case  61: bucket_61(); break;  case  62: bucket_62(); break;  case  63: bucket_63(); break;
        case  64: bucket_64(); break;  case  65: bucket_65(); break;  case  66: bucket_66(); break;  case  67: bucket_67(); break;
        case  68: bucket_68(); break;  case  69: bucket_69(); break;  case  70: bucket_70(); break;  case  71: bucket_71(); break;
        case  72: bucket_72(); break;  case  73: bucket_73(); break;  case  74: bucket_74(); break;  case  75: bucket_75(); break;
        case  76: bucket_76(); break;  case  77: bucket_77(); break;  case  78: bucket_78(); break;  case  79: bucket_79(); break;
        case  80: bucket_80(); break;  case  81: bucket_81(); break;  case  82: bucket_82(); break;  case  83: bucket_83(); break;
        case  84: bucket_84(); break;  case  85: bucket_85(); break;  case  86: bucket_86(); break;  case  87: bucket_87(); break;
        case  88: bucket_88(); break;  case  89: bucket_89(); break;  case  90: bucket_90(); break;  case  91: bucket_91(); break;
        case  92: bucket_92(); break;  case  93: bucket_93(); break;  case  94: bucket_94(); break;  case  95: bucket_95(); break;
        case  96: bucket_96(); break;  case  97: bucket_97(); break;  case  98: bucket_98(); break;  case  99: bucket_99(); break;
        case 100: bucket_100(); break;  case 101: bucket_101(); break;  case 102: bucket_102(); break;  case 103: bucket_103(); break;
        case 104: bucket_104(); break;  case 105: bucket_105(); break;  case 106: bucket_106(); break;  case 107: bucket_107(); break;
        case 108: bucket_108(); break;  case 109: bucket_109(); break;  case 110: bucket_110(); break;  case 111: bucket_111(); break;
        case 112: bucket_112(); break;  case 113: bucket_113(); break;  case 114: bucket_114(); break;  case 115: bucket_115(); break;
        case 116: bucket_116(); break;  case 117: bucket_117(); break;  case 118: bucket_118(); break;  case 119: bucket_119(); break;
        case 120: bucket_120(); break;  case 121: bucket_121(); break;  case 122: bucket_122(); break;  case 123: bucket_123(); break;
        case 124: bucket_124(); break;  case 125: bucket_125(); break;  case 126: bucket_126(); break;  case 127: bucket_127(); break;
        case 128: bucket_128(); break;  case 129: bucket_129(); break;  case 130: bucket_130(); break;  case 131: bucket_131(); break;
        case 132: bucket_132(); break;  case 133: bucket_133(); break;  case 134: bucket_134(); break;  case 135: bucket_135(); break;
        case 136: bucket_136(); break;  case 137: bucket_137(); break;  case 138: bucket_138(); break;  case 139: bucket_139(); break;
        case 140: bucket_140(); break;  case 141: bucket_141(); break;  case 142: bucket_142(); break;  case 143: bucket_143(); break;
        case 144: bucket_144(); break;  case 145: bucket_145(); break;  case 146: bucket_146(); break;  case 147: bucket_147(); break;
        case 148: bucket_148(); break;  case 149: bucket_149(); break;  case 150: bucket_150(); break;  case 151: bucket_151(); break;
        case 152: bucket_152(); break;  case 153: bucket_153(); break;  case 154: bucket_154(); break;  case 155: bucket_155(); break;
        case 156: bucket_156(); break;  case 157: bucket_157(); break;  case 158: bucket_158(); break;  case 159: bucket_159(); break;
        case 160: bucket_160(); break;  case 161: bucket_161(); break;  case 162: bucket_162(); break;  case 163: bucket_163(); break;
        case 164: bucket_164(); break;  case 165: bucket_165(); break;  case 166: bucket_166(); break;  case 167: bucket_167(); break;
        case 168: bucket_168(); break;  case 169: bucket_169(); break;  case 170: bucket_170(); break;  case 171: bucket_171(); break;
        case 172: bucket_172(); break;  case 173: bucket_173(); break;  case 174: bucket_174(); break;  case 175: bucket_175(); break;
        case 176: bucket_176(); break;  case 177: bucket_177(); break;  case 178: bucket_178(); break;  case 179: bucket_179(); break;
        case 180: bucket_180(); break;  case 181: bucket_181(); break;  case 182: bucket_182(); break;  case 183: bucket_183(); break;
        case 184: bucket_184(); break;  case 185: bucket_185(); break;  case 186: bucket_186(); break;  case 187: bucket_187(); break;
        case 188: bucket_188(); break;  case 189: bucket_189(); break;  case 190: bucket_190(); break;  case 191: bucket_191(); break;
        case 192: bucket_192(); break;  case 193: bucket_193(); break;  case 194: bucket_194(); break;  case 195: bucket_195(); break;
        case 196: bucket_196(); break;  case 197: bucket_197(); break;  case 198: bucket_198(); break;  case 199: bucket_199(); break;
        case 200: bucket_200(); break;  case 201: bucket_201(); break;  case 202: bucket_202(); break;  case 203: bucket_203(); break;
        case 204: bucket_204(); break;  case 205: bucket_205(); break;  case 206: bucket_206(); break;  case 207: bucket_207(); break;
        case 208: bucket_208(); break;  case 209: bucket_209(); break;  case 210: bucket_210(); break;  case 211: bucket_211(); break;
        case 212: bucket_212(); break;  case 213: bucket_213(); break;  case 214: bucket_214(); break;  case 215: bucket_215(); break;
        case 216: bucket_216(); break;  case 217: bucket_217(); break;  case 218: bucket_218(); break;  case 219: bucket_219(); break;
        case 220: bucket_220(); break;  case 221: bucket_221(); break;  case 222: bucket_222(); break;  case 223: bucket_223(); break;
        default: bucket_223(); break;
    }
}

/* PUBLIC state-novelty entry: a Set*->Get* cross-request propagation was observed; emit a
 * synthetic edge in the SINK_STATE bank keyed by a key-class id (0-31). Because this .so is
 * in AFL_QEMU_INST_RANGES, stock coverage records "a new state class became reachable" as a
 * distinct edge -> the scheduler/AFL reward state novelty with zero bitmap surgery. Resolved
 * by unique name via dlsym from the harness (no libc shadowing). */
__attribute__((noinline, used))
void grad_observe_state(unsigned cls){
    if (!grad_enabled) return;
    dispatch_grad_block(SINK_STATE * NBUCK + (cls & (NBUCK - 1)));
}

/* PUBLIC state-TUPLE entry (perplexity-suggestion #1/#5): one call per completed fuzzed
 * sub-request, with `tuple` already folded by the harness from
 * {endpoint, method, auth-class, firmware-NVRAM-write-set, response-class} into a single
 * 32-bucket id -- see harness.c's emit_state_tuple(). Because this .so is in
 * AFL_QEMU_INST_RANGES, a newly-reached tuple bucket is recorded as a distinct edge by
 * stock qemuafl, with zero bitmap/TCG surgery (same trick as grad_observe_state, just
 * fed a richer key). Resolved by unique name via dlsym from the harness. */
__attribute__((noinline, used))
void grad_observe_tuple(unsigned tuple){
    if (!grad_enabled) return;
    dispatch_grad_block(SINK_TUPLE * NBUCK + (tuple & (NBUCK - 1)));
}

/* back-compat shim: original single-bank entry maps onto sink 0's bank. */
__attribute__((noinline, used))
void dispatch_grad_bucket(unsigned bucket){
    if (bucket > 31) bucket = 31;
    dispatch_grad_block(bucket);               /* SINK_STRCPY bank */
}

unsigned len_bucket(unsigned long len){
    if (len == 0) return 0;
    unsigned b = (unsigned)((sizeof(unsigned long) * 8 - 1) - __builtin_clzl(len));
    return b > 31 ? 31 : b;
}

/* map (sink, len) -> global block index, clamped into the sink's own 32-bank */
unsigned grad_index(unsigned sink, unsigned long len){
    if (sink >= NSINK) sink = NSINK - 1;
    return sink * NBUCK + len_bucket(len);
}

#ifndef LAYER4_TEST
/* PUBLIC gradient entry: dispatch the (sink,len) block unless disabled. Called by the
 * harness (GetValue sink) and by the libc interposers below. Safe to call from any
 * preloaded shim; resolves to this .so by its unique name (no libc shadowing). */
void grad_observe(unsigned sink, unsigned long len){
    if (!grad_enabled) return;                  /* ablation gate (set by the harness) */
    unsigned blk = grad_index(sink, len);
    dispatch_grad_block(blk);
    static int dbg = -1;
    if (dbg < 0) dbg = getenv("UNIFIRM_GRAD_DEBUG") ? 1 : 0;
    if (dbg){
        char m[40] = "grad sink=  len=        blk=   \n";
        m[10] = (char)('0' + (sink % 10));
        unsigned long v = len; int p = 23;
        if (v == 0) m[16] = '0';
        while (v && p >= 16){ m[p--] = (char)('0' + v % 10); v /= 10; }
        m[29] = (char)('0' + (blk / 100) % 10);
        m[30] = (char)('0' + (blk / 10) % 10);
        m[31] = (char)('0' + (blk % 10));
        write(2, m, 33);
    }
}

/* ---- recursion guard (real funcs may internally call interposed ones) ----
 * Plain global (NOT __thread): the httpd request loop is single-threaded and the old
 * ld-uClibc.so.0 rejects TLS in a preloaded library. */
static volatile int in_hook = 0;

typedef char *(*strcpy_f)(char *, const char *);
typedef char *(*strcat_f)(char *, const char *);
typedef void *(*memcpy_f)(void *, const void *, size_t);
typedef int   (*vsprintf_f)(char *, const char *, va_list);
static strcpy_f   real_strcpy;
static strcat_f   real_strcat;
static memcpy_f   real_memcpy;
static vsprintf_f real_vsprintf;

static unsigned long my_strlen(const char *s){
    const char *p = s; while (*p) p++; return (unsigned long)(p - s);
}

/* ---- libc interposers (observe-then-passthrough), each tagged with its sink id ---- */
char *strcpy(char *dst, const char *src){
    if (!real_strcpy) real_strcpy = (strcpy_f)dlsym(RTLD_NEXT, "strcpy");
    if (!in_hook){ in_hook = 1; grad_observe(SINK_STRCPY, my_strlen(src)); in_hook = 0; }
    if (real_strcpy) return real_strcpy(dst, src);
    char *d = dst; while ((*d++ = *src++)) {} return dst;
}
char *strcat(char *dst, const char *src){
    if (!real_strcat) real_strcat = (strcat_f)dlsym(RTLD_NEXT, "strcat");
    if (!in_hook){ in_hook = 1; grad_observe(SINK_STRCAT, my_strlen(src)); in_hook = 0; }
    if (real_strcat) return real_strcat(dst, src);
    char *d = dst; while (*d) d++; while ((*d++ = *src++)) {} return dst;
}
void *memcpy(void *dst, const void *src, size_t n){
    if (!real_memcpy) real_memcpy = (memcpy_f)dlsym(RTLD_NEXT, "memcpy");
    if (!in_hook){ in_hook = 1; grad_observe(SINK_MEMCPY, (unsigned long)n); in_hook = 0; }
    if (real_memcpy) return real_memcpy(dst, src, n);
    unsigned char *d = dst; const unsigned char *s = src;
    for (size_t i = 0; i < n; i++) d[i] = s[i]; return dst;
}
int sprintf(char *dst, const char *fmt, ...){
    if (!real_vsprintf) real_vsprintf = (vsprintf_f)dlsym(RTLD_NEXT, "vsprintf");
    va_list ap; va_start(ap, fmt);
    int r; if (real_vsprintf) r = real_vsprintf(dst, fmt, ap); else { r = 0; dst[0] = 0; }
    va_end(ap);
    if (!in_hook && r > 0){ in_hook = 1; grad_observe(SINK_SPRINTF, (unsigned long)r); in_hook = 0; }
    return r;
}
#endif /* LAYER4_TEST */
