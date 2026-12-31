/* guard.so: guest-side write guard for the non-network targets (ARM, preloaded into the target).
 *
 * Works without root, namespaces or Landlock, so it is the layer that is always on. It refuses every
 * libc call that would create, change or delete something outside the allowed places:
 *   open/creat/fopen with write intent, mkdir, rmdir, unlink, rename, link, symlink, truncate, chmod,
 *   chown, mknod, mkfifo (and the *64 / *at variants).
 * Allowed: paths below a GUARD_W directory (':'-separated), the GUARD_FILE files, /dev/null.
 * Paths are made absolute, "." and ".." are folded, and symlinks are resolved (realpath) before the check,
 * so "../../x", absolute paths and symlinks planted inside the scratch folder cannot get out.
 * A refused call returns -1 / NULL with errno EACCES and prints one line to stderr.
 * Limit: it sees libc calls only. A raw system call or a statically linked target bypasses it
 * (the Landlock layer of engine/non_network/jail/llrun.c covers those when the kernel has Landlock).
 */
#define _GNU_SOURCE
extern void *dlsym(void *, const char *);
extern char *getenv(const char *);
extern unsigned long strlen(const char *);
extern void *memcpy(void *, const void *, unsigned long);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, unsigned long);
extern long write(int, const void *, unsigned long);
extern char *getcwd(char *, unsigned long);
extern char *realpath(const char *, char *);
extern long readlink(const char *, char *, unsigned long);
extern int *__errno_location(void);
#define RTLD_NEXT ((void *)-1L)
#define EACCES 13
#define AT_FDCWD (-100)
#define PATHMAX 4096
typedef __builtin_va_list va_list;
#define va_start(a, b) __builtin_va_start(a, b)
#define va_end(a) __builtin_va_end(a)
#define va_arg(a, t) __builtin_va_arg(a, t)

static const char *g_w, *g_file;

static void say(const char *op, const char *path) {
  write(2, "guard: blocked ", 15); write(2, op, strlen(op)); write(2, " ", 1);
  write(2, path, strlen(path)); write(2, "\n", 1);
}
static int under(const char *p, const char *dir) {      /* p == dir or p below dir */
  unsigned long n = strlen(dir);
  while (n > 1 && dir[n - 1] == '/') n--;
  if (strncmp(p, dir, n)) return 0;
  return p[n] == 0 || p[n] == '/' || n == 1;
}
static int in_list(const char *p, const char *list) {
  char one[PATHMAX]; const char *s = list;
  while (s && *s) {
    unsigned long n = 0; while (s[n] && s[n] != ':') n++;
    if (n && n < sizeof one) { memcpy(one, s, n); one[n] = 0; if (under(p, one)) return 1; }
    s += n; if (*s == ':') s++;
  }
  return 0;
}
/* absolute, folded ("." ".."), symlink-resolved path in out; 0 = ok */
static int absolutize(int dirfd, const char *path, char *out) {
  char tmp[PATHMAX * 2]; unsigned long n = 0;
  if (path[0] != '/') {
    char base[PATHMAX];
    if (dirfd == AT_FDCWD) { if (!getcwd(base, sizeof base)) return -1; }
    else {
      char l[40]; const char *pre = "/proc/self/fd/"; unsigned long k = 0;
      while (pre[k]) { l[k] = pre[k]; k++; }
      int v = dirfd; char d[12]; int dn = 0; if (v == 0) d[dn++] = '0';
      while (v > 0) { d[dn++] = '0' + v % 10; v /= 10; }
      while (dn) l[k++] = d[--dn];
      l[k] = 0;
      long r = readlink(l, base, sizeof base - 1); if (r < 0) return -1; base[r] = 0;
    }
    n = strlen(base); if (n + strlen(path) + 2 >= sizeof tmp) return -1;
    memcpy(tmp, base, n); tmp[n++] = '/';
  }
  unsigned long pl = strlen(path); if (n + pl + 1 >= sizeof tmp) return -1;
  memcpy(tmp + n, path, pl + 1);
  /* fold */
  char fold[PATHMAX * 2]; unsigned long o = 0, i = 0;
  while (tmp[i]) {
    while (tmp[i] == '/') i++;
    unsigned long s = i; while (tmp[i] && tmp[i] != '/') i++;
    unsigned long l = i - s; if (!l) break;
    if (l == 1 && tmp[s] == '.') continue;
    if (l == 2 && tmp[s] == '.' && tmp[s + 1] == '.') { while (o > 0 && fold[o - 1] != '/') o--; if (o > 0) o--; continue; }
    fold[o++] = '/'; memcpy(fold + o, tmp + s, l); o += l;
  }
  if (!o) fold[o++] = '/';
  fold[o] = 0;
  /* resolve symlinks: the whole path if it exists, else its parent directory */
  char *r = realpath(fold, out);
  if (r) return 0;
  unsigned long e = o; while (e > 0 && fold[e - 1] != '/') e--;
  char parent[PATHMAX * 2]; unsigned long pe = e > 1 ? e - 1 : 1; memcpy(parent, fold, pe); parent[pe] = 0;
  char rp[PATHMAX];
  if (!realpath(parent, rp)) { memcpy(out, fold, o + 1); return 0; }       /* parent missing: the call fails anyway */
  unsigned long rl = strlen(rp), bl = o - e;
  if (rl + bl + 2 >= PATHMAX) return -1;
  memcpy(out, rp, rl); if (rl > 1) out[rl++] = '/'; memcpy(out + rl, fold + e, bl + 1);
  return 0;
}
static int allowed(int dirfd, const char *path) {
  char abs[PATHMAX];
  if (!path) return 1;
  if (absolutize(dirfd, path, abs)) return 0;
  if (!strcmp(abs, "/dev/null")) return 1;
  if (g_w && in_list(abs, g_w)) return 1;
  if (g_file && in_list(abs, g_file)) return 1;
  return 0;
}
static int deny(const char *op, const char *path) { say(op, path); *__errno_location() = EACCES; return -1; }

__attribute__((constructor)) static void guard_init(void) { g_w = getenv("GUARD_W"); g_file = getenv("GUARD_FILE"); }

#define REAL(name, ret, ...) static ret (*real_##name)(__VA_ARGS__); \
  static void load_##name(void) { if (!real_##name) real_##name = (ret (*)(__VA_ARGS__))dlsym(RTLD_NEXT, #name); }
#define WANT_WRITE(fl) (((fl) & 3) != 0 || ((fl) & 0100) || ((fl) & 01000) || ((fl) & 02000))

REAL(open, int, const char *, int, unsigned)
int open(const char *p, int fl, ...) { va_list a; va_start(a, fl); unsigned m = va_arg(a, unsigned); va_end(a);
  if (WANT_WRITE(fl) && !allowed(AT_FDCWD, p)) return deny("open", p); load_open(); return real_open(p, fl, m); }
REAL(open64, int, const char *, int, unsigned)
int open64(const char *p, int fl, ...) { va_list a; va_start(a, fl); unsigned m = va_arg(a, unsigned); va_end(a);
  if (WANT_WRITE(fl) && !allowed(AT_FDCWD, p)) return deny("open64", p); load_open64(); return real_open64(p, fl, m); }
REAL(openat, int, int, const char *, int, unsigned)
int openat(int d, const char *p, int fl, ...) { va_list a; va_start(a, fl); unsigned m = va_arg(a, unsigned); va_end(a);
  if (WANT_WRITE(fl) && !allowed(d, p)) return deny("openat", p); load_openat(); return real_openat(d, p, fl, m); }
REAL(openat64, int, int, const char *, int, unsigned)
int openat64(int d, const char *p, int fl, ...) { va_list a; va_start(a, fl); unsigned m = va_arg(a, unsigned); va_end(a);
  if (WANT_WRITE(fl) && !allowed(d, p)) return deny("openat64", p); load_openat64(); return real_openat64(d, p, fl, m); }
REAL(creat, int, const char *, unsigned)
int creat(const char *p, unsigned m) { if (!allowed(AT_FDCWD, p)) return deny("creat", p); load_creat(); return real_creat(p, m); }
REAL(creat64, int, const char *, unsigned)
int creat64(const char *p, unsigned m) { if (!allowed(AT_FDCWD, p)) return deny("creat64", p); load_creat64(); return real_creat64(p, m); }
static int mode_writes(const char *m) { for (; *m; m++) if (*m == 'w' || *m == 'a' || *m == '+') return 1; return 0; }
REAL(fopen, void *, const char *, const char *)
void *fopen(const char *p, const char *m) { if (mode_writes(m) && !allowed(AT_FDCWD, p)) { deny("fopen", p); return 0; } load_fopen(); return real_fopen(p, m); }
REAL(fopen64, void *, const char *, const char *)
void *fopen64(const char *p, const char *m) { if (mode_writes(m) && !allowed(AT_FDCWD, p)) { deny("fopen64", p); return 0; } load_fopen64(); return real_fopen64(p, m); }
REAL(mkdir, int, const char *, unsigned)
int mkdir(const char *p, unsigned m) { if (!allowed(AT_FDCWD, p)) return deny("mkdir", p); load_mkdir(); return real_mkdir(p, m); }
REAL(rmdir, int, const char *)
int rmdir(const char *p) { if (!allowed(AT_FDCWD, p)) return deny("rmdir", p); load_rmdir(); return real_rmdir(p); }
REAL(unlink, int, const char *)
int unlink(const char *p) { if (!allowed(AT_FDCWD, p)) return deny("unlink", p); load_unlink(); return real_unlink(p); }
REAL(unlinkat, int, int, const char *, int)
int unlinkat(int d, const char *p, int f) { if (!allowed(d, p)) return deny("unlinkat", p); load_unlinkat(); return real_unlinkat(d, p, f); }
REAL(rename, int, const char *, const char *)
int rename(const char *a, const char *b) { if (!allowed(AT_FDCWD, a)) return deny("rename", a); if (!allowed(AT_FDCWD, b)) return deny("rename", b); load_rename(); return real_rename(a, b); }
REAL(link, int, const char *, const char *)
int link(const char *a, const char *b) { if (!allowed(AT_FDCWD, b)) return deny("link", b); load_link(); return real_link(a, b); }
REAL(symlink, int, const char *, const char *)
int symlink(const char *a, const char *b) { if (!allowed(AT_FDCWD, b)) return deny("symlink", b); load_symlink(); return real_symlink(a, b); }
REAL(truncate, int, const char *, long)
int truncate(const char *p, long n) { if (!allowed(AT_FDCWD, p)) return deny("truncate", p); load_truncate(); return real_truncate(p, n); }
REAL(truncate64, int, const char *, long long)
int truncate64(const char *p, long long n) { if (!allowed(AT_FDCWD, p)) return deny("truncate64", p); load_truncate64(); return real_truncate64(p, n); }
REAL(chmod, int, const char *, unsigned)
int chmod(const char *p, unsigned m) { if (!allowed(AT_FDCWD, p)) return deny("chmod", p); load_chmod(); return real_chmod(p, m); }
REAL(chown, int, const char *, unsigned, unsigned)
int chown(const char *p, unsigned u, unsigned g) { if (!allowed(AT_FDCWD, p)) return deny("chown", p); load_chown(); return real_chown(p, u, g); }
REAL(mknod, int, const char *, unsigned, unsigned long)
int mknod(const char *p, unsigned m, unsigned long d) { if (!allowed(AT_FDCWD, p)) return deny("mknod", p); load_mknod(); return real_mknod(p, m, d); }
REAL(mkfifo, int, const char *, unsigned)
int mkfifo(const char *p, unsigned m) { if (!allowed(AT_FDCWD, p)) return deny("mkfifo", p); load_mkfifo(); return real_mkfifo(p, m); }
