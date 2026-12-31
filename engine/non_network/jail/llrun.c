/* llrun: run a command with Landlock write restrictions (no root, no namespaces, no mounts).
 *
 *   llrun [--status FILE] [--require] [--rw DIR]... [--rwfile FILE]... -- cmd args...
 *
 * Reads and execution stay allowed everywhere. Writing (create, delete, rename, truncate, write to an
 * existing file) is allowed only below the --rw directories and for the --rwfile files (+ /dev/null).
 * Restrictions are inherited by every child and cannot be lifted. Needs a kernel with Landlock
 * (CONFIG_SECURITY_LANDLOCK, 5.13+); without it the command still runs (status "landlock=unsupported")
 * unless --require is given (exit 97). --status FILE gets one line: landlock=abiN | landlock=unsupported.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdint.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif
struct ll_attr { uint64_t handled_access_fs; uint64_t handled_access_net; };
struct ll_beneath { uint64_t allowed_access; int32_t parent_fd; } __attribute__((packed));

#define A_WRITE_FILE (1ULL << 1)
#define A_REMOVE_DIR (1ULL << 4)
#define A_REMOVE_FILE (1ULL << 5)
#define A_MAKE_CHAR (1ULL << 6)
#define A_MAKE_DIR (1ULL << 7)
#define A_MAKE_REG (1ULL << 8)
#define A_MAKE_SOCK (1ULL << 9)
#define A_MAKE_FIFO (1ULL << 10)
#define A_MAKE_BLOCK (1ULL << 11)
#define A_MAKE_SYM (1ULL << 12)
#define A_REFER (1ULL << 13)
#define A_TRUNCATE (1ULL << 14)

int main(int argc, char **argv) {
  const char *status = NULL; int require = 0, n = 0, i = 1;
  const char *dirs[64], *files[64]; int nd = 0, nf = 0;
  for (; i < argc; i++) {
    if (!strcmp(argv[i], "--")) { i++; break; }
    else if (!strcmp(argv[i], "--status") && i + 1 < argc) status = argv[++i];
    else if (!strcmp(argv[i], "--require")) require = 1;
    else if (!strcmp(argv[i], "--rw") && i + 1 < argc && nd < 63) dirs[nd++] = argv[++i];
    else if (!strcmp(argv[i], "--rwfile") && i + 1 < argc && nf < 62) files[nf++] = argv[++i];
    else { fprintf(stderr, "llrun: bad argument %s\n", argv[i]); return 2; }
  }
  (void)n;
  if (i >= argc) { fprintf(stderr, "llrun: no command\n"); return 2; }
  files[nf++] = "/dev/null";
  FILE *sf = status ? fopen(status, "w") : NULL;   /* opened before the restriction, written after */
  long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, 1 /* VERSION */);
  char line[64];
  if (abi < 1) {
    snprintf(line, sizeof line, "landlock=unsupported\n");
    if (sf) { fputs(line, sf); fclose(sf); }
    if (require) { fprintf(stderr, "llrun: Landlock not available (errno %d)\n", errno); return 97; }
    fputs("llrun: Landlock not available, running without it\n", stderr);
    execvp(argv[i], argv + i); perror("llrun: exec"); return 127;
  }
  uint64_t handled = A_WRITE_FILE | A_REMOVE_DIR | A_REMOVE_FILE | A_MAKE_CHAR | A_MAKE_DIR | A_MAKE_REG |
                     A_MAKE_SOCK | A_MAKE_FIFO | A_MAKE_BLOCK | A_MAKE_SYM;
  if (abi >= 2) handled |= A_REFER;
  if (abi >= 3) handled |= A_TRUNCATE;
  struct ll_attr at = { handled, 0 };
  int rs = (int)syscall(__NR_landlock_create_ruleset, &at, sizeof(at.handled_access_fs), 0);
  if (rs < 0) { perror("llrun: create_ruleset"); return require ? 97 : 127; }
  for (int k = 0; k < nd + nf; k++) {
    int isdir = k < nd; const char *p = isdir ? dirs[k] : files[k - nd];
    int fd = open(p, O_PATH | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "llrun: cannot open %s: %s\n", p, strerror(errno)); return 98; }
    struct ll_beneath rule = { isdir ? handled : (handled & (A_WRITE_FILE | A_TRUNCATE)), fd };
    if (syscall(__NR_landlock_add_rule, rs, 1 /* PATH_BENEATH */, &rule, 0) < 0) {
      fprintf(stderr, "llrun: add_rule %s: %s\n", p, strerror(errno)); return 98; }
    close(fd);
  }
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) { perror("llrun: no_new_privs"); return 98; }
  if (syscall(__NR_landlock_restrict_self, rs, 0)) { perror("llrun: restrict_self"); return require ? 97 : 98; }
  close(rs);
  snprintf(line, sizeof line, "landlock=abi%ld\n", abi);
  if (sf) { fputs(line, sf); fclose(sf); }
  execvp(argv[i], argv + i); perror("llrun: exec"); return 127;
}
