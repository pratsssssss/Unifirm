/* cov.c: basic-block coverage plugin (qemuafl plugin API v0). Writes, once per translated block,
 * the guest [start,end) of the block the first time it executes, as two uint32 to arg out=<file> (O_APPEND). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <qemu-plugin.h>
QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
typedef struct { uint32_t s, e; int hit; } Tb;
static int fd = -1;
static void on_exec(unsigned int vcpu, void *u) {
  Tb *t = u; if (t->hit) return; t->hit = 1;
  uint32_t r[2] = { t->s, t->e }; if (fd >= 0) { ssize_t w = write(fd, r, 8); (void)w; }
}
static void on_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
  size_t n = qemu_plugin_tb_n_insns(tb); if (!n) return;
  struct qemu_plugin_insn *last = qemu_plugin_tb_get_insn(tb, n - 1);
  Tb *t = calloc(1, sizeof *t);
  t->s = (uint32_t)qemu_plugin_tb_vaddr(tb);
  t->e = (uint32_t)(qemu_plugin_insn_vaddr(last) + qemu_plugin_insn_size(last));
  qemu_plugin_register_vcpu_tb_exec_cb(tb, on_exec, QEMU_PLUGIN_CB_NO_REGS, t);
}
QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
  for (int i = 0; i < argc; i++) if (!strncmp(argv[i], "out=", 4)) fd = open(argv[i] + 4, O_WRONLY | O_CREAT | O_APPEND, 0644);
  qemu_plugin_register_vcpu_tb_trans_cb(id, on_trans);
  return 0;
}
