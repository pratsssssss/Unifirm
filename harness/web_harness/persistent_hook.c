/*
 * Layer 1 - qemuafl AFL_QEMU_PERSISTENT_HOOK (ARM) : in-memory input injection.
 *
 * With persistent mode looping at AFL_QEMU_PERSISTENT_ADDR (the per-request
 * read-event handler sub_d5808), this hook delivers each fuzz input straight
 * into the guest's request buffer -- no fork, no socket re-read -- and lets the
 * real parsing + /goform routing run inside the loop.
 *
 * Build (host): gcc -O2 -fPIC -shared persistent_hook.c -o persistent_hook.so
 *   (runs in the qemuafl PROCESS on the host, not in the guest -- native build.)
 *
 * qemuafl calls:
 *   int  afl_persistent_hook_init(void);                 // 1 = enable
 *   void afl_persistent_hook(struct arm_regs *regs, uint64_t guest_base,
 *                            uint8_t *input_buf, uint32_t input_len);
 *
 * CONTRACT TO FINALIZE (one value, from the disassembly of the chosen
 * PERSISTENT_ADDR once pinned against the live harness):
 *   - which guest register holds the destination request buffer at entry, and
 *   - which register (or struct field) carries its length.
 * The desock harness' read-event handler receives a `webs` pointer; the raw
 * request buffer is wp->input. Point BUF_REG at that buffer (guest addr) and set
 * LEN_REG = input_len. Until pinned, this writes to r1 (buf) / r2 (len), the
 * common recv(fd, buf, len) shape, and is a drop-in once confirmed.
 */
#include <stdint.h>
#include <string.h>

/* qemuafl's ARM register view (matches qemuafl/api.h layout: r0..r15). */
struct arm_regs {
    uint32_t r[16];     /* r[0..12] GPR, r[13]=sp, r[14]=lr, r[15]=pc */
    uint32_t cpsr;
};

#define BUF_REG 1       /* <-- confirm: register holding the request buffer ptr */
#define LEN_REG 2       /* <-- confirm: register holding the buffer length       */
#define MAX_REQ 8192    /* cap injected request size to the guest buffer size     */

int afl_persistent_hook_init(void){ return 1; }

void afl_persistent_hook(struct arm_regs *regs, uint64_t guest_base,
                         uint8_t *input_buf, uint32_t input_len){
    if (input_len > MAX_REQ) input_len = MAX_REQ;
    /* guest buffer address -> host pointer via qemu's guest_base mapping */
    uint32_t guest_buf = regs->r[BUF_REG];
    uint8_t *host_buf  = (uint8_t *)(guest_base + guest_buf);
    memcpy(host_buf, input_buf, input_len);
    regs->r[LEN_REG] = input_len;           /* tell the parser how many bytes     */
    /* NUL-terminate defensively for the string-oriented HTTP parser */
    if (input_len < MAX_REQ) host_buf[input_len] = 0;
}
