/* Freestanding MIPS32R2/o32 test target; compiler flags select endianness. */
static long sys_read(void *buffer, unsigned long size) {
  register long v0 __asm__("$2") = 4003;
  register long a0 __asm__("$4") = 0;
  register void *a1 __asm__("$5") = buffer;
  register unsigned long a2 __asm__("$6") = size;
  __asm__ volatile("syscall" : "+r"(v0) : "r"(a0), "r"(a1), "r"(a2) : "memory");
  return v0;
}
static long sys_getpid(void) {
  register long v0 __asm__("$2") = 4020;
  __asm__ volatile("syscall" : "+r"(v0) : : "$4", "$5", "$6", "$7", "memory");
  return v0;
}
static void sys_kill(long pid, long signal_number) {
  register long v0 __asm__("$2") = 4037;
  register long a0 __asm__("$4") = pid;
  register long a1 __asm__("$5") = signal_number;
  __asm__ volatile("syscall" : "+r"(v0) : "r"(a0), "r"(a1) : "$6", "$7", "memory");
}
static void sys_exit(long status) {
  register long v0 __asm__("$2") = 4001;
  register long a0 __asm__("$4") = status;
  __asm__ volatile("syscall" : "+r"(v0) : "r"(a0) : "$5", "$6", "$7", "memory");
  __builtin_unreachable();
}
void _start(void) {
#ifdef SAPTANG_MIPSBE_TEST_DOUBLE
  volatile double left = 1.25;
  volatile double right = 2.0;
  volatile double product = left * right;
  if (product != 2.5) sys_exit(14);
#elif defined(SAPTANG_MIPSBE_TEST_FLOAT)
  volatile float left = 1.25f;
  volatile float right = 2.0f;
  volatile float product = left * right;
  if (product != 2.5f) sys_exit(14);
#endif
  char input[16] = {0};
  sys_read(input, sizeof(input));
  if (input[0] == '!') sys_kill(sys_getpid(), 6);
  sys_exit(input[0] == 'A' ? 11 : 0);
}
