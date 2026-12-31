extern long syscall(long,...);
extern char *getenv(const char *);
/* handler-frame range = the target's executable segment; default = GoAhead httpd. SEGLOC_LO/SEGLOC_HI
   (hex, set by run.sh from the ELF header) override it for other web servers. */
static unsigned long g_lo = 0x8000, g_hi = 0xf7000;
static unsigned long hexenv(const char *n, unsigned long d){
  const char *s = getenv(n); if (!s || !*s) return d;
  if (s[0]=='0' && (s[1]=='x'||s[1]=='X')) s += 2;
  unsigned long v = 0; for (; *s; s++){ int c=*s; v = v*16 + (c<='9' ? c-'0' : (c|32)-'a'+10); }
  return v;
}
static void w(const char*s){int n=0;while(s[n])n++;syscall(4,2,s,n);}
static void hx(const char*t,unsigned long v){w(t);char b[11];b[0]='0';b[1]='x';for(int i=0;i<8;i++){int d=(v>>((7-i)*4))&0xf;b[2+i]=d<10?'0'+d:'a'+d-10;}b[10]='\n';syscall(4,2,b,11);}
static void h(int s, void*si, void*uc){
  (void)s;(void)si; unsigned char*u=(unsigned char*)uc;
  hx("[SEGLOC] pc=",*(unsigned long*)(u+92));
  hx("[SEGLOC] lr=",*(unsigned long*)(u+88));
  hx("[SEGLOC] r0=",*(unsigned long*)(u+32));
  hx("[SEGLOC] fault=",*(unsigned long*)(u+100));
  /* Overflow crashes bottom out in a shared uClibc copy routine (pc+lr both in libc),
     so the faulting PC is identical across bugs. Unwind the stack for the FIRST return
     address inside httpd's executable range (g_lo-g_hi, default 0x8000-0xf7000) = the real handler frame.
     Smashed slots hold the payload byte pattern (e.g. 0x41414141), which is out of range
     and skipped, so the first in-range word is an intact caller = the honest dedup key. */
  unsigned long sp = *(unsigned long*)(u+84);
  for (int i=0;i<2048;i++){
    unsigned long w = *(unsigned long*)(sp + (unsigned long)i*4);
    if (w >= g_lo && w < g_hi){ hx("[SEGLOC] httpd_pc=", w); break; }
  }
  syscall(248,139);
}
__attribute__((constructor)) static void init(void){
  g_lo = hexenv("SEGLOC_LO", g_lo); g_hi = hexenv("SEGLOC_HI", g_hi);
  unsigned long sa[8]; for(int i=0;i<8;i++)sa[i]=0;
  sa[0]=(unsigned long)h;   /* sa_handler/sa_sigaction */
  sa[1]=0x00000004;         /* KERNEL struct: sa_flags at +4 = SA_SIGINFO */
  syscall(174, 11, sa, 0, 8);   /* rt_sigaction(SIGSEGV, &sa, NULL, 8) */
}
