/*
 * Flash emulation for the harness. Included at the end of harness/web_harness/harness.c, like
 * harness/adapters/cgi/cgi_mode.c. OFF unless HARNESS_FLASH=<flash image file> is set.
 *
 * Some routers run one big httpd that reads its partition table
 * and settings straight from flash through a driver ioctl on /dev/bcm_flash_chrdev. Under qemu that
 * device is an empty file, the ioctl fails, httpd finds no partitions and crashes. harness/adapters/flash/detect.py
 * builds a flash image from the firmware file (each partition placed at its flash address, taken from
 * the image's own partition table); this file answers the read ioctl from that image.
 *
 *   HARNESS_FLASH=<file>              flash image (read once, at start, before AFL's fork server)
 *   HARNESS_FLASH_IOCTL=0x8001b301    the read request (default); its argument is
 *                                     { u32 offset; u32 len; void *buf; u32 len2 }
 * Writes (request number 2 of the same driver, e.g. 0x4001b302, same argument layout) go into the in-memory
 * image, so settings httpd writes (it writes its factory settings to user-config at first start) can be read
 * back. Nothing is written to the file; every run starts from the same image. Other requests return 0.
 */
static unsigned char *g_flash; static unsigned long g_flash_len;
static unsigned long g_flash_rd = 0x8001b301UL;

static unsigned long flash_hex(const char *s){
    unsigned long v = 0; if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (; *s; s++){ int h = hexv(*s); if (h < 0) break; v = v * 16 + (unsigned long)h; }
    return v;
}
static void flash_load(void){
    const char *p = getenv("HARNESS_FLASH");
    if (!p || !p[0]) return;
    const char *r = getenv("HARNESS_FLASH_IOCTL"); if (r && r[0]) g_flash_rd = flash_hex(r);
    long fd = syscall(322 /*openat*/, -100, p, 0);
    if (fd < 0) return;
    unsigned long cap = 1UL << 24, n = 0; long k;
    g_flash = malloc(cap);
    while (g_flash && n < cap && (k = syscall(3 /*read*/, fd, g_flash + n, cap - n)) > 0) n += (unsigned long)k;
    syscall(6 /*close*/, fd);
    g_flash_len = n;
}
/* returns 1 and sets *ret when the request is a flash request */
static int flash_ioctl(unsigned long req, void *arg, int *ret){
    if (!g_flash || !arg) return 0;
    if ((req & 0xff00) != (g_flash_rd & 0xff00)) return 0;   /* same driver (ioctl type byte) */
    unsigned *w = (unsigned *)arg;
    if (getenv("HARNESS_DEBUG")){
        char m[96]; int o = 0; const char *h = "0123456789abcdef";
        const char *t = "[FLASH] req/args "; while (*t) m[o++] = *t++;
        unsigned v[5] = { (unsigned)req, w[0], w[1], w[2], w[3] };
        for (int i = 0; i < 5; i++){ for (int s = 28; s >= 0; s -= 4) m[o++] = h[(v[i] >> s) & 15]; m[o++] = ' '; }
        m[o++] = '\n'; write(2, m, o);
    }
    unsigned long off = w[0], len = w[1]; unsigned char *buf = (unsigned char *)(unsigned long)w[2];
    if (req == g_flash_rd){
        for (unsigned long i = 0; i < len; i++) buf[i] = (off + i < g_flash_len) ? g_flash[off + i] : 0xff;
    } else if ((req & 0xff) == ((g_flash_rd & 0xff) + 1) && buf){    /* write: next request number */
        for (unsigned long i = 0; i < len && off + i < g_flash_len; i++) g_flash[off + i] = buf[i];
    }
    *ret = 0;
    return 1;
}
