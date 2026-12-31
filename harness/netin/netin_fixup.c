/*
 * netin_fixup.c - correlation-field fixups of the network-input shim (harness/netin/netin.c includes this file).
 * Kept apart so that harness/netin/tests/test_fixup.c can compile and check it natively on the host.
 * Needs: uint8_t, memcpy, memset (from the including file).
 */
enum { FX_NONE, FX_DNS, FX_DHCPV6 };

static unsigned short fx_rd16(const uint8_t *p) { return (unsigned short)(p[0] << 8 | p[1]); }

/* end of the question section (QDCOUNT names + 4 bytes each) of a DNS message, or len if it is malformed */
int netin_dns_question_end(const uint8_t *m, int len)
{
  if (len < 12) return len;
  int qd = fx_rd16(m + 4), o = 12;
  for (int q = 0; q < qd; q++) {
    for (;;) {
      if (o >= len) return len;
      uint8_t b = m[o];
      if (b == 0) { o++; break; }
      if ((b & 0xc0) == 0xc0) { o += 2; break; }
      o += b + 1;
    }
    o += 4;
    if (o > len) return len;
  }
  return o;
}

/* the delivered packet for record (rec, len) given the daemon's last message (last, last_len); returns its length.
 * Exported (netin_*) so that harness/netin/tests can check it natively on the host. */
int netin_build(int fixup, const uint8_t *rec, int len, const uint8_t *last, int last_len, uint8_t *out, int cap)
{
  int n;
  if (fixup == FX_DNS && last_len >= 12) {
    uint8_t hdr[12];
    int qe = netin_dns_question_end(last, last_len), rest = len > 12 ? len - 12 : 0;
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, rec, len < 12 ? len : 12);
    memcpy(hdr, last, 2);                                     /* ID */
    memcpy(hdr + 4, last + 4, 2);                             /* QDCOUNT */
    if (12 + (qe - 12) > cap) return 0;
    if (12 + (qe - 12) + rest > cap) rest = cap - qe;
    memcpy(out, hdr, 12);
    memcpy(out + 12, last + 12, qe - 12);                     /* the query's question */
    memcpy(out + qe, rec + 12, rest > 0 ? rest : 0);          /* answer / authority / additional of the record */
    return qe + (rest > 0 ? rest : 0);
  }
  if (len > cap) len = cap;
  memcpy(out, rec, len);
  n = len;
  if (fixup == FX_DHCPV6 && last_len >= 4) {
    while (n < 4) out[n++] = 0;
    memcpy(out + 1, last + 1, 3);                             /* transaction ID */
    for (int o = 4; o + 4 <= last_len;) {                     /* append the client's own CLIENTID option */
      int t = fx_rd16(last + o), l = fx_rd16(last + o + 2);
      if (o + 4 + l > last_len) break;
      if (t == 1 && n + 4 + l <= cap) { memcpy(out + n, last + o, 4 + l); n += 4 + l; break; }
      o += 4 + l;
    }
  }
  return n;
}

