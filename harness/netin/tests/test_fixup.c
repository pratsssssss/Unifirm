/* Native (host) unit test of harness/netin/netin_fixup.c: the correlation fields the shim copies into delivered
 * packets. Built and run by harness/architecture/tests/test_netsvc.py:  cc -o t test_fixup.c && ./t  (exit 0 = pass) */
#include <stdio.h>
#include <string.h>
typedef unsigned char uint8_t;
#include "../netin_fixup.c"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

int main(void)
{
  uint8_t out[4096];
  /* DNS query from the daemon: ID 0xbeef, one question www.example.org A IN */
  const uint8_t q[] = {0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                       3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1};
  CHECK(netin_dns_question_end(q, sizeof q) == (int)sizeof q);
  /* reply record: header (ID 0, QDCOUNT 0, ANCOUNT 1) + one answer, no question */
  const uint8_t ans[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34};
  uint8_t rec[12 + sizeof ans] = {0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0};
  memcpy(rec + 12, ans, sizeof ans);
  int n = netin_build(FX_DNS, rec, sizeof rec, q, sizeof q, out, sizeof out);
  CHECK(n == (int)(sizeof q + sizeof ans));
  CHECK(out[0] == 0xbe && out[1] == 0xef);                 /* ID copied */
  CHECK(out[2] == 0x81 && out[3] == 0x80);                 /* flags from the record */
  CHECK(out[4] == 0 && out[5] == 1);                       /* QDCOUNT from the query */
  CHECK(out[7] == 1);                                      /* ANCOUNT from the record */
  CHECK(!memcmp(out + 12, q + 12, sizeof q - 12));         /* question spliced in */
  CHECK(!memcmp(out + sizeof q, ans, sizeof ans));         /* answer after it */
  /* a record shorter than a header still gets a full header with the query's ID */
  uint8_t tiny[3] = {0xff, 0xff, 0x84};
  n = netin_build(FX_DNS, tiny, 3, q, sizeof q, out, sizeof out);
  CHECK(n == (int)sizeof q && out[0] == 0xbe && out[2] == 0x84 && out[3] == 0);
  /* malformed question (label runs past the end): the whole query is taken, nothing read beyond it */
  const uint8_t badq[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 60, 'a'};
  CHECK(netin_dns_question_end(badq, sizeof badq) == (int)sizeof badq);
  /* compression pointer in the question ends the name */
  const uint8_t ptrq[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1};
  CHECK(netin_dns_question_end(ptrq, sizeof ptrq) == (int)sizeof ptrq);
  /* capacity is respected */
  n = netin_build(FX_DNS, rec, sizeof rec, q, sizeof q, out, 20);
  CHECK(n == 0 || n <= 20);

  /* DHCPv6: SOLICIT from the client with transaction ID 0x0a0b0c and CLIENTID (option 1, 10 bytes) */
  const uint8_t sol[] = {1, 0x0a, 0x0b, 0x0c, 0, 1, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, 0, 9, 0, 8, 0, 2, 0, 0};
  const uint8_t adv[] = {2, 0, 0, 0, 0, 2, 0, 4, 1, 2, 3, 4};
  n = netin_build(FX_DHCPV6, adv, sizeof adv, sol, sizeof sol, out, sizeof out);
  CHECK(n == (int)sizeof adv + 14);
  CHECK(out[0] == 2 && out[1] == 0x0a && out[2] == 0x0b && out[3] == 0x0c);
  CHECK(!memcmp(out + sizeof adv, sol + 4, 14));           /* CLIENTID appended */
  /* a 1-byte record becomes a 4-byte header with the transaction ID */
  uint8_t one[1] = {7};
  n = netin_build(FX_DHCPV6, one, 1, sol, sizeof sol, out, sizeof out);
  CHECK(n == 4 + 14 && out[0] == 7 && out[3] == 0x0c);
  /* no fixup: bytes unchanged */
  n = netin_build(FX_NONE, adv, sizeof adv, sol, sizeof sol, out, sizeof out);
  CHECK(n == (int)sizeof adv && !memcmp(out, adv, sizeof adv));
  /* no previous message: the record is delivered as it is */
  n = netin_build(FX_DHCPV6, adv, sizeof adv, sol, 0, out, sizeof out);
  CHECK(n == (int)sizeof adv && out[1] == 0);
  printf(fails ? "fixup tests: %d failure(s)\n" : "fixup tests: ok\n", fails);
  return fails != 0;
}
