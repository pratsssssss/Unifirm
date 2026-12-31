#include <stdio.h>
#include <stdlib.h>
int main(void) {
  unsigned char c;
  if (fread(&c, 1, 1, stdin) != 1) return 0;
  if (c == 'B') abort();
  if (c == 'A') return 11;
  if (c == '@') return 0;
  return 7;
}
