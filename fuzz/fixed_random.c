/* OpenSSL's random numbers for the fuzz targets: the same ones after each
 * vortex_fuzz_seed, so that an input makes the same QUIC connection every time. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/rand.h>
#include <stdint.h>

static uint64_t state = 1;

static int fixed_bytes(unsigned char *buf, int n) {
  for (int i = 0; i < n; i++) {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    buf[i] = (unsigned char)(state >> 32);
  }
  return 1;
}

static int fixed_status(void) { return 1; }

void vortex_fuzz_seed(uint64_t seed) {
  static const RAND_METHOD fixed = {
      NULL, fixed_bytes, NULL, NULL, fixed_bytes, fixed_status};
  state = seed | 1;
  RAND_set_rand_method(&fixed);
}
