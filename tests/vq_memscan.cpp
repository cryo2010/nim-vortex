// How many copies of a secret this process has in its writable memory, freed blocks
// included (tests/test_tls_reload_h3.nim). The secret comes with each byte xor 0xa5, so
// that this is not one itself.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

using Range = std::pair<uint64_t, uint64_t>;   // from, size

std::vector<Range> writable() {
  std::vector<Range> v;
#ifdef __APPLE__
  mach_vm_address_t at = 0;
  natural_t depth = 0;
  for (;;) {
    mach_vm_size_t size = 0;
    vm_region_submap_info_data_64_t info;
    mach_msg_type_number_t n = VM_REGION_SUBMAP_INFO_COUNT_64;
    if (mach_vm_region_recurse(mach_task_self(), &at, &size, &depth,
                               reinterpret_cast<vm_region_recurse_info_t>(&info),
                               &n) != KERN_SUCCESS)
      return v;
    if (info.is_submap) { depth++; continue; }
    if (info.protection & VM_PROT_WRITE) v.push_back({at, size});
    at += size;
  }
#else
  FILE *f = fopen("/proc/self/maps", "r");
  char line[1024];
  unsigned long long from, to;
  char prot[5];
  while (f && fgets(line, sizeof line, f))
    if (sscanf(line, "%llx-%llx %4s", &from, &to, prot) == 3 && prot[1] == 'w')
      v.push_back({from, to - from});
  if (f) fclose(f);
  return v;
#endif
}

size_t copyOut(uint64_t from, uint8_t *to, size_t n) {
#ifdef __APPLE__
  mach_vm_size_t got = 0;
  return mach_vm_read_overwrite(mach_task_self(), from, n,
                                reinterpret_cast<mach_vm_address_t>(to), &got) ==
                 KERN_SUCCESS ? static_cast<size_t>(got) : 0;
#else
  static const int fd = open("/proc/self/mem", O_RDONLY);
  const ssize_t got = pread(fd, to, n, static_cast<off_t>(from));
  return got > 0 ? static_cast<size_t>(got) : 0;
#endif
}

}  // namespace

extern "C" int vq_memscan(const uint8_t *masked, int n) {
  constexpr size_t kChunk = 1 << 20;
  std::vector<uint8_t> buf(kChunk + static_cast<size_t>(n));
  const auto mine = reinterpret_cast<uint64_t>(buf.data());
  int hits = 0;
  for (const auto &[from, size] : writable()) {
    if (size > 1ull << 30) continue;             // a sanitizer's shadow
    for (uint64_t off = 0; off < size; off += kChunk) {
      const size_t want = std::min<uint64_t>(buf.size() - 1, size - off);
      const size_t got = copyOut(from + off, buf.data(), want);
      for (size_t i = 0; i + static_cast<size_t>(n) <= got; i++) {
        int k = 0;
        while (k < n && buf[i + static_cast<size_t>(k)] == (masked[k] ^ 0xa5)) k++;
        if (k == n && (from + off + i < mine || from + off + i >= mine + buf.size()))
          hits++;
      }
    }
  }
  std::fill(buf.begin(), buf.end(), uint8_t{0});
  return hits;
}
