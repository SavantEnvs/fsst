// Known-answer tests for the FSST C API (built with normal flags by build.sh, run by test.sh).
// Prints one "PASS <name>" / "FAIL <name>" line per check.
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "fsst.h"

static void check(bool ok, const char *name) { printf("%s %s\n", ok ? "PASS" : "FAIL", name); }

int main() {
   // 1. hand-written serialized symbol table: code 0 = "ab", code 1 = "x"
   unsigned char hdr[FSST_MAXHEADER];
   memset(hdr, 0, sizeof(hdr));
   unsigned long long version = (20190218ULL << 32) | 1;
   memcpy(hdr, &version, 8);
   hdr[8] = 0;       // not zero-terminated
   hdr[9 + 1] = 1;   // one symbol of length 2
   hdr[9 + 0] = 1;   // one symbol of length 1
   hdr[17] = 'a'; hdr[18] = 'b'; hdr[19] = 'x';
   fsst_decoder_t dec;
   memset(&dec, 0, sizeof(dec));
   unsigned int used = fsst_import(&dec, hdr);
   check(used == 20, "import consumes 20 bytes of handmade table");
   check(dec.len[0] == 2 && dec.len[1] == 1, "import symbol lengths");
   unsigned char code[] = {0, 1, 0, FSST_ESC, 'z'};
   unsigned char out[64];
   size_t n = fsst_decompress(&dec, sizeof(code), code, sizeof(out), out);
   check(n == 6 && memcmp(out, "abxabz", 6) == 0, "decompress handmade table -> abxabz");
   n = fsst_decompress(&dec, sizeof(code), code, 3, out);
   check(n == 6 && memcmp(out, "abx", 3) == 0, "decompress truncates to output size, reports full size");
   hdr[4] ^= 0xff; // corrupt version
   check(fsst_import(&dec, hdr) == 0, "import rejects wrong version");

   // 2. compress/decompress roundtrip, equal strings -> equal codes, text shrinks
   std::vector<std::string> strs;
   for (int i = 0; i < 200; i++) strs.push_back("https://www.example.com/path/item" + std::to_string(i % 7) + "/index.html");
   std::vector<size_t> lens;
   std::vector<const unsigned char *> ptrs;
   size_t total = 0;
   for (auto &s : strs) { lens.push_back(s.size()); ptrs.push_back((const unsigned char *) s.data()); total += s.size(); }
   fsst_encoder_t *enc = fsst_create(strs.size(), lens.data(), ptrs.data(), 0);
   std::vector<unsigned char> buf(7 + 2 * total);
   std::vector<size_t> clen(strs.size());
   std::vector<unsigned char *> cptr(strs.size());
   size_t done = fsst_compress(enc, strs.size(), lens.data(), ptrs.data(), buf.size(), buf.data(), clen.data(), cptr.data());
   check(done == strs.size(), "compress handles all strings");
   size_t ctotal = 0;
   for (size_t c : clen) ctotal += c;
   check(ctotal * 2 < total, "repetitive URLs compress better than 2:1");
   check(clen[0] == clen[7] && memcmp(cptr[0], cptr[7], clen[0]) == 0, "equal strings compress to equal codes");
   unsigned int hl = fsst_export(enc, hdr);
   memset(&dec, 0, sizeof(dec));
   check(fsst_import(&dec, hdr) == hl, "export/import byte count agrees");
   bool all = true;
   std::vector<unsigned char> back(256);
   for (size_t i = 0; i < strs.size(); i++) {
      size_t r = fsst_decompress(&dec, clen[i], cptr[i], back.size(), back.data());
      if (r != lens[i] || memcmp(back.data(), ptrs[i], r) != 0) all = false;
   }
   check(all, "roundtrip of 200 strings through exported table");
   fsst_destroy(enc);

   // 3. zero-terminated mode keeps the terminator
   const unsigned char z1[] = "hello\0", z2[] = "world\0";
   size_t zl[2] = {6, 6};
   const unsigned char *zp[2] = {z1, z2};
   enc = fsst_create(2, zl, zp, 1);
   unsigned char zout[64];
   size_t zc[2];
   unsigned char *zs[2];
   done = fsst_compress(enc, 2, zl, zp, sizeof(zout), zout, zc, zs);
   fsst_decoder_t zd = fsst_decoder(enc);
   size_t r = fsst_decompress(&zd, zc[1], zs[1], sizeof(back), back.data());
   check(done == 2 && r == 6 && memcmp(back.data(), "world", 6) == 0, "zero-terminated roundtrip");
   fsst_destroy(enc);
   return 0;
}
