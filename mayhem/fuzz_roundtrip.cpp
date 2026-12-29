// FSST end to end: build a symbol table from fuzzer-chosen strings, compress, export/import the table,
// decompress, and check the roundtrip is lossless.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "fsst.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
   if (size < 2) return -1;
   int zeroTerminated = data[0] & 1;
   size_t pos = 1;
   std::vector<std::vector<unsigned char>> strs;
   // layout: repeated [len byte][len bytes]; a short tail is truncated to what is left
   while (pos < size && strs.size() < 512) {
      size_t len = data[pos++];
      if (len > size - pos) len = size - pos;
      std::vector<unsigned char> s(data + pos, data + pos + len);
      pos += len;
      if (zeroTerminated) {
         // fsst.h: in zero-terminated mode a zero may appear only as the final byte of each string (counted in its length)
         for (unsigned char c : s) if (c == 0) return -1;
         s.push_back(0);
      }
      strs.push_back(std::move(s));
   }
   size_t n = strs.size();
   std::vector<size_t> lens(n);
   std::vector<const unsigned char*> ptrs(n);
   size_t total = 0;
   static const unsigned char nonNull = 0; // a real caller's empty string still has a valid (non-null) pointer
   for (size_t i = 0; i < n; i++) { lens[i] = strs[i].size(); ptrs[i] = strs[i].empty() ? &nonNull : strs[i].data(); total += lens[i]; }

   fsst_encoder_t *enc = fsst_create(n, lens.data(), ptrs.data(), zeroTerminated);
   if (!enc) abort();

   // fsst.h: output buffer must be at least "conservative space" 7+2*inputlength
   std::vector<unsigned char> out(7 + 2 * total);
   std::vector<size_t> clen(n);
   std::vector<unsigned char*> cptr(n);
   size_t done = fsst_compress(enc, n, lens.data(), ptrs.data(), out.size(), out.data(), clen.data(), cptr.data());
   if (done != n) abort();

   unsigned char hdr[FSST_MAXHEADER];
   unsigned int hl = fsst_export(enc, hdr);
   fsst_decoder_t dec;
   memset(&dec, 0, sizeof(dec));
   if (fsst_import(&dec, hdr) != hl) abort();
   fsst_decoder_t dec2 = fsst_decoder(enc);

   std::vector<unsigned char> back(total + 16);
   for (size_t i = 0; i < n; i++) {
      for (fsst_decoder_t *d : {&dec, &dec2}) {
         size_t r = fsst_decompress(d, clen[i], cptr[i], back.size(), back.data());
         if (r != lens[i] || memcmp(back.data(), ptrs[i], lens[i]) != 0) abort();
      }
   }
   fsst_destroy(enc);
   return 0;
}
