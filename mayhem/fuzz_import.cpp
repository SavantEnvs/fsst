// Fuzzes the FSST symbol-table deserializer (fsst_import) and the decoder (fsst_decompress).
// The first input byte picks the mode; the rest is the payload:
//   0: fsst_import on the raw payload; if accepted, the remaining bytes are decompressed into a 512-byte buffer.
//   1: same, but the output buffer size is taken from the payload (first byte after the table), so the
//      decoder's output-space checks are exercised at many sizes.
//   2: a symbol table a real caller builds (fsst_create over a fixed text, fsst_decoder); the whole payload is
//      decompressed as one compressed string, into a buffer whose size is chosen by the first payload byte.
//      The table is created once and only read afterwards, so each input's result depends only on that input.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>
#include "fsst.h"

static fsst_decoder_t g_dec;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
   static const char *text[] = {
      "the quick brown fox jumps over the lazy dog", "http://www.example.com/index.html?q=fsst&lang=en",
      "2024-01-01T12:00:00Z INFO request served in 12ms", "aaaaaaaaaabbbbbbbbbbccccccccccdddddddddd",
      "string compression with static symbol tables", "user@example.org, admin@example.org, root@example.org"};
   size_t lens[6];
   const unsigned char *ptrs[6];
   for (int i = 0; i < 6; i++) { lens[i] = strlen(text[i]); ptrs[i] = (const unsigned char *) text[i]; }
   fsst_encoder_t *enc = fsst_create(6, lens, ptrs, 0);
   g_dec = fsst_decoder(enc);
   fsst_destroy(enc);
   return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
   if (size == 0) return -1;
   int mode = data[0] % 3;
   data++; size--;

   if (mode == 2) {
      if (size == 0) return -1;
      size_t outsz = data[0] * 4u; // 0..1020
      std::vector<unsigned char> in(data + 1, data + size);
      std::vector<unsigned char> out(outsz ? outsz : 1);
      (void) fsst_decompress(&g_dec, in.size(), in.data(), outsz, out.data());
      return 0;
   }

   // fsst.h: fsst_import reads a buffer of up to FSST_MAXHEADER bytes, so the caller must provide that much
   // readable memory; pad (with zeros) when the input is shorter. Padding is not a repair of the content.
   std::vector<unsigned char> buf(size > FSST_MAXHEADER ? size : FSST_MAXHEADER, 0);
   if (size) memcpy(buf.data(), data, size);

   fsst_decoder_t dec;
   memset(&dec, 0, sizeof(dec));
   unsigned int used = fsst_import(&dec, buf.data());
   if (used == 0) return -1; // import failed: not a symbol table
   if (used >= size) return 0;

   size_t outsz = 512;
   if (mode == 1) { outsz = data[used] * 4u; used++; if (used >= size) return 0; }
   // decompress the rest of the input as one compressed string (exact-size heap copies to catch over-reads)
   std::vector<unsigned char> in(data + used, data + size);
   std::vector<unsigned char> out(outsz ? outsz : 1);
   (void) fsst_decompress(&dec, in.size(), in.data(), outsz, out.data());
   return 0;
}
