// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_fuzz.cpp
// Compiler Used: GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 12/27/2026
// Date Last Modified: 12/27/2026
// Copyright (c) 2001-2026 DataReel Software Development
// ----------------------------------------------------------- //
// ------------- Program Description and Details ------------- //
// ----------------------------------------------------------- //
/*
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.

drkms decoder fuzz loop, built by make asan with AddressSanitizer and
UndefinedBehaviorSanitizer. Feeds random buffers and mutations of valid
encodings to every decoder (DRKW blob, armor, base64, DRKS share file,
DRKQ and DRKR bodies, the text rules, Shamir combine). A crash or a
sanitizer report fails the run. Usage: drkms_fuzz [iterations [seed]].
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_shamir.h"
#include "drkms_blob.h"
#include "drkms_msg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <random>

using namespace drkms;

static std::mt19937_64 rng;

static size_t pick(size_t n) { return n ? (size_t)(rng() % n) : 0; }

static Bytes random_buf()
{
  size_t r = pick(100);
  size_t n = r < 70 ? pick(128) : (r < 95 ? pick(2048) : pick(MAX_BODY + 64));
  Bytes b(n);
  for(auto &c : b) c = (uint8_t)rng();
  return b;
}

static Bytes mutate(Bytes b)
{
  int steps = 1 + (int)pick(4);
  for(int s = 0; s < steps; s++) {
    switch(pick(8)) {
      case 0: if(!b.empty()) b[pick(b.size())] ^= (uint8_t)(1u << pick(8)); break;
      case 1: if(!b.empty()) b[pick(b.size())] = (uint8_t)rng(); break;
      case 2: b.resize(pick(b.size() + 1)); break;                       // truncate
      case 3: b.insert(b.begin() + (long)pick(b.size() + 1), (uint8_t)rng()); break;
      case 4: if(!b.empty()) b.erase(b.begin() + (long)pick(b.size())); break;
      case 5: { size_t n = pick(64); for(size_t i = 0; i < n; i++) b.push_back((uint8_t)rng()); } break;
      case 6: if(b.size() >= 4) { size_t p = pick(b.size() - 3); for(int i = 0; i < 4; i++) b[p + i] = 0xff; } break;
      case 7: if(b.size() >= 2) { size_t p = pick(b.size() - 1); b[p] = 0; b[p + 1] = (uint8_t)pick(3); } break;
    }
  }
  return b;
}

int main(int argc, char **argv)
{
  unsigned long iters = argc > 1 ? strtoul(argv[1], 0, 10) : 100000;
  unsigned long long seed = argc > 2 ? strtoull(argv[2], 0, 10) : 20261227ULL;
  rng.seed(seed);

  // Seed corpus of valid encodings (throwaway keys)
  Bytes kek(32), enc_blob, enc_share, req, rep;
  random_bytes(kek.data(), 32);
  uint8_t cid[16] = {1, 2, 3};
  Blob b;
  blob_wrap(kek.data(), cid, "prod/billing", 3, "host=web1;use=epdb:/srv/app/app.ehd",
	    (const uint8_t *)"throwaway", 9, b);
  blob_encode(b, enc_blob);
  std::string armor;
  blob_armor(enc_blob, armor);
  std::vector<Share> sh;
  shamir_split(kek.data(), 2, 3, sh);
  ShareFile sf;
  share_file_make(sh[0], cid, 2, 3, (const uint8_t *)"throwaway pass", 14, MIN_SHARE_ITERATIONS, sf);
  share_file_encode(sf, enc_share);
  Message q; q.op = OP_UNWRAP; q.req_id = 42;
  q.add(TAG_BLOB, enc_blob); q.add_text(TAG_CONTEXT, "use=x"); q.add_u32(TAG_KEK_VERSION, 3);
  msg_encode(q, req);
  Message r; r.reply = true; r.op = OP_UNWRAP; r.req_id = 42; r.status = ST_OK;
  r.add(TAG_SECRET, Bytes(20, 7)); r.add_u8(TAG_NODE_STATE, 1); r.add_text(TAG_MESSAGE, "ok");
  msg_encode(r, rep);
  const Bytes *corpus[] = { &enc_blob, &enc_share, &req, &rep };

  unsigned long accepted[8] = {0};
  for(unsigned long i = 0; i < iters; i++) {
    Bytes in = pick(3) == 0 ? random_buf() : mutate(*corpus[pick(4)]);
    switch(i % 8) {
      case 0: {
	Blob d;
	if(blob_decode(in.data(), in.size(), d)) {
	  accepted[0]++;
	  SecureBuffer s;
	  if(blob_unwrap(kek.data(), d, s) && !s.equals((const uint8_t *)"throwaway", 9)) {
	    fprintf(stderr, "FAIL a changed blob unwrapped to another secret\n");
	    return 1;
	  }
	  Bytes again;
	  if(!blob_encode(d, again) || again != in) { fprintf(stderr, "FAIL blob re-encode differs\n"); return 1; }
	}
	break;
      }
      case 1: {
	std::string t;
	if(pick(2)) { t = armor; if(!t.empty()) { size_t p = pick(t.size()); t[p] = (char)rng(); } }
	else t.assign(in.begin(), in.end());
	Bytes o;
	if(blob_dearmor(t, o)) accepted[1]++;
	std::string s(in.begin(), in.end());
	if(base64_decode(s, o)) accepted[1]++;
	break;
      }
      case 2: {
	ShareFile f;
	if(share_file_decode(in.data(), in.size(), f)) {
	  accepted[2]++;
	  Bytes again;
	  if(!share_file_encode(f, again) || again != in) { fprintf(stderr, "FAIL share re-encode differs\n"); return 1; }
	}
	break;
      }
      case 3: case 4: {
	Message m;
	bool reply = (i % 8) == 4;
	if(msg_decode(in.data(), in.size(), reply, m) == ST_OK) {
	  accepted[i % 8]++;
	  if(m.skipped == 0) {
	    Bytes again;
	    if(!msg_encode(m, again) || again != in) { fprintf(stderr, "FAIL message re-encode differs\n"); return 1; }
	  }
	}
	break;
      }
      case 5: {
	if(valid_utf8(in.data(), in.size())) accepted[5]++;
	if(valid_name(in.data(), in.size())) accepted[5]++;
	if(valid_context(in.data(), in.size())) accepted[5]++;
	break;
      }
      case 6: {
	// Shamir combine on random shares: must not crash
	size_t m = pick(6);
	std::vector<Share> s(m);
	for(size_t j = 0; j < m; j++) {
	  s[j].x = (uint8_t)rng();
	  size_t yl = pick(10) == 0 ? pick(40) : SHARE_LEN;
	  s[j].y.alloc(yl);
	  for(size_t k = 0; k < yl; k++) s[j].y.data()[k] = (uint8_t)rng();
	}
	SecureBuffer out;
	if(shamir_combine(s, out)) accepted[6]++;
	break;
      }
      case 7: {
	SecureBuffer out;
	if(in.size() >= 16 && kwp_unwrap(kek.data(), 32, in.data(), in.size(), out)) accepted[7]++;
	break;
      }
    }
  }
  printf("drkms_fuzz: %lu iterations, seed %llu, no crash\n", iters, seed);
  printf("accepted: blob %lu, armor/base64 %lu, share %lu, request %lu, reply %lu, text %lu, shamir %lu, kwp %lu\n",
	 accepted[0], accepted[1], accepted[2], accepted[3], accepted[4], accepted[5], accepted[6], accepted[7]);
  return 0;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
