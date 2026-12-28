// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_shamir.cpp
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

Shamir secret sharing over GF(2^8). See drkms_shamir.h.
*/
// ----------------------------------------------------------- //
#include "drkms_shamir.h"

#include <openssl/crypto.h>

namespace drkms {

uint8_t gf_mul(uint8_t a, uint8_t b)
{
  // Shift and add with masks instead of branches or tables
  unsigned r = 0, aa = a, bb = b;
  for(int i = 0; i < 8; i++) {
    r ^= aa & (0u - (bb & 1u));
    unsigned hi = 0u - ((aa >> 7) & 1u);
    aa = ((aa << 1) ^ (0x11bu & hi)) & 0xffu;
    bb >>= 1;
  }
  return (uint8_t)r;
}

uint8_t gf_inv(uint8_t a)
{
  // a^254 = a^-1 in GF(2^8), a fixed chain of squarings and multiplies
  uint8_t a2 = gf_mul(a, a);       // a^2
  uint8_t a3 = gf_mul(a2, a);      // a^3
  uint8_t a6 = gf_mul(a3, a3);     // a^6
  uint8_t a12 = gf_mul(a6, a6);    // a^12
  uint8_t a15 = gf_mul(a12, a3);   // a^15
  uint8_t a30 = gf_mul(a15, a15);  // a^30
  uint8_t a60 = gf_mul(a30, a30);  // a^60
  uint8_t a120 = gf_mul(a60, a60); // a^120
  uint8_t a126 = gf_mul(a120, a6); // a^126
  uint8_t a127 = gf_mul(a126, a);  // a^127
  return gf_mul(a127, a127);       // a^254
}

bool shamir_split(const uint8_t secret[32], unsigned k, unsigned n, std::vector<Share> &shares)
{
  shares.clear();
  if(k < 2 || k > n || n > 255) return false;
  // coef[i * (k-1) + j] is coefficient j+1 of byte i's polynomial
  SecureBuffer coef;
  if(!coef.alloc(SHARE_LEN * (k - 1))) return false;
  if(!random_bytes(coef.data(), coef.size())) return false;
  shares.resize(n);
  for(unsigned s = 0; s < n; s++) {
    uint8_t x = (uint8_t)(s + 1);
    shares[s].x = x;
    if(!shares[s].y.alloc(SHARE_LEN)) { shares.clear(); return false; }
    for(size_t i = 0; i < SHARE_LEN; i++) {
      // Horner: ((c[k-1] x + c[k-2]) x + ... + c[1]) x + secret
      const uint8_t *c = coef.data() + i * (k - 1);
      uint8_t v = 0;
      for(unsigned j = k - 1; j >= 1; j--) v = gf_mul(v, x) ^ c[j - 1];
      v = gf_mul(v, x) ^ secret[i];
      shares[s].y.data()[i] = v;
    }
  }
  return true;
}

bool shamir_combine(const std::vector<Share> &shares, SecureBuffer &secret)
{
  secret.clear();
  size_t m = shares.size();
  if(m < 2 || m > 255) return false;
  for(size_t a = 0; a < m; a++) {
    if(shares[a].x == 0 || shares[a].y.size() != SHARE_LEN) return false;
    for(size_t b = a + 1; b < m; b++) if(shares[a].x == shares[b].x) return false;
  }
  // Lagrange basis at 0: l_a = prod_{b != a} x_b / (x_b - x_a), with - = ^
  std::vector<uint8_t> l(m);
  for(size_t a = 0; a < m; a++) {
    uint8_t num = 1, den = 1;
    for(size_t b = 0; b < m; b++) {
      if(b == a) continue;
      num = gf_mul(num, shares[b].x);
      den = gf_mul(den, (uint8_t)(shares[b].x ^ shares[a].x));
    }
    l[a] = gf_mul(num, gf_inv(den));
  }
  if(!secret.alloc(SHARE_LEN)) return false;
  for(size_t i = 0; i < SHARE_LEN; i++) {
    uint8_t v = 0;
    for(size_t a = 0; a < m; a++) v ^= gf_mul(l[a], shares[a].y.data()[i]);
    secret.data()[i] = v;
  }
  return true;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
