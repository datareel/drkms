// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_shamir.h
// Compiler Used: GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 12/27/2026
// Date Last Modified: 12/27/2026
// Copyright (c) 2001-2026 DataReel Software Development
// ----------------------------------------------------------- //
// ---------- Include File Description and Details  ---------- //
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

Shamir secret sharing over GF(2^8) for the 32-byte master key.

Each byte of the secret is the constant term of its own random
polynomial of degree k-1; share x (1 to n) holds the polynomials'
values at x. Any k shares rebuild the secret by Lagrange interpolation
at 0; fewer give no information about it. The field is GF(2^8) with the
AES polynomial x^8 + x^4 + x^3 + x + 1; multiply and inverse run in
constant time, with no table indexed by secret bytes.

Shamir sharing is a splitting scheme, not a FIPS algorithm. Its random
coefficients come from RAND_priv_bytes (drkms::random_bytes).
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_SHAMIR_HPP__
#define __DRKMS_SHAMIR_HPP__

#include "drkms_crypto.h"

namespace drkms {

const size_t SHARE_LEN = 32;

struct Share {
  uint8_t x = 0;      // 1 to 255
  SecureBuffer y;     // SHARE_LEN bytes
};

// GF(2^8) helpers, constant time (exposed for the tests)
uint8_t gf_mul(uint8_t a, uint8_t b);
uint8_t gf_inv(uint8_t a);  // gf_inv(0) is 0

// Split a 32-byte secret into n shares with threshold k,
// 2 <= k <= n <= 255. Shares get x = 1 .. n.
bool shamir_split(const uint8_t secret[32], unsigned k, unsigned n, std::vector<Share> &shares);

// Rebuild the secret from the shares given (all of them are used). The
// x values must be nonzero and distinct, and at least 2 shares given.
// With fewer than k shares the result is a wrong value, not an error:
// callers check it against the MK check value.
bool shamir_combine(const std::vector<Share> &shares, SecureBuffer &secret);

} // namespace drkms

#endif // __DRKMS_SHAMIR_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
