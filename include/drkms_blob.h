// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_blob.h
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

drkms key formats: the DRKW wrapped secret blob (client side) with its
base64 armor, and the DRKS operator share file (docs/protocol.md, Key
formats). Every decoder checks each length against the bytes left
before reading, refuses trailing bytes, and checks every field's limit.

Also the text rules shared with the message codec: UTF-8 with no NUL,
and names of a-z 0-9 / _ . - (KEK, policy, node and operator names).
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_BLOB_HPP__
#define __DRKMS_BLOB_HPP__

#include "drkms_crypto.h"
#include "drkms_proto.h"
#include "drkms_shamir.h"

namespace drkms {

// Text rules
bool valid_utf8(const uint8_t *p, size_t n);   // strict UTF-8, no NUL
bool valid_name(const uint8_t *p, size_t n);   // 1 to 128 of a-z 0-9 / _ . -
bool valid_context(const uint8_t *p, size_t n); // UTF-8, no NUL, at most 512
inline bool valid_name(const std::string &s) { return valid_name((const uint8_t *)s.data(), s.size()); }
inline bool valid_context(const std::string &s) { return valid_context((const uint8_t *)s.data(), s.size()); }

// Bounds-checked big-endian reader
class Reader {
public:
  Reader(const uint8_t *data, size_t n) : p(data), left(n) { }
  bool u8(uint8_t &v);
  bool u16(uint16_t &v);
  bool u32(uint32_t &v);
  bool u64(uint64_t &v);
  bool raw(uint8_t *out, size_t n);
  bool bytes(size_t n, Bytes &out);
  bool text16(size_t max, std::string &out);   // u16 length, then bytes
  bool skip(size_t n);
  size_t remaining() const { return left; }
  const uint8_t *pos() const { return p; }

private:
  const uint8_t *p;
  size_t left;
};

// ----------------------------------------------------------- //
// DRKW wrapped secret blob
// ----------------------------------------------------------- //
const size_t BLOB_FIXED = 4 + 2 + 2 + ID_LEN + ID_LEN + 2 + 4 + 2 + 4;
const size_t MAX_WRAPPED_SECRET = MAX_SECRET + 8;  // KWP of 16 KiB
const size_t MAX_BLOB = BLOB_FIXED + MAX_KEK_NAME + MAX_CONTEXT + MAX_WRAPPED_SECRET;
const size_t MAX_ARMOR = 64 * 1024;
extern const char *const ARMOR_BEGIN;  // -----BEGIN DRKMS WRAPPED SECRET-----
extern const char *const ARMOR_END;    // -----END DRKMS WRAPPED SECRET-----

struct Blob {
  uint16_t flags = 0;
  uint8_t cluster_id[ID_LEN] = {0};
  uint8_t salt[ID_LEN] = {0};
  std::string kek_name;
  uint32_t kek_version = 0;
  std::string context;
  Bytes wrapped;
};

bool blob_header(const Blob &b, Bytes &hdr);    // every byte before the wrapped secret
bool blob_encode(const Blob &b, Bytes &out);
bool blob_decode(const uint8_t *p, size_t n, Blob &b);
bool blob_armor(const Bytes &bin, std::string &text);
bool blob_dearmor(const std::string &text, Bytes &bin);

// Make a blob: random salt, then Wrap(KEK, "drkms secret", header, secret)
bool blob_wrap(const uint8_t kek[32], const uint8_t cluster_id[16], const std::string &kek_name,
	       uint32_t kek_version, const std::string &context, const uint8_t *secret, size_t n,
	       Blob &out);
bool blob_unwrap(const uint8_t kek[32], const Blob &b, SecureBuffer &secret);

// Base64 (RFC 4648, padded); decode is strict: no whitespace, no junk
std::string base64_encode(const uint8_t *p, size_t n);
bool base64_decode(const std::string &s, Bytes &out);

// ----------------------------------------------------------- //
// DRKS operator share file
// ----------------------------------------------------------- //
const size_t SHARE_FILE_HEADER = 4 + 2 + ID_LEN + 1 + 1 + 1 + ID_LEN + 4;
const size_t SHARE_WRAPPED_LEN = SHARE_LEN + 8;
const size_t SHARE_FILE_LEN = SHARE_FILE_HEADER + 4 + SHARE_WRAPPED_LEN;

struct ShareFile {
  uint8_t cluster_id[ID_LEN] = {0};
  uint8_t x = 0, k = 0, n = 0;
  uint8_t salt[ID_LEN] = {0};
  uint32_t iterations = 0;
  Bytes wrapped;
};

bool share_file_header(const ShareFile &f, Bytes &hdr);
bool share_file_encode(const ShareFile &f, Bytes &out);
bool share_file_decode(const uint8_t *p, size_t n, ShareFile &f);

// Wrap one share: key = PBKDF2-HMAC-SHA256(passphrase, salt, iterations),
// wrapped = Wrap(key, "drkms share file", header, share)
bool share_file_make(const Share &s, const uint8_t cluster_id[16], uint8_t k, uint8_t n,
		     const uint8_t *pass, size_t pass_len, uint32_t iterations, ShareFile &out);
bool share_file_open(const ShareFile &f, const uint8_t *pass, size_t pass_len, Share &out);

} // namespace drkms

#endif // __DRKMS_BLOB_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
