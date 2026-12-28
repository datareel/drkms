// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_unseal.h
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

The unseal channel (docs/protocol.md, Unseal; Context encodings): an
ephemeral ECDH P-384 key per sealed node, and a sealed message to it:

  Z  = ECDH(sender ephemeral key, node unseal key)
  T  = the transcript: u16 len(node pub) || node pub || u16 len(sender pub)
       || sender pub || cluster id (16) || u16 len(node name) || node name
       || u8 purpose (1 a share, 2 the MK)
  K  = HKDF-SHA384(salt "drkms unseal v1", IKM Z, info T), 32 bytes
  C  = Wrap(K, "drkms unseal", T, payload)

A share payload is x (1 byte) || share (32 bytes); an MK payload is the
32-byte MK. Public keys are uncompressed P-384 points (97 bytes).
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_UNSEAL_HPP__
#define __DRKMS_UNSEAL_HPP__

#include "drkms_crypto.h"

typedef struct evp_pkey_st EVP_PKEY;

namespace drkms {

const uint8_t UNSEAL_PURPOSE_SHARE = 1;
const uint8_t UNSEAL_PURPOSE_MK = 2;
const size_t P384_PUB_LEN = 97;

// An ephemeral P-384 key pair; the private key lives in OpenSSL's memory
// and is freed (and wiped by OpenSSL) on clear() or destruction
class EcKey {
public:
  EcKey() { }
  ~EcKey() { clear(); }
  EcKey(const EcKey &) = delete;
  EcKey &operator=(const EcKey &) = delete;

  bool generate();
  void clear();
  bool ok() const { return pkey != 0; }
  const Bytes &pub() const { return pub_bytes; }
  // ECDH with a peer's public point; Z is 48 bytes
  bool derive(const Bytes &peer_pub, SecureBuffer &z) const;

private:
  EVP_PKEY *pkey = 0;
  Bytes pub_bytes;
};

bool hkdf_sha384(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
		 const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
bool unseal_transcript(const Bytes &node_pub, const Bytes &sender_pub, const uint8_t cluster_id[16],
		       const std::string &node_name, uint8_t purpose, Bytes &t);

// Sender side: makes its own ephemeral key, returns its public key and C
bool unseal_seal(const Bytes &node_pub, const uint8_t cluster_id[16], const std::string &node_name,
		 uint8_t purpose, const uint8_t *payload, size_t n, Bytes &sender_pub, Bytes &c);
// Node side: opens C with its unseal key
bool unseal_open(const EcKey &node_key, const Bytes &sender_pub, const uint8_t cluster_id[16],
		 const std::string &node_name, uint8_t purpose, const Bytes &c, SecureBuffer &payload);

} // namespace drkms

#endif // __DRKMS_UNSEAL_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
