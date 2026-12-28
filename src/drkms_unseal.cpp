// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_unseal.cpp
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

The unseal channel. See drkms_unseal.h.
*/
// ----------------------------------------------------------- //
#include "drkms_unseal.h"
#include "drkms_proto.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/kdf.h>
#include <openssl/err.h>

namespace drkms {

OSSL_LIB_CTX *crypto_libctx(); // drkms_crypto.cpp

bool EcKey::generate()
{
  clear();
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "EC", 0);
  if(!ctx) return false;
  char group[] = "P-384";
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
  params[1] = OSSL_PARAM_construct_end();
  bool ok = EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_CTX_set_params(ctx, params) == 1
    && EVP_PKEY_generate(ctx, &pkey) == 1;
  EVP_PKEY_CTX_free(ctx);
  if(!ok) { clear(); return false; }
  // EVP_PKEY_get1_encoded_public_key: the FIPS provider's EC key gives no
  // OSSL_PKEY_PARAM_PUB_KEY octet string, the encoded point works in both.
  unsigned char *buf = 0;
  size_t len = EVP_PKEY_get1_encoded_public_key(pkey, &buf);
  bool good = buf && len == P384_PUB_LEN && buf[0] == 0x04;
  if(good) pub_bytes.assign(buf, buf + len);
  OPENSSL_free(buf);
  if(!good) { clear(); return false; }
  return true;
}

void EcKey::clear()
{
  if(pkey) EVP_PKEY_free(pkey);
  pkey = 0;
  pub_bytes.clear();
}

static EVP_PKEY *import_pub(const Bytes &pub)
{
  if(pub.size() != P384_PUB_LEN || pub[0] != 0x04) return 0;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(crypto_libctx(), "EC", 0);
  if(!ctx) return 0;
  char group[] = "P-384";
  OSSL_PARAM params[3];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub.data(), pub.size());
  params[2] = OSSL_PARAM_construct_end();
  EVP_PKEY *pk = 0;
  if(EVP_PKEY_fromdata_init(ctx) != 1 || EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_PUBLIC_KEY, params) != 1) pk = 0;
  EVP_PKEY_CTX_free(ctx);
  if(pk) {
    // Check the point is on the curve
    EVP_PKEY_CTX *chk = EVP_PKEY_CTX_new_from_pkey(crypto_libctx(), pk, 0);
    bool good = chk && EVP_PKEY_public_check(chk) == 1;
    EVP_PKEY_CTX_free(chk);
    if(!good) { EVP_PKEY_free(pk); pk = 0; }
  }
  ERR_clear_error();
  return pk;
}

bool EcKey::derive(const Bytes &peer_pub, SecureBuffer &z) const
{
  z.clear();
  if(!pkey) return false;
  EVP_PKEY *peer = import_pub(peer_pub);
  if(!peer) return false;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(crypto_libctx(), pkey, 0);
  size_t len = 0;
  bool ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1
    && EVP_PKEY_derive(ctx, 0, &len) == 1 && len == 48 && z.alloc(len)
    && EVP_PKEY_derive(ctx, z.data(), &len) == 1 && len == 48;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  if(!ok) z.clear();
  ERR_clear_error();
  return ok;
}

bool hkdf_sha384(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
		 const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
  EVP_KDF *kdf = EVP_KDF_fetch(crypto_libctx(), "HKDF", 0);
  if(!kdf) return false;
  EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
  char digest[] = "SHA2-384";
  static const uint8_t empty = 0;
  OSSL_PARAM params[5];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
  params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)(salt_len ? salt : &empty), salt_len);
  params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)(info_len ? info : &empty), info_len);
  params[4] = OSSL_PARAM_construct_end();
  bool ok = ctx && EVP_KDF_derive(ctx, out, out_len, params) == 1;
  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
  if(!ok) OPENSSL_cleanse(out, out_len);
  return ok;
}

bool unseal_transcript(const Bytes &node_pub, const Bytes &sender_pub, const uint8_t cluster_id[16],
		       const std::string &node_name, uint8_t purpose, Bytes &t)
{
  t.clear();
  if(node_pub.size() > 0xffff || sender_pub.size() > 0xffff) return false;
  put_u16(t, (uint16_t)node_pub.size());
  put_raw(t, node_pub.data(), node_pub.size());
  put_u16(t, (uint16_t)sender_pub.size());
  put_raw(t, sender_pub.data(), sender_pub.size());
  put_raw(t, cluster_id, ID_LEN);
  if(!put_text16(t, node_name)) return false;
  put_u8(t, purpose);
  return true;
}

static const char UNSEAL_SALT[] = "drkms unseal v1";

static bool channel_key(const SecureBuffer &z, const Bytes &t, SecureBuffer &k)
{
  return k.alloc(KEY_LEN) && hkdf_sha384(z.data(), z.size(), (const uint8_t *)UNSEAL_SALT, sizeof(UNSEAL_SALT) - 1,
					t.data(), t.size(), k.data(), KEY_LEN);
}

bool unseal_seal(const Bytes &node_pub, const uint8_t cluster_id[16], const std::string &node_name,
		 uint8_t purpose, const uint8_t *payload, size_t n, Bytes &sender_pub, Bytes &c)
{
  sender_pub.clear();
  c.clear();
  EcKey eph;
  SecureBuffer z, k;
  Bytes t;
  if(!eph.generate() || !eph.derive(node_pub, z)) return false;
  if(!unseal_transcript(node_pub, eph.pub(), cluster_id, node_name, purpose, t)) return false;
  if(!channel_key(z, t, k)) return false;
  if(!wrap(k.data(), LABEL_UNSEAL, t, payload, n, c)) return false;
  sender_pub = eph.pub();
  return true;
}

bool unseal_open(const EcKey &node_key, const Bytes &sender_pub, const uint8_t cluster_id[16],
		 const std::string &node_name, uint8_t purpose, const Bytes &c, SecureBuffer &payload)
{
  payload.clear();
  SecureBuffer z, k;
  Bytes t;
  if(!node_key.derive(sender_pub, z)) return false;
  if(!unseal_transcript(node_key.pub(), sender_pub, cluster_id, node_name, purpose, t)) return false;
  if(!channel_key(z, t, k)) return false;
  return unwrap(k.data(), LABEL_UNSEAL, t, c.data(), c.size(), payload);
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
