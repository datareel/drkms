// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_crypto.h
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

drkms crypto primitives on OpenSSL 3.5 or later: the Wrap/Unwrap
construction (KBKDF-HMAC-SHA256 counter mode, then AES-256 key wrap
with padding, RFC 5649), HMAC-SHA256, SHA-256, PBKDF2-HMAC-SHA256,
random bytes, the context encodings of docs/protocol.md, and a secure
buffer for key material (mlock, MADV_DONTDUMP, OPENSSL_cleanse).

Every primitive runs in one OpenSSL library context: the default one,
or after fips_on() a context with only the FIPS provider loaded.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_CRYPTO_HPP__
#define __DRKMS_CRYPTO_HPP__

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>
#include <openssl/opensslv.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "drkms needs OpenSSL 3.5 or later (headers found are older)"
#endif

namespace drkms {

typedef std::vector<uint8_t> Bytes;

const unsigned long MIN_OPENSSL_VERSION = 0x30500000UL;

// Memory for keys, shares and secrets. Each buffer is its own anonymous
// mapping, locked with mlock (when RLIMIT_MEMLOCK allows; see locked()),
// left out of core dumps with MADV_DONTDUMP, and wiped with
// OPENSSL_cleanse before it is unmapped. Not copyable; movable.
class SecureBuffer {
public:
  SecureBuffer() { }
  explicit SecureBuffer(size_t n) { alloc(n); }
  ~SecureBuffer() { clear(); }
  SecureBuffer(SecureBuffer &&ob) noexcept;
  SecureBuffer &operator=(SecureBuffer &&ob) noexcept;
  SecureBuffer(const SecureBuffer &) = delete;
  SecureBuffer &operator=(const SecureBuffer &) = delete;

public:
  bool alloc(size_t n);           // wipe what is held, then n zero bytes
  bool assign(const uint8_t *src, size_t n);
  void clear();                   // wipe and free
  bool shrink(size_t n);          // wipe the bytes past n; n <= size()
  uint8_t *data() { return buf; }
  const uint8_t *data() const { return buf; }
  size_t size() const { return len; }
  bool empty() const { return len == 0; }
  bool locked() const { return is_locked; }
  bool equals(const uint8_t *b, size_t n) const; // constant time in n

private:
  uint8_t *buf = 0;
  size_t len = 0;
  size_t map_len = 0;
  bool is_locked = false;
};

// Library setup. crypto_check() checks the OpenSSL library at run time
// (3.5 or later). fips_on() loads only the OpenSSL FIPS provider into a
// new library context, runs its self-test and sets fips=yes; every later
// call then uses it. crypto_cleanup() returns to the default context.
// fips_on() also loads the FIPS and base providers into OpenSSL's
// default context with fips=yes, so TLS (DataReel's gxSSL uses that
// context) runs in FIPS mode too.
bool crypto_check(std::string &err);
bool fips_on(std::string &err);
bool fips_mode();
void crypto_cleanup();
std::string crypto_status();

// Primitives. All return false on any failure and leave no partial key.
bool random_bytes(uint8_t *out, size_t n);         // RAND_priv_bytes
bool sha256(const uint8_t *in, size_t n, uint8_t out[32]);
bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *in, size_t n,
		 uint8_t out[32]);
bool pbkdf2_sha256(const uint8_t *pass, size_t pass_len, const uint8_t *salt,
		   size_t salt_len, uint32_t iterations, uint8_t *out, size_t out_len);
// SP 800-108 counter mode, HMAC-SHA256, 32-bit counter, label || 0x00 ||
// context || L (OpenSSL "KBKDF" defaults; label = OSSL_KDF_PARAM_SALT,
// context = OSSL_KDF_PARAM_INFO)
bool kbkdf_sha256(const uint8_t *key, size_t key_len, const uint8_t *label, size_t label_len,
		  const uint8_t *ctx, size_t ctx_len, uint8_t *out, size_t out_len);
// SP 800-108 counter mode, HMAC-SHA256, with the whole fixed input data
// given as one value and a counter of r bits (8, 16, 24 or 32) before it,
// no separator and no L field: the layout of the NIST CAVP KBKDF vectors.
// kbkdf_sha256() is this with r = 32 and fixed = label || 0x00 ||
// context || [L]32.
bool kbkdf_sha256_fixed(const uint8_t *key, size_t key_len, const uint8_t *fixed, size_t fixed_len,
			int r_bits, uint8_t *out, size_t out_len);
// AES key wrap with padding (SP 800-38F KWP, RFC 5649); key 16, 24 or 32 bytes
bool kwp_wrap(const uint8_t *key, size_t key_len, const uint8_t *in, size_t n, Bytes &out);
bool kwp_unwrap(const uint8_t *key, size_t key_len, const uint8_t *in, size_t n,
		SecureBuffer &out);
bool const_time_eq(const uint8_t *a, const uint8_t *b, size_t n);

// The drkms construction (docs/protocol.md, Keys and algorithms):
// Wrap(K, label, context, secret) = KWP(KBKDF(K, label, context), secret)
// K is 32 bytes; the secret is 1 byte to MAX_SECRET.
bool wrap(const uint8_t key[32], const std::string &label, const Bytes &context,
	  const uint8_t *secret, size_t n, Bytes &out);
bool unwrap(const uint8_t key[32], const std::string &label, const Bytes &context,
	    const uint8_t *wrapped, size_t n, SecureBuffer &out);

// Labels
extern const char *const LABEL_KEK;         // "drkms kek"
extern const char *const LABEL_SECRET;      // "drkms secret"
extern const char *const LABEL_RECORD_MAC;  // "drkms record mac"
extern const char *const LABEL_AUDIT;       // "drkms audit"
extern const char *const LABEL_SHARE_FILE;  // "drkms share file"
extern const char *const LABEL_UNSEAL;      // "drkms unseal"

// Big-endian field encoders used by every context and format
void put_u8(Bytes &b, uint8_t v);
void put_u16(Bytes &b, uint16_t v);
void put_u32(Bytes &b, uint32_t v);
void put_u64(Bytes &b, uint64_t v);
bool put_text16(Bytes &b, const std::string &s);  // u16 length, then bytes
void put_raw(Bytes &b, const uint8_t *p, size_t n);

// Context encodings (docs/protocol.md, Context encodings)
bool kek_seal_context(const std::string &name, uint32_t version, Bytes &ctx);
bool audit_key_context(const std::string &node_name, Bytes &ctx);

// Keys derived from the MK at unseal
bool derive_record_mac_key(const uint8_t mk[32], SecureBuffer &out);
bool derive_audit_mac_key(const uint8_t mk[32], const std::string &node_name, SecureBuffer &out);

// KEK sealing: Wrap(MK, "drkms kek", u16 len || name || u32 version, KEK)
bool seal_kek(const uint8_t mk[32], const std::string &name, uint32_t version,
	      const uint8_t kek[32], Bytes &sealed);
bool unseal_kek(const uint8_t mk[32], const std::string &name, uint32_t version,
		const Bytes &sealed, SecureBuffer &kek);

// Check values (docs/protocol.md, MK check values)
bool mk_check_value(const uint8_t mk[32], const uint8_t cluster_id[16], uint8_t out[32]);
bool share_check_value(const uint8_t cluster_id[16], uint8_t x, const uint8_t share[32],
		       uint8_t out[32]);

} // namespace drkms

#endif // __DRKMS_CRYPTO_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
