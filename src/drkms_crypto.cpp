// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_crypto.cpp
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

drkms crypto primitives. See drkms_crypto.h and docs/protocol.md.
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_proto.h"

#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/err.h>

namespace drkms {

const char *const LABEL_KEK = "drkms kek";
const char *const LABEL_SECRET = "drkms secret";
const char *const LABEL_RECORD_MAC = "drkms record mac";
const char *const LABEL_AUDIT = "drkms audit";
const char *const LABEL_SHARE_FILE = "drkms share file";
const char *const LABEL_UNSEAL = "drkms unseal";

static OSSL_LIB_CTX *dk_libctx = 0;     // 0 = OpenSSL's default context
static OSSL_PROVIDER *dk_fips_prov = 0;
static OSSL_PROVIDER *dk_null_fips = 0;  // FIPS and base in the default context, for TLS
static OSSL_PROVIDER *dk_null_base = 0;
static bool dk_null_fips_set = false;
static bool dk_fips = false;

OSSL_LIB_CTX *crypto_libctx()
{
  return dk_libctx;
}

// ----------------------------------------------------------- //
// SecureBuffer
// ----------------------------------------------------------- //
SecureBuffer::SecureBuffer(SecureBuffer &&ob) noexcept
{
  buf = ob.buf; len = ob.len; map_len = ob.map_len; is_locked = ob.is_locked;
  ob.buf = 0; ob.len = ob.map_len = 0; ob.is_locked = false;
}

SecureBuffer &SecureBuffer::operator=(SecureBuffer &&ob) noexcept
{
  if(this != &ob) {
    clear();
    buf = ob.buf; len = ob.len; map_len = ob.map_len; is_locked = ob.is_locked;
    ob.buf = 0; ob.len = ob.map_len = 0; ob.is_locked = false;
  }
  return *this;
}

bool SecureBuffer::alloc(size_t n)
{
  clear();
  if(n == 0) return true;
  long page = sysconf(_SC_PAGESIZE);
  if(page <= 0) page = 4096;
  size_t pg = (size_t)page;
  if(n > ((size_t)-1) - pg) return false;
  size_t ml = ((n + pg - 1) / pg) * pg;
  void *p = mmap(0, ml, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if(p == MAP_FAILED) return false;
#ifdef MADV_DONTDUMP
  madvise(p, ml, MADV_DONTDUMP);
#endif
  is_locked = (mlock(p, ml) == 0);
  buf = (uint8_t *)p;
  len = n;
  map_len = ml;
  return true;
}

bool SecureBuffer::assign(const uint8_t *src, size_t n)
{
  if(!alloc(n)) return false;
  if(n) memcpy(buf, src, n);
  return true;
}

void SecureBuffer::clear()
{
  if(buf) {
    OPENSSL_cleanse(buf, map_len);
    if(is_locked) munlock(buf, map_len);
    munmap(buf, map_len);
  }
  buf = 0; len = map_len = 0; is_locked = false;
}

bool SecureBuffer::shrink(size_t n)
{
  if(n > len) return false;
  if(n < len) OPENSSL_cleanse(buf + n, len - n);
  len = n;
  return true;
}

bool SecureBuffer::equals(const uint8_t *b, size_t n) const
{
  if(n != len) return false;
  if(n == 0) return true;
  return CRYPTO_memcmp(buf, b, n) == 0;
}

// ----------------------------------------------------------- //
// Library setup
// ----------------------------------------------------------- //
bool crypto_check(std::string &err)
{
  if(OpenSSL_version_num() < MIN_OPENSSL_VERSION) {
    err = std::string("drkms needs OpenSSL 3.5 or later, but the OpenSSL library is ")
      + OpenSSL_version(OPENSSL_VERSION);
    return false;
  }
  return true;
}

static void add_openssl_errors(std::string &err)
{
  unsigned long e;
  int count = 0;
  while((e = ERR_get_error()) != 0) {
    if(++count > 8) continue;
    char b[256];
    ERR_error_string_n(e, b, sizeof(b));
    err += "\n  ";
    err += b;
  }
}

bool fips_on(std::string &err)
{
  if(!crypto_check(err)) return false;
  crypto_cleanup();
  OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
  if(!ctx) { err = "Cannot create an OpenSSL library context"; return false; }
  ERR_clear_error();
  // The FIPS provider reads its integrity data from fipsmodule.cnf, which
  // the OpenSSL configuration file includes, as in fcrypt's fcfips.cpp.
  OSSL_LIB_CTX_load_config(ctx, 0);
  OSSL_PROVIDER *prov = OSSL_PROVIDER_load(ctx, "fips");
  if(!prov) {
    err = "FIPS mode: the OpenSSL FIPS provider could not be loaded. "
      "Install the FIPS provider and run openssl fipsinstall, or set fips off";
    add_openssl_errors(err);
    OSSL_LIB_CTX_free(ctx);
    return false;
  }
  if(!OSSL_PROVIDER_self_test(prov)) {
    err = "FIPS mode: the OpenSSL FIPS provider failed its self-test";
    add_openssl_errors(err);
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(ctx);
    return false;
  }
  if(!EVP_default_properties_enable_fips(ctx, 1)) {
    err = "FIPS mode: cannot set the fips=yes default property";
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(ctx);
    return false;
  }
  dk_libctx = ctx;
  dk_fips_prov = prov;
  dk_fips = true;
  // TLS (DataReel's gxSSL) uses OpenSSL's default library context, so in
  // FIPS mode it gets the FIPS provider and fips=yes too, with the base
  // provider for reading PEM certificates and keys
  dk_null_fips = OSSL_PROVIDER_load(0, "fips");
  dk_null_base = OSSL_PROVIDER_load(0, "base");
  if(!dk_null_fips || !dk_null_base || !EVP_default_properties_enable_fips(0, 1)) {
    err = "FIPS mode: cannot load the FIPS provider for TLS";
    add_openssl_errors(err);
    crypto_cleanup();
    return false;
  }
  dk_null_fips_set = true;
  return true;
}

bool fips_mode()
{
  return dk_fips;
}

void crypto_cleanup()
{
  if(dk_null_fips_set) EVP_default_properties_enable_fips(0, 0);
  dk_null_fips_set = false;
  if(dk_null_base) OSSL_PROVIDER_unload(dk_null_base);
  if(dk_null_fips) OSSL_PROVIDER_unload(dk_null_fips);
  dk_null_base = dk_null_fips = 0;
  if(dk_fips_prov) OSSL_PROVIDER_unload(dk_fips_prov);
  if(dk_libctx) OSSL_LIB_CTX_free(dk_libctx);
  dk_fips_prov = 0;
  dk_libctx = 0;
  dk_fips = false;
}

std::string crypto_status()
{
  std::string s = dk_fips ? "FIPS mode on, provider: fips" : "FIPS mode off, provider: default";
  s += ", ";
  s += OpenSSL_version(OPENSSL_VERSION);
  return s;
}

// ----------------------------------------------------------- //
// Primitives
// ----------------------------------------------------------- //
bool random_bytes(uint8_t *out, size_t n)
{
  if(n == 0) return true;
  return RAND_priv_bytes_ex(dk_libctx, out, n, 0) == 1;
}

bool sha256(const uint8_t *in, size_t n, uint8_t out[32])
{
  EVP_MD *md = EVP_MD_fetch(dk_libctx, "SHA2-256", 0);
  if(!md) return false;
  unsigned int ol = 0;
  bool ok = EVP_Digest(in, n, out, &ol, md, 0) == 1 && ol == 32;
  EVP_MD_free(md);
  return ok;
}

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *in, size_t n, uint8_t out[32])
{
  EVP_MAC *mac = EVP_MAC_fetch(dk_libctx, "HMAC", 0);
  if(!mac) return false;
  EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
  bool ok = false;
  if(ctx) {
    char digest[] = "SHA2-256";
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0);
    params[1] = OSSL_PARAM_construct_end();
    size_t ol = 0;
    ok = EVP_MAC_init(ctx, key, key_len, params) == 1
      && EVP_MAC_update(ctx, in, n) == 1
      && EVP_MAC_final(ctx, out, &ol, 32) == 1 && ol == 32;
    EVP_MAC_CTX_free(ctx);
  }
  EVP_MAC_free(mac);
  if(!ok) OPENSSL_cleanse(out, 32);
  return ok;
}

static bool kdf_derive(const char *name, OSSL_PARAM *params, uint8_t *out, size_t out_len)
{
  EVP_KDF *kdf = EVP_KDF_fetch(dk_libctx, name, 0);
  if(!kdf) return false;
  EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
  bool ok = ctx && EVP_KDF_derive(ctx, out, out_len, params) == 1;
  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
  if(!ok) OPENSSL_cleanse(out, out_len);
  return ok;
}

bool pbkdf2_sha256(const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
		   uint32_t iterations, uint8_t *out, size_t out_len)
{
  if(iterations == 0 || out_len == 0) return false;
  char digest[] = "SHA2-256";
  uint64_t iter = iterations;
  OSSL_PARAM params[5];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)pass, pass_len);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
  params[2] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER, &iter);
  params[3] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
  params[4] = OSSL_PARAM_construct_end();
  return kdf_derive("PBKDF2", params, out, out_len);
}

bool kbkdf_sha256(const uint8_t *key, size_t key_len, const uint8_t *label, size_t label_len,
		  const uint8_t *ctx, size_t ctx_len, uint8_t *out, size_t out_len)
{
  if(key_len == 0 || out_len == 0) return false;
  char mode[] = "COUNTER", mac[] = "HMAC", digest[] = "SHA2-256";
  static const uint8_t empty = 0;
  OSSL_PARAM params[7];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0);
  params[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC, mac, 0);
  params[2] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
  params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_len);
  params[4] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
						(void *)(label_len ? label : &empty), label_len);
  params[5] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
						(void *)(ctx_len ? ctx : &empty), ctx_len);
  params[6] = OSSL_PARAM_construct_end();
  return kdf_derive("KBKDF", params, out, out_len);
}

bool kbkdf_sha256_fixed(const uint8_t *key, size_t key_len, const uint8_t *fixed, size_t fixed_len,
			int r_bits, uint8_t *out, size_t out_len)
{
  if(key_len == 0 || out_len == 0) return false;
  if(r_bits != 8 && r_bits != 16 && r_bits != 24 && r_bits != 32) return false;
  char mode[] = "COUNTER", mac[] = "HMAC", digest[] = "SHA2-256";
  static const uint8_t empty = 0;
  int use_l = 0, use_sep = 0, r = r_bits;
  OSSL_PARAM params[9];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0);
  params[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC, mac, 0);
  params[2] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
  params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_len);
  params[4] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
						(void *)(fixed_len ? fixed : &empty), fixed_len);
  params[5] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_KBKDF_USE_L, &use_l);
  params[6] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_KBKDF_USE_SEPARATOR, &use_sep);
  params[7] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_KBKDF_R, &r);
  params[8] = OSSL_PARAM_construct_end();
  return kdf_derive("KBKDF", params, out, out_len);
}

static const char *kwp_name(size_t key_len)
{
  switch(key_len) {
    case 16: return "AES-128-WRAP-PAD";
    case 24: return "AES-192-WRAP-PAD";
    case 32: return "AES-256-WRAP-PAD";
  }
  return 0;
}

static bool kwp_run(bool enc, const uint8_t *key, size_t key_len, const uint8_t *in, size_t n,
		    uint8_t *out, size_t out_cap, size_t &out_len)
{
  const char *name = kwp_name(key_len);
  if(!name || n == 0 || n > (size_t)0x7fffffff - 16) return false;
  EVP_CIPHER *c = EVP_CIPHER_fetch(dk_libctx, name, 0);
  if(!c) return false;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  bool ok = false;
  if(ctx) {
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    int ol = 0, fl = 0;
    if(EVP_CipherInit_ex2(ctx, c, key, 0, enc ? 1 : 0, 0) == 1
       && EVP_CipherUpdate(ctx, out, &ol, in, (int)n) == 1 && ol >= 0
       && (size_t)ol <= out_cap
       && EVP_CipherFinal_ex(ctx, out + ol, &fl) == 1 && fl == 0) {
      out_len = (size_t)ol;
      ok = true;
    }
    EVP_CIPHER_CTX_free(ctx);
  }
  EVP_CIPHER_free(c);
  return ok;
}

bool kwp_wrap(const uint8_t *key, size_t key_len, const uint8_t *in, size_t n, Bytes &out)
{
  out.clear();
  if(n == 0 || n > MAX_SECRET) return false;
  size_t cap = ((n + 7) / 8) * 8 + 8 + 16; // room for the cipher's block slack
  out.assign(cap, 0);
  size_t ol = 0;
  if(!kwp_run(true, key, key_len, in, n, out.data(), cap, ol) || ol != ((n + 7) / 8) * 8 + 8) {
    out.clear();
    return false;
  }
  out.resize(ol);
  return true;
}

bool kwp_unwrap(const uint8_t *key, size_t key_len, const uint8_t *in, size_t n, SecureBuffer &out)
{
  out.clear();
  if(n < 16 || (n % 8) != 0 || n > MAX_SECRET + 16) return false;
  SecureBuffer tmp;
  if(!tmp.alloc(n + 16)) return false;
  size_t ol = 0;
  if(!kwp_run(false, key, key_len, in, n, tmp.data(), n, ol) || ol == 0 || ol > n - 8) {
    ERR_clear_error();
    return false;
  }
  tmp.shrink(ol);
  out = std::move(tmp);
  return true;
}

bool const_time_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
  if(n == 0) return true;
  return CRYPTO_memcmp(a, b, n) == 0;
}

// ----------------------------------------------------------- //
// The drkms construction
// ----------------------------------------------------------- //
bool wrap(const uint8_t key[32], const std::string &label, const Bytes &context,
	  const uint8_t *secret, size_t n, Bytes &out)
{
  out.clear();
  if(n == 0 || n > MAX_SECRET) return false;
  SecureBuffer k;
  if(!k.alloc(KEY_LEN)) return false;
  if(!kbkdf_sha256(key, KEY_LEN, (const uint8_t *)label.data(), label.size(),
		   context.data(), context.size(), k.data(), KEY_LEN)) return false;
  return kwp_wrap(k.data(), KEY_LEN, secret, n, out);
}

bool unwrap(const uint8_t key[32], const std::string &label, const Bytes &context,
	    const uint8_t *wrapped, size_t n, SecureBuffer &out)
{
  out.clear();
  SecureBuffer k;
  if(!k.alloc(KEY_LEN)) return false;
  if(!kbkdf_sha256(key, KEY_LEN, (const uint8_t *)label.data(), label.size(),
		   context.data(), context.size(), k.data(), KEY_LEN)) return false;
  return kwp_unwrap(k.data(), KEY_LEN, wrapped, n, out);
}

// ----------------------------------------------------------- //
// Encoders and contexts
// ----------------------------------------------------------- //
void put_u8(Bytes &b, uint8_t v) { b.push_back(v); }
void put_u16(Bytes &b, uint16_t v) { b.push_back((uint8_t)(v >> 8)); b.push_back((uint8_t)v); }
void put_u32(Bytes &b, uint32_t v)
{
  for(int s = 24; s >= 0; s -= 8) b.push_back((uint8_t)(v >> s));
}
void put_u64(Bytes &b, uint64_t v)
{
  for(int s = 56; s >= 0; s -= 8) b.push_back((uint8_t)(v >> s));
}
void put_raw(Bytes &b, const uint8_t *p, size_t n)
{
  if(n) b.insert(b.end(), p, p + n);
}
bool put_text16(Bytes &b, const std::string &s)
{
  if(s.size() > 0xffff) return false;
  put_u16(b, (uint16_t)s.size());
  put_raw(b, (const uint8_t *)s.data(), s.size());
  return true;
}

bool kek_seal_context(const std::string &name, uint32_t version, Bytes &ctx)
{
  ctx.clear();
  if(!put_text16(ctx, name)) return false;
  put_u32(ctx, version);
  return true;
}

bool audit_key_context(const std::string &node_name, Bytes &ctx)
{
  ctx.clear();
  return put_text16(ctx, node_name);
}

static bool derive_key(const uint8_t mk[32], const char *label, const Bytes &ctx, SecureBuffer &out)
{
  if(!out.alloc(KEY_LEN)) return false;
  if(!kbkdf_sha256(mk, KEY_LEN, (const uint8_t *)label, strlen(label), ctx.data(), ctx.size(),
		   out.data(), KEY_LEN)) {
    out.clear();
    return false;
  }
  return true;
}

bool derive_record_mac_key(const uint8_t mk[32], SecureBuffer &out)
{
  Bytes none;
  return derive_key(mk, LABEL_RECORD_MAC, none, out);
}

bool derive_audit_mac_key(const uint8_t mk[32], const std::string &node_name, SecureBuffer &out)
{
  Bytes ctx;
  if(!audit_key_context(node_name, ctx)) return false;
  return derive_key(mk, LABEL_AUDIT, ctx, out);
}

bool seal_kek(const uint8_t mk[32], const std::string &name, uint32_t version,
	      const uint8_t kek[32], Bytes &sealed)
{
  Bytes ctx;
  if(!kek_seal_context(name, version, ctx)) return false;
  return wrap(mk, LABEL_KEK, ctx, kek, KEY_LEN, sealed);
}

bool unseal_kek(const uint8_t mk[32], const std::string &name, uint32_t version,
		const Bytes &sealed, SecureBuffer &kek)
{
  Bytes ctx;
  if(!kek_seal_context(name, version, ctx)) return false;
  if(!unwrap(mk, LABEL_KEK, ctx, sealed.data(), sealed.size(), kek)) return false;
  if(kek.size() != KEY_LEN) { kek.clear(); return false; }
  return true;
}

bool mk_check_value(const uint8_t mk[32], const uint8_t cluster_id[16], uint8_t out[32])
{
  static const char tag[] = "drkms mk check";
  uint8_t in[sizeof(tag) - 1 + ID_LEN];
  memcpy(in, tag, sizeof(tag) - 1);
  memcpy(in + sizeof(tag) - 1, cluster_id, ID_LEN);
  return hmac_sha256(mk, KEY_LEN, in, sizeof(in), out);
}

bool share_check_value(const uint8_t cluster_id[16], uint8_t x, const uint8_t share[32],
		       uint8_t out[32])
{
  static const char tag[] = "drkms share";
  SecureBuffer in;
  size_t tl = sizeof(tag) - 1;
  if(!in.alloc(tl + ID_LEN + 1 + KEY_LEN)) return false;
  memcpy(in.data(), tag, tl);
  memcpy(in.data() + tl, cluster_id, ID_LEN);
  in.data()[tl + ID_LEN] = x;
  memcpy(in.data() + tl + ID_LEN + 1, share, KEY_LEN);
  return sha256(in.data(), in.size(), out);
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
