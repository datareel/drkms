// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_test.cpp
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

drkms milestone 1 unit tests: KWP (RFC 5649) and KBKDF known answers,
SHA-256, HMAC-SHA256 and PBKDF2 known answers, Wrap/Unwrap, Shamir,
the DRKW blob and armor, the DRKS share file and the DRKQ/DRKR message
codec. Prints PASS/FAIL lines and "N passed, M failed"; exit 0 when all
pass. Every key and secret here is a throwaway made by the test.
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_shamir.h"
#include "drkms_blob.h"
#include "drkms_msg.h"
#include "drkms_unseal.h"
#include "drkms_store.h"
#include "drkms_audit.h"
#include "drkms_conf.h"
#include "drkms_rate.h"
#include "drkms_tool.h"
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <string>
#include <vector>

using namespace drkms;

static int pass = 0, fail = 0;
static bool verbose = false;

static void check(bool ok, const std::string &what)
{
  if(!ok || verbose) printf("%s %s\n", ok ? "PASS" : "FAIL", what.c_str());
  (ok ? pass : fail)++;
}

static Bytes hex(const char *s)
{
  Bytes b;
  std::string t;
  for(const char *p = s; *p; p++) if(*p != ' ') t += *p;
  for(size_t i = 0; i + 1 < t.size(); i += 2) b.push_back((uint8_t)strtoul(t.substr(i, 2).c_str(), 0, 16));
  return b;
}

static Bytes str(const std::string &s) { return Bytes(s.begin(), s.end()); }

static Bytes rnd(size_t n)
{
  Bytes b(n);
  if(n && !random_bytes(b.data(), n)) { fprintf(stderr, "random_bytes failed\n"); exit(2); }
  return b;
}

static std::string tostr(size_t v) { return std::to_string(v); }

// ----------------------------------------------------------- //
// KWP: RFC 5649 section 6
// ----------------------------------------------------------- //
static void test_kwp()
{
  Bytes kek = hex("5840df6e29b02af1 ab493b705bf16ea1 ae8338f4dcc176a8");
  struct { const char *key, *wrapped; } v[2] = {
    { "c37b7e6492584340 bed1220780894115 5068f738",
      "138bdeaa9b8fa7fc 61f97742e72248ee 5ae6ae5360d1ae6a 5f54f373fa543b6a" },
    { "466f7250617369", "afbeb0f07dfbf541 9200f2ccb50bb24f" }
  };
  for(int i = 0; i < 2; i++) {
    Bytes key = hex(v[i].key), want = hex(v[i].wrapped), got;
    std::string n = "RFC 5649 vector " + std::to_string(i + 1);
    check(kwp_wrap(kek.data(), kek.size(), key.data(), key.size(), got) && got == want, n + ": wrap");
    SecureBuffer un;
    check(kwp_unwrap(kek.data(), kek.size(), want.data(), want.size(), un)
	  && un.equals(key.data(), key.size()), n + ": unwrap");
    bool all_fail = true;
    for(size_t j = 0; j < want.size(); j++) {
      Bytes bad = want;
      bad[j] ^= 0x01;
      if(kwp_unwrap(kek.data(), kek.size(), bad.data(), bad.size(), un)) all_fail = false;
    }
    check(all_fail, n + ": every changed byte fails the integrity check");
  }
  Bytes k32 = rnd(32), out;
  check(!kwp_wrap(k32.data(), 20, k32.data(), 8, out), "KWP refuses a 20-byte key");
  SecureBuffer un;
  check(!kwp_unwrap(k32.data(), 32, k32.data(), 12, un), "KWP refuses a 12-byte input");
  check(!kwp_unwrap(k32.data(), 32, k32.data(), 8, un), "KWP refuses an 8-byte input");
}

// ----------------------------------------------------------- //
// KBKDF
// ----------------------------------------------------------- //
// SP 800-108 counter mode by hand: K(i) = HMAC(K, [i]32 || label || 0x00 || context || [L]32)
static Bytes kbkdf_ref(const Bytes &key, const Bytes &label, const Bytes &ctx, size_t out_len)
{
  Bytes out;
  uint32_t L = (uint32_t)(out_len * 8);
  for(uint32_t i = 1; out.size() < out_len; i++) {
    Bytes in;
    put_u32(in, i);
    put_raw(in, label.data(), label.size());
    put_u8(in, 0);
    put_raw(in, ctx.data(), ctx.size());
    put_u32(in, L);
    uint8_t h[32];
    if(!hmac_sha256(key.data(), key.size(), in.data(), in.size(), h)) return Bytes();
    for(int j = 0; j < 32 && out.size() < out_len; j++) out.push_back(h[j]);
  }
  return out;
}

// NIST CAVP SP 800-108 KBKDF counter mode vectors, PRF HMAC-SHA256,
// CTRLOCATION=BEFORE_FIXED, RLEN 8/16/24/32 bits, L 128/160/256/320 bits:
// every HMAC-SHA256 CAVP entry in OpenSSL 3.5.9's
// test/recipes/30-test_evp_data/evpkdf_kbkdf_counter.txt (taken there
// from NIST's CounterMode.zip; file sha256 6505b1893bb422b6...830e17).
static const struct { int r; const char *key, *fixed, *out; } cavp[] = {
    { 8, "3edc6b5b8f7aadbd713732b482b8f979286e1ea3b8f8f99c30c884cfe3349b83",
      "98e9988bb4cc8b34d7922e1c68ad692ba2a1d9ae15149571675f17a77ad49e80c8d2a85e831a26445b1f0ff44d7084a17206b4896c8112daad18605a",
      "6c037652990674a07844732d0ad985f9" },
    { 8, "f109513435d72f14863660dfc027118e47e13995ad44a02415c9c8f63d38675c",
      "53696208d6f42909136a575010e135e142e31f631d72386a631cc704e5ad4049a889422cd6da7f1805e59a273c6f4fa986bc3082952fca658979f1b0",
      "1aaf080fd51b37585ea464a9c617bc3ab859cc78cbe1f2d5d557148ee36821a0" },
    { 8, "6ed1b41a1fc2ca8c7e09d5bccc410661683ec29d41a0fd01dd820a2e824ff672",
      "f6dc72adbd8ad4ea91259b61237a042a02546f37d58d933d3efadc54a5e1936a8faf70c33e707c473125bd5006b7dfa6883c04bf27cf53010e1d10bc",
      "4090ee711fa361f03267a6ff2a5ace977c8c1db5" },
    { 8, "63a657fb6c5bacb9a124d3e7db8bbb7d42bfdfaf8f04cb6359cd888c70669652",
      "2697b6ec112cab4d6f1714c991c17d44fb36a0b6ef0b0f5451619ab248950f56f403215c78711aa563683ced05be7246f32574fa294f162dbbeb3dee",
      "1992e75756fa64734d5caecc5f6420fcb28b8b90421eee97dc8b6140ce18518405688bea489d2aaa" },
    { 16, "743434c930fe923c350ec202bef28b768cd6062cf233324e21a86c31f9406583",
      "9bdb8a454bd55ab30ced3fd420fde6d946252c875bfe986ed34927c7f7f0b106dab9cc85b4c702804965eb24c37ad883a8f695587a7b6094d3335bbc",
      "19c8a56db1d2a9afb793dc96fbde4c31" },
    { 16, "365592398d23d31f2cac8bf6211f1ad5f52608efcdc5997b144ea6ded3866cf6",
      "07dce524556d3f68d2d91d4c15c9c6212635e0df1aef54938490db46f98737064d6a5624d7f938c263af01e632c45d9fe7a871b67f7d4bf110796eb4",
      "5624c6911dc1b08e090c8c95347adf17895b696aae211932cde3ec8227fcbea8" },
    { 16, "c104e187e344668997b7bd9c8cdf097320518dd7dbcb541c414418b55b58cbb2",
      "32f6bd59840c61909f2f92f98f54bd238083577e33c3d071c1abe4c694bd87c1ad235eb9a2d272b3dc67c955574d5e6cad84615120476d6e7e04f51f",
      "1b5d9e60aa909aeb973e76d9bf6be208327bb096" },
    { 16, "d4349c26108719debacc04e166a09063ffb5e17bcbaf8738dc2618aa7d1e97ae",
      "da1f5ed45ead428689b0ecca9dbc2569e76953cda0df085499cca6d5949d8995e1e42bbdc94b0dd78c164867c364a64c894de85294ad89d267ff443d",
      "00550ae0f29a2373269af175e7f829ec32c3d05099a39f8c0e02caa00b68afb7457669334383ffb2" },
    { 24, "388e93e0273e62f086f52f6f5369d9e4626d143dce3b6afc7caf2c6e7344276b",
      "697bb34b3fbe6853864cac3e1bc6c8c44a4335565479403d949fcbb5e2c1795f9a3849df743389d1a99fe75ef566e6227c591104122a6477dd8e8c8e",
      "d697442b3dd51f96cae949586357b9a6" },
    { 24, "f5207566ad012002ae6f2b501f0c24180228345889c20616d043b868a76d015a",
      "f36dbc8d1dfda60d4ba05214f8773aaa9f01944150bca68812d0d8deb5492f3f68f09809ba5e8b89e9dca86c70f6f353b3d5f49ef27e2fd01cfa911d",
      "0faed440796a0685a24a1c5e1cacde566c7a1a4189885229251c6308a53c3f6e" },
    { 24, "e2758918edcf15d957a556055602d283dbdf9c95b6025a3cddf1eeac1e0ac889",
      "eda2f792580d6129b43e7b89c661786a29ab502ec6198f4a2bec6d0ffca1a75b8807d4313e7bf769a94fbf4b41c4cc309358a211105312c05818d8f3",
      "67e3273b2cfa4c663377f5841606679aee420dce" },
    { 24, "c9063598d6cf8660300073b5c25603baf3ade910c182deea15d8107d6f6be295",
      "22d27eec90c2dd4ae5cf4a705abecfd781b9051ba512b048ea9499364b791e9cdf63215db43680dacffe6f19d77fc93f8a46d84dd52146389d9ec308",
      "f3a5b521b435a8c83eaf2d264b5b1a6dcc32c21b4897511203f97f01f2a691eef080b4cd7ca4fc38" },
    { 32, "dd1d91b7d90b2bd3138533ce92b272fbf8a369316aefe242e659cc0ae238afe0",
      "01322b96b30acd197979444e468e1c5c6859bf1b1cf951b7e725303e237e46b864a145fab25e517b08f8683d0315bb2911d80a0e8aba17f3b413faac",
      "10621342bfb0fd40046c0e29f2cfdbf0" },
    { 32, "e204d6d466aad507ffaf6d6dab0a5b26152c9e21e764370464e360c8fbc765c6",
      "7b03b98d9f94b899e591f3ef264b71b193fba7043c7e953cde23bc5384bc1a6293580115fae3495fd845dadbd02bd6455cf48d0f62b33e62364a3a80",
      "770dfab6a6a4a4bee0257ff335213f78d8287b4fd537d5c1fffa956910e7c779" },
    { 32, "dc60338d884eecb72975c603c27b360605011756c697c4fc388f5176ef81efb1",
      "44d7aa08feba26093c14979c122c2437c3117b63b78841cd10a4bc5ed55c56586ad8986d55307dca1d198edcffbc516a8fbe6152aa428cdd800c062d",
      "29ac07dccf1f28d506cd623e6e3fc2fa255bd60b" },
    { 32, "c4bedbddb66493e7c7259a3bbbc25f8c7e0ca7fe284d92d431d9cd99a0d214ac",
      "1c69c54766791e315c2cc5c47ecd3ffab87d0d273dd920e70955814c220eacace6a5946542da3dfe24ff626b4897898cafb7db83bdff3c14fa46fd4b",
      "1da47638d6c9c4d04d74d4640bbd42ab814d9e8cc22f4326695239f96b0693f12d0dd1152cf44430" },
};

// Counter mode by hand with an r-bit counter and the fixed data as given
static Bytes kbkdf_fixed_ref(const Bytes &key, const Bytes &fixed, int r, size_t out_len)
{
  Bytes out;
  for(uint32_t i = 1; out.size() < out_len; i++) {
    Bytes in;
    for(int s = r - 8; s >= 0; s -= 8) in.push_back((uint8_t)(i >> s));
    put_raw(in, fixed.data(), fixed.size());
    uint8_t h[32];
    if(!hmac_sha256(key.data(), key.size(), in.data(), in.size(), h)) return Bytes();
    for(int j = 0; j < 32 && out.size() < out_len; j++) out.push_back(h[j]);
  }
  return out;
}

static void test_kbkdf()
{
  int n256 = 0;
  bool all_cavp = true, all_ref = true;
  for(auto &v : cavp) {
    Bytes key = hex(v.key), fixed = hex(v.fixed), want = hex(v.out), got(want.size());
    bool ok = kbkdf_sha256_fixed(key.data(), key.size(), fixed.data(), fixed.size(), v.r, got.data(), got.size())
      && got == want;
    if(!ok) all_cavp = false;
    if(kbkdf_fixed_ref(key, fixed, v.r, want.size()) != want) all_ref = false;
    if(want.size() == 32) {
      n256++;
      check(ok, "NIST CAVP KBKDF HMAC-SHA256 r=" + std::to_string(v.r) + " L=256");
    }
  }
  check(n256 == 4 && sizeof(cavp) / sizeof(cavp[0]) == 16, "16 CAVP HMAC-SHA256 vectors loaded, 4 with L=256");
  check(all_cavp, "all 16 NIST CAVP KBKDF HMAC-SHA256 vectors (L 128, 160, 256, 320)");
  check(all_ref, "independent HMAC loop matches all 16 CAVP vectors");
  {
    // drkms's layout is CAVP's with r=32 and fixed = label || 00 || context || [L]32
    Bytes k = rnd(32), fixed = str("drkms kek");
    fixed.push_back(0);
    Bytes ctxb = str("context bytes");
    put_raw(fixed, ctxb.data(), ctxb.size());
    put_u32(fixed, 256);
    uint8_t a[32], b[32];
    check(kbkdf_sha256(k.data(), 32, (const uint8_t *)"drkms kek", 9, ctxb.data(), ctxb.size(), a, 32)
	  && kbkdf_sha256_fixed(k.data(), 32, fixed.data(), fixed.size(), 32, b, 32) && memcmp(a, b, 32) == 0,
	  "drkms KBKDF = CAVP layout with r=32 and fixed = label || 00 || context || [L]32");
  }

  // RFC 8009 appendix A (HMAC-SHA256, counter mode, label "prf",
  // context "test"), the vector OpenSSL's own evp_kdf_test.c uses
  Bytes key = hex("3705D96080C17728A0E800EAB6E0D23C");
  Bytes want = hex("9D188616F63852FE86915BB840B4A886FF3E6BB0F819B49B893393D393854295");
  uint8_t got[32];
  check(kbkdf_sha256(key.data(), key.size(), (const uint8_t *)"prf", 3, (const uint8_t *)"test", 4,
		     got, 32) && memcmp(got, want.data(), 32) == 0,
	"KBKDF-HMAC-SHA256 known answer (RFC 8009 A, OpenSSL test vector)");
  Bytes ref = kbkdf_ref(key, str("prf"), str("test"), 32);
  check(ref == want, "independent SP 800-108 HMAC loop gives the same known answer");

  bool all = true;
  size_t lens[] = { 16, 32, 48, 64, 100 };
  for(int t = 0; t < 200; t++) {
    Bytes k = rnd(32), l = rnd((size_t)(t % 40)), c = rnd((size_t)((t * 7) % 600));
    size_t ol = lens[t % 5];
    Bytes o(ol);
    if(!kbkdf_sha256(k.data(), k.size(), l.data(), l.size(), c.data(), c.size(), o.data(), ol)
       || o != kbkdf_ref(k, l, c, ol)) all = false;
  }
  check(all, "KBKDF matches the independent HMAC loop for 200 random keys, labels, contexts and lengths");
  uint8_t a[32], b[32];
  kbkdf_sha256(key.data(), 16, (const uint8_t *)"ab", 2, (const uint8_t *)"c", 1, a, 32);
  kbkdf_sha256(key.data(), 16, (const uint8_t *)"a", 1, (const uint8_t *)"bc", 1 + 1, b, 32);
  check(memcmp(a, b, 32) != 0, "KBKDF separates label and context (\"ab\",\"c\" vs \"a\",\"bc\")");
}

// ----------------------------------------------------------- //
// Hash, HMAC, PBKDF2, random
// ----------------------------------------------------------- //
static void test_primitives()
{
  uint8_t h[32];
  check(sha256((const uint8_t *)"abc", 3, h)
	&& Bytes(h, h + 32) == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
	"SHA-256(\"abc\") known answer");
  Bytes k = str("Jefe"), m = str("what do ya want for nothing?");
  check(hmac_sha256(k.data(), k.size(), m.data(), m.size(), h)
	&& Bytes(h, h + 32) == hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
	"HMAC-SHA256 RFC 4231 test case 2");
  struct { uint32_t c; const char *dk; } pv[3] = {
    { 1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" },
    { 2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" },
    { 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a" }
  };
  for(auto &v : pv) {
    // The FIPS provider refuses salts under 128 bits, so these short-salt
    // vectors must fail in FIPS mode and pass outside it
    uint8_t dk[32];
    bool ok = pbkdf2_sha256((const uint8_t *)"password", 8, (const uint8_t *)"salt", 4, v.c, dk, 32);
    if(fips_mode()) check(!ok, "FIPS mode refuses PBKDF2 with a 4-byte salt, c=" + std::to_string(v.c));
    else check(ok && Bytes(dk, dk + 32) == hex(v.dk), "PBKDF2-HMAC-SHA256 known answer, c=" + std::to_string(v.c));
  }
  {
    // A vector with a 36-byte salt, run in both modes
    Bytes p = str("passwordPASSWORDpassword"), s = str("saltSALTsaltSALTsaltSALTsaltSALTsalt");
    uint8_t dk[40];
    check(pbkdf2_sha256(p.data(), p.size(), s.data(), s.size(), 4096, dk, 40)
	  && Bytes(dk, dk + 40) == hex("348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"),
	  "PBKDF2-HMAC-SHA256 known answer, 36-byte salt, c=4096, 40-byte output");
  }
  Bytes r1 = rnd(32), r2 = rnd(32);
  check(r1 != r2 && r1 != Bytes(32, 0), "random_bytes gives different nonzero values");
  check(const_time_eq(r1.data(), r1.data(), 32) && !const_time_eq(r1.data(), r2.data(), 32), "const_time_eq");
}

// ----------------------------------------------------------- //
// SecureBuffer
// ----------------------------------------------------------- //
static void test_secure_buffer()
{
  SecureBuffer a;
  check(a.empty() && a.data() == 0, "SecureBuffer starts empty");
  check(a.alloc(100) && a.size() == 100, "SecureBuffer alloc");
  bool zero = true;
  for(size_t i = 0; i < 100; i++) if(a.data()[i]) zero = false;
  check(zero, "SecureBuffer alloc gives zero bytes");
  printf("NOTE SecureBuffer mlock %s (RLIMIT_MEMLOCK decides)\n", a.locked() ? "on" : "off");
  memset(a.data(), 0xab, 100);
  check(a.shrink(10) && a.size() == 10 && !a.shrink(11), "SecureBuffer shrink");
  SecureBuffer b(std::move(a));
  check(a.empty() && b.size() == 10 && b.data()[9] == 0xab, "SecureBuffer move");
  Bytes v(10, 0xab);
  check(b.equals(v.data(), 10) && !b.equals(v.data(), 9), "SecureBuffer equals");
  b.clear();
  check(b.empty() && b.data() == 0, "SecureBuffer clear");
  check(b.alloc(0) && b.empty(), "SecureBuffer alloc(0)");
}

// ----------------------------------------------------------- //
// Wrap and Unwrap
// ----------------------------------------------------------- //
static void test_wrap()
{
  Bytes key = rnd(32), ctx = str("host=web1;use=epdb:/srv/app/app.ehd"), sec = rnd(48), w;
  check(wrap(key.data(), LABEL_SECRET, ctx, sec.data(), sec.size(), w), "Wrap");
  SecureBuffer out;
  check(unwrap(key.data(), LABEL_SECRET, ctx, w.data(), w.size(), out) && out.equals(sec.data(), sec.size()),
	"Unwrap round trip");
  check(!unwrap(key.data(), LABEL_KEK, ctx, w.data(), w.size(), out), "Unwrap fails with another label");
  Bytes c2 = ctx; c2.back() ^= 1;
  check(!unwrap(key.data(), LABEL_SECRET, c2, w.data(), w.size(), out), "Unwrap fails with a changed context");
  Bytes c3 = ctx; c3.push_back('x');
  check(!unwrap(key.data(), LABEL_SECRET, c3, w.data(), w.size(), out), "Unwrap fails with a longer context");
  Bytes k2 = key; k2[0] ^= 0x80;
  check(!unwrap(k2.data(), LABEL_SECRET, ctx, w.data(), w.size(), out), "Unwrap fails with another key");
  bool all = true;
  for(size_t i = 0; i < w.size(); i++) {
    for(int bit = 0; bit < 8; bit += 7) {
      Bytes bad = w; bad[i] ^= (uint8_t)(1 << bit);
      if(unwrap(key.data(), LABEL_SECRET, ctx, bad.data(), bad.size(), out)) all = false;
    }
  }
  check(all, "Unwrap fails when any wrapped byte changes");
  check(!unwrap(key.data(), LABEL_SECRET, ctx, w.data(), w.size() - 8, out), "Unwrap fails when cut by 8 bytes");
  Bytes longer = w; longer.insert(longer.end(), 8, 0);
  check(!unwrap(key.data(), LABEL_SECRET, ctx, longer.data(), longer.size(), out), "Unwrap fails with 8 bytes added");
  Bytes w2;
  wrap(key.data(), LABEL_SECRET, ctx, sec.data(), sec.size(), w2);
  check(w == w2, "Wrap is deterministic for one key, label and context (the blob salt adds the randomness)");
  Bytes big(MAX_SECRET + 1, 1);
  check(!wrap(key.data(), LABEL_SECRET, ctx, big.data(), big.size(), w2), "Wrap refuses a secret over 16 KiB");
  check(wrap(key.data(), LABEL_SECRET, ctx, big.data(), MAX_SECRET, w2)
	&& unwrap(key.data(), LABEL_SECRET, ctx, w2.data(), w2.size(), out) && out.size() == MAX_SECRET,
	"Wrap/Unwrap a 16 KiB secret");
  check(!wrap(key.data(), LABEL_SECRET, ctx, big.data(), 0, w2), "Wrap refuses an empty secret");
  Bytes one(1, 0x5a);
  check(wrap(key.data(), LABEL_SECRET, ctx, one.data(), 1, w2) && w2.size() == 16
	&& unwrap(key.data(), LABEL_SECRET, ctx, w2.data(), w2.size(), out) && out.equals(one.data(), 1),
	"Wrap/Unwrap a 1-byte secret");

  // KEK sealing and derived keys
  Bytes mk = rnd(32), kek = rnd(32), sealed;
  check(seal_kek(mk.data(), "prod/billing", 3, kek.data(), sealed) && sealed.size() == 40, "seal_kek");
  SecureBuffer k;
  check(unseal_kek(mk.data(), "prod/billing", 3, sealed, k) && k.equals(kek.data(), 32), "unseal_kek round trip");
  check(!unseal_kek(mk.data(), "prod/billing", 4, sealed, k), "unseal_kek fails for another version");
  check(!unseal_kek(mk.data(), "prod/billinG", 3, sealed, k), "unseal_kek fails for another name");
  Bytes ctx_k;
  kek_seal_context("prod/billing", 3, ctx_k);
  check(ctx_k == hex("000c 70726f642f62696c6c696e67 00000003"), "KEK seal context encoding");
  SecureBuffer r1, a1, a2;
  check(derive_record_mac_key(mk.data(), r1) && r1.size() == 32, "record MAC key");
  check(derive_audit_mac_key(mk.data(), "node-a", a1) && derive_audit_mac_key(mk.data(), "node-b", a2)
	&& !a1.equals(a2.data(), 32) && !a1.equals(r1.data(), 32), "audit MAC keys differ per node and from the record key");
  uint8_t cid[16], c1[32], c2v[32], s1[32], s2[32];
  memset(cid, 7, 16);
  Bytes sh = rnd(32);
  check(mk_check_value(mk.data(), cid, c1) && mk_check_value(mk.data(), cid, c2v) && memcmp(c1, c2v, 32) == 0,
	"MK check value is stable");
  Bytes mk2 = mk; mk2[31] ^= 1;
  mk_check_value(mk2.data(), cid, c2v);
  check(memcmp(c1, c2v, 32) != 0, "MK check value changes with the MK");
  check(share_check_value(cid, 1, sh.data(), s1) && share_check_value(cid, 2, sh.data(), s2) && memcmp(s1, s2, 32) != 0,
	"share check value binds x");
}

// ----------------------------------------------------------- //
// Shamir
// ----------------------------------------------------------- //
static uint8_t gf_mul_ref(uint8_t a, uint8_t b)
{
  // Russian peasant with branches: reference only
  uint8_t r = 0;
  while(b) {
    if(b & 1) r ^= a;
    bool hi = (a & 0x80) != 0;
    a = (uint8_t)(a << 1);
    if(hi) a ^= 0x1b;
    b >>= 1;
  }
  return r;
}

static void subsets(unsigned n, unsigned k, unsigned start, std::vector<unsigned> &cur,
		    std::vector<std::vector<unsigned>> &out)
{
  if(cur.size() == k) { out.push_back(cur); return; }
  for(unsigned i = start; i < n; i++) {
    cur.push_back(i);
    subsets(n, k, i + 1, cur, out);
    cur.pop_back();
  }
}

static bool combine_subset(const std::vector<Share> &all, const std::vector<unsigned> &idx, SecureBuffer &out)
{
  std::vector<Share> pick(idx.size());
  for(size_t i = 0; i < idx.size(); i++) {
    pick[i].x = all[idx[i]].x;
    pick[i].y.assign(all[idx[i]].y.data(), all[idx[i]].y.size());
  }
  return shamir_combine(pick, out);
}

static void test_shamir()
{
  bool mul_ok = true, inv_ok = true;
  for(unsigned a = 0; a < 256; a++) {
    for(unsigned b = 0; b < 256; b++) if(gf_mul((uint8_t)a, (uint8_t)b) != gf_mul_ref((uint8_t)a, (uint8_t)b)) mul_ok = false;
    if(a && gf_mul((uint8_t)a, gf_inv((uint8_t)a)) != 1) inv_ok = false;
  }
  check(mul_ok, "gf_mul matches the reference for all 65536 pairs");
  check(inv_ok && gf_inv(0) == 0, "gf_inv(a) * a = 1 for every nonzero a");

  unsigned kn[3][2] = { { 2, 3 }, { 3, 5 }, { 5, 5 } };
  for(auto &p : kn) {
    unsigned k = p[0], n = p[1];
    std::string nm = "Shamir (" + std::to_string(k) + "," + std::to_string(n) + ")";
    Bytes secret = rnd(32);
    std::vector<Share> sh;
    check(shamir_split(secret.data(), k, n, sh) && sh.size() == n, nm + ": split");
    bool xs = true;
    for(unsigned i = 0; i < n; i++) if(sh[i].x != i + 1 || sh[i].y.size() != 32) xs = false;
    check(xs, nm + ": x = 1..n, 32-byte shares");
    bool all_k = true;
    size_t count_k = 0;
    for(unsigned m = k; m <= n; m++) {
      std::vector<std::vector<unsigned>> subs;
      std::vector<unsigned> cur;
      subsets(n, m, 0, cur, subs);
      for(auto &s : subs) {
	SecureBuffer out;
	if(!combine_subset(sh, s, out) || !out.equals(secret.data(), 32)) all_k = false;
	count_k++;
      }
    }
    check(all_k, nm + ": every subset of k or more recovers (" + tostr(count_k) + " subsets)");
    std::vector<std::vector<unsigned>> subs;
    std::vector<unsigned> cur;
    subsets(n, k - 1, 0, cur, subs);
    bool none = true;
    for(auto &s : subs) {
      SecureBuffer out;
      if(combine_subset(sh, s, out) && out.equals(secret.data(), 32)) none = false;
    }
    check(none, nm + ": no subset of k-1 recovers (" + tostr(subs.size()) + " subsets)");
    std::vector<Share> sh2;
    shamir_split(secret.data(), k, n, sh2);
    check(!sh2[0].y.equals(sh[0].y.data(), 32), nm + ": two splits of one secret give different shares");
  }
  Bytes secret = rnd(32);
  std::vector<Share> sh;
  check(!shamir_split(secret.data(), 1, 3, sh), "Shamir refuses k=1");
  check(!shamir_split(secret.data(), 4, 3, sh), "Shamir refuses k>n");
  check(!shamir_split(secret.data(), 2, 256, sh), "Shamir refuses n=256");
  check(shamir_split(secret.data(), 2, 255, sh) && sh.back().x == 255, "Shamir allows n=255");
  {
    std::vector<unsigned> idx = { 0, 254 };
    SecureBuffer out;
    check(combine_subset(sh, idx, out) && out.equals(secret.data(), 32), "Shamir (2,255): shares 1 and 255 recover");
  }
  shamir_split(secret.data(), 2, 3, sh);
  SecureBuffer out;
  std::vector<Share> dup(2);
  dup[0].x = 1; dup[0].y.assign(sh[0].y.data(), 32);
  dup[1].x = 1; dup[1].y.assign(sh[1].y.data(), 32);
  check(!shamir_combine(dup, out), "Shamir combine refuses duplicate x");
  dup[1].x = 0;
  check(!shamir_combine(dup, out), "Shamir combine refuses x=0");
  dup.resize(1);
  check(!shamir_combine(dup, out), "Shamir combine refuses one share");
  std::vector<Share> wrong(2);
  wrong[0].x = 1; wrong[0].y.assign(sh[0].y.data(), 32);
  wrong[1].x = 2; wrong[1].y.assign(sh[1].y.data(), 32);
  wrong[1].y.data()[5] ^= 1;
  check(shamir_combine(wrong, out) && !out.equals(secret.data(), 32), "Shamir: a wrong share gives a wrong secret");
  wrong[1].y.shrink(31);
  check(!shamir_combine(wrong, out), "Shamir combine refuses a short share");
}

// ----------------------------------------------------------- //
// DRKW blob
// ----------------------------------------------------------- //
static bool blob_rejects_all_truncations(const Bytes &enc)
{
  for(size_t n = 0; n < enc.size(); n++) {
    Blob b;
    if(blob_decode(enc.data(), n, b)) return false;
  }
  return true;
}

static void test_blob()
{
  Bytes kek = rnd(32), secret = str("throwaway test password 1"), enc;
  uint8_t cid[16];
  random_bytes(cid, 16);
  Blob b;
  check(blob_wrap(kek.data(), cid, "prod/billing", 3, "host=web1;use=epdb:/srv/app/app.ehd",
		  secret.data(), secret.size(), b), "blob_wrap");
  check(blob_encode(b, enc), "blob_encode");
  Blob d;
  check(blob_decode(enc.data(), enc.size(), d) && d.kek_name == "prod/billing" && d.kek_version == 3
	&& d.wrapped == b.wrapped && memcmp(d.cluster_id, cid, 16) == 0, "blob_decode round trip");
  SecureBuffer s;
  check(blob_unwrap(kek.data(), d, s) && s.equals(secret.data(), secret.size()), "blob_unwrap round trip");
  Blob b2;
  blob_wrap(kek.data(), cid, "prod/billing", 3, "host=web1;use=epdb:/srv/app/app.ehd", secret.data(), secret.size(), b2);
  check(b2.wrapped != b.wrapped && memcmp(b2.salt, b.salt, 16) != 0, "two blobs of one secret differ (salt)");

  // Moved to another cluster, KEK, version, salt or context: unwrap fails
  { Blob m = d; m.cluster_id[0] ^= 1; check(!blob_unwrap(kek.data(), m, s), "blob from another cluster refused"); }
  { Blob m = d; m.kek_name = "prod/billinh"; check(!blob_unwrap(kek.data(), m, s), "blob with another KEK name refused"); }
  { Blob m = d; m.kek_version = 4; check(!blob_unwrap(kek.data(), m, s), "blob with another KEK version refused"); }
  { Blob m = d; m.salt[15] ^= 0x80; check(!blob_unwrap(kek.data(), m, s), "blob with a changed salt refused"); }
  { Blob m = d; m.context = "host=web2;use=epdb:/srv/app/app.ehd"; check(!blob_unwrap(kek.data(), m, s), "blob moved to another context refused"); }
  { Bytes k2 = kek; k2[3] ^= 4; check(!blob_unwrap(k2.data(), d, s), "blob with another KEK value refused"); }
  {
    bool all = true;
    for(size_t i = 0; i < enc.size(); i++) {
      Bytes bad = enc; bad[i] ^= 0x01;
      Blob m;
      if(blob_decode(bad.data(), bad.size(), m) && blob_unwrap(kek.data(), m, s)) all = false;
    }
    check(all, "changing any one byte of an encoded blob makes it fail (decode or unwrap)");
  }
  check(blob_rejects_all_truncations(enc), "every truncated blob refused");
  { Bytes x = enc; x.push_back(0); Blob m; check(!blob_decode(x.data(), x.size(), m), "blob with a trailing byte refused"); }
  { Bytes x(MAX_BLOB + 1, 0); memcpy(x.data(), enc.data(), enc.size()); Blob m; check(!blob_decode(x.data(), x.size(), m), "oversized blob refused"); }
  { Bytes x = enc; x[0] = 'X'; Blob m; check(!blob_decode(x.data(), x.size(), m), "blob with a bad magic refused"); }
  { Bytes x = enc; x[5] = 2; Blob m; check(!blob_decode(x.data(), x.size(), m), "blob version 2 refused"); }
  { Bytes x = enc; x[7] = 1; Blob m; check(!blob_decode(x.data(), x.size(), m), "blob with flags set refused"); }
  {
    // wrapped length field says more or less than what is there
    Bytes x = enc;
    size_t lp = enc.size() - b.wrapped.size() - 4;
    x[lp + 3] += 8;
    Blob m;
    check(!blob_decode(x.data(), x.size(), m), "blob with a wrapped length past the end refused");
    x = enc; x[lp + 3] -= 8;
    check(!blob_decode(x.data(), x.size(), m), "blob with a wrapped length short of the end refused");
    x = enc; x[lp + 3] -= 1;
    check(!blob_decode(x.data(), x.size() - 1, m), "blob with a wrapped length not a multiple of 8 refused");
    x = enc; x[lp] = 0xff;
    check(!blob_decode(x.data(), x.size(), m), "blob with a huge wrapped length refused");
  }
  {
    Blob m = d; Bytes x;
    m.kek_name = "Prod/billing"; check(!blob_encode(m, x), "blob encode refuses an uppercase KEK name");
    m.kek_name = std::string(129, 'a'); check(!blob_encode(m, x), "blob encode refuses a 129-byte KEK name");
    m.kek_name = std::string(128, 'a'); check(blob_encode(m, x), "blob encode takes a 128-byte KEK name");
    m.kek_name = ""; check(!blob_encode(m, x), "blob encode refuses an empty KEK name");
    m.kek_name = "a"; m.context = std::string(513, 'c'); check(!blob_encode(m, x), "blob encode refuses a 513-byte context");
    m.context = std::string(512, 'c'); check(blob_encode(m, x), "blob encode takes a 512-byte context");
    m.context = std::string("a\0b", 3); check(!blob_encode(m, x), "blob encode refuses a NUL in the context");
    m.context = "caf\xc3\xa9"; check(blob_encode(m, x), "blob encode takes UTF-8 in the context");
    m.context = "\xc0\xaf"; check(!blob_encode(m, x), "blob encode refuses overlong UTF-8");
    m.context = "\xed\xa0\x80"; check(!blob_encode(m, x), "blob encode refuses a UTF-16 surrogate");
    // Hand-made blobs with a bad name or context are refused by decode
    m.context = "ok"; m.kek_name = "ab"; blob_encode(m, x);
    Bytes y = x; size_t np = 4 + 2 + 2 + 16 + 16 + 2; y[np] = 'A';
    Blob z; check(!blob_decode(y.data(), y.size(), z), "blob decode refuses an uppercase KEK name");
    y = x; y[np + 2 + 4 + 2] = 0; check(!blob_decode(y.data(), y.size(), z), "blob decode refuses a NUL in the context");
    y = x; y[np - 1] = 0; check(!blob_decode(y.data(), y.size(), z), "blob decode refuses an empty KEK name");
  }
  {
    Blob m; Bytes big(MAX_SECRET + 1, 1);
    check(!blob_wrap(kek.data(), cid, "a", 1, "", big.data(), big.size(), m), "blob_wrap refuses a 16 KiB + 1 secret");
    check(blob_wrap(kek.data(), cid, "a", 1, "", big.data(), MAX_SECRET, m) && blob_encode(m, enc)
	  && blob_decode(enc.data(), enc.size(), d) && blob_unwrap(kek.data(), d, s) && s.size() == MAX_SECRET,
	  "16 KiB secret blob round trip");
  }
  // Armor
  blob_wrap(kek.data(), cid, "prod/billing", 3, "use=test", secret.data(), secret.size(), b);
  blob_encode(b, enc);
  std::string text;
  Bytes back;
  check(blob_armor(enc, text) && text.rfind(ARMOR_BEGIN, 0) == 0, "blob_armor");
  check(blob_dearmor(text, back) && back == enc, "blob_dearmor round trip");
  {
    bool lines_ok = true;
    size_t i = 0;
    while(i < text.size()) { size_t e = text.find('\n', i); if(e - i > 64 && text[i] != '-') lines_ok = false; i = e + 1; }
    check(lines_ok, "armor lines at most 64 characters");
  }
  {
    std::string crlf;
    for(char c : text) { if(c == '\n') crlf += "\r\n"; else crlf += c; }
    check(blob_dearmor("\n" + crlf + "\n", back) && back == enc, "dearmor takes CRLF and blank lines around");
  }
  {
    std::string t = text; t.replace(t.find("END"), 3, "EMD");
    check(!blob_dearmor(t, back), "dearmor refuses a missing END line");
    check(!blob_dearmor(text + "junk\n", back), "dearmor refuses text after END");
    check(!blob_dearmor("junk\n" + text, back), "dearmor refuses text before BEGIN");
    t = text; size_t p = t.find('\n') + 5; t[p] = '*';
    check(!blob_dearmor(t, back), "dearmor refuses a bad base64 character");
    t = text; t.insert(t.find('\n') + 1, "\n");
    check(!blob_dearmor(t, back), "dearmor refuses a blank line inside");
    check(!blob_dearmor(std::string(MAX_ARMOR + 1, 'A'), back), "dearmor refuses oversized text");
    std::string body = std::string(ARMOR_BEGIN) + "\n" + std::string(ARMOR_END) + "\n";
    check(!blob_dearmor(body, back), "dearmor refuses an empty body");
  }
  {
    Bytes o;
    check(base64_decode("TWFu", o) && o == str("Man"), "base64 decode");
    check(base64_decode("TWE=", o) && o == str("Ma") && base64_decode("TQ==", o) && o == str("M"), "base64 padding");
    check(!base64_decode("TWF", o) && !base64_decode("T===", o) && !base64_decode("TQ=a", o)
	  && !base64_decode("TR==", o) && !base64_decode("TWF=TWFu", o), "base64 refuses bad length, padding and non-canonical bits");
    check(base64_encode((const uint8_t *)"Ma", 2) == "TWE=", "base64 encode");
  }
}

// ----------------------------------------------------------- //
// DRKS share file
// ----------------------------------------------------------- //
static void test_share_file()
{
  uint8_t cid[16];
  random_bytes(cid, 16);
  Bytes mk = rnd(32);
  std::vector<Share> sh;
  shamir_split(mk.data(), 2, 3, sh);
  const char *pass[3] = { "throwaway pass one", "throwaway pass two", "throwaway pass three" };
  std::vector<Bytes> files(3);
  bool made = true;
  for(int i = 0; i < 3; i++) {
    ShareFile f;
    if(!share_file_make(sh[i], cid, 2, 3, (const uint8_t *)pass[i], strlen(pass[i]), MIN_SHARE_ITERATIONS, f)
       || !share_file_encode(f, files[i]) || files[i].size() != SHARE_FILE_LEN) made = false;
  }
  check(made, "share files made for a 2-of-3 split (600000 iterations)");
  ShareFile f0, f2;
  check(share_file_decode(files[0].data(), files[0].size(), f0) && f0.x == 1 && f0.k == 2 && f0.n == 3
	&& f0.iterations == MIN_SHARE_ITERATIONS, "share_file_decode round trip");
  share_file_decode(files[2].data(), files[2].size(), f2);
  std::vector<Share> got(2);
  check(share_file_open(f0, (const uint8_t *)pass[0], strlen(pass[0]), got[0])
	&& share_file_open(f2, (const uint8_t *)pass[2], strlen(pass[2]), got[1]), "share files open with their passphrases");
  SecureBuffer rebuilt;
  uint8_t c1[32], c2[32];
  check(shamir_combine(got, rebuilt) && rebuilt.equals(mk.data(), 32), "MK rebuilt from share files 1 and 3");
  mk_check_value(mk.data(), cid, c1);
  mk_check_value(rebuilt.data(), cid, c2);
  check(memcmp(c1, c2, 32) == 0, "rebuilt MK matches its check value");
  uint8_t sc1[32], sc2[32];
  share_check_value(cid, sh[0].x, sh[0].y.data(), sc1);
  share_check_value(cid, got[0].x, got[0].y.data(), sc2);
  check(memcmp(sc1, sc2, 32) == 0, "opened share matches its share check value");
  Share bad;
  check(!share_file_open(f0, (const uint8_t *)pass[1], strlen(pass[1]), bad), "share file refuses another passphrase");
  check(!share_file_open(f0, (const uint8_t *)"", 0, bad), "share file refuses an empty passphrase");
  {
    // A changed header byte (here the salt and the cluster id, which decode
    // accepts) makes the open fail
    ShareFile m = f0; m.cluster_id[0] ^= 1;
    check(!share_file_open(m, (const uint8_t *)pass[0], strlen(pass[0]), bad), "share file with a changed cluster id refused");
    m = f0; m.wrapped[39] ^= 1;
    check(!share_file_open(m, (const uint8_t *)pass[0], strlen(pass[0]), bad), "share file with a changed wrapped share refused");
    m = f0; m.x = 2;
    check(!share_file_open(m, (const uint8_t *)pass[0], strlen(pass[0]), bad), "share file with a changed x refused");
  }
  for(size_t n = 0; n < files[0].size(); n++) {
    ShareFile m;
    if(share_file_decode(files[0].data(), n, m)) { check(false, "truncated share file refused at " + tostr(n)); break; }
  }
  check(true, "every truncated share file refused");
  {
    Bytes x = files[0]; x.push_back(0); ShareFile m;
    check(!share_file_decode(x.data(), x.size(), m), "share file with a trailing byte refused");
    x = files[0]; x[0] = 'X'; check(!share_file_decode(x.data(), x.size(), m), "share file with a bad magic refused");
    x = files[0]; x[5] = 2; check(!share_file_decode(x.data(), x.size(), m), "share file version 2 refused");
    size_t xp = 4 + 2 + 16;
    x = files[0]; x[xp] = 0; check(!share_file_decode(x.data(), x.size(), m), "share file with x=0 refused");
    x = files[0]; x[xp] = 4; check(!share_file_decode(x.data(), x.size(), m), "share file with x>n refused");
    x = files[0]; x[xp + 1] = 1; check(!share_file_decode(x.data(), x.size(), m), "share file with k=1 refused");
    x = files[0]; x[xp + 1] = 4; check(!share_file_decode(x.data(), x.size(), m), "share file with k>n refused");
    size_t ip = xp + 3 + 16;
    x = files[0]; x[ip] = 0; x[ip + 1] = 0x09; x[ip + 2] = 0x27; x[ip + 3] = 0xbf;  // 599999
    check(!share_file_decode(x.data(), x.size(), m), "share file under 600000 iterations refused");
    x = files[0]; x[ip] = 0xff; check(!share_file_decode(x.data(), x.size(), m), "share file with absurd iterations refused");
    x = files[0]; x[ip + 4 + 3] = 48; check(!share_file_decode(x.data(), x.size(), m), "share file with a wrong wrapped length refused");
  }
  ShareFile lowit;
  check(!share_file_make(sh[0], cid, 2, 3, (const uint8_t *)pass[0], strlen(pass[0]), 1000, lowit),
	"share_file_make refuses 1000 iterations");
}

// ----------------------------------------------------------- //
// DRKQ/DRKR message codec
// ----------------------------------------------------------- //
static Bytes raw_msg(bool reply, uint16_t op, uint16_t count, const Bytes &fields, uint16_t ver = 1, uint16_t status = 0)
{
  Bytes b;
  put_raw(b, (const uint8_t *)(reply ? "DRKR" : "DRKQ"), 4);
  put_u16(b, ver);
  put_u16(b, op);
  put_u64(b, 0x0102030405060708ULL);
  if(reply) put_u16(b, status);
  put_u16(b, count);
  put_raw(b, fields.data(), fields.size());
  return b;
}

static Bytes raw_field(uint16_t tag, const Bytes &v)
{
  Bytes b;
  put_u16(b, tag);
  put_u32(b, (uint32_t)v.size());
  put_raw(b, v.data(), v.size());
  return b;
}

static bool decodes(const Bytes &b, bool reply = false)
{
  Message m;
  return msg_decode(b.data(), b.size(), reply, m) == ST_OK;
}

static Bytes cat(std::initializer_list<Bytes> parts)
{
  Bytes o;
  for(auto &p : parts) o.insert(o.end(), p.begin(), p.end());
  return o;
}

static void test_msg()
{
  // Op codes as in docs/protocol.md
  check(OP_HEALTH == 0x0001 && OP_UNWRAP == 0x0010 && OP_WRAP == 0x0011 && OP_REWRAP == 0x0012
	&& OP_UNSEAL_BEGIN == 0x0020 && OP_UNSEAL_SHARE == 0x0021 && OP_PEER_UNSEAL == 0x0022
	&& OP_KEK_CREATE == 0x0030 && OP_KEK_DESTROY == 0x0031 && OP_CLIENT_ADD == 0x0040
	&& OP_CLIENT_REVOKE == 0x0041 && OP_OPERATOR_ADD == 0x0050 && OP_UNSEAL_MODE_SET == 0x0051
	&& OP_PROPOSE == 0x0060 && OP_AUDIT_VERIFY == 0x0070 && OP_STATUS == 0x0002 && OP_SEAL == 0x0023
	&& OP_KEK_LIST == 0x0034 && OP_CLIENT_LIST == 0x0042 && OP_POLICY_LIST == 0x0043
	&& OP_OPERATOR_LIST == 0x0053, "op codes match the spec table");
  check(ST_OK == 0 && ST_BAD_REQUEST == 1 && ST_SEALED == 4 && ST_UNWRAP_FAILED == 6 && ST_PENDING == 9
	&& ST_BUSY == 11, "status codes match the spec table");

  Bytes kek = rnd(32), enc_blob;
  uint8_t cid[16] = {0};
  Blob b;
  blob_wrap(kek.data(), cid, "prod/billing", 3, "use=test", (const uint8_t *)"pw", 2, b);
  blob_encode(b, enc_blob);

  Message q;
  q.op = OP_UNWRAP;
  q.req_id = 0x1122334455667788ULL;
  q.add(TAG_BLOB, enc_blob);
  q.add_text(TAG_CONTEXT, "use=test");
  q.add_text(TAG_KEK_NAME, "prod/billing");
  q.add_u32(TAG_KEK_VERSION, 3);
  q.add_text(TAG_MESSAGE, "hello");
  Bytes e;
  check(msg_encode(q, e), "request encode");
  Message d;
  check(msg_decode(e.data(), e.size(), false, d) == ST_OK && d.op == OP_UNWRAP && d.req_id == q.req_id
	&& d.fields.size() == 5 && d.find(TAG_BLOB)->value == enc_blob && !d.reply, "request decode round trip");
  uint32_t v = 0;
  check(d.find(TAG_KEK_VERSION) && field_u32(*d.find(TAG_KEK_VERSION), v) && v == 3, "field_u32");
  check(msg_decode(e.data(), e.size(), true, d) == ST_BAD_REQUEST, "a request is refused where a reply is expected");

  Message r;
  r.reply = true; r.op = OP_UNWRAP; r.req_id = 9; r.status = ST_UNWRAP_FAILED;
  r.add_u8(TAG_NODE_STATE, 1);
  r.add_u64(TAG_AUDIT_SEQ, 123456789012ULL);
  check(msg_encode(r, e) && e.size() == MSG_HEADER_REPLY + 6 + 1 + 6 + 8, "reply encode");
  uint64_t seq = 0;
  check(msg_decode(e.data(), e.size(), true, d) == ST_OK && d.reply && d.status == ST_UNWRAP_FAILED
	&& field_u64(*d.find(TAG_AUDIT_SEQ), seq) && seq == 123456789012ULL, "reply decode round trip");
  check(msg_decode(e.data(), e.size(), false, d) == ST_BAD_REQUEST, "a reply is refused where a request is expected");
  bool trunc = true;
  for(size_t n = 0; n < e.size(); n++) if(msg_decode(e.data(), n, true, d) == ST_OK) trunc = false;
  check(trunc, "every truncated reply refused");

  // Every op round trips
  uint16_t ops[] = { OP_HEALTH, OP_UNWRAP, OP_WRAP, OP_REWRAP, OP_UNSEAL_BEGIN, OP_UNSEAL_SHARE, OP_PEER_UNSEAL,
		     OP_KEK_CREATE, OP_KEK_DESTROY, OP_KEK_ROTATE, OP_KEK_DISABLE, OP_KEK_ENABLE, OP_CLIENT_ADD, OP_CLIENT_REVOKE,
		     OP_POLICY_SET, OP_OPERATOR_ADD, OP_UNSEAL_MODE_SET, OP_OPERATOR_REMOVE, OP_PEER_ADD,
		     OP_RESHARE, OP_PROPOSE, OP_APPROVE, OP_LIST_PENDING, OP_AUDIT_VERIFY, OP_AUDIT_TAIL,
		     OP_STATUS, OP_SEAL, OP_KEK_LIST, OP_CLIENT_LIST, OP_POLICY_LIST, OP_OPERATOR_LIST, OP_PEER_LIST };
  bool all_ops = true;
  for(uint16_t op : ops) {
    Message m; m.op = op;
    if(!msg_encode(m, e) || !decodes(e) || !op_name(op)) all_ops = false;
  }
  check(all_ops && sizeof(ops) / sizeof(ops[0]) == 32, "all 32 op codes encode and decode");
  check(!op_known(0) && !op_known(0x0013) && !op_known(0x0036) && !op_known(0xffff), "unknown op codes");

  // Parsing rules on hand-made bodies
  Bytes ctx = raw_field(TAG_CONTEXT, str("use=test"));
  Bytes name = raw_field(TAG_KEK_NAME, str("prod/billing"));
  check(decodes(raw_msg(false, OP_UNWRAP, 2, cat({ ctx, name }))), "hand-made request decodes");
  check(decodes(raw_msg(false, OP_HEALTH, 0, Bytes())), "empty request decodes");
  check(!decodes(raw_msg(false, OP_UNWRAP, 2, cat({ ctx, ctx }))), "duplicate tag refused");
  check(!decodes(raw_msg(false, OP_UNWRAP, 3, cat({ ctx, name }))), "field count too high refused");
  check(!decodes(raw_msg(false, OP_UNWRAP, 1, cat({ ctx, name }))), "field count too low (trailing field) refused");
  check(!decodes(cat({ raw_msg(false, OP_UNWRAP, 2, cat({ ctx, name })), Bytes(1, 0) })), "trailing byte refused");
  check(!decodes(raw_msg(false, OP_UNWRAP, 2, cat({ ctx, name }), 2)), "protocol version 2 refused");
  check(!decodes(raw_msg(false, OP_UNWRAP, 2, cat({ ctx, name }), 0)), "protocol version 0 refused");
  check(!decodes(raw_msg(false, 0x0099, 0, Bytes())), "unknown op refused");
  { Bytes x = raw_msg(false, OP_HEALTH, 0, Bytes()); x[3] = 'R'; check(!decodes(x), "bad magic refused"); }
  check(decodes(raw_msg(true, OP_HEALTH, 0, Bytes(), 1, ST_BUSY), true), "reply status 11 decodes");
  check(!decodes(raw_msg(true, OP_HEALTH, 0, Bytes(), 1, 12), true), "reply status 12 refused");
  {
    Bytes unk = raw_field(0x7abc, str("anything"));
    Message m;
    Bytes x = raw_msg(false, OP_UNWRAP, 3, cat({ ctx, unk, name }));
    check(msg_decode(x.data(), x.size(), false, m) == ST_OK && m.skipped == 1 && m.fields.size() == 2,
	  "unknown non-critical tag skipped");
    check(!decodes(raw_msg(false, OP_UNWRAP, 3, cat({ ctx, unk, unk }))), "duplicate unknown tag refused");
    Bytes crit = raw_field(0x8abc, str("anything"));
    check(!decodes(raw_msg(false, OP_UNWRAP, 3, cat({ ctx, crit, name }))), "unknown critical tag refused");
  }
  {
    Bytes f; put_u16(f, TAG_CONTEXT); put_u32(f, 100); put_raw(f, (const uint8_t *)"abc", 3);
    check(!decodes(raw_msg(false, OP_UNWRAP, 1, f)), "field length past the end refused");
    Bytes g; put_u16(g, TAG_CONTEXT); put_u32(g, 0xffffffffU);
    check(!decodes(raw_msg(false, OP_UNWRAP, 1, g)), "field length 0xffffffff refused");
    Bytes h; put_u16(h, TAG_CONTEXT); put_u16(h, 0);
    check(!decodes(raw_msg(false, OP_UNWRAP, 1, h)), "cut field header refused");
  }
  {
    // 64 KiB limit
    Bytes big = raw_msg(false, OP_PROPOSE, 1, raw_field(TAG_OP_BODY, Bytes(60 * 1024, 1)));
    check(decodes(big), "60 KiB op body decodes");
    Bytes over = cat({ raw_msg(false, OP_HEALTH, 0, Bytes()), Bytes(MAX_BODY, 0) });
    check(!decodes(over), "body over 64 KiB refused");
    Bytes fields;
    for(uint16_t t : { TAG_OP_BODY, TAG_SECRET, TAG_CERT })
      fields = cat({ fields, raw_field(t, Bytes(t == TAG_OP_BODY ? 40 * 1024 : 16 * 1024, 1)) });
    Bytes x = raw_msg(false, OP_PROPOSE, 3, fields);
    check(x.size() > MAX_BODY && !decodes(x), "fields adding up past 64 KiB refused");
    Message m; m.op = OP_PROPOSE;
    m.add(TAG_OP_BODY, Bytes(40 * 1024, 1)); m.add(TAG_SECRET, Bytes(16 * 1024, 1)); m.add(TAG_CERT, Bytes(16 * 1024, 1));
    check(!msg_encode(m, e), "encode refuses a body over 64 KiB");
  }
  // Field value rules
  struct { uint16_t tag; Bytes v; bool ok; const char *what; } vr[] = {
    { TAG_CONTEXT, Bytes(512, 'c'), true, "512-byte context" },
    { TAG_CONTEXT, Bytes(513, 'c'), false, "513-byte context" },
    { TAG_CONTEXT, Bytes(), true, "empty context" },
    { TAG_CONTEXT, str(std::string("a\0b", 3)), false, "context with NUL" },
    { TAG_CONTEXT, str("\xc3"), false, "context with cut UTF-8" },
    { TAG_CONTEXT, str("\xe0\x80\xaf"), false, "context with overlong UTF-8" },
    { TAG_CONTEXT, str("\xf4\x90\x80\x80"), false, "context above U+10FFFF" },
    { TAG_CONTEXT, str("\xf0\x9f\x93\x88"), true, "context with a 4-byte UTF-8 character" },
    { TAG_KEK_NAME, Bytes(128, 'a'), true, "128-byte KEK name" },
    { TAG_KEK_NAME, Bytes(129, 'a'), false, "129-byte KEK name" },
    { TAG_KEK_NAME, str("Prod"), false, "KEK name with uppercase" },
    { TAG_KEK_NAME, str("a b"), false, "KEK name with a space" },
    { TAG_KEK_NAME, str("a-z/0_9.x"), true, "KEK name with every allowed punctuation" },
    { TAG_KEK_NAME, Bytes(), false, "empty KEK name" },
    { TAG_SECRET, Bytes(MAX_SECRET, 1), true, "16 KiB secret" },
    { TAG_SECRET, Bytes(MAX_SECRET + 1, 1), false, "16 KiB + 1 secret" },
    { TAG_SECRET, Bytes(), false, "empty secret" },
    { TAG_KEK_VERSION, Bytes(3, 0), false, "3-byte KEK version" },
    { TAG_KEK_VERSION, Bytes(4, 0), true, "4-byte KEK version" },
    { TAG_CHANGE_ID, Bytes(15, 0), false, "15-byte change id" },
    { TAG_CHANGE_ID, Bytes(16, 0), true, "16-byte change id" },
    { TAG_FINGERPRINT, Bytes(31, 0), false, "31-byte fingerprint" },
    { TAG_FINGERPRINT, Bytes(32, 0), true, "32-byte fingerprint" },
    { TAG_UNSEAL_MODE, str("peer,shares"), true, "unseal mode peer,shares" },
    { TAG_UNSEAL_MODE, str("bogus"), false, "unseal mode bogus" },
    { TAG_NODE_STATE, Bytes(1, 2), false, "node state 2" },
    { TAG_KEK_STATE, Bytes(1, 3), true, "KEK state 3 (destroyed)" },
    { TAG_KEK_STATE, Bytes(1, 4), false, "KEK state 4" },
    { TAG_BLOB, enc_blob, true, "valid blob field" },
    { TAG_BLOB, Bytes(enc_blob.begin(), enc_blob.end() - 1), false, "cut blob field" },
    { TAG_OP, Bytes{ 0x00, 0x31 }, true, "op field KekDestroy" },
    { TAG_OP, Bytes{ 0x00, 0x99 }, false, "op field unknown op" },
  };
  for(auto &t : vr) {
    Bytes x = raw_msg(false, OP_WRAP, 1, raw_field(t.tag, t.v));
    check(decodes(x) == t.ok, std::string(t.ok ? "accepted: " : "refused: ") + t.what);
    Message m; m.op = OP_WRAP; m.add(t.tag, t.v);
    check(msg_encode(m, e) == t.ok, std::string("encode agrees: ") + t.what);
  }
  {
    Message m; m.op = OP_WRAP; m.add_text(TAG_CONTEXT, "a"); m.add_text(TAG_CONTEXT, "b");
    check(!msg_encode(m, e), "encode refuses a duplicate tag");
    Message u; u.op = OP_WRAP; u.add(0x7abc, str("x"));
    check(!msg_encode(u, e), "encode refuses an unknown tag");
    Message o; o.op = 0x0099;
    check(!msg_encode(o, e), "encode refuses an unknown op");
    Message s; s.reply = true; s.op = OP_HEALTH; s.status = 12;
    check(!msg_encode(s, e), "encode refuses status 12");
  }
  {
    bool crit = true;
    uint16_t tags[] = { TAG_KEK_NAME, TAG_KEK_VERSION, TAG_CONTEXT, TAG_SECRET, TAG_BLOB, TAG_CHANGE_ID,
			TAG_FINGERPRINT, TAG_CERT, TAG_POLICY_NAME, TAG_POLICY_BODY, TAG_UNSEAL_PUBKEY,
			TAG_UNSEAL_PAYLOAD, TAG_UNSEAL_MODE, TAG_OP_BODY, TAG_KEK_STATE, TAG_CLUSTER_ID,
			TAG_OPERATOR_NAME, TAG_ADDRESS, TAG_OP };
    for(uint16_t t : tags) if(!tag_critical(t) || !tag_known(t)) crit = false;
    check(crit, "security-relevant tags are critical and known");
    check(!tag_known(0x7abc) && !tag_known(0x8abc), "unknown tags");
  }
}


// ----------------------------------------------------------- //
// Milestone 2 units: unseal channel, store records, audit, conf
// ----------------------------------------------------------- //
static void test_unseal()
{
  uint8_t cid[16];
  random_bytes(cid, 16);
  EcKey node;
  check(node.generate() && node.pub().size() == P384_PUB_LEN && node.pub()[0] == 0x04, "unseal: P-384 node key");
  uint8_t payload[33];
  random_bytes(payload, 33);
  Bytes spub, c;
  check(unseal_seal(node.pub(), cid, "node-a", UNSEAL_PURPOSE_SHARE, payload, 33, spub, c), "unseal: seal a share");
  SecureBuffer out;
  check(unseal_open(node, spub, cid, "node-a", UNSEAL_PURPOSE_SHARE, c, out) && out.size() == 33
	&& memcmp(out.data(), payload, 33) == 0, "unseal: open round trip");
  check(!unseal_open(node, spub, cid, "node-b", UNSEAL_PURPOSE_SHARE, c, out), "unseal: another node name refused");
  check(!unseal_open(node, spub, cid, "node-a", UNSEAL_PURPOSE_MK, c, out), "unseal: another purpose refused");
  uint8_t cid2[16]; memcpy(cid2, cid, 16); cid2[0] ^= 1;
  check(!unseal_open(node, spub, cid2, "node-a", UNSEAL_PURPOSE_SHARE, c, out), "unseal: another cluster refused");
  Bytes c2 = c; c2[c2.size() / 2] ^= 1;
  check(!unseal_open(node, spub, cid, "node-a", UNSEAL_PURPOSE_SHARE, c2, out), "unseal: a changed C refused");
  EcKey other;
  other.generate();
  check(!unseal_open(other, spub, cid, "node-a", UNSEAL_PURPOSE_SHARE, c, out), "unseal: another node key refused");
  Bytes bad = spub; bad[5] ^= 1;
  check(!unseal_open(node, bad, cid, "node-a", UNSEAL_PURPOSE_SHARE, c, out), "unseal: a point not on the curve refused");
  Bytes t;
  check(unseal_transcript(node.pub(), spub, cid, "node-a", 1, t) && t.size() == 2 + 97 + 2 + 97 + 16 + 2 + 6 + 1,
	"unseal: transcript length");
  // RFC 5869 test case 1 is SHA-256; check HKDF-SHA384 against a second
  // derivation and its length rules instead
  uint8_t a[48], b[48];
  check(hkdf_sha384((const uint8_t *)"ikm", 3, (const uint8_t *)"salt", 4, (const uint8_t *)"info", 4, a, 48)
	&& hkdf_sha384((const uint8_t *)"ikm", 3, (const uint8_t *)"salt", 4, (const uint8_t *)"info", 4, b, 48)
	&& memcmp(a, b, 48) == 0, "unseal: HKDF-SHA384 is deterministic");
  hkdf_sha384((const uint8_t *)"ikm", 3, (const uint8_t *)"salt", 4, (const uint8_t *)"inf0", 4, b, 48);
  check(memcmp(a, b, 48) != 0, "unseal: HKDF-SHA384 depends on info");
}

static void test_records()
{
  MetaRec m;
  random_bytes(m.cluster_id, 16);
  m.k = 2; m.n = 3; m.approve_k = 2; m.created = 1798761600;
  random_bytes(m.mk_check, 32);
  m.share_checks.resize(3);
  for(Fp &f : m.share_checks) random_bytes(f.data(), 32);
  Bytes b; MetaRec m2;
  check(encode_meta(m, b) && decode_meta(b, m2) && memcmp(m2.cluster_id, m.cluster_id, 16) == 0 && m2.k == 2
	&& m2.share_checks == m.share_checks, "store: meta round trip");
  b.push_back(0);
  check(!decode_meta(b, m2), "store: meta with a trailing byte refused");

  KekRec k; k.name = "prod/billing"; k.version = 7; k.state = KEK_DECRYPT_ONLY; k.created = 5;
  k.sealed.assign(40, 0xab);
  KekRec k2;
  check(encode_kek(k, b) && decode_kek(b, k2) && k2.name == k.name && k2.version == 7 && k2.state == KEK_DECRYPT_ONLY
	&& k2.sealed == k.sealed, "store: kek round trip");
  uint8_t ix[32];
  kek_index_key("prod/billing", 7, ix);
  check(memcmp(b.data(), ix, 32) == 0, "store: kek record starts with its index key");
  Bytes cut(b.begin(), b.end() - 1);
  check(!decode_kek(cut, k2), "store: a short kek record refused");
  KekRec kbad = k; kbad.sealed.assign(39, 1);
  check(!encode_kek(kbad, b), "store: a kek with a 39-byte sealed key refused");
  KekRec kd = k; kd.state = KEK_DESTROYED; kd.sealed.clear();
  check(encode_kek(kd, b) && decode_kek(b, k2) && k2.sealed.empty(), "store: a destroyed kek has no key");

  ClientRec c; random_bytes(c.fp.data(), 32); c.cn = "client1"; c.policy = "web"; c.enrolled_by.resize(2);
  ClientRec c2;
  check(encode_client(c, b) && decode_client(b, c2) && c2.fp == c.fp && c2.cn == "client1" && c2.policy == "web"
	&& c2.enrolled_by.size() == 2 && c2.expires == 0, "store: client round trip");
  size_t untimed = b.size();
  c.expires = 1000;
  check(encode_client(c, b) && b.size() == untimed + 8 && decode_client(b, c2) && c2.expires == 1000,
	"store: a timed client round trip, 8 bytes longer");
  check(c2.usable(999) && !c2.usable(1000), "store: a timed enrollment ends at its time");
  c2.state = ITEM_REVOKED;
  check(!c2.usable(1), "store: a revoked timed client is not usable");
  Bytes tail(b.begin(), b.end() - 1);
  check(!decode_client(tail, c2), "store: a client record with a cut expiry refused");
  std::fill(b.end() - 8, b.end(), 0);
  check(!decode_client(b, c2), "store: a client record with a zero expiry refused");
  PolicyRec p; p.name = "web"; p.kek_patterns = { "prod/*" }; p.ops = POL_UNWRAP | POL_WRAP;
  p.ctx_prefixes = { "host=web1;" }; p.sources = { "10.0.0.0/8" }; p.hour_start = 8; p.hour_end = 18; p.rate = 30;
  PolicyRec p2;
  check(encode_policy(p, b) && decode_policy(b, p2) && p2.kek_patterns == p.kek_patterns && p2.sources == p.sources
	&& p2.hour_start == 8 && p2.hour_end == 18 && p2.rate == 30, "store: policy round trip");
  OperatorRec o; random_bytes(o.fp.data(), 32); o.name = "op1"; OperatorRec o2;
  check(encode_operator(o, b) && decode_operator(b, o2) && o2.fp == o.fp && o2.name == "op1", "store: operator round trip");
  PeerRec pr; random_bytes(pr.fp.data(), 32); pr.node_name = "node-b"; pr.addrs = { "127.0.0.1", "::1" }; PeerRec pr2;
  check(encode_peer(pr, b) && decode_peer(b, pr2) && pr2.addrs == pr.addrs, "store: peer round trip");
  NodeCfgRec nc; nc.node_name = "node-b"; nc.mode = MODE_PEER_SHARES; NodeCfgRec nc2;
  check(encode_nodecfg(nc, b) && decode_nodecfg(b, nc2) && nc2.mode == MODE_PEER_SHARES, "store: nodecfg round trip");
  nc.mode = 9;
  check(!encode_nodecfg(nc, b), "store: a bad unseal mode refused");
  PendingRec pd; random_bytes(pd.change_id, 16); pd.op = OP_CLIENT_ADD; pd.created = 1; pd.expires = 2;
  pd.approvals.resize(1); pd.body.assign(100, 7); PendingRec pd2;
  check(encode_pending(pd, b) && decode_pending(b, pd2) && pd2.op == OP_CLIENT_ADD && pd2.body == pd.body
	&& memcmp(b.data(), pd.change_id, 16) == 0, "store: pending round trip, index key first");
  pd.body.assign(MAX_PENDING_BODY + 1, 0);
  check(!encode_pending(pd, b), "store: a pending body over 60 KiB refused");
}

static std::string slurp(const std::string &f)
{
  std::ifstream in(f);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

static void test_audit(const std::string &dir)
{
  std::string path = dir + "/audit-unit.log";
  unlink(path.c_str());
  AuditLog log;
  std::string err;
  check(log.open(path, "node-t", false, err), "audit: open");
  struct stat st;
  check(stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "audit: the log is mode 600");
  AuditEvent e; e.event = "start";
  log.write(e);
  uint8_t mk[32]; random_bytes(mk, 32);
  SecureBuffer ak;
  derive_audit_mac_key(mk, "node-t", ak);
  log.set_key(ak.data());
  for(int i = 0; i < 5; i++) {
    AuditEvent o; o.event = "op"; o.op = "Unwrap"; o.ctx = std::string(200, 'c'); o.status = 0; o.req = i; o.has_req = true;
    o.cn = "quote\" back\\ ctl\x01";
    log.write(o);
  }
  log.clear_key();
  e.event = "seal";
  log.write(e);
  log.close();
  uint64_t bad = 0, lines = 0;
  std::string why;
  check(audit_verify(path, ak.data(), bad, lines, why) && lines == 8, "audit: chain verifies (start, anchor, 5 ops, seal)");
  std::string text = slurp(path);
  check(text.find("\\\"") != std::string::npos && text.find("\\u0001") != std::string::npos, "audit: JSON escapes");
  check(text.find(std::string(129, 'c')) == std::string::npos && text.find("ctx_sha256") != std::string::npos,
	"audit: contexts cut at 128 with their SHA-256");
  check(!audit_verify(path, 0, bad, lines, why), "audit: keyed lines fail without the key");
  uint8_t wrong[32] = {0};
  check(!audit_verify(path, wrong, bad, lines, why), "audit: keyed lines fail with another key");
  // Continue the chain after reopening
  AuditLog again;
  again.open(path, "node-t", false, err);
  e.event = "start";
  again.write(e);
  again.close();
  check(audit_verify(path, ak.data(), bad, lines, why) && lines == 9, "audit: the chain continues after a reopen");
  std::string t2 = text;
  size_t at = t2.find("Unwrap");
  t2[at] = 'u';
  std::ofstream(path) << t2;
  check(!audit_verify(path, ak.data(), bad, lines, why) && bad == 3, "audit: a changed line is found by its seq");
  std::string t3 = text;
  size_t l1 = t3.find('\n'), l2 = t3.find('\n', l1 + 1), l3 = t3.find('\n', l2 + 1);
  t3.erase(l2 + 1, l3 - l2);
  std::ofstream(path) << t3;
  check(!audit_verify(path, ak.data(), bad, lines, why), "audit: a removed middle line is found");
  unlink(path.c_str());
}

static void test_rate()
{
  RateWindow w;
  const uint64_t t0 = 59990;   // 10 ms before a clock minute would end
  bool ok = true;
  for(int i = 0; i < 3; i++) ok = ok && w.allow(t0 + i, 3);
  check(ok, "rate: 3 requests within the limit of 3");
  check(!w.allow(t0 + 20, 3), "rate: the 4th, just past a minute boundary, is refused (sliding window)");
  check(!w.allow(t0 + RATE_WINDOW_MS - 1, 3), "rate: still refused 1 ms before the first leaves the window");
  check(w.allow(t0 + RATE_WINDOW_MS, 3), "rate: allowed once the first is 60 seconds old");
  check(!w.allow(t0 + RATE_WINDOW_MS, 3), "rate: and only one more then");
  check(!w.idle(t0 + RATE_WINDOW_MS + 10) && w.idle(t0 + 2 * RATE_WINDOW_MS), "rate: idle after a quiet minute");
  RateWindow big; int n = 0;
  for(int i = 0; i < 1000; i++) if(big.allow(1000 + i * 30, 1000)) n++;   // 1000 in 30 seconds
  check(n == 1000 && !big.allow(31000, 1000) && big.at.size() == 1000, "rate: 1000 per minute, the 1001st refused, no more kept");
}

static void test_conf()
{
  NodeConf c;
  std::string err;
  check(conf_parse("node_name a\nlisten 127.0.0.1:52073\n# comment\n\nfips on\nrate_default 10\n", c, err)
	&& c.node_name == "a" && c.listen_port == 52073 && c.fips && c.rate_default == 10, "conf: parse");
  NodeConf dflt;
  check(conf_parse("node_name a\n", dflt, err) && dflt.listen_port == 52073 && dflt.repl_listen_port == 52074,
	"conf: default ports 52073 and 52074");
  NodeConf d;
  check(!conf_parse("node_name a\nlisten_port 1\n", d, err) && err.find("listen_port") != std::string::npos,
	"conf: an unknown key refuses start");
  NodeConf e;
  check(!conf_parse("node_name a\nnode_name b\n", e, err), "conf: a repeated key refused");
  NodeConf f;
  check(!conf_parse("listen 127.0.0.1:99999\n", f, err), "conf: a bad port refused");
  NodeConf g;
  check(!conf_parse("repl_role primary\n", g, err), "conf: primary without repl_copy refused");
  NodeConf h;
  check(!conf_parse("fips maybe\n", h, err), "conf: a bad on/off refused");
  NodeConf i;
  check(conf_parse("peer 10.0.0.2:52073,10.0.0.3:52073\n", i, err) && i.peers.size() == 2, "conf: peer list, comma separated");
}

static void test_tools()
{
  Bytes b;
  check(hex_decode("00ff10Ab", b) && b.size() == 4 && b[1] == 0xff && b[3] == 0xab && hex_bytes(b.data(), 4) == "00ff10ab",
	"tools: hex round trip");
  check(!hex_decode("0g", b) && !hex_decode("abc", b), "tools: bad hex refused");
  check(status_exit(ST_OK) == 0 && status_exit(ST_PENDING) == 0 && status_exit(ST_NOT_ENROLLED) == 2
	&& status_exit(ST_POLICY) == 2 && status_exit(ST_UNWRAP_FAILED) == 2 && status_exit(ST_DISABLED) == 2
	&& status_exit(ST_NOT_FOUND) == 3 && status_exit(ST_SEALED) == 4 && status_exit(ST_BUSY) == 4
	&& status_exit(ST_BAD_REQUEST) == 1, "tools: status to exit code");
  // TAG_RESHARE: u8 k, u8 n, MK check, n share checks
  Bytes r(2 + 32 + 3 * 32, 0);
  r[0] = 2; r[1] = 3;
  check(field_value_ok(TAG_RESHARE, r.data(), r.size()), "tools: a Reshare body 2 of 3");
  r[0] = 4;
  check(!field_value_ok(TAG_RESHARE, r.data(), r.size()), "tools: Reshare with k > n refused");
  r[0] = 1;
  check(!field_value_ok(TAG_RESHARE, r.data(), r.size()), "tools: Reshare with k 1 refused");
  r[0] = 2; r.pop_back();
  check(!field_value_ok(TAG_RESHARE, r.data(), r.size()), "tools: a short Reshare body refused");
  std::string dir = std::string(getenv("HOME") ? getenv("HOME") : ".") + "/tmp/drkms-tests";
  std::string f = dir + "/tool-unit.bin", e;
  unlink(f.c_str());
  check(write_new_file(f, (const uint8_t *)"abc", 3, e) && private_file(f, e), "tools: a new file is mode 600");
  check(!write_new_file(f, (const uint8_t *)"abc", 3, e), "tools: an existing file is never written over");
  chmod(f.c_str(), 0644);
  check(!private_file(f, e), "tools: a file other users can read is refused");
  unlink(f.c_str());
}

int main(int argc, char **argv)
{
  if(argc > 1 && strcmp(argv[1], "-v") == 0) verbose = true;
  std::string err;
  if(!crypto_check(err)) { printf("FAIL %s\n", err.c_str()); return 1; }
  printf("drkms unit tests, %s\n", crypto_status().c_str());
  const char *home = getenv("HOME");
  std::string tdir = std::string(home ? home : ".") + "/tmp/drkms-tests";
  mkdir((std::string(home ? home : ".") + "/tmp").c_str(), 0700);
  mkdir(tdir.c_str(), 0700);

  // Run everything in the default provider, then again in FIPS mode when
  // the FIPS provider is installed (Shamir and the codecs need no provider).
  for(int round = 0; round < 2; round++) {
    if(round == 1) {
      if(!fips_on(err)) {
	printf("NOTE FIPS provider not available, FIPS round skipped: %s\n", err.c_str());
	break;
      }
      printf("FIPS round: %s\n", crypto_status().c_str());
    }
    test_kwp();
    test_kbkdf();
    test_primitives();
    test_secure_buffer();
    test_wrap();
    test_shamir();
    test_blob();
    test_share_file();
    test_msg();
    test_unseal();
    test_records();
    test_audit(tdir);
    test_conf();
    test_rate();
    test_tools();
  }
  crypto_cleanup();
  printf("%d passed, %d failed\n", pass, fail);
  return fail ? 1 : 0;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
