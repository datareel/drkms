// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_blob.cpp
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

drkms key formats: DRKW blob, armor, DRKS share file. See drkms_blob.h.
*/
// ----------------------------------------------------------- //
#include "drkms_blob.h"

#include <string.h>

namespace drkms {

const char *const ARMOR_BEGIN = "-----BEGIN DRKMS WRAPPED SECRET-----";
const char *const ARMOR_END = "-----END DRKMS WRAPPED SECRET-----";

// ----------------------------------------------------------- //
// Text rules
// ----------------------------------------------------------- //
bool valid_utf8(const uint8_t *p, size_t n)
{
  size_t i = 0;
  while(i < n) {
    uint8_t c = p[i];
    if(c == 0) return false;
    if(c < 0x80) { i++; continue; }
    size_t need;
    uint32_t cp;
    if(c >= 0xc2 && c <= 0xdf) { need = 1; cp = c & 0x1f; }
    else if(c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; }
    else if(c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; }
    else return false;
    if(n - i - 1 < need) return false;
    for(size_t j = 1; j <= need; j++) {
      uint8_t d = p[i + j];
      if((d & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (d & 0x3f);
    }
    if(need == 2 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) return false;
    if(need == 3 && (cp < 0x10000 || cp > 0x10ffff)) return false;
    i += need + 1;
  }
  return true;
}

bool valid_name(const uint8_t *p, size_t n)
{
  if(n == 0 || n > MAX_KEK_NAME) return false;
  for(size_t i = 0; i < n; i++) {
    uint8_t c = p[i];
    if(!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '.' || c == '-'))
      return false;
  }
  return true;
}

bool valid_context(const uint8_t *p, size_t n)
{
  return n <= MAX_CONTEXT && valid_utf8(p, n);
}

// ----------------------------------------------------------- //
// Reader
// ----------------------------------------------------------- //
bool Reader::raw(uint8_t *out, size_t n)
{
  if(n > left) return false;
  if(n) memcpy(out, p, n);
  p += n; left -= n;
  return true;
}
bool Reader::skip(size_t n)
{
  if(n > left) return false;
  p += n; left -= n;
  return true;
}
bool Reader::u8(uint8_t &v) { return raw(&v, 1); }
bool Reader::u16(uint16_t &v)
{
  uint8_t b[2];
  if(!raw(b, 2)) return false;
  v = (uint16_t)((b[0] << 8) | b[1]);
  return true;
}
bool Reader::u32(uint32_t &v)
{
  uint8_t b[4];
  if(!raw(b, 4)) return false;
  v = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
  return true;
}
bool Reader::u64(uint64_t &v)
{
  uint8_t b[8];
  if(!raw(b, 8)) return false;
  v = 0;
  for(int i = 0; i < 8; i++) v = (v << 8) | b[i];
  return true;
}
bool Reader::bytes(size_t n, Bytes &out)
{
  if(n > left) return false;
  out.assign(p, p + n);
  p += n; left -= n;
  return true;
}
bool Reader::text16(size_t max, std::string &out)
{
  uint16_t n;
  if(!u16(n) || n > max || n > left) return false;
  out.assign((const char *)p, n);
  p += n; left -= n;
  return true;
}

// ----------------------------------------------------------- //
// Base64
// ----------------------------------------------------------- //
static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const uint8_t *p, size_t n)
{
  std::string s;
  s.reserve(((n + 2) / 3) * 4);
  size_t i = 0;
  for(; i + 2 < n; i += 3) {
    uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) | p[i + 2];
    s += b64[(v >> 18) & 63]; s += b64[(v >> 12) & 63]; s += b64[(v >> 6) & 63]; s += b64[v & 63];
  }
  if(n - i == 1) {
    uint32_t v = (uint32_t)p[i] << 16;
    s += b64[(v >> 18) & 63]; s += b64[(v >> 12) & 63]; s += "==";
  }
  else if(n - i == 2) {
    uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8);
    s += b64[(v >> 18) & 63]; s += b64[(v >> 12) & 63]; s += b64[(v >> 6) & 63]; s += '=';
  }
  return s;
}

static int b64_val(char c)
{
  if(c >= 'A' && c <= 'Z') return c - 'A';
  if(c >= 'a' && c <= 'z') return c - 'a' + 26;
  if(c >= '0' && c <= '9') return c - '0' + 52;
  if(c == '+') return 62;
  if(c == '/') return 63;
  return -1;
}

bool base64_decode(const std::string &s, Bytes &out)
{
  out.clear();
  size_t n = s.size();
  if(n % 4) return false;
  out.reserve((n / 4) * 3);
  for(size_t i = 0; i < n; i += 4) {
    bool last = (i + 4 == n);
    int v[4];
    int pad = 0;
    for(int j = 0; j < 4; j++) {
      char c = s[i + j];
      if(c == '=' && last && j >= 2) { v[j] = 0; pad++; continue; }
      if(pad) return false;           // data after '='
      v[j] = b64_val(c);
      if(v[j] < 0) return false;
    }
    if(pad == 1 && s[i + 2] == '=') return false;
    uint32_t w = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) | ((uint32_t)v[2] << 6) | (uint32_t)v[3];
    // Unused bits in the last group must be zero (canonical form)
    if(pad == 2 && (w & 0xffff)) return false;
    if(pad == 1 && (w & 0xff)) return false;
    out.push_back((uint8_t)(w >> 16));
    if(pad < 2) out.push_back((uint8_t)(w >> 8));
    if(pad < 1) out.push_back((uint8_t)w);
  }
  return true;
}

// ----------------------------------------------------------- //
// DRKW blob
// ----------------------------------------------------------- //
static bool blob_fields_ok(const Blob &b)
{
  return b.flags == 0 && valid_name(b.kek_name) && valid_context(b.context);
}

static bool wrapped_len_ok(size_t n, size_t max)
{
  return n >= 16 && n <= max && (n % 8) == 0;
}

bool blob_header(const Blob &b, Bytes &hdr)
{
  hdr.clear();
  if(!blob_fields_ok(b)) return false;
  put_raw(hdr, (const uint8_t *)"DRKW", 4);
  put_u16(hdr, BLOB_VERSION);
  put_u16(hdr, b.flags);
  put_raw(hdr, b.cluster_id, ID_LEN);
  put_raw(hdr, b.salt, ID_LEN);
  put_text16(hdr, b.kek_name);
  put_u32(hdr, b.kek_version);
  put_text16(hdr, b.context);
  return true;
}

bool blob_encode(const Blob &b, Bytes &out)
{
  out.clear();
  if(!wrapped_len_ok(b.wrapped.size(), MAX_WRAPPED_SECRET)) return false;
  if(!blob_header(b, out)) return false;
  put_u32(out, (uint32_t)b.wrapped.size());
  put_raw(out, b.wrapped.data(), b.wrapped.size());
  return true;
}

bool blob_decode(const uint8_t *p, size_t n, Blob &b)
{
  b = Blob();
  if(n > MAX_BLOB) return false;
  Reader r(p, n);
  uint8_t magic[4];
  uint16_t ver;
  uint32_t wl;
  if(!r.raw(magic, 4) || memcmp(magic, "DRKW", 4) != 0) return false;
  if(!r.u16(ver) || ver != BLOB_VERSION) return false;
  if(!r.u16(b.flags) || b.flags != 0) return false;
  if(!r.raw(b.cluster_id, ID_LEN) || !r.raw(b.salt, ID_LEN)) return false;
  if(!r.text16(MAX_KEK_NAME, b.kek_name) || !valid_name(b.kek_name)) return false;
  if(!r.u32(b.kek_version)) return false;
  if(!r.text16(MAX_CONTEXT, b.context) || !valid_context(b.context)) return false;
  if(!r.u32(wl) || !wrapped_len_ok(wl, MAX_WRAPPED_SECRET) || wl != r.remaining()) return false;
  if(!r.bytes(wl, b.wrapped)) return false;
  return r.remaining() == 0;
}

bool blob_armor(const Bytes &bin, std::string &text)
{
  text.clear();
  if(bin.empty() || bin.size() > MAX_BLOB) return false;
  std::string body = base64_encode(bin.data(), bin.size());
  text = ARMOR_BEGIN;
  text += '\n';
  for(size_t i = 0; i < body.size(); i += 64) {
    text.append(body, i, 64);
    text += '\n';
  }
  text += ARMOR_END;
  text += '\n';
  return true;
}

// Split into lines (LF or CRLF), trailing spaces and tabs removed
static void split_lines(const std::string &t, std::vector<std::string> &lines)
{
  size_t i = 0;
  while(i <= t.size()) {
    size_t e = t.find('\n', i);
    if(e == std::string::npos) e = t.size();
    std::string l = t.substr(i, e - i);
    while(!l.empty() && (l.back() == '\r' || l.back() == ' ' || l.back() == '\t')) l.pop_back();
    lines.push_back(l);
    i = e + 1;
  }
}

bool blob_dearmor(const std::string &text, Bytes &bin)
{
  bin.clear();
  if(text.size() > MAX_ARMOR) return false;
  std::vector<std::string> lines;
  split_lines(text, lines);
  size_t i = 0;
  while(i < lines.size() && lines[i].empty()) i++;
  if(i == lines.size() || lines[i] != ARMOR_BEGIN) return false;
  i++;
  std::string body;
  bool ended = false;
  for(; i < lines.size(); i++) {
    if(lines[i] == ARMOR_END) { ended = true; i++; break; }
    if(lines[i].empty()) return false;
    body += lines[i];
  }
  if(!ended) return false;
  for(; i < lines.size(); i++) if(!lines[i].empty()) return false;
  if(!base64_decode(body, bin) || bin.empty() || bin.size() > MAX_BLOB) { bin.clear(); return false; }
  return true;
}

bool blob_wrap(const uint8_t kek[32], const uint8_t cluster_id[16], const std::string &kek_name,
	       uint32_t kek_version, const std::string &context, const uint8_t *secret, size_t n,
	       Blob &out)
{
  out = Blob();
  if(n == 0 || n > MAX_SECRET) return false;
  memcpy(out.cluster_id, cluster_id, ID_LEN);
  if(!random_bytes(out.salt, ID_LEN)) return false;
  out.kek_name = kek_name;
  out.kek_version = kek_version;
  out.context = context;
  Bytes hdr;
  if(!blob_header(out, hdr)) return false;
  return wrap(kek, LABEL_SECRET, hdr, secret, n, out.wrapped);
}

bool blob_unwrap(const uint8_t kek[32], const Blob &b, SecureBuffer &secret)
{
  secret.clear();
  Bytes hdr;
  if(!blob_header(b, hdr)) return false;
  if(!wrapped_len_ok(b.wrapped.size(), MAX_WRAPPED_SECRET)) return false;
  return unwrap(kek, LABEL_SECRET, hdr, b.wrapped.data(), b.wrapped.size(), secret);
}

// ----------------------------------------------------------- //
// DRKS share file
// ----------------------------------------------------------- //
static bool share_fields_ok(const ShareFile &f)
{
  return f.k >= 2 && f.k <= f.n && f.x >= 1 && f.x <= f.n
    && f.iterations >= MIN_SHARE_ITERATIONS && f.iterations <= MAX_SHARE_ITERATIONS;
}

bool share_file_header(const ShareFile &f, Bytes &hdr)
{
  hdr.clear();
  if(!share_fields_ok(f)) return false;
  put_raw(hdr, (const uint8_t *)"DRKS", 4);
  put_u16(hdr, SHARE_FILE_VERSION);
  put_raw(hdr, f.cluster_id, ID_LEN);
  put_u8(hdr, f.x);
  put_u8(hdr, f.k);
  put_u8(hdr, f.n);
  put_raw(hdr, f.salt, ID_LEN);
  put_u32(hdr, f.iterations);
  return true;
}

bool share_file_encode(const ShareFile &f, Bytes &out)
{
  out.clear();
  if(f.wrapped.size() != SHARE_WRAPPED_LEN) return false;
  if(!share_file_header(f, out)) return false;
  put_u32(out, (uint32_t)f.wrapped.size());
  put_raw(out, f.wrapped.data(), f.wrapped.size());
  return true;
}

bool share_file_decode(const uint8_t *p, size_t n, ShareFile &f)
{
  f = ShareFile();
  if(n != SHARE_FILE_LEN) return false;
  Reader r(p, n);
  uint8_t magic[4];
  uint16_t ver;
  uint32_t wl;
  if(!r.raw(magic, 4) || memcmp(magic, "DRKS", 4) != 0) return false;
  if(!r.u16(ver) || ver != SHARE_FILE_VERSION) return false;
  if(!r.raw(f.cluster_id, ID_LEN) || !r.u8(f.x) || !r.u8(f.k) || !r.u8(f.n)) return false;
  if(!r.raw(f.salt, ID_LEN) || !r.u32(f.iterations)) return false;
  if(!share_fields_ok(f)) return false;
  if(!r.u32(wl) || wl != SHARE_WRAPPED_LEN || wl != r.remaining()) return false;
  if(!r.bytes(wl, f.wrapped)) return false;
  return r.remaining() == 0;
}

bool share_file_make(const Share &s, const uint8_t cluster_id[16], uint8_t k, uint8_t n,
		     const uint8_t *pass, size_t pass_len, uint32_t iterations, ShareFile &out)
{
  out = ShareFile();
  if(s.y.size() != SHARE_LEN || pass_len == 0) return false;
  memcpy(out.cluster_id, cluster_id, ID_LEN);
  out.x = s.x; out.k = k; out.n = n;
  out.iterations = iterations;
  if(!random_bytes(out.salt, ID_LEN)) return false;
  Bytes hdr;
  if(!share_file_header(out, hdr)) return false;
  SecureBuffer key;
  if(!key.alloc(KEY_LEN)) return false;
  if(!pbkdf2_sha256(pass, pass_len, out.salt, ID_LEN, iterations, key.data(), KEY_LEN)) return false;
  return wrap(key.data(), LABEL_SHARE_FILE, hdr, s.y.data(), SHARE_LEN, out.wrapped);
}

bool share_file_open(const ShareFile &f, const uint8_t *pass, size_t pass_len, Share &out)
{
  out.x = 0;
  out.y.clear();
  if(pass_len == 0 || f.wrapped.size() != SHARE_WRAPPED_LEN) return false;
  Bytes hdr;
  if(!share_file_header(f, hdr)) return false;
  SecureBuffer key;
  if(!key.alloc(KEY_LEN)) return false;
  if(!pbkdf2_sha256(pass, pass_len, f.salt, ID_LEN, f.iterations, key.data(), KEY_LEN)) return false;
  SecureBuffer y;
  if(!unwrap(key.data(), LABEL_SHARE_FILE, hdr, f.wrapped.data(), f.wrapped.size(), y)) return false;
  if(y.size() != SHARE_LEN) return false;
  out.x = f.x;
  out.y = std::move(y);
  return true;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
