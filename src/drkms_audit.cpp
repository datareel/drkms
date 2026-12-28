// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_audit.cpp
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

The drkms audit log. See drkms_audit.h.
*/
// ----------------------------------------------------------- //
#include "drkms_audit.h"
#include "drkms_blob.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fstream>
#include <deque>

namespace drkms {

static std::string hex32(const uint8_t *p)
{
  static const char hx[] = "0123456789abcdef";
  std::string s;
  for(int i = 0; i < 32; i++) { s += hx[p[i] >> 4]; s += hx[p[i] & 15]; }
  return s;
}

static bool unhex32(const std::string &s, uint8_t *out)
{
  if(s.size() != 64) return false;
  for(int i = 0; i < 32; i++) {
    int v = 0;
    for(int j = 0; j < 2; j++) {
      char c = s[2 * i + j];
      int d;
      if(c >= '0' && c <= '9') d = c - '0';
      else if(c >= 'a' && c <= 'f') d = c - 'a' + 10;
      else return false;
      v = v * 16 + d;
    }
    out[i] = (uint8_t)v;
  }
  return true;
}

std::string json_escape(const std::string &s)
{
  bool utf8 = valid_utf8((const uint8_t *)s.data(), s.size());
  std::string o;
  for(unsigned char c : s) {
    if(c == '"') o += "\\\"";
    else if(c == '\\') o += "\\\\";
    else if(c < 0x20 || c == 0x7f || (!utf8 && c >= 0x80)) {
      char b[8];
      snprintf(b, sizeof(b), "\\u%04x", c);
      o += b;
    }
    else o += (char)c;
  }
  return o;
}

static std::string utc_ms()
{
  struct timeval tv;
  gettimeofday(&tv, 0);
  struct tm tm;
  gmtime_r(&tv.tv_sec, &tm);
  char b[64];
  snprintf(b, sizeof(b), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
	   tm.tm_hour, tm.tm_min, tm.tm_sec, (int)(tv.tv_usec / 1000));
  return b;
}

// A line split into BODY (up to and including the prev field) and its mac
struct ParsedLine {
  std::string body;    // without the closing brace
  uint64_t seq = 0;
  bool sealed = false;
  uint8_t prev[32];
  uint8_t mac[32];
};

static bool parse_line(const std::string &line, ParsedLine &p)
{
  static const std::string mac_key = ",\"mac\":\"";
  static const std::string prev_key = ",\"prev\":\"";
  static const std::string sealed_tail = ",\"sealed\":true";
  if(line.size() < 2 + mac_key.size() + 64 || line.compare(line.size() - 2, 2, "\"}") != 0) return false;
  size_t mpos = line.size() - 2 - 64 - mac_key.size();
  if(line.compare(mpos, mac_key.size(), mac_key) != 0) return false;
  if(!unhex32(line.substr(mpos + mac_key.size(), 64), p.mac)) return false;
  p.body = line.substr(0, mpos);
  // the body ends with ,"prev":"<hex>"
  if(p.body.size() < prev_key.size() + 65) return false;
  size_t ppos = p.body.size() - 65 - prev_key.size();
  if(p.body.compare(ppos, prev_key.size(), prev_key) != 0 || p.body.back() != '"') return false;
  if(!unhex32(p.body.substr(ppos + prev_key.size(), 64), p.prev)) return false;
  p.sealed = ppos >= sealed_tail.size() && p.body.compare(ppos - sealed_tail.size(), sealed_tail.size(), sealed_tail) == 0;
  if(p.body.compare(0, 7, "{\"seq\":") != 0) return false;
  size_t i = 7;
  if(i >= p.body.size() || p.body[i] < '1' || p.body[i] > '9') return false;
  uint64_t v = 0;
  for(; i < p.body.size() && p.body[i] >= '0' && p.body[i] <= '9'; i++) {
    if(v > 100000000000000ULL) return false;
    v = v * 10 + (uint64_t)(p.body[i] - '0');
  }
  if(i >= p.body.size() || p.body[i] != ',') return false;
  p.seq = v;
  return true;
}

static bool line_mac(const uint8_t *key, const uint8_t prev[32], const std::string &body, bool sealed, uint8_t out[32])
{
  std::string in((const char *)prev, 32);
  in += body;
  in += "}";
  if(sealed) return sha256((const uint8_t *)in.data(), in.size(), out);
  if(!key) return false;
  return hmac_sha256(key, KEY_LEN, (const uint8_t *)in.data(), in.size(), out);
}

bool AuditLog::open(const std::string &path, const std::string &node, bool to_syslog, std::string &err)
{
  close();
  std::lock_guard<std::mutex> g(lock);
  log_path = path;
  node_name = node;
  syslog_on = to_syslog;
  seq = 0;
  memset(prev, 0, 32);
  sealed_from = 0;
  // Continue the chain from the last line that parses
  std::ifstream in(path);
  std::string line;
  while(std::getline(in, line)) {
    ParsedLine p;
    if(!parse_line(line, p)) continue;
    seq = p.seq;
    memcpy(prev, p.mac, 32);
    if(p.sealed) { if(!sealed_from) sealed_from = p.seq; }
    else sealed_from = 0;
  }
  fd = ::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
  if(fd < 0) { err = "cannot open the audit log " + path + ": " + strerror(errno); return false; }
  fchmod(fd, 0600);
  if(syslog_on) openlog("drkms", LOG_PID, LOG_AUTHPRIV);
  return true;
}

void AuditLog::close()
{
  std::lock_guard<std::mutex> g(lock);
  if(fd >= 0) ::close(fd);
  fd = -1;
  key.clear();
}

uint64_t AuditLog::last_seq()
{
  std::lock_guard<std::mutex> g(lock);
  return seq;
}

bool AuditLog::set_key(const uint8_t k[32])
{
  std::lock_guard<std::mutex> g(lock);
  key.assign(k, KEY_LEN);
  AuditEvent e;
  e.event = "anchor";
  std::string extra;
  if(sealed_from) extra = ",\"covers\":\"" + std::to_string(sealed_from) + "-" + std::to_string(seq) + "\"";
  else extra = ",\"covers\":\"none\"";
  return write_locked(e, extra);
}

void AuditLog::clear_key()
{
  std::lock_guard<std::mutex> g(lock);
  key.clear();
}

bool AuditLog::write(const AuditEvent &e)
{
  std::lock_guard<std::mutex> g(lock);
  return write_locked(e, "");
}

bool AuditLog::write_locked(const AuditEvent &e, const std::string &extra)
{
  if(fd < 0) return false;
  bool sealed = key.empty();
  std::string b = "{\"seq\":" + std::to_string(seq + 1) + ",\"ts\":\"" + utc_ms() + "\",\"node\":\""
    + json_escape(node_name) + "\",\"event\":\"" + json_escape(e.event) + "\"";
  auto add = [&](const char *k, const std::string &v) { if(!v.empty()) b += std::string(",\"") + k + "\":\"" + json_escape(v) + "\""; };
  add("method", e.method);
  add("role", e.role);
  add("fp", e.fp);
  add("cn", e.cn);
  add("src", e.src);
  add("op", e.op);
  if(e.has_req) { char r[32]; snprintf(r, sizeof(r), "%016llx", (unsigned long long)e.req); add("req", r); }
  add("kek", e.kek);
  if(e.ver >= 0) b += ",\"ver\":" + std::to_string(e.ver);
  if(!e.ctx.empty()) {
    std::string cut = e.ctx.size() > 128 ? e.ctx.substr(0, 128) : e.ctx;
    add("ctx", cut);
    uint8_t h[32];
    sha256((const uint8_t *)e.ctx.data(), e.ctx.size(), h);
    add("ctx_sha256", hex32(h));
  }
  if(e.status >= 0) b += ",\"status\":" + std::to_string(e.status);
  add("change", e.change);
  add("reason", e.reason);
  b += extra;
  if(sealed) b += ",\"sealed\":true";
  b += ",\"prev\":\"" + hex32(prev) + "\"";
  uint8_t m[32];
  if(!line_mac(key.empty() ? 0 : key.data(), prev, b, sealed, m)) return false;
  std::string line = b + ",\"mac\":\"" + hex32(m) + "\"}\n";
  if(::write(fd, line.data(), line.size()) != (ssize_t)line.size()) return false;
  fdatasync(fd);
  seq++;
  memcpy(prev, m, 32);
  if(sealed) { if(!sealed_from) sealed_from = seq; }
  else sealed_from = 0;
  if(syslog_on) syslog(LOG_INFO, "%s", line.substr(0, line.size() - 1).c_str());
  return true;
}

bool audit_verify(const std::string &path, const uint8_t *key, uint64_t &bad_seq, uint64_t &lines, std::string &why)
{
  bad_seq = 0;
  lines = 0;
  why.clear();
  std::ifstream in(path);
  if(!in) { why = "cannot read " + path; return false; }
  std::string line;
  uint8_t prev[32] = {0};
  uint64_t expect = 1;
  while(std::getline(in, line)) {
    lines++;
    ParsedLine p;
    if(!parse_line(line, p)) { bad_seq = expect; why = "line " + std::to_string(lines) + " does not parse"; return false; }
    if(p.seq != expect) { bad_seq = p.seq; why = "seq " + std::to_string(p.seq) + " where " + std::to_string(expect) + " was expected"; return false; }
    if(memcmp(p.prev, prev, 32) != 0) { bad_seq = p.seq; why = "prev does not match the line before"; return false; }
    uint8_t m[32];
    if(!p.sealed && !key) { bad_seq = p.seq; why = "a keyed line and no audit key"; return false; }
    if(!line_mac(key, p.prev, p.body, p.sealed, m) || !const_time_eq(m, p.mac, 32)) {
      bad_seq = p.seq;
      why = p.sealed ? "hash does not match" : "HMAC does not match";
      return false;
    }
    memcpy(prev, p.mac, 32);
    expect++;
  }
  return true;
}

std::vector<std::string> audit_tail(const std::string &path, size_t n)
{
  std::deque<std::string> q;
  std::ifstream in(path);
  std::string line;
  while(std::getline(in, line)) {
    q.push_back(line);
    if(q.size() > n) q.pop_front();
  }
  return std::vector<std::string>(q.begin(), q.end());
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
