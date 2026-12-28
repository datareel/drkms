// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_tool.cpp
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

Helpers shared by drkmsctl and drkms-get. See drkms_tool.h.
*/
// ----------------------------------------------------------- //
#include "drkms_tool.h"
#include "drkms_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <sys/stat.h>

namespace drkms {

const char *status_name(uint16_t st)
{
  switch(st) {
    case ST_OK: return "ok";
    case ST_BAD_REQUEST: return "bad request";
    case ST_NOT_ENROLLED: return "not enrolled";
    case ST_POLICY: return "refused by policy";
    case ST_SEALED: return "sealed";
    case ST_NOT_FOUND: return "not found";
    case ST_UNWRAP_FAILED: return "unwrap failed";
    case ST_RATE_LIMITED: return "rate limited";
    case ST_DISABLED: return "disabled";
    case ST_PENDING: return "pending approval";
    case ST_INTERNAL: return "internal error";
    case ST_BUSY: return "busy";
  }
  return "unknown status";
}

int status_exit(uint16_t st)
{
  switch(st) {
    case ST_OK: case ST_PENDING: return EXIT_OK;
    case ST_NOT_ENROLLED: case ST_POLICY: case ST_UNWRAP_FAILED: case ST_RATE_LIMITED: case ST_DISABLED:
      return EXIT_REFUSED;
    case ST_NOT_FOUND: return EXIT_NOT_FOUND;
    case ST_SEALED: case ST_BUSY: return EXIT_NO_NODE;
  }
  return EXIT_USAGE;
}

static bool read_line_fd(int fd, SecureBuffer &out, size_t max, std::string &err)
{
  SecureBuffer buf;
  if(!buf.alloc(max + 1)) { err = "out of locked memory"; return false; }
  size_t n = 0;
  for(;;) {
    char c;
    ssize_t r = read(fd, &c, 1);
    if(r < 0 && errno == EINTR) continue;
    if(r <= 0) break;
    if(c == '\n') break;
    if(n >= max) { err = "the passphrase is too long"; return false; }
    buf.data()[n++] = (uint8_t)c;
  }
  if(n > 0 && buf.data()[n - 1] == '\r') n--;
  if(!out.alloc(n ? n : 1)) { err = "out of locked memory"; return false; }
  memcpy(out.data(), buf.data(), n);
  out.shrink(n);
  return true;
}

bool read_passphrase(int fd, const std::string &prompt, SecureBuffer &out, std::string &err)
{
  if(fd >= 0) return read_line_fd(fd, out, 1024, err);
  int tty = open("/dev/tty", O_RDWR | O_CLOEXEC);
  if(tty < 0) { err = "no terminal for the passphrase prompt (use --passphrase-fd)"; return false; }
  struct termios old, quiet;
  bool restore = tcgetattr(tty, &old) == 0;
  if(restore) {
    quiet = old;
    quiet.c_lflag &= ~(tcflag_t)(ECHO | ECHONL);
    quiet.c_lflag |= ICANON;
    tcsetattr(tty, TCSAFLUSH, &quiet);
  }
  std::string p = prompt + ": ";
  if(write(tty, p.data(), p.size()) < 0) { }
  bool ok = read_line_fd(tty, out, 1024, err);
  if(restore) tcsetattr(tty, TCSAFLUSH, &old);
  if(write(tty, "\n", 1) < 0) { }
  close(tty);
  return ok;
}

bool read_new_passphrase(int fd, const std::string &prompt, size_t min_len, SecureBuffer &out, std::string &err)
{
  if(!read_passphrase(fd, prompt, out, err)) return false;
  if(out.size() < min_len) { err = "a passphrase needs at least " + std::to_string(min_len) + " bytes"; return false; }
  if(fd >= 0) return true;
  SecureBuffer again;
  if(!read_passphrase(fd, prompt + " (again)", again, err)) return false;
  if(again.size() != out.size() || !const_time_eq(again.data(), out.data(), out.size())) {
    err = "the passphrases do not match";
    return false;
  }
  return true;
}

bool read_whole_file(const std::string &fname, Bytes &out, size_t max, std::string &err)
{
  int fd = open(fname.c_str(), O_RDONLY | O_CLOEXEC);
  if(fd < 0) { err = fname + ": " + strerror(errno); return false; }
  out.clear();
  uint8_t b[4096];
  for(;;) {
    ssize_t r = read(fd, b, sizeof(b));
    if(r < 0 && errno == EINTR) continue;
    if(r < 0) { err = fname + ": " + strerror(errno); close(fd); return false; }
    if(r == 0) break;
    if(out.size() + (size_t)r > max) { err = fname + ": too large"; close(fd); return false; }
    out.insert(out.end(), b, b + r);
  }
  close(fd);
  return true;
}

bool read_whole_fd(int fd, SecureBuffer &out, size_t max, std::string &err)
{
  if(!out.alloc(max + 1)) { err = "out of locked memory"; return false; }
  size_t n = 0;
  for(;;) {
    ssize_t r = read(fd, out.data() + n, max + 1 - n);
    if(r < 0 && errno == EINTR) continue;
    if(r < 0) { err = strerror(errno); return false; }
    if(r == 0) break;
    n += (size_t)r;
    if(n > max) { err = "the input is larger than " + std::to_string(max) + " bytes"; return false; }
  }
  out.shrink(n);
  return true;
}

std::string hex_bytes(const uint8_t *p, size_t n)
{
  static const char *d = "0123456789abcdef";
  std::string s;
  for(size_t i = 0; i < n; i++) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
  return s;
}

bool hex_decode(const std::string &s, Bytes &out)
{
  out.clear();
  if(s.size() % 2) return false;
  auto v = [](char c) -> int {
    if(c >= '0' && c <= '9') return c - '0';
    if(c >= 'a' && c <= 'f') return c - 'a' + 10;
    if(c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for(size_t i = 0; i < s.size(); i += 2) {
    int a = v(s[i]), b = v(s[i + 1]);
    if(a < 0 || b < 0) return false;
    out.push_back((uint8_t)(a * 16 + b));
  }
  return true;
}

bool write_all(int fd, const uint8_t *p, size_t n)
{
  while(n) {
    ssize_t w = write(fd, p, n);
    if(w < 0 && errno == EINTR) continue;
    if(w <= 0) return false;
    p += w;
    n -= (size_t)w;
  }
  return true;
}

bool write_new_file(const std::string &fname, const uint8_t *p, size_t n, std::string &err)
{
  int fd = open(fname.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if(fd < 0) { err = fname + ": " + strerror(errno); return false; }
  bool ok = fchmod(fd, 0600) == 0 && write_all(fd, p, n) && fsync(fd) == 0;
  if(close(fd) != 0) ok = false;
  if(!ok) { err = fname + ": write failed"; unlink(fname.c_str()); }
  return ok;
}

bool private_file(const std::string &fname, std::string &err)
{
  struct stat st;
  if(stat(fname.c_str(), &st) != 0) { err = fname + ": " + strerror(errno); return false; }
  if(!S_ISREG(st.st_mode)) { err = fname + ": not a regular file"; return false; }
  if(st.st_mode & 077) { err = fname + ": other users can read it (chmod 600)"; return false; }
  return true;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
