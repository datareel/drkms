// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_audit.h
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

The drkms audit log (docs/protocol.md, Audit log): one JSON object per
line, a copy of each line to syslog (LOG_AUTHPRIV), chained:

  line   = BODY + ,"mac":"<64 hex>"}
  BODY   = {"seq":N,"ts":"...", ... [,"sealed":true],"prev":"<64 hex>"
  mac    = HMAC-SHA256(audit MAC key, prev || BODY + "}")   unsealed
  mac    = SHA-256(prev || BODY + "}")                       sealed

prev is the raw 32-byte mac of the line before (32 zero bytes before the
first line). The first line after an unseal is an anchor event whose
"covers" field names the sealed lines since the last keyed one; its
HMAC covers them through the chain. Each line is written with one
write() and fdatasync(). The log never holds a secret.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_AUDIT_HPP__
#define __DRKMS_AUDIT_HPP__

#include "drkms_crypto.h"

#include <mutex>

namespace drkms {

struct AuditEvent {
  std::string event;          // start, stop, seal, unseal, op, handshake_refused, ...
  std::string role, fp, cn, src, op, kek, ctx, change, method, reason;
  uint64_t req = 0;
  bool has_req = false;
  int64_t ver = -1;           // -1: none
  int status = -1;            // -1: none
};

class AuditLog {
public:
  AuditLog() { }
  ~AuditLog() { close(); }
  AuditLog(const AuditLog &) = delete;
  AuditLog &operator=(const AuditLog &) = delete;

  // Opens (creates, mode 600) the log and continues its chain
  bool open(const std::string &path, const std::string &node, bool to_syslog, std::string &err);
  void close();
  // Unsealed: KEY is the audit MAC key; writes the anchor line
  bool set_key(const uint8_t key[32]);
  void clear_key();
  bool write(const AuditEvent &e);
  uint64_t last_seq();
  std::string path() const { return log_path; }

private:
  bool write_locked(const AuditEvent &e, const std::string &extra);

private:
  std::mutex lock;
  int fd = -1;
  std::string log_path, node_name;
  bool syslog_on = false;
  uint64_t seq = 0;
  uint8_t prev[32] = {0};
  uint64_t sealed_from = 0;   // first sealed line since the last keyed one
  SecureBuffer key;
};

// JSON string escape (control characters, quote, backslash; bytes of
// text that is not UTF-8 as \u00XX)
std::string json_escape(const std::string &s);

// Checks the chain in PATH. KEY (the audit MAC key) checks keyed lines;
// without it they fail. Returns true when every line verifies; otherwise
// BAD_SEQ is the first bad line's seq (or its line number when the seq
// cannot be read) and WHY says why. LINES is the count read.
bool audit_verify(const std::string &path, const uint8_t *key, uint64_t &bad_seq, uint64_t &lines,
		  std::string &why);
// The last N lines of the log
std::vector<std::string> audit_tail(const std::string &path, size_t n);

} // namespace drkms

#endif // __DRKMS_AUDIT_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
