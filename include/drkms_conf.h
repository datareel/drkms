// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_conf.h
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

drkms.conf (docs/protocol.md, drkms.conf): one "key value" per line, #
comments. An unknown key, a repeated key or a bad value stops the start.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_CONF_HPP__
#define __DRKMS_CONF_HPP__

#include <string>
#include <vector>

namespace drkms {

struct NodeConf {
  std::string node_name;               // default: the host name
  std::string listen_addr;             // empty: every address
  int listen_port = 52073;
  std::string cert = "/etc/drkms/node.crt";
  std::string key = "/etc/drkms/node.key";
  std::string ca = "/etc/drkms/ca.crt";
  std::string state_dir = "/var/lib/drkms";
  std::string audit_log = "/var/log/drkms/audit.log";
  bool audit_syslog = true;
  std::string unseal = "shares";       // read only by init
  int shares_k = 2, shares_n = 3;      // read only by init
  int approve_k = 2;                   // read by init; the store's meta holds the value in use
  std::vector<std::string> peers;      // host:port
  int peer_unseal_wait = 120;
  std::string repl_role = "none";      // none, primary, copy
  std::string repl_copy;               // primary: the copy's host:port
  std::string repl_listen_addr = "127.0.0.1";
  int repl_listen_port = 52074;
  std::string repl_peer_cn;            // copy: the primary's certificate CN (added in milestone 2)
  int max_clients = 32, max_handshakes = 16;
  int rate_default = 60;
  bool fips = false;
};

// Reads FNAME. Returns false with ERR (and the line) on any problem
bool conf_load(const std::string &fname, NodeConf &c, std::string &err);
bool conf_parse(const std::string &text, NodeConf &c, std::string &err);

} // namespace drkms

#endif // __DRKMS_CONF_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
