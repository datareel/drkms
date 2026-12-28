// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_conf.cpp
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

drkms.conf parser. See drkms_conf.h.
*/
// ----------------------------------------------------------- //
#include "drkms_conf.h"
#include "drkms_client.h"
#include "drkms_blob.h"

#include <stdlib.h>
#include <unistd.h>
#include <fstream>
#include <sstream>
#include <set>

namespace drkms {

static bool to_int(const std::string &s, int lo, int hi, int &v)
{
  if(s.empty() || s.size() > 9) return false;
  for(char c : s) if(c < '0' || c > '9') return false;
  v = atoi(s.c_str());
  return v >= lo && v <= hi;
}

static bool to_bool(const std::string &s, bool &v)
{
  if(s == "on" || s == "yes" || s == "1") { v = true; return true; }
  if(s == "off" || s == "no" || s == "0") { v = false; return true; }
  return false;
}

static bool listen_value(const std::string &s, std::string &addr, int &port)
{
  // ":PORT", "ADDR:PORT", "[V6]:PORT"
  return split_host_port(s, addr, port);
}

bool conf_parse(const std::string &text, NodeConf &c, std::string &err)
{
  c = NodeConf();
  char hn[256] = {0};
  if(gethostname(hn, sizeof(hn) - 1) == 0) c.node_name = hn;
  std::istringstream in(text);
  std::string line;
  std::set<std::string> seen;
  int ln = 0;
  while(std::getline(in, line)) {
    ln++;
    size_t h = line.find('#');
    if(h != std::string::npos) line.erase(h);
    while(!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r')) line.pop_back();
    size_t s = line.find_first_not_of(" \t");
    if(s == std::string::npos) continue;
    line.erase(0, s);
    size_t sp = line.find_first_of(" \t");
    std::string k = line.substr(0, sp), v;
    if(sp != std::string::npos) { v = line.substr(sp); v.erase(0, v.find_first_not_of(" \t")); }
    std::string where = "drkms.conf line " + std::to_string(ln) + ": ";
    if(!seen.insert(k).second) { err = where + "repeated key " + k; return false; }
    if(v.empty()) { err = where + k + " has no value"; return false; }
    bool ok = true;
    if(k == "node_name") { c.node_name = v; ok = valid_name(v); }
    else if(k == "listen") ok = listen_value(v, c.listen_addr, c.listen_port);
    else if(k == "cert") c.cert = v;
    else if(k == "key") c.key = v;
    else if(k == "ca") c.ca = v;
    else if(k == "state_dir") c.state_dir = v;
    else if(k == "audit_log") c.audit_log = v;
    else if(k == "audit_syslog") ok = to_bool(v, c.audit_syslog);
    else if(k == "unseal") { c.unseal = v; ok = v == "shares" || v == "peer" || v == "peer,shares"; }
    else if(k == "shares_k") ok = to_int(v, 2, 255, c.shares_k);
    else if(k == "shares_n") ok = to_int(v, 2, 255, c.shares_n);
    else if(k == "approve_k") ok = to_int(v, 1, 16, c.approve_k);
    else if(k == "peer") {
      std::stringstream ss(v);
      std::string item;
      while(std::getline(ss, item, ',')) {
	std::string hh; int pp;
	if(!split_host_port(item, hh, pp) || hh.empty()) { ok = false; break; }
	c.peers.push_back(item);
      }
    }
    else if(k == "peer_unseal_wait") ok = to_int(v, 0, 86400, c.peer_unseal_wait);
    else if(k == "repl_role") { c.repl_role = v; ok = v == "none" || v == "primary" || v == "copy"; }
    else if(k == "repl_copy") { std::string hh; int pp; ok = split_host_port(v, hh, pp) && !hh.empty(); c.repl_copy = v; }
    else if(k == "repl_listen") ok = listen_value(v, c.repl_listen_addr, c.repl_listen_port);
    else if(k == "repl_peer_cn") c.repl_peer_cn = v;
    else if(k == "max_clients") ok = to_int(v, 1, 4096, c.max_clients);
    else if(k == "max_handshakes") ok = to_int(v, 1, 4096, c.max_handshakes);
    else if(k == "rate_default") ok = to_int(v, 1, 1000000, c.rate_default);
    else if(k == "fips") ok = to_bool(v, c.fips);
    else { err = where + "unknown key " + k; return false; }
    if(!ok) { err = where + "bad value for " + k; return false; }
  }
  if(c.shares_k > c.shares_n) { err = "drkms.conf: shares_k is more than shares_n"; return false; }
  if(!valid_name(c.node_name)) { err = "drkms.conf: node_name is not set (the host name is not a valid name)"; return false; }
  if(c.repl_role == "primary" && c.repl_copy.empty()) { err = "drkms.conf: repl_role primary needs repl_copy"; return false; }
  if(c.repl_role == "copy" && c.repl_peer_cn.empty()) { err = "drkms.conf: repl_role copy needs repl_peer_cn"; return false; }
  return true;
}

bool conf_load(const std::string &fname, NodeConf &c, std::string &err)
{
  std::ifstream in(fname);
  if(!in) { err = "cannot read " + fname; return false; }
  std::stringstream ss;
  ss << in.rdbuf();
  return conf_parse(ss.str(), c, err);
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
