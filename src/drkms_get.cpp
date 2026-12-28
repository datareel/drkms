// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_get.cpp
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

drkms-get, the helper servers use to unwrap a secret:

  drkms-get [-c /etc/drkms/client.conf] [--fd=N | --out=FILE] BLOB.drkms

It reads client.conf, asks each node in order to unwrap the blob and
writes the secret to stdout (never a terminal), to fd N, or to a new mode
600 file. It moves on to the next node after status 4, 10 or 11, a
timeout, a refused connection or a pin mismatch, and stops at status 1,
2, 3, 5, 6, 7 or 8 (a rate limit is not sidestepped by asking another
node). Exit codes follow fcrypt: 0 ok, 1 usage, 2 refused or unwrap
failed, 3 blob file not found, 4 no node could answer, 7 read or write
error.

client.conf, one "key value" per line, # comments; an unknown key is
an error:
  nodes    host:port,host:port   (failover order; required)
  ca       the drkms CA file      (default /etc/drkms/ca.crt)
  cert     this server's client certificate
  key      its key (mode 600 or drkms-get refuses)
  timeout  seconds per node (default 10)
  pin      host:port SHA256-FINGERPRINT   (optional, repeatable): the
           node at host:port must present exactly this certificate
  fips     on or off (default off)
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_proto.h"
#include "drkms_msg.h"
#include "drkms_blob.h"
#include "drkms_store.h"
#include "drkms_client.h"
#include "drkms_tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>

#include <map>
#include <set>
#include <sstream>
#include <fstream>

#include <openssl/crypto.h>

using namespace drkms;

struct ClientConf {
  std::vector<std::string> nodes;
  std::string ca = "/etc/drkms/ca.crt", cert, key;
  int timeout = 10;
  std::map<std::string, Fp> pins;
  bool fips = false;
};

static bool load_conf(const std::string &file, ClientConf &c, std::string &err)
{
  std::ifstream in(file);
  if(!in) { err = file + ": cannot read"; return false; }
  std::string line;
  int n = 0;
  std::set<std::string> seen;
  while(std::getline(in, line)) {
    n++;
    while(!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    size_t s = line.find_first_not_of(" \t");
    if(s == std::string::npos || line[s] == '#') continue;
    line = line.substr(s);
    size_t sp = line.find_first_of(" \t");
    std::string k = line.substr(0, sp), v = sp == std::string::npos ? "" : line.substr(line.find_first_not_of(" \t", sp));
    std::string where = file + " line " + std::to_string(n) + ": ";
    if(k != "pin" && !seen.insert(k).second) { err = where + "repeated key " + k; return false; }
    if(v.empty()) { err = where + "no value for " + k; return false; }
    if(k == "nodes") {
      std::stringstream ss(v);
      std::string x, h;
      int p;
      while(std::getline(ss, x, ',')) {
	if(!split_host_port(x, h, p) || h.empty()) { err = where + "bad node " + x; return false; }
	c.nodes.push_back(x);
      }
    }
    else if(k == "ca") c.ca = v;
    else if(k == "cert") c.cert = v;
    else if(k == "key") c.key = v;
    else if(k == "timeout") {
      char *end = 0;
      long t = strtol(v.c_str(), &end, 10);
      if(*end || t < 1 || t > 300) { err = where + "timeout is 1 to 300"; return false; }
      c.timeout = (int)t;
    }
    else if(k == "pin") {
      size_t b = v.find_first_of(" \t");
      Fp f;
      if(b == std::string::npos || !fp_parse(v.substr(v.find_first_not_of(" \t", b)), f)) { err = where + "pin host:port FINGERPRINT"; return false; }
      c.pins[v.substr(0, b)] = f;
    }
    else if(k == "fips") {
      if(v != "on" && v != "off") { err = where + "fips on or off"; return false; }
      c.fips = v == "on";
    }
    else { err = where + "unknown key " + k; return false; }
  }
  if(c.nodes.empty() || c.cert.empty() || c.key.empty()) { err = file + ": nodes, cert and key are required"; return false; }
  return true;
}

int main(int argc, char **argv)
{
  std::string conf = "/etc/drkms/client.conf", out, blob_file;
  int fd = -1;
  for(int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if(a == "-c" && i + 1 < argc) conf = argv[++i];
    else if(a.compare(0, 7, "--conf=") == 0) conf = a.substr(7);
    else if(a.compare(0, 5, "--fd=") == 0) {
      char *end = 0;
      long v = strtol(a.c_str() + 5, &end, 10);
      if(*end || v < 1 || v > 65535) { fprintf(stderr, "drkms-get: bad --fd\n"); return EXIT_USAGE; }
      fd = (int)v;
    }
    else if(a.compare(0, 6, "--out=") == 0) out = a.substr(6);
    else if(a == "--version") { printf("drkms-get %s\n", DRKMS_TOOLS_VERSION); return 0; }
    else if(a == "--help" || a == "-h") {
      printf("usage: drkms-get [-c client.conf] [--fd=N | --out=FILE] BLOB.drkms\n");
      return 0;
    }
    else if(!a.empty() && a[0] != '-' && blob_file.empty()) blob_file = a;
    else { fprintf(stderr, "drkms-get: unknown argument %s\n", a.c_str()); return EXIT_USAGE; }
  }
  if(blob_file.empty() || (fd >= 0 && !out.empty())) {
    fprintf(stderr, "usage: drkms-get [-c client.conf] [--fd=N | --out=FILE] BLOB.drkms\n");
    return EXIT_USAGE;
  }
  signal(SIGPIPE, SIG_IGN);
  umask(077);
  int out_fd = fd >= 0 ? fd : 1;
  if(out.empty() && isatty(out_fd)) {
    fprintf(stderr, "drkms-get: refusing to write a secret to a terminal (pipe it, or use --fd or --out)\n");
    return EXIT_USAGE;
  }
  if(fd >= 0 && fcntl(fd, F_GETFD) < 0) { fprintf(stderr, "drkms-get: fd %d is not open\n", fd); return EXIT_IO; }
  if(!out.empty() && access(out.c_str(), F_OK) == 0) { fprintf(stderr, "drkms-get: %s exists\n", out.c_str()); return EXIT_IO; }

  std::string err;
  if(!crypto_check(err)) { fprintf(stderr, "drkms-get: %s\n", err.c_str()); return EXIT_USAGE; }
  ClientConf c;
  if(!load_conf(conf, c, err)) { fprintf(stderr, "drkms-get: %s\n", err.c_str()); return EXIT_USAGE; }
  if(!private_file(c.key, err)) { fprintf(stderr, "drkms-get: %s\n", err.c_str()); return EXIT_USAGE; }
  if(c.fips && !fips_on(err)) { fprintf(stderr, "drkms-get: %s\n", err.c_str()); return EXIT_USAGE; }

  // The blob: armored text or binary
  Bytes raw, bin;
  if(access(blob_file.c_str(), F_OK) != 0) { fprintf(stderr, "drkms-get: %s: not found\n", blob_file.c_str()); return EXIT_NOT_FOUND; }
  if(!read_whole_file(blob_file, raw, 64 * 1024, err)) { fprintf(stderr, "drkms-get: %s\n", err.c_str()); return EXIT_IO; }
  Blob b;
  if(blob_dearmor(std::string(raw.begin(), raw.end()), bin) && blob_decode(bin.data(), bin.size(), b)) { }
  else if(blob_decode(raw.data(), raw.size(), b)) bin = raw;
  else { fprintf(stderr, "drkms-get: %s is not a drkms blob\n", blob_file.c_str()); return EXIT_USAGE; }

  int rc = EXIT_NO_NODE;
  for(const std::string &node : c.nodes) {
    std::string host;
    int port = 0;
    split_host_port(node, host, port);
    Client cl;
    if(!cl.connect(host, port, c.ca, c.cert, c.key, c.timeout, err)) {
      fprintf(stderr, "drkms-get: %s: %s; trying the next node\n", node.c_str(), err.c_str());
      continue;
    }
    auto pin = c.pins.find(node);
    if(pin != c.pins.end()) {
      uint8_t got[32];
      if(!cl.server_fingerprint(got) || !const_time_eq(got, pin->second.data(), 32)) {
	fprintf(stderr, "drkms-get: %s: the node certificate does not match its pin; trying the next node\n", node.c_str());
	continue;
      }
    }
    Message q, r;
    q.op = OP_UNWRAP;
    q.add(TAG_BLOB, bin);
    if(!cl.request(q, r, err)) {
      fprintf(stderr, "drkms-get: %s: %s; trying the next node\n", node.c_str(), err.c_str());
      continue;
    }
    if(r.status == ST_SEALED || r.status == ST_BUSY || r.status == ST_INTERNAL) {
      fprintf(stderr, "drkms-get: %s: status %u, %s; trying the next node\n", node.c_str(), r.status, status_name(r.status));
      continue;
    }
    if(r.status != ST_OK) {
      fprintf(stderr, "drkms-get: %s: status %u, %s\n", node.c_str(), r.status, status_name(r.status));
      rc = r.status == ST_BAD_REQUEST ? EXIT_USAGE : EXIT_REFUSED;
      break;
    }
    Field *s = 0;
    for(Field &f : r.fields) if(f.tag == TAG_SECRET) s = &f;
    if(!s) { fprintf(stderr, "drkms-get: %s: no secret in the reply\n", node.c_str()); rc = EXIT_REFUSED; break; }
    bool ok;
    if(!out.empty()) ok = write_new_file(out, s->value.data(), s->value.size(), err);
    else ok = write_all(out_fd, s->value.data(), s->value.size());
    OPENSSL_cleanse(s->value.data(), s->value.size());
    if(!ok) { fprintf(stderr, "drkms-get: cannot write the secret %s\n", err.c_str()); rc = EXIT_IO; break; }
    rc = EXIT_OK;
    break;
  }
  if(rc == EXIT_NO_NODE) fprintf(stderr, "drkms-get: no node could answer\n");
  crypto_cleanup();
  return rc;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
