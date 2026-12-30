// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkmsctl.cpp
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

drkmsctl, the drkms admin tool. Every command except init talks to a
node over mutual TLS 1.3 with the operator's own certificate (--cert,
--key, --ca, --node=host:port). Passphrases come from a prompt (echo off)
or --passphrase-fd, never from the command line. Run drkmsctl --help for
the commands; docs/protocol.md has the details.
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_proto.h"
#include "drkms_msg.h"
#include "drkms_blob.h"
#include "drkms_shamir.h"
#include "drkms_store.h"
#include "drkms_client.h"
#include "drkms_conf.h"
#include "drkms_tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/stat.h>
#include <errno.h>

#include <openssl/crypto.h>

#include <map>
#include <vector>

using namespace drkms;

static const char *USAGE =
  "usage: drkmsctl [options] COMMAND ...\n"
  "\n"
  "Connection (every command but init):\n"
  "  --node=HOST:PORT   the node (default 127.0.0.1:52073)\n"
  "  --cert=FILE --key=FILE   the operator's certificate and key (key mode 600)\n"
  "  --ca=FILE          the drkms CA (default /etc/drkms/ca.crt)\n"
  "  --timeout=SEC      default 15\n"
  "  --passphrase-fd=N  read passphrases from fd N, one per line, instead of a prompt\n"
  "  --fips             OpenSSL FIPS provider only\n"
  "\n"
  "Commands:\n"
  "  init -c drkms.conf --operator=NAME:CERT ... --share-dir=DIR\n"
  "       [--peer=NAME:CERT:ADDR[,ADDR]] ... [--node-mode=NAME:MODE] ... [--iterations=N]\n"
  "  status | seal | unseal --share=FILE\n"
  "  kek create NAME | kek rotate NAME | kek disable NAME [--version=V]\n"
  "  kek enable NAME [--version=V]            undo a disable (gated)\n"
  "  kek destroy NAME --version=V | kek list\n"
  "  client add --cert-file=FILE --policy=NAME [--for=TIME]   TIME: 30m, 8h, 2d; the enrollment then ends by itself\n"
  "  client revoke (--cert-file=FILE | --fingerprint=HEX)\n"
  "  client list\n"
  "  policy set NAME --file=FILE | policy list | policy show NAME\n"
  "  operator add --name=NAME --cert-file=FILE | operator remove (--cert-file=FILE | --fingerprint=HEX)\n"
  "  operator list\n"
  "  peer add --name=NODE --cert-file=FILE --address=ADDR[,ADDR] | peer list\n"
  "  reshare --share=FILE ... --k=K --n=N --share-dir=DIR [--iterations=N]\n"
  "  unseal-mode set MODE --node-name=NAME   (MODE: shares, peer or peer,shares)\n"
  "  pending | approve CHANGE_ID\n"
  "  wrap --kek=NAME --context=TEXT [--in-fd=N] --out=FILE\n"
  "  audit verify | audit tail [--count=N]\n"
  "\n"
  "Exit codes: 0 ok (a gated change printed as pending is ok), 1 usage or bad request,\n"
  "2 refused, 3 not found, 4 no node could answer (sealed, busy or unreachable),\n"
  "7 read or write error.\n";

struct Opts {
  std::map<std::string, std::vector<std::string>> kv;   // --name=value, repeatable
  std::vector<std::string> args;                        // positional
  bool has(const std::string &k) const { return kv.count(k) != 0; }
  std::string get(const std::string &k, const std::string &def = "") const {
    auto it = kv.find(k);
    return it == kv.end() || it->second.empty() ? def : it->second.back();
  }
  const std::vector<std::string> &all(const std::string &k) const {
    static const std::vector<std::string> none;
    auto it = kv.find(k);
    return it == kv.end() ? none : it->second;
  }
};

static const char *KNOWN[] = { "node", "cert", "key", "ca", "timeout", "passphrase-fd", "fips", "operator",
			       "share-dir", "peer", "node-mode", "iterations", "share", "version", "cert-file",
			       "policy", "fingerprint", "file", "name", "address", "k", "n", "node-name", "kek",
			       "context", "in-fd", "out", "count", "for", "c", 0 };

static bool parse_args(int argc, char **argv, Opts &o, std::string &err)
{
  for(int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if(a == "-c" && i + 1 < argc) { o.kv["c"].push_back(argv[++i]); continue; }
    if(a.compare(0, 2, "--") == 0) {
      size_t eq = a.find('=');
      std::string k = a.substr(2, eq == std::string::npos ? std::string::npos : eq - 2);
      std::string v = eq == std::string::npos ? "" : a.substr(eq + 1);
      bool known = false;
      for(const char **p = KNOWN; *p; p++) if(k == *p) known = true;
      if(!known) { err = "unknown option --" + k; return false; }
      if(k == "password" || k == "passphrase") { err = "passphrases are never given on the command line"; return false; }
      o.kv[k].push_back(v);
      continue;
    }
    o.args.push_back(a);
  }
  return true;
}

static int g_pass_fd = -1;

static int to_int(const std::string &s, int def)
{
  if(s.empty()) return def;
  char *end = 0;
  long v = strtol(s.c_str(), &end, 10);
  if(*end || v < 0 || v > 1000000000) return -1;
  return (int)v;
}

// ----------------------------------------------------------- //
// Talking to a node
// ----------------------------------------------------------- //
static bool connect_node(const Opts &o, Client &cl)
{
  std::string host;
  int port = 0;
  std::string node = o.get("node", "127.0.0.1:52073");
  if(!split_host_port(node, host, port) || host.empty()) { fprintf(stderr, "drkmsctl: bad --node %s\n", node.c_str()); return false; }
  std::string cert = o.get("cert"), key = o.get("key"), ca = o.get("ca", "/etc/drkms/ca.crt");
  if(cert.empty() || key.empty()) { fprintf(stderr, "drkmsctl: --cert and --key are needed\n"); return false; }
  std::string err;
  if(!private_file(key, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return false; }
  int t = to_int(o.get("timeout"), 15);
  if(t <= 0) t = 15;
  if(!cl.connect(host, port, ca, cert, key, t, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return false; }
  return true;
}

// Sends Q; prints the outcome; returns the exit code. R gets the reply.
static int run(const Opts &o, Message &q, Message &r, bool quiet_ok = false)
{
  // No reply: R's status is a value no node sends, so no caller takes
  // the empty reply for a success
  r = Message();
  r.status = 0xffff;
  Client cl;
  if(!connect_node(o, cl)) return EXIT_NO_NODE;
  std::string err;
  if(!cl.request(q, r, err)) {
    r = Message();
    r.status = 0xffff;
    fprintf(stderr, "drkmsctl: %s (a refused certificate shows as a closed connection)\n", err.c_str());
    return EXIT_NO_NODE;
  }
  const Field *m = r.find(TAG_MESSAGE);
  if(r.status == ST_PENDING) {
    const Field *id = r.find(TAG_CHANGE_ID);
    printf("pending approval: change %s (more operators run: drkmsctl approve %s)\n",
	   id ? hex_bytes(id->value.data(), id->value.size()).c_str() : "?",
	   id ? hex_bytes(id->value.data(), id->value.size()).c_str() : "?");
  }
  else if(r.status != ST_OK) {
    fprintf(stderr, "drkmsctl: status %u, %s%s%s\n", r.status, status_name(r.status), m ? ": " : "",
	    m ? field_text(*m).c_str() : "");
  }
  else if(!quiet_ok) printf("ok\n");
  return status_exit(r.status);
}

static void print_list(const Message &r)
{
  const Field *l = r.find(TAG_LIST);
  if(!l) return;
  // One JSON object per line
  std::string j = field_text(*l), out;
  int depth = 0;
  bool in_str = false, esc = false;
  for(char c : j) {
    if(in_str) { out += c; if(esc) esc = false; else if(c == '\\') esc = true; else if(c == '"') in_str = false; continue; }
    if(c == '"') { in_str = true; out += c; continue; }
    if(c == '[' && depth == 0) { depth++; continue; }
    if(c == ']' && depth == 1) { depth--; continue; }
    if(c == '{') depth++;
    if(c == '}') depth--;
    if(c == ',' && depth == 1) { out += '\n'; continue; }
    out += c;
  }
  if(!out.empty()) printf("%s\n", out.c_str());
}

static bool cert_pem_field(const std::string &file, Message &q)
{
  Bytes pem;
  std::string err;
  if(!read_whole_file(file, pem, 16 * 1024, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return false; }
  q.add(TAG_CERT, pem);
  return true;
}

static bool fingerprint_field(const Opts &o, Message &q)
{
  Fp fp;
  if(o.has("fingerprint")) {
    if(!fp_parse(o.get("fingerprint"), fp)) { fprintf(stderr, "drkmsctl: bad --fingerprint\n"); return false; }
  }
  else if(o.has("cert-file")) {
    if(!cert_file_fingerprint(o.get("cert-file"), fp)) { fprintf(stderr, "drkmsctl: cannot read %s\n", o.get("cert-file").c_str()); return false; }
  }
  else { fprintf(stderr, "drkmsctl: --cert-file or --fingerprint is needed\n"); return false; }
  q.add(TAG_FINGERPRINT, fp.data(), 32);
  return true;
}

// ----------------------------------------------------------- //
// Share files
// ----------------------------------------------------------- //
static bool open_share_file(const std::string &file, ShareFile &sf, Share &sh)
{
  Bytes b;
  std::string err;
  if(!read_whole_file(file, b, 4096, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return false; }
  if(!share_file_decode(b.data(), b.size(), sf)) { fprintf(stderr, "drkmsctl: %s is not a drkms share file\n", file.c_str()); return false; }
  SecureBuffer pass;
  if(!read_passphrase(g_pass_fd, "Passphrase for share file " + file, pass, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return false; }
  if(!share_file_open(sf, pass.data(), pass.size(), sh)) {
    fprintf(stderr, "drkmsctl: %s: the passphrase does not open this share file\n", file.c_str());
    return false;
  }
  return true;
}

// Writes share-X.drks for each share into DIR (made mode 700); every
// share gets its own passphrase
static bool write_share_files(const std::string &dir, const std::vector<Share> &shares, const uint8_t cid[16],
			      uint8_t k, uint8_t n, uint32_t iters, std::vector<std::string> &written)
{
  if(mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) { fprintf(stderr, "drkmsctl: cannot make %s\n", dir.c_str()); return false; }
  for(const Share &s : shares) {
    std::string f = dir + "/share-" + std::to_string(s.x) + ".drks";
    if(access(f.c_str(), F_OK) == 0) { fprintf(stderr, "drkmsctl: %s exists; nothing written over\n", f.c_str()); return false; }
  }
  for(const Share &s : shares) {
    std::string f = dir + "/share-" + std::to_string(s.x) + ".drks", err;
    SecureBuffer pass;
    if(!read_new_passphrase(g_pass_fd, "New passphrase for share " + std::to_string(s.x) + " of " + std::to_string(n)
			    + " (its operator types it)", 8, pass, err)) {
      fprintf(stderr, "drkmsctl: %s\n", err.c_str());
      return false;
    }
    ShareFile sf;
    Bytes out;
    if(!share_file_make(s, cid, k, n, pass.data(), pass.size(), iters, sf) || !share_file_encode(sf, out)
       || !write_new_file(f, out.data(), out.size(), err)) {
      fprintf(stderr, "drkmsctl: cannot write %s %s\n", f.c_str(), err.c_str());
      return false;
    }
    written.push_back(f);
  }
  return true;
}

// ----------------------------------------------------------- //
// init
// ----------------------------------------------------------- //
static int cmd_init(const Opts &o)
{
  if(!o.has("c") || !o.has("share-dir") || o.all("operator").empty()) {
    fprintf(stderr, "drkmsctl init: -c drkms.conf, --share-dir and at least one --operator are needed\n");
    return EXIT_USAGE;
  }
  NodeConf c;
  std::string err;
  if(!conf_load(o.get("c"), c, err)) { fprintf(stderr, "drkmsctl init: %s\n", err.c_str()); return EXIT_USAGE; }
  if(c.repl_role == "copy") { fprintf(stderr, "drkmsctl init: run init on the primary; a copy gets the store by replication\n"); return EXIT_USAGE; }
  if(c.fips) {
    if(!fips_on(err)) { fprintf(stderr, "drkmsctl init: %s\n", err.c_str()); return EXIT_USAGE; }
  }
  InitParams p;
  p.k = (uint8_t)c.shares_k;
  p.n = (uint8_t)c.shares_n;
  p.approve_k = (uint8_t)c.approve_k;
  for(const std::string &s : o.all("operator")) {
    size_t colon = s.find(':');
    if(colon == std::string::npos) { fprintf(stderr, "drkmsctl init: --operator=NAME:CERT\n"); return EXIT_USAGE; }
    p.operators.push_back({ s.substr(0, colon), s.substr(colon + 1) });
  }
  for(const std::string &s : o.all("peer")) {
    size_t a = s.find(':'), b = s.rfind(':');
    if(a == std::string::npos || a == b) { fprintf(stderr, "drkmsctl init: --peer=NAME:CERT:ADDR[,ADDR]\n"); return EXIT_USAGE; }
    InitPeer ip;
    ip.node_name = s.substr(0, a);
    ip.cert_file = s.substr(a + 1, b - a - 1);
    std::string addrs = s.substr(b + 1), x;
    for(size_t i = 0; i <= addrs.size(); i++) {
      if(i == addrs.size() || addrs[i] == ',') { if(!x.empty()) ip.addrs.push_back(x); x.clear(); }
      else x += addrs[i];
    }
    p.peers.push_back(ip);
  }
  auto mode_of = [](const std::string &m) -> uint8_t {
    return m == "shares" ? MODE_SHARES : m == "peer" ? MODE_PEER : m == "peer,shares" ? MODE_PEER_SHARES : 0;
  };
  p.nodes.push_back({ c.node_name, mode_of(c.unseal) });
  for(const std::string &s : o.all("node-mode")) {
    size_t colon = s.find(':');
    uint8_t m = colon == std::string::npos ? 0 : mode_of(s.substr(colon + 1));
    if(!m) { fprintf(stderr, "drkmsctl init: --node-mode=NAME:shares|peer|peer,shares\n"); return EXIT_USAGE; }
    p.nodes.push_back({ s.substr(0, colon), m });
  }
  int iters = to_int(o.get("iterations"), 600000);
  if(iters < 600000) { fprintf(stderr, "drkmsctl init: --iterations is 600000 or more\n"); return EXIT_USAGE; }
  std::string dir = o.get("share-dir");
  for(unsigned x = 1; x <= p.n; x++) {
    std::string f = dir + "/share-" + std::to_string(x) + ".drks";
    if(access(f.c_str(), F_OK) == 0) { fprintf(stderr, "drkmsctl init: %s exists; nothing written\n", f.c_str()); return EXIT_USAGE; }
  }
  mkdir(c.state_dir.c_str(), 0700);
  StoreConfig sc;
  sc.root = c.state_dir + "/store";
  sc.name = c.node_name;
  sc.ca = c.ca; sc.cert = c.cert; sc.key = c.key;
  sc.primary = true;
  sc.copy = c.repl_role == "primary" ? c.repl_copy : "127.0.0.1:" + std::to_string(c.repl_listen_port);
  sc.listen_addr = c.repl_listen_addr;
  sc.listen_port = c.repl_listen_port;
  uint8_t cid[16];
  SecureBuffer mk;
  std::vector<Share> shares;
  if(!store_init(sc, p, cid, mk, shares, err)) { fprintf(stderr, "drkmsctl init: %s\n", err.c_str()); return EXIT_USAGE; }
  mk.clear();
  std::vector<std::string> written;
  if(!write_share_files(dir, shares, cid, p.k, p.n, (uint32_t)iters, written)) {
    fprintf(stderr, "drkmsctl init: the store was made but the share files were not all written: remove %s and run init again\n",
	    sc.root.c_str());
    return EXIT_IO;
  }
  printf("cluster %s: store %s, %u of %u shares, approve_k %u\n", hex_bytes(cid, 16).c_str(), sc.root.c_str(),
	 p.k, p.n, p.approve_k);
  for(const std::string &f : written) printf("share file %s\n", f.c_str());
  printf("Give each share file to its operator; keep no copy of more than %u shares together.\n", p.k - 1);
  return EXIT_OK;
}

// ----------------------------------------------------------- //
// reshare
// ----------------------------------------------------------- //
static int cmd_reshare(const Opts &o)
{
  const std::vector<std::string> &files = o.all("share");
  int k = to_int(o.get("k"), 0), n = to_int(o.get("n"), 0), iters = to_int(o.get("iterations"), 600000);
  if(files.empty() || k < 2 || n < k || n > 255 || !o.has("share-dir") || iters < 600000) {
    fprintf(stderr, "drkmsctl reshare: --share=FILE (k of them) --k=K --n=N --share-dir=DIR\n");
    return EXIT_USAGE;
  }
  std::vector<Share> old;
  uint8_t cid[16] = {0};
  for(size_t i = 0; i < files.size(); i++) {
    ShareFile sf;
    Share sh;
    if(!open_share_file(files[i], sf, sh)) return EXIT_REFUSED;
    if(i && memcmp(cid, sf.cluster_id, 16) != 0) { fprintf(stderr, "drkmsctl reshare: share files from two clusters\n"); return EXIT_USAGE; }
    memcpy(cid, sf.cluster_id, 16);
    old.push_back(std::move(sh));
  }
  SecureBuffer mk;
  if(!shamir_combine(old, mk) || mk.size() != 32) { fprintf(stderr, "drkmsctl reshare: the shares do not combine\n"); return EXIT_REFUSED; }
  std::vector<Share> fresh;
  Bytes body;
  uint8_t chk[32];
  if(!shamir_split(mk.data(), (unsigned)k, (unsigned)n, fresh) || !mk_check_value(mk.data(), cid, chk)) return EXIT_USAGE;
  mk.clear();
  body.push_back((uint8_t)k);
  body.push_back((uint8_t)n);
  body.insert(body.end(), chk, chk + 32);
  for(const Share &s : fresh) {
    uint8_t sc[32];
    if(!share_check_value(cid, s.x, s.y.data(), sc)) return EXIT_USAGE;
    body.insert(body.end(), sc, sc + 32);
  }
  // Propose first: the node checks the MK check value, so no share file
  // is written for a wrong MK
  Message q, r;
  q.op = OP_RESHARE;
  q.add(TAG_RESHARE, body);
  int rc = run(o, q, r, true);
  if(r.status != ST_OK && r.status != ST_PENDING) return rc;
  std::vector<std::string> written;
  if(!write_share_files(o.get("share-dir"), fresh, cid, (uint8_t)k, (uint8_t)n, (uint32_t)iters, written)) {
    fprintf(stderr, "drkmsctl reshare: the new share files were not all written; do not approve the change\n");
    return EXIT_IO;
  }
  for(const std::string &f : written) printf("new share file %s\n", f.c_str());
  printf("The old share files stop working once the change is applied.\n");
  return EXIT_OK;
}

// ----------------------------------------------------------- //
// Commands
// ----------------------------------------------------------- //
static int cmd_unseal(const Opts &o)
{
  if(!o.has("share")) { fprintf(stderr, "drkmsctl unseal: --share=FILE\n"); return EXIT_USAGE; }
  ShareFile sf;
  Share sh;
  if(!open_share_file(o.get("share"), sf, sh)) return EXIT_REFUSED;
  Client cl;
  if(!connect_node(o, cl)) return EXIT_NO_NODE;
  uint8_t left = 0;
  uint16_t st = 0;
  std::string err;
  if(!cl.unseal_with_share(sh, left, st, err)) { fprintf(stderr, "drkmsctl unseal: %s\n", err.c_str()); return EXIT_NO_NODE; }
  if(st != ST_OK) { fprintf(stderr, "drkmsctl unseal: status %u, %s\n", st, status_name(st)); return status_exit(st); }
  if(left) printf("share accepted: %u more needed\n", left);
  else printf("unsealed\n");
  return EXIT_OK;
}

static int cmd_status(const Opts &o)
{
  Message q, r;
  q.op = OP_STATUS;
  int rc = run(o, q, r, true);
  if(r.status != ST_OK) return rc;
  uint8_t st = 0, left = 0;
  const Field *f;
  if((f = r.find(TAG_NODE_STATE))) field_u8(*f, st);
  if((f = r.find(TAG_SHARES_LEFT))) field_u8(*f, left);
  printf("node %s: %s", (f = r.find(TAG_NODE_NAME)) ? field_text(*f).c_str() : "?", st ? "unsealed" : "sealed");
  if(!st && left) printf(", %u more shares needed", left);
  printf("\n");
  if((f = r.find(TAG_SERVER_VERSION))) printf("version %s\n", field_text(*f).c_str());
  if((f = r.find(TAG_MESSAGE))) printf("%s\n", field_text(*f).c_str());
  return EXIT_OK;
}

static int cmd_wrap(const Opts &o)
{
  if(!o.has("kek") || !o.has("out")) { fprintf(stderr, "drkmsctl wrap: --kek=NAME --out=FILE [--context=TEXT] [--in-fd=N]\n"); return EXIT_USAGE; }
  std::string out = o.get("out"), err;
  if(access(out.c_str(), F_OK) == 0) { fprintf(stderr, "drkmsctl wrap: %s exists\n", out.c_str()); return EXIT_IO; }
  SecureBuffer secret;
  int fd = to_int(o.get("in-fd"), 0);
  if(fd < 0) return EXIT_USAGE;
  if(fd == 0 && isatty(0)) {
    if(!read_passphrase(-1, "Secret to wrap (not shown)", secret, err)) { fprintf(stderr, "drkmsctl wrap: %s\n", err.c_str()); return EXIT_IO; }
  }
  else if(!read_whole_fd(fd, secret, MAX_SECRET, err)) { fprintf(stderr, "drkmsctl wrap: %s\n", err.c_str()); return EXIT_IO; }
  if(secret.empty()) { fprintf(stderr, "drkmsctl wrap: the secret is empty\n"); return EXIT_USAGE; }
  Message q, r;
  q.op = OP_WRAP;
  q.add_text(TAG_KEK_NAME, o.get("kek"));
  q.add_text(TAG_CONTEXT, o.get("context"));
  q.add(TAG_SECRET, secret.data(), secret.size());
  secret.clear();
  int rc = run(o, q, r, true);
  // The request held the secret: wipe the message's copy
  for(Field &f : q.fields) if(f.tag == TAG_SECRET) { OPENSSL_cleanse(f.value.data(), f.value.size()); }
  if(r.status != ST_OK) return rc;
  const Field *b = r.find(TAG_BLOB);
  std::string text;
  if(!b || !blob_armor(b->value, text)) { fprintf(stderr, "drkmsctl wrap: no blob in the reply\n"); return EXIT_USAGE; }
  if(!write_new_file(out, (const uint8_t *)text.data(), text.size(), err)) { fprintf(stderr, "drkmsctl wrap: %s\n", err.c_str()); return EXIT_IO; }
  printf("wrote %s\n", out.c_str());
  return EXIT_OK;
}

// "30m", "8h", "2d" (or s) in seconds
static bool parse_lifetime(const std::string &s, uint32_t &out)
{
  if(s.size() < 2 || s.size() > 9) return false;
  uint64_t v = 0;
  for(size_t i = 0; i + 1 < s.size(); i++) {
    if(s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (uint64_t)(s[i] - '0');
  }
  switch(s.back()) { case 's': break; case 'm': v *= 60; break; case 'h': v *= 3600; break; case 'd': v *= 86400; break;
    default: return false; }
  if(v < 1 || v > MAX_LIFETIME) return false;
  out = (uint32_t)v;
  return true;
}

static int dispatch(const Opts &o)
{
  const std::vector<std::string> &a = o.args;
  if(a.empty()) { fputs(USAGE, stderr); return EXIT_USAGE; }
  const std::string &c = a[0];
  std::string sub = a.size() > 1 ? a[1] : "";
  std::string arg = a.size() > 2 ? a[2] : "";
  Message q, r;
  if(c == "init") return cmd_init(o);
  if(c == "status") return cmd_status(o);
  if(c == "unseal") return cmd_unseal(o);
  if(c == "reshare") return cmd_reshare(o);
  if(c == "wrap") return cmd_wrap(o);
  if(c == "seal") { q.op = OP_SEAL; return run(o, q, r); }
  if(c == "pending") { q.op = OP_LIST_PENDING; int rc = run(o, q, r, true); print_list(r); return rc; }
  if(c == "approve") {
    Bytes id;
    if(sub.size() != 32 || !hex_decode(sub, id) || id.size() != ID_LEN) { fprintf(stderr, "drkmsctl approve: CHANGE_ID (32 hex)\n"); return EXIT_USAGE; }
    q.op = OP_APPROVE;
    q.add(TAG_CHANGE_ID, id);
    return run(o, q, r);
  }
  if(c == "kek") {
    if(sub == "list") { q.op = OP_KEK_LIST; int rc = run(o, q, r, true); print_list(r); return rc; }
    if(arg.empty()) { fprintf(stderr, "drkmsctl kek %s NAME\n", sub.c_str()); return EXIT_USAGE; }
    q.add_text(TAG_KEK_NAME, arg);
    int v = to_int(o.get("version"), 0);
    if(v < 0) return EXIT_USAGE;
    if(sub == "create") q.op = OP_KEK_CREATE;
    else if(sub == "rotate") q.op = OP_KEK_ROTATE;
    else if(sub == "disable") { q.op = OP_KEK_DISABLE; if(v) q.add_u32(TAG_KEK_VERSION, (uint32_t)v); }
    else if(sub == "enable") { q.op = OP_KEK_ENABLE; if(v) q.add_u32(TAG_KEK_VERSION, (uint32_t)v); }
    else if(sub == "destroy") {
      if(!v) { fprintf(stderr, "drkmsctl kek destroy NAME --version=V\n"); return EXIT_USAGE; }
      q.op = OP_KEK_DESTROY;
      q.add_u32(TAG_KEK_VERSION, (uint32_t)v);
    }
    else { fputs(USAGE, stderr); return EXIT_USAGE; }
    return run(o, q, r);
  }
  if(c == "client") {
    if(sub == "list") { q.op = OP_CLIENT_LIST; int rc = run(o, q, r, true); print_list(r); return rc; }
    if(sub == "add") {
      if(!o.has("cert-file") || !o.has("policy")) { fprintf(stderr, "drkmsctl client add --cert-file=FILE --policy=NAME [--for=30m|8h|2d]\n"); return EXIT_USAGE; }
      q.op = OP_CLIENT_ADD;
      if(!cert_pem_field(o.get("cert-file"), q)) return EXIT_IO;
      q.add_text(TAG_POLICY_NAME, o.get("policy"));
      if(o.has("for")) {
	uint32_t life = 0;
	if(!parse_lifetime(o.get("for"), life)) {
	  fprintf(stderr, "drkmsctl client add: --for takes a number and s, m, h or d, at most 366d (30m, 8h, 2d)\n");
	  return EXIT_USAGE;
	}
	q.add_u32(TAG_LIFETIME, life);
      }
      return run(o, q, r);
    }
    if(sub == "revoke") { q.op = OP_CLIENT_REVOKE; if(!fingerprint_field(o, q)) return EXIT_USAGE; return run(o, q, r); }
  }
  if(c == "policy") {
    if(sub == "list") { q.op = OP_POLICY_LIST; int rc = run(o, q, r, true); print_list(r); return rc; }
    if(sub == "show") {
      if(arg.empty()) { fprintf(stderr, "drkmsctl policy show NAME\n"); return EXIT_USAGE; }
      q.op = OP_POLICY_LIST;
      q.add_text(TAG_POLICY_NAME, arg);
      int rc = run(o, q, r, true);
      print_list(r);
      return rc;
    }
    if(sub == "set") {
      Bytes body;
      std::string err;
      if(arg.empty() || !o.has("file")) { fprintf(stderr, "drkmsctl policy set NAME --file=FILE\n"); return EXIT_USAGE; }
      if(!read_whole_file(o.get("file"), body, 8 * 1024, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return EXIT_IO; }
      q.op = OP_POLICY_SET;
      q.add_text(TAG_POLICY_NAME, arg);
      q.add(TAG_POLICY_BODY, body);
      return run(o, q, r);
    }
  }
  if(c == "operator") {
    if(sub == "list") { q.op = OP_OPERATOR_LIST; int rc = run(o, q, r, true); print_list(r); return rc; }
    if(sub == "add") {
      if(!o.has("cert-file") || !o.has("name")) { fprintf(stderr, "drkmsctl operator add --name=NAME --cert-file=FILE\n"); return EXIT_USAGE; }
      q.op = OP_OPERATOR_ADD;
      if(!cert_pem_field(o.get("cert-file"), q)) return EXIT_IO;
      q.add_text(TAG_OPERATOR_NAME, o.get("name"));
      return run(o, q, r);
    }
    if(sub == "remove") { q.op = OP_OPERATOR_REMOVE; if(!fingerprint_field(o, q)) return EXIT_USAGE; return run(o, q, r); }
  }
  if(c == "peer") {
    if(sub == "list") { q.op = OP_PEER_LIST; int rc = run(o, q, r, true); print_list(r); return rc; }
    if(sub == "add") {
      if(!o.has("cert-file") || !o.has("name") || !o.has("address")) {
	fprintf(stderr, "drkmsctl peer add --name=NODE --cert-file=FILE --address=ADDR[,ADDR]\n");
	return EXIT_USAGE;
      }
      q.op = OP_PEER_ADD;
      if(!cert_pem_field(o.get("cert-file"), q)) return EXIT_IO;
      q.add_text(TAG_NODE_NAME, o.get("name"));
      q.add_text(TAG_ADDRESS, o.get("address"));
      return run(o, q, r);
    }
  }
  if(c == "unseal-mode" && sub == "set") {
    if(arg.empty() || !o.has("node-name")) { fprintf(stderr, "drkmsctl unseal-mode set MODE --node-name=NAME\n"); return EXIT_USAGE; }
    q.op = OP_UNSEAL_MODE_SET;
    q.add_text(TAG_NODE_NAME, o.get("node-name"));
    q.add_text(TAG_UNSEAL_MODE, arg);
    return run(o, q, r);
  }
  if(c == "audit") {
    if(sub == "verify") {
      q.op = OP_AUDIT_VERIFY;
      int rc = run(o, q, r, true);
      const Field *n = r.find(TAG_COUNT), *bad = r.find(TAG_AUDIT_SEQ);
      uint32_t lines = 0;
      uint64_t seq = 0;
      if(n) field_u32(*n, lines);
      if(bad) field_u64(*bad, seq);
      if(r.status == ST_OK) printf("audit chain ok: %u lines\n", lines);
      else if(bad) printf("audit chain BROKEN at seq %llu: stop and escalate\n", (unsigned long long)seq);
      return rc;
    }
    if(sub == "tail") {
      int n = to_int(o.get("count"), 20);
      if(n <= 0) return EXIT_USAGE;
      q.op = OP_AUDIT_TAIL;
      q.add_u32(TAG_COUNT, (uint32_t)n);
      int rc = run(o, q, r, true);
      print_list(r);
      return rc;
    }
  }
  fputs(USAGE, stderr);
  return EXIT_USAGE;
}

int main(int argc, char **argv)
{
  for(int i = 1; i < argc; i++) {
    if(!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { fputs(USAGE, stdout); return 0; }
    if(!strcmp(argv[i], "--version")) { printf("drkmsctl %s\n", DRKMS_TOOLS_VERSION); return 0; }
  }
  signal(SIGPIPE, SIG_IGN);
  umask(077);
  Opts o;
  std::string err;
  if(!parse_args(argc, argv, o, err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return EXIT_USAGE; }
  if(!crypto_check(err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return EXIT_USAGE; }
  if(o.has("passphrase-fd")) {
    g_pass_fd = to_int(o.get("passphrase-fd"), -1);
    if(g_pass_fd < 0) { fprintf(stderr, "drkmsctl: bad --passphrase-fd\n"); return EXIT_USAGE; }
  }
  if(o.has("fips") && !fips_on(err)) { fprintf(stderr, "drkmsctl: %s\n", err.c_str()); return EXIT_USAGE; }
  int rc = dispatch(o);
  crypto_cleanup();
  return rc;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
