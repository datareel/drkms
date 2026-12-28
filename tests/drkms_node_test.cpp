// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_node_test.cpp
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

drkms milestone 2 tests over real mutual TLS: a throwaway CA and
certificates (tests/make_test_certs.sh), a key store made with the init
helper, and two local nodes, node-a (store primary) and node-b (store
copy, unsealed by peer). Runs once with the default provider and once in
FIPS mode. Everything lives in ~/tmp/drkms-tests/node-*; no real key or
secret is read.

  drkms_node_test DRKMS_BINARY MAKE_TEST_CERTS_SH

Prints PASS/FAIL lines and "N passed, M failed"; exit 0 when all pass.
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_proto.h"
#include "drkms_msg.h"
#include "drkms_blob.h"
#include "drkms_shamir.h"
#include "drkms_store.h"
#include "drkms_audit.h"
#include "drkms_client.h"
#include "drkms_unseal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/stat.h>

#include <fstream>
#include <sstream>
#include <thread>

using namespace drkms;

static int pass = 0, fail = 0;
static std::string g_bin, g_certs_sh;

static void check(bool ok, const std::string &what)
{
  printf("%s %s\n", ok ? "PASS" : "FAIL", what.c_str());
  fflush(stdout);
  (ok ? pass : fail)++;
}

static void msleep(int ms) { usleep((useconds_t)ms * 1000); }

struct NodeProc {
  std::string name, dir, conf;
  int port = 0;
  pid_t pid = 0;
};

static pid_t spawn(const NodeProc &n, const std::vector<std::string> &env)
{
  pid_t pid = fork();
  if(pid == 0) {
    for(const std::string &e : env) putenv(strdup(e.c_str()));
    int fd = open((n.dir + "/node.log").c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if(fd >= 0) { dup2(fd, 1); dup2(fd, 2); close(fd); }
    // DRKMS_NODE_WRAP (make memcheck): run the node under valgrind; its
    // errors make the node exit 99, which the SIGTERM checks catch
    const char *wrap = getenv("DRKMS_NODE_WRAP");
    if(wrap && *wrap) {
      std::string log = "--log-file=" + n.dir + "/valgrind.%p.log";
      execlp(wrap, wrap, "--error-exitcode=99", "--leak-check=no", "--quiet", log.c_str(),
	     g_bin.c_str(), "-c", n.conf.c_str(), (char *)0);
      _exit(127);
    }
    execl(g_bin.c_str(), g_bin.c_str(), "-c", n.conf.c_str(), (char *)0);
    _exit(127);
  }
  return pid;
}

static int stop(NodeProc &n, int sig = SIGTERM)
{
  if(!n.pid) return -1;
  kill(n.pid, sig);
  int st = 0;
  for(int i = 0; i < 100; i++) {
    if(waitpid(n.pid, &st, WNOHANG) == n.pid) { n.pid = 0; return st; }
    msleep(100);
  }
  kill(n.pid, SIGKILL);
  waitpid(n.pid, &st, 0);
  n.pid = 0;
  return -1;
}

struct Ctx {
  std::string dir;               // the round's folder
  std::string certs;             // dir/certs
  bool fips = false;
  NodeProc a, b;
  int repl_b = 0;
  uint8_t cluster_id[16];
  SecureBuffer mk;
  std::vector<Share> shares;
};

static std::string cf(const Ctx &c, const std::string &n) { return c.certs + "/" + n; }

static bool conn(const Ctx &c, int port, const std::string &who, Client &cl, std::string *err = 0)
{
  std::string e;
  bool ok = cl.connect("127.0.0.1", port, cf(c, "ca.crt"), cf(c, who + ".crt"), cf(c, who + ".key"), 15, e);
  if(err) *err = e;
  return ok;
}

static uint16_t req(Client &cl, Message &q, Message &r)
{
  std::string e;
  r = Message();
  if(!cl.request(q, r, e)) { printf("  (request failed: %s)\n", e.c_str()); return 0xffff; }
  return r.status;
}

static uint16_t simple(Client &cl, uint16_t op, Message *rr = 0)
{
  Message q, r;
  q.op = op;
  uint16_t st = req(cl, q, r);
  if(rr) *rr = r;
  return st;
}

// TLS 1.3: the client's handshake ends before the server checks the client
// certificate, so a refused certificate shows as a connection that the
// server closes (its alert arrives on the first read).
static bool refused(const Ctx &c, int port, const std::string &who)
{
  Client cl;
  if(!conn(c, port, who, cl)) return true;
  Message q, r;
  q.op = OP_HEALTH;
  std::string e;
  return !cl.request(q, r, e);
}

static int node_state(const Ctx &c, int port, const std::string &who = "op1")
{
  Client cl;
  if(!conn(c, port, who, cl)) return -1;
  Message r;
  if(simple(cl, OP_HEALTH, &r) != ST_OK) return -1;
  uint8_t s = 0;
  const Field *f = r.find(TAG_NODE_STATE);
  if(!f || !field_u8(*f, s)) return -1;
  return s;
}

static bool wait_state(const Ctx &c, int port, int want, int seconds)
{
  for(int i = 0; i < seconds * 5; i++) {
    if(node_state(c, port) == want) return true;
    msleep(200);
  }
  return false;
}

static void write_file(const std::string &f, const std::string &s)
{
  std::ofstream o(f);
  o << s;
}

static std::string node_conf(const Ctx &c, const NodeProc &n, bool primary)
{
  std::ostringstream o;
  o << "# drkms test node\n"
    << "node_name " << n.name << "\n"
    << "listen 127.0.0.1:" << n.port << "\n"
    << "cert " << cf(c, n.name + ".crt") << "\nkey " << cf(c, n.name + ".key") << "\nca " << cf(c, "ca.crt") << "\n"
    << "state_dir " << n.dir << "\naudit_log " << n.dir << "/audit.log\naudit_syslog off\n"
    << "max_clients 32\nmax_handshakes 16\nrate_default 60\n"
    << "fips " << (c.fips ? "on" : "off") << "\n";
  if(primary) o << "repl_role primary\nrepl_copy 127.0.0.1:" << c.repl_b << "\n";
  else o << "repl_role copy\nrepl_listen 127.0.0.1:" << c.repl_b << "\nrepl_peer_cn node-a\n"
	 << "peer 127.0.0.1:" << c.a.port << "\npeer_unseal_wait 120\n";
  return o.str();
}

static bool unseal_share(const Ctx &c, int port, const Share &s, uint16_t &st, uint8_t &left)
{
  Client cl;
  std::string e;
  if(!conn(c, port, "op1", cl)) return false;
  return cl.unseal_with_share(s, left, st, e);
}

static bool unseal_k(Ctx &c, int port)
{
  uint16_t st; uint8_t left;
  return unseal_share(c, port, c.shares[0], st, left) && st == ST_OK
    && unseal_share(c, port, c.shares[1], st, left) && st == ST_OK && left == 0;
}

static uint16_t propose_and_approve(const Ctx &c, Message &q, bool expect_pending = true)
{
  Client o1, o2;
  if(!conn(c, c.a.port, "op1", o1) || !conn(c, c.a.port, "op2", o2)) return 0xfffe;
  Message r;
  uint16_t st = req(o1, q, r);
  if(st != ST_PENDING) return expect_pending ? (uint16_t)(0x1000 | st) : st;
  const Field *id = r.find(TAG_CHANGE_ID);
  if(!id) return 0xfffd;
  Message a, ar;
  a.op = OP_APPROVE;
  a.add(TAG_CHANGE_ID, id->value);
  return req(o2, a, ar);
}

static std::string secret_of(const Message &r)
{
  const Field *f = r.find(TAG_SECRET);
  return f ? field_text(*f) : std::string("\x01(none)");
}

static std::string read_file(const std::string &f)
{
  std::ifstream in(f);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

static std::string cert_pem(const Ctx &c, const std::string &n) { return read_file(cf(c, n + ".crt")); }

static Fp cert_fp(const Ctx &c, const std::string &n)
{
  Fp f = {};
  cert_file_fingerprint(cf(c, n + ".crt"), f);
  return f;
}

static bool log_has(const std::string &file, const std::string &a, const std::string &b = "")
{
  std::ifstream in(file);
  std::string line;
  while(std::getline(in, line)) if(line.find(a) != std::string::npos && (b.empty() || line.find(b) != std::string::npos)) return true;
  return false;
}

// ----------------------------------------------------------- //
// One round
// ----------------------------------------------------------- //
static void round(bool fips, int base_port)
{
  Ctx c;
  c.fips = fips;
  const char *home = getenv("HOME");
  c.dir = std::string(home ? home : ".") + "/tmp/drkms-tests/node-" + (fips ? "fips" : "default");
  std::string rm = "rm -rf '" + c.dir + "'";
  if(system(rm.c_str()) != 0) { check(false, "clean the test folder"); return; }
  mkdir((std::string(home ? home : ".") + "/tmp").c_str(), 0700);
  mkdir((std::string(home ? home : ".") + "/tmp/drkms-tests").c_str(), 0700);
  mkdir(c.dir.c_str(), 0700);
  c.certs = c.dir + "/certs";
  std::string mk = "sh '" + g_certs_sh + "' '" + c.certs + "'";
  check(system(mk.c_str()) == 0, "throwaway CA and certificates made");
  std::string tag = fips ? "[fips] " : "[default] ";
  c.a.name = "node-a"; c.a.dir = c.dir + "/node-a"; c.a.port = base_port;
  c.b.name = "node-b"; c.b.dir = c.dir + "/node-b"; c.b.port = base_port + 1;
  c.repl_b = base_port + 2;
  mkdir(c.a.dir.c_str(), 0700);
  mkdir(c.b.dir.c_str(), 0700);
  c.a.conf = c.a.dir + "/drkms.conf";
  c.b.conf = c.b.dir + "/drkms.conf";
  write_file(c.a.conf, node_conf(c, c.a, true));
  write_file(c.b.conf, node_conf(c, c.b, false));

  // The store, made directly by the init helper
  StoreConfig sc;
  sc.root = c.a.dir + "/store"; sc.name = "node-a"; sc.primary = true;
  sc.ca = cf(c, "ca.crt"); sc.cert = cf(c, "node-a.crt"); sc.key = cf(c, "node-a.key");
  sc.copy = "127.0.0.1:" + std::to_string(c.repl_b);
  InitParams ip;
  ip.k = 2; ip.n = 3; ip.approve_k = 2;
  ip.operators = { { "op1", cf(c, "op1.crt") }, { "op2", cf(c, "op2.crt") }, { "op3", cf(c, "op3.crt") } };
  ip.peers = { { "node-a", cf(c, "node-a.crt"), { "127.0.0.1" } },
	       { "node-b", cf(c, "node-b.crt"), { "127.0.0.2" } } };   // wrong address at first
  ip.nodes = { { "node-a", MODE_SHARES }, { "node-b", MODE_PEER_SHARES } };
  std::string err;
  check(store_init(sc, ip, c.cluster_id, c.mk, c.shares, err), tag + "store_init: " + err);
  { struct stat st;
    check(stat(sc.root.c_str(), &st) == 0 && (st.st_mode & 0777) == 0700, tag + "the store folder is mode 700"); }
  { std::string e2; uint8_t cid[16]; SecureBuffer m2; std::vector<Share> s2;
    check(!store_init(sc, ip, cid, m2, s2, e2), tag + "store_init refuses a store that exists"); }

  std::vector<std::string> env = { "DRKMS_TEST_SHARE_TTL=3", "DRKMS_TEST_PEER_LIMIT=3", "DRKMS_TEST_PEER_RETRY=2" };
  c.b.pid = spawn(c.b, env);
  c.a.pid = spawn(c.a, env);
  check(wait_state(c, c.a.port, 0, 30), tag + "node-a up and sealed (Health over mutual TLS 1.3)");
  check(wait_state(c, c.b.port, 0, 60), tag + "node-b (copy) got the store by replication, up and sealed");

  // Sealed node
  {
    Client o;
    conn(c, c.a.port, "op1", o);
    Message q, r;
    Blob fake; Bytes enc;
    uint8_t k32[32] = {1};
    blob_wrap(k32, c.cluster_id, "prod/billing", 1, "host=web1;", (const uint8_t *)"x", 1, fake);
    blob_encode(fake, enc);
    q.op = OP_UNWRAP; q.add(TAG_BLOB, enc);
    check(req(o, q, r) == ST_SEALED, tag + "Unwrap while sealed: status 4");
    Message k; k.op = OP_KEK_CREATE; k.add_text(TAG_KEK_NAME, "prod/billing");
    check(req(o, k, r) == ST_SEALED, tag + "KekCreate while sealed: status 4");
    Message st; st.op = OP_STATUS;
    check(req(o, st, r) == ST_OK && r.find(TAG_SHARES_LEFT), tag + "Status while sealed");
  }
  // Unseal with shares: wrong, one, stale, then two
  {
    uint16_t st; uint8_t left = 9;
    Share bad; bad.x = c.shares[0].x; bad.y.assign(c.shares[0].y.data(), 32); bad.y.data()[3] ^= 1;
    check(unseal_share(c, c.a.port, bad, st, left) && st == ST_UNWRAP_FAILED, tag + "a wrong share refused (6)");
    check(unseal_share(c, c.a.port, c.shares[0], st, left) && st == ST_OK && left == 1, tag + "one share: 1 more needed");
    check(node_state(c, c.a.port) == 0, tag + "still sealed with only 1 share");
    msleep(4000);
    check(unseal_share(c, c.a.port, c.shares[1], st, left) && st == ST_OK && left == 1,
	  tag + "a stale share (older than the expiry) was dropped: still 1 needed");
    check(node_state(c, c.a.port) == 0, tag + "still sealed after a stale share and a new one");
    check(unseal_share(c, c.a.port, c.shares[2], st, left) && st == ST_OK && left == 0, tag + "2 of 3 shares unseal");
    check(node_state(c, c.a.port) == 1, tag + "node-a unsealed");
  }
  // KEKs, policies, clients
  Client o1;
  conn(c, c.a.port, "op1", o1);
  Message q, r;
  q = Message(); q.op = OP_KEK_CREATE; q.add_text(TAG_KEK_NAME, "prod/billing");
  check(req(o1, q, r) == ST_OK, tag + "KekCreate prod/billing");
  q = Message(); q.op = OP_KEK_CREATE; q.add_text(TAG_KEK_NAME, "prod/billing");
  check(req(o1, q, r) == ST_BAD_REQUEST, tag + "KekCreate of an existing KEK refused");
  q = Message(); q.op = OP_POLICY_SET; q.add_text(TAG_POLICY_NAME, "web");
  q.add_text(TAG_POLICY_BODY, "kek prod/*\nop unwrap\nop wrap\ncontext host=web1;\nsource 127.0.0.1\nhours 0-24\nrate 1000\n");
  check(propose_and_approve(c, q) == ST_OK, tag + "PolicySet web: pending (9), applied after a second operator");
  q = Message(); q.op = OP_POLICY_SET; q.add_text(TAG_POLICY_NAME, "faraway");
  q.add_text(TAG_POLICY_BODY, "kek prod/*\nop unwrap\nop wrap\nsource 10.0.0.0/8\n");
  check(propose_and_approve(c, q) == ST_OK, tag + "PolicySet faraway");
  q = Message(); q.op = OP_POLICY_SET; q.add_text(TAG_POLICY_NAME, "slow");
  q.add_text(TAG_POLICY_BODY, "kek prod/*\nop unwrap\nop wrap\nrate 3\n");
  check(propose_and_approve(c, q) == ST_OK, tag + "PolicySet slow");
  {
    // ClientAdd: pending, the proposer cannot approve twice, then applied
    Client o2;
    conn(c, c.a.port, "op2", o2);
    q = Message(); q.op = OP_CLIENT_ADD; q.add_text(TAG_CERT, cert_pem(c, "client1")); q.add_text(TAG_POLICY_NAME, "web");
    check(req(o1, q, r) == ST_PENDING && r.find(TAG_CHANGE_ID), tag + "ClientAdd is gated: status 9 with a change id");
    Bytes change;
    if(r.find(TAG_CHANGE_ID)) change = r.find(TAG_CHANGE_ID)->value;
    Message lp, lr;
    lp.op = OP_LIST_PENDING;
    check(req(o2, lp, lr) == ST_OK && lr.find(TAG_LIST) && field_text(*lr.find(TAG_LIST)).find("ClientAdd") != std::string::npos,
	  tag + "ListPending shows the ClientAdd");
    Message a; a.op = OP_APPROVE; a.add(TAG_CHANGE_ID, change);
    check(req(o1, a, r) == ST_POLICY, tag + "the proposer's own second approval refused");
    check(refused(c, c.a.port, "client1"), tag + "client1 not enrolled yet: refused at the TLS handshake");
    check(req(o2, a, r) == ST_OK, tag + "a second operator approves: ClientAdd applied");
    check(req(o2, a, r) == ST_BAD_REQUEST, tag + "an applied change cannot be approved again");
  }
  q = Message(); q.op = OP_CLIENT_ADD; q.add_text(TAG_CERT, cert_pem(c, "client2")); q.add_text(TAG_POLICY_NAME, "faraway");
  check(propose_and_approve(c, q) == ST_OK, tag + "ClientAdd client2 (policy faraway)");
  q = Message(); q.op = OP_CLIENT_ADD; q.add_text(TAG_CERT, cert_pem(c, "client3")); q.add_text(TAG_POLICY_NAME, "slow");
  check(propose_and_approve(c, q) == ST_OK, tag + "ClientAdd client3 (policy slow)");
  q = Message(); q.op = OP_CLIENT_ADD; q.add_text(TAG_CERT, cert_pem(c, "stranger")); q.add_text(TAG_POLICY_NAME, "web");
  check(req(o1, q, r) == ST_BAD_REQUEST, tag + "ClientAdd of a certificate from another CA refused");
  msleep(300);

  // Wrap and Unwrap as client1
  Client c1;
  check(conn(c, c.a.port, "client1", c1, &err), tag + "client1 connects after enrollment " + err);
  const std::string secret = "throwaway test secret 42";
  Bytes blob;
  q = Message(); q.op = OP_WRAP; q.add_text(TAG_KEK_NAME, "prod/billing"); q.add_text(TAG_CONTEXT, "host=web1;use=test");
  q.add_text(TAG_SECRET, secret);
  check(req(c1, q, r) == ST_OK && r.find(TAG_BLOB), tag + "Wrap as client1");
  if(r.find(TAG_BLOB)) blob = r.find(TAG_BLOB)->value;
  q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
  check(req(c1, q, r) == ST_OK && r.find(TAG_SECRET) && secret_of(r) == secret, tag + "Unwrap round trip");
  {
    Bytes bad = blob; bad[bad.size() - 3] ^= 1;
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, bad);
    check(req(c1, q, r) == ST_UNWRAP_FAILED, tag + "a changed blob: status 6");
    Blob b; blob_decode(blob.data(), blob.size(), b);
    Blob m = b; m.context = "host=web1;use=other"; Bytes e2; blob_encode(m, e2);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, e2);
    check(req(c1, q, r) == ST_UNWRAP_FAILED, tag + "a blob moved to another context: status 6");
    m = b; m.cluster_id[0] ^= 1; blob_encode(m, e2);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, e2);
    check(req(c1, q, r) == ST_UNWRAP_FAILED, tag + "a blob from another cluster: status 6");
    Message rot; rot.op = OP_KEK_ROTATE; rot.add_text(TAG_KEK_NAME, "prod/billing");
    check(req(o1, rot, r) == ST_OK, tag + "KekRotate to v2");
    m = b; m.kek_version = 2; blob_encode(m, e2);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, e2);
    check(req(c1, q, r) == ST_UNWRAP_FAILED, tag + "a blob moved to another KEK version: status 6");
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
    check(req(c1, q, r) == ST_OK, tag + "the v1 blob still unwraps after rotation (decrypt-only)");
    q = Message(); q.op = OP_REWRAP; q.add(TAG_BLOB, blob);
    uint32_t v = 0;
    check(req(c1, q, r) == ST_OK && r.find(TAG_KEK_VERSION) && field_u32(*r.find(TAG_KEK_VERSION), v) && v == 2,
	  tag + "Rewrap to the current version (v2)");
    if(r.find(TAG_BLOB)) {
      Bytes nb = r.find(TAG_BLOB)->value;
      q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, nb);
      check(req(c1, q, r) == ST_OK && secret_of(r) == secret, tag + "the rewrapped blob unwraps");
    }
    m = b; m.kek_version = 9; blob_encode(m, e2);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, e2);
    check(req(c1, q, r) == ST_NOT_FOUND, tag + "a KEK version that does not exist: status 5");
  }
  // Policy refusals
  {
    Message k; k.op = OP_KEK_CREATE; k.add_text(TAG_KEK_NAME, "other/x");
    req(o1, k, r);
    q = Message(); q.op = OP_WRAP; q.add_text(TAG_KEK_NAME, "other/x"); q.add_text(TAG_CONTEXT, "host=web1;"); q.add_text(TAG_SECRET, "s");
    check(req(c1, q, r) == ST_POLICY, tag + "policy: a KEK outside the patterns: status 3");
    q = Message(); q.op = OP_WRAP; q.add_text(TAG_KEK_NAME, "prod/billing"); q.add_text(TAG_CONTEXT, "host=web2;"); q.add_text(TAG_SECRET, "s");
    check(req(c1, q, r) == ST_POLICY, tag + "policy: a context outside the prefixes: status 3");
    Client c2;
    conn(c, c.a.port, "client2", c2);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
    check(req(c2, q, r) == ST_POLICY, tag + "policy: a source address not allowed: status 3");
    Message h; h.op = OP_KEK_LIST;
    check(req(c1, h, r) == ST_NOT_ENROLLED, tag + "a client asking for an operator op: status 2");
  }
  // Rate limit and revoke
  {
    Client c3;
    conn(c, c.a.port, "client3", c3);
    int ok = 0;
    for(int i = 0; i < 3; i++) { q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob); if(req(c3, q, r) == ST_OK) ok++; }
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
    check(ok == 3 && req(c3, q, r) == ST_RATE_LIMITED, tag + "rate 3 per minute: the 4th request gets status 7");
    q = Message(); q.op = OP_CLIENT_REVOKE; q.add(TAG_FINGERPRINT, cert_fp(c, "client3").data(), 32);
    check(req(o1, q, r) == ST_OK, tag + "ClientRevoke client3 (no approval)");
    Message h; h.op = OP_HEALTH;
    check(req(c3, h, r) == ST_NOT_ENROLLED, tag + "the revoked client's next request on its open session: status 2");
    check(refused(c, c.a.port, "client3"), tag + "the revoked client's new connection refused at the handshake");
  }
  // Unenrolled certificates
  {
    check(refused(c, c.a.port, "rogue"), tag + "an unenrolled certificate of the drkms CA refused at the handshake");
    check(refused(c, c.a.port, "stranger"), tag + "a certificate of another CA refused at the handshake");
    check(log_has(c.a.dir + "/audit.log", "handshake_refused"), tag + "refused handshakes are in the audit log");
  }
  // Peer unseal: refused from a wrong address, then allowed
  {
    msleep(3000);
    check(node_state(c, c.b.port) == 0, tag + "node-b stays sealed while its peer address is wrong");
    check(log_has(c.a.dir + "/audit.log", "peer_unseal_asked", "\"status\":3"),
	  tag + "node-a refused node-b's PeerUnseal from a wrong address (3)");
    q = Message(); q.op = OP_PEER_ADD; q.add_text(TAG_CERT, cert_pem(c, "node-b")); q.add_text(TAG_NODE_NAME, "node-b");
    q.add_text(TAG_ADDRESS, "127.0.0.1");
    check(propose_and_approve(c, q) == ST_OK, tag + "PeerAdd fixes node-b's address (gated)");
    check(wait_state(c, c.b.port, 1, 30), tag + "node-b unsealed by peer from the right address");
    check(log_has(c.a.dir + "/audit.log", "peer_unseal_answered") && log_has(c.b.dir + "/audit.log", "\"method\":\"peer"),
	  tag + "peer unseal audited on both nodes");
    // The 60-second limit (shortened for the test): two quick asks as node-b
    Client pb;
    conn(c, c.a.port, "node-b", pb);
    EcKey k; k.generate();
    Message p1; p1.op = OP_PEER_UNSEAL; p1.add(TAG_UNSEAL_PUBKEY, k.pub());
    msleep(3200);
    uint16_t s1 = req(pb, p1, r);
    Message p2; p2.op = OP_PEER_UNSEAL; p2.add(TAG_UNSEAL_PUBKEY, k.pub());
    check(s1 == ST_OK && req(pb, p2, r) == ST_RATE_LIMITED, tag + "a second PeerUnseal within the limit: status 7");
    // The copy serves unwraps from the replicated store and refuses writes
    Client ob;
    conn(c, c.b.port, "op1", ob);
    msleep(2500);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
    check(req(ob, q, r) == ST_OK && secret_of(r) == secret, tag + "node-b unwraps from the replicated store");
    q = Message(); q.op = OP_KEK_CREATE; q.add_text(TAG_KEK_NAME, "prod/new");
    check(req(ob, q, r) == ST_BUSY, tag + "node-b (copy) refuses writes: status 11");
  }
  // A session idle for longer than the 30-second request timeout was closed
  // by node-a while the peer checks ran; the operator connects again
  conn(c, c.a.port, "op1", o1);
  // Lists carry no key material
  {
    Message l; l.op = OP_KEK_LIST;
    check(req(o1, l, r) == ST_OK && r.find(TAG_LIST) && field_text(*r.find(TAG_LIST)).find("decrypt-only") != std::string::npos,
	  tag + "KekList");
    const char *ops[] = { "OperatorList", "PeerList", "ClientList", "PolicyList" };
    uint16_t codes[] = { OP_OPERATOR_LIST, OP_PEER_LIST, OP_CLIENT_LIST, OP_POLICY_LIST };
    for(int i = 0; i < 4; i++) { l = Message(); l.op = codes[i]; check(req(o1, l, r) == ST_OK && r.find(TAG_LIST), tag + ops[i]); }
  }
  // Audit
  {
    Message v; v.op = OP_AUDIT_VERIFY;
    check(req(o1, v, r) == ST_OK, tag + "AuditVerify on node-a");
    Message t; t.op = OP_AUDIT_TAIL; t.add_u32(TAG_COUNT, 5);
    check(req(o1, t, r) == ST_OK && r.find(TAG_LIST), tag + "AuditTail");
    SecureBuffer ak;
    derive_audit_mac_key(c.mk.data(), "node-a", ak);
    std::string copy = c.dir + "/audit-copy.log";
    write_file(copy, read_file(c.a.dir + "/audit.log"));
    uint64_t bad = 0, lines = 0;
    std::string why;
    bool vok = audit_verify(copy, ak.data(), bad, lines, why);
    check(vok && lines > 20, tag + "audit chain verifies offline (" + std::to_string(lines) + " lines) " + why);
    check(log_has(copy, "\"event\":\"anchor\"") && log_has(copy, "\"sealed\":true"), tag + "audit has sealed lines and an anchor");
    std::string text = read_file(copy);
    size_t at = text.find("\"event\":\"op\"");
    if(at != std::string::npos) text.replace(at, 12, "\"event\":\"OP\"");
    write_file(copy, text);
    vok = audit_verify(copy, ak.data(), bad, lines, why);
    check(!vok && bad > 0, tag + "a changed audit line is detected (seq " + std::to_string(bad) + ": " + why + ")");
    std::string text2 = read_file(c.a.dir + "/audit.log");
    size_t nl = text2.find('\n');
    write_file(copy, text2.substr(nl + 1));
    check(!audit_verify(copy, ak.data(), bad, lines, why), tag + "a removed first line is detected");
  }
  // The 30-second request timeout closes an idle session
  {
    Client idle;
    conn(c, c.a.port, "op3", idle);
    check(simple(idle, OP_HEALTH) == ST_OK, tag + "a fresh operator session answers");
    msleep(31500);
    Message h, hr; h.op = OP_HEALTH;
    std::string e;
    check(!idle.request(h, hr, e), tag + "a session idle for over 30 seconds is closed");
  }
  conn(c, c.a.port, "op1", o1);
  conn(c, c.a.port, "client1", c1);
  // Seal
  {
    Message s; s.op = OP_SEAL;
    check(req(o1, s, r) == ST_OK && node_state(c, c.a.port) == 0, tag + "Seal by one operator");
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
    check(req(c1, q, r) == ST_SEALED, tag + "Unwrap after Seal: status 4");
  }
  // kill -9 during a KEK rotation, then restart
  {
    int st = stop(c.a);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, tag + "SIGTERM stops node-a cleanly");
    std::vector<std::string> env2 = env;
    env2.push_back("DRKMS_TEST_ROTATE_PAUSE=5");
    c.a.pid = spawn(c.a, env2);
    check(wait_state(c, c.a.port, 0, 30) && unseal_k(c, c.a.port), tag + "node-a restarted and unsealed");
    std::thread rot([&c]() {
      Client o;
      if(!conn(c, c.a.port, "op1", o)) return;
      Message q2, r2; q2.op = OP_KEK_ROTATE; q2.add_text(TAG_KEK_NAME, "prod/billing");
      std::string e; o.request(q2, r2, e);
    });
    msleep(1500);
    stop(c.a, SIGKILL);
    rot.join();
    c.a.pid = spawn(c.a, env);
    check(wait_state(c, c.a.port, 0, 30), tag + "node-a starts again after kill -9 mid-rotation");
    check(unseal_k(c, c.a.port), tag + "unseal after the crash: every record MAC verifies");
    Client o;
    conn(c, c.a.port, "op1", o);
    Message l; l.op = OP_KEK_LIST;
    std::string list;
    if(req(o, l, r) == ST_OK && r.find(TAG_LIST)) list = field_text(*r.find(TAG_LIST));
    check(list.find("\"version\":2,\"state\":\"active\"") != std::string::npos && list.find("\"version\":3") == std::string::npos,
	  tag + "the interrupted rotation left no trace: v2 still active, no v3");
    Client cc;
    conn(c, c.a.port, "client1", cc);
    q = Message(); q.op = OP_UNWRAP; q.add(TAG_BLOB, blob);
    check(req(cc, q, r) == ST_OK && secret_of(r) == secret, tag + "the blob unwraps after the crash");
    Message rr; rr.op = OP_KEK_ROTATE; rr.add_text(TAG_KEK_NAME, "prod/billing");
    check(req(o, rr, r) == ST_OK, tag + "a rotation after the crash commits (v3)");
  }
  int sa = stop(c.a), sb = stop(c.b);
  check(WIFEXITED(sa) && WEXITSTATUS(sa) == 0 && WIFEXITED(sb) && WEXITSTATUS(sb) == 0, tag + "both nodes stop on SIGTERM");
  check(log_has(c.a.dir + "/audit.log", "\"event\":\"seal\"", "stop"), tag + "stop sealed node-a (audit)");
}

int main(int argc, char **argv)
{
  if(argc < 3) { fprintf(stderr, "usage: drkms_node_test DRKMS_BINARY MAKE_TEST_CERTS_SH\n"); return 1; }
  char rp[4096];
  g_bin = realpath(argv[1], rp) ? rp : argv[1];
  g_certs_sh = realpath(argv[2], rp) ? rp : argv[2];
  signal(SIGPIPE, SIG_IGN);
  std::string err;
  if(!crypto_check(err)) { printf("FAIL %s\n", err.c_str()); return 1; }
  int base = 47310 + (int)(getpid() % 50) * 10;
  printf("drkms milestone 2 node tests (%s, ports from %d)\n", crypto_status().c_str(), base);
  round(false, base);
  if(fips_on(err)) {
    printf("FIPS round: %s\n", crypto_status().c_str());
    round(true, base + 5);
  }
  else printf("NOTE FIPS provider not available, FIPS round skipped: %s\n", err.c_str());
  crypto_cleanup();
  printf("%d passed, %d failed\n", pass, fail);
  return fail ? 1 : 0;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
