// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_server.cpp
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

drkms, the key server (registered service name drkms_server): mutual TLS
1.3 on one listener (gxStreamServer), roles by certificate fingerprint,
the request dispatcher with every op of docs/protocol.md, per-client
policies and rate limits, approvals, unseal by operator shares and by
peer, the key store on gxObjRepl and the audit log.

  drkms [-c /etc/drkms/drkms.conf]

SIGTERM and SIGINT seal (wipe every key) and stop.

Built with DRKMS_TEST_HOOKS (the test build only, never production),
these environment variables shorten timings for the tests:
DRKMS_TEST_SHARE_TTL (share expiry, seconds), DRKMS_TEST_PEER_LIMIT
(peer ask interval on the answering node), DRKMS_TEST_PEER_RETRY (a
sealed node's peer retry), DRKMS_TEST_ROTATE_PAUSE (seconds to wait in
a KEK rotation before its commit, for the kill -9 test).
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_proto.h"
#include "drkms_msg.h"
#include "drkms_blob.h"
#include "drkms_shamir.h"
#include "drkms_unseal.h"
#include "drkms_store.h"
#include "drkms_audit.h"
#include "drkms_conf.h"
#include "drkms_client.h"
#include "drkms_rate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <fnmatch.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <set>
#include <sstream>
#include <thread>

#include <openssl/ssl.h>

#include "gxstream.h"
#include "gxobjrepl.h"

using namespace datareel;

namespace drkms {

static const char *const DRKMS_VERSION = "drkms 2026.112";
static std::atomic<bool> g_stop(false);

static void on_signal(int)
{
  g_stop = true;
}

static uint64_t now_s()
{
  return (uint64_t)time(0);
}

// Milliseconds from a monotonic clock, for the rate limit (drkms_rate.h)
static uint64_t mono_ms()
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static int hook(const char *name, int dflt)
{
#if defined (DRKMS_TEST_HOOKS)
  const char *v = getenv(name);
  if(v && *v) return atoi(v);
#else
  (void)name;
#endif
  return dflt;
}

// ----------------------------------------------------------- //
// Addresses
// ----------------------------------------------------------- //
static std::string normalize_ip(const std::string &ip)
{
  if(ip.compare(0, 7, "::ffff:") == 0 && ip.find('.') != std::string::npos) return ip.substr(7);
  return ip;
}

// ADDR is an address; PATTERN an address or ADDR/BITS
static bool addr_match(const std::string &addr, const std::string &pattern)
{
  std::string pa = pattern;
  int bits = -1;
  size_t sl = pattern.find('/');
  if(sl != std::string::npos) {
    pa = pattern.substr(0, sl);
    std::string b = pattern.substr(sl + 1);
    if(b.empty() || b.size() > 3) return false;
    for(char c : b) if(c < '0' || c > '9') return false;
    bits = atoi(b.c_str());
  }
  unsigned char a[16], p[16];
  size_t len;
  std::string an = normalize_ip(addr), pn = normalize_ip(pa);
  if(inet_pton(AF_INET, an.c_str(), a) == 1 && inet_pton(AF_INET, pn.c_str(), p) == 1) len = 4;
  else if(inet_pton(AF_INET6, an.c_str(), a) == 1 && inet_pton(AF_INET6, pn.c_str(), p) == 1) len = 16;
  else return false;
  if(bits < 0) bits = (int)len * 8;
  if(bits > (int)len * 8) return false;
  for(int i = 0; i < bits; i++) {
    int byte = i / 8, bit = 7 - (i % 8);
    if(((a[byte] >> bit) & 1) != ((p[byte] >> bit) & 1)) return false;
  }
  return true;
}

// ----------------------------------------------------------- //
// Policy text: "kek PATTERN", "op unwrap|wrap", "context PREFIX",
// "source ADDR[/BITS]", "hours START-END" (UTC), "rate N", one per line
// ----------------------------------------------------------- //
static bool parse_policy(const std::string &name, const std::string &text, PolicyRec &p, std::string &why)
{
  p = PolicyRec();
  p.name = name;
  std::istringstream in(text);
  std::string line;
  while(std::getline(in, line)) {
    while(!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
    if(line.empty() || line[0] == '#') continue;
    size_t sp = line.find(' ');
    if(sp == std::string::npos) { why = "no value: " + line; return false; }
    std::string k = line.substr(0, sp), v = line.substr(sp + 1);
    if(k == "kek") {
      if(p.kek_patterns.size() >= MAX_POLICY_ITEMS || v.empty() || v.size() > MAX_KEK_NAME) { why = "kek"; return false; }
      p.kek_patterns.push_back(v);
    }
    else if(k == "op") {
      if(v == "unwrap") p.ops |= POL_UNWRAP;
      else if(v == "wrap") p.ops |= POL_WRAP;
      else { why = "op " + v; return false; }
    }
    else if(k == "context") {
      if(p.ctx_prefixes.size() >= MAX_POLICY_ITEMS || !valid_context(v)) { why = "context"; return false; }
      p.ctx_prefixes.push_back(v);
    }
    else if(k == "source") {
      if(p.sources.size() >= MAX_POLICY_ITEMS || v.size() > 64 || !addr_match(v.substr(0, v.find('/')), v)) { why = "source " + v; return false; }
      p.sources.push_back(v);
    }
    else if(k == "hours") {
      int a, b;
      char dash;
      std::istringstream hs(v);
      if(!(hs >> a >> dash >> b) || dash != '-' || a < 0 || a > 23 || b <= a || b > 24) { why = "hours " + v; return false; }
      p.hour_start = (uint8_t)a; p.hour_end = (uint8_t)b;
    }
    else if(k == "rate") {
      long r = atol(v.c_str());
      if(r < 1 || r > 1000000) { why = "rate " + v; return false; }
      p.rate = (uint32_t)r;
    }
    else { why = "unknown policy key " + k; return false; }
  }
  return true;
}

static std::string jstr(const std::string &s) { return "\"" + json_escape(s) + "\""; }

static const char *kek_state_name(uint8_t s)
{
  switch(s) { case KEK_ACTIVE: return "active"; case KEK_DECRYPT_ONLY: return "decrypt-only";
    case KEK_DISABLED: return "disabled"; case KEK_DESTROYED: return "destroyed"; }
  return "?";
}

static const char *mode_name(uint8_t m)
{
  switch(m) { case MODE_SHARES: return "shares"; case MODE_PEER: return "peer"; case MODE_PEER_SHARES: return "peer,shares"; }
  return "?";
}

static std::string hex_bytes(const uint8_t *p, size_t n)
{
  static const char hx[] = "0123456789abcdef";
  std::string s;
  for(size_t i = 0; i < n; i++) { s += hx[p[i] >> 4]; s += hx[p[i] & 15]; }
  return s;
}

// A policy in full, for policy show and the pending list
static std::string policy_json(const PolicyRec &p)
{
  auto list = [](const std::vector<std::string> &v) {
    std::string a = "[";
    for(auto &x : v) a += (a.size() > 1 ? "," : "") + jstr(x);
    return a + "]";
  };
  std::string ops;
  if(p.ops & POL_UNWRAP) ops = "unwrap";
  if(p.ops & POL_WRAP) ops += ops.empty() ? "wrap" : ",wrap";
  return "{\"name\":" + jstr(p.name) + ",\"keks\":" + list(p.kek_patterns) + ",\"ops\":\"" + ops + "\",\"contexts\":"
    + list(p.ctx_prefixes) + ",\"sources\":" + list(p.sources) + ",\"hours\":\"" + std::to_string(p.hour_start) + "-"
    + std::to_string(p.hour_end) + "\",\"rate\":" + std::to_string(p.rate) + "}";
}

static bool gated_op(uint16_t op)
{
  switch(op) {
    case OP_KEK_DESTROY: case OP_CLIENT_ADD: case OP_POLICY_SET: case OP_OPERATOR_ADD:
    case OP_OPERATOR_REMOVE: case OP_PEER_ADD: case OP_RESHARE: case OP_UNSEAL_MODE_SET:
    case OP_KEK_ENABLE:
      return true;
  }
  return false;
}

static bool write_op(uint16_t op)
{
  switch(op) {
    case OP_KEK_CREATE: case OP_KEK_ROTATE: case OP_KEK_DISABLE: case OP_CLIENT_REVOKE:
    case OP_PROPOSE: case OP_APPROVE: return true;
  }
  return gated_op(op);
}

static bool needs_unsealed(uint16_t op)
{
  switch(op) {
    case OP_HEALTH: case OP_STATUS: case OP_UNSEAL_BEGIN: case OP_UNSEAL_SHARE: case OP_SEAL: return false;
  }
  return true;
}

// ----------------------------------------------------------- //
// The node
// ----------------------------------------------------------- //
enum Role { ROLE_NONE = 0, ROLE_CLIENT, ROLE_OPERATOR, ROLE_PEER, ROLE_REVOKED };

static const char *role_name(Role r)
{
  switch(r) { case ROLE_CLIENT: return "client"; case ROLE_OPERATOR: return "operator"; case ROLE_PEER: return "peer";
    case ROLE_REVOKED: return "revoked"; default: break; }
  return "none";
}

struct Session {
  std::string ip;
  int port = 0;
  Fp fp = {};
  std::string cn;
};

struct Caller {
  Role role = ROLE_NONE;
  ClientRec client;
  OperatorRec op;
  PeerRec peer;
};

struct HeldShare {
  SecureBuffer y;
  uint64_t at = 0;
};

class Node {
public:
  bool start(const NodeConf &c, std::string &err);
  int run();

private:
  // Sessions
  void accept_loop();
  void session(gxSocket client, std::string ip, int port);
  Caller lookup(const Fp &fp);
  bool can_enroll_client(const Fp &fp, uint64_t &id, std::string &why);
  void handle(const Session &s, const Message &q, Message &r);
  bool rebuild_allow_list();
  void refresh_meta();
  void maintenance();
  void pump_loop();
  void peer_unseal_loop();

  // State
  bool sealed();
  void seal(const std::string &why);
  bool finish_unseal(const SecureBuffer &mk, const std::string &method, std::string &why);
  void audit(const Session *s, const Caller *c, const std::string &event, const Message *q, int status,
	     const std::string &reason = "", const std::string &kek = "", int64_t ver = -1,
	     const std::string &ctx = "", const std::string &change = "");

  // Ops
  uint16_t op_status(const Caller &c, Message &r);
  uint16_t op_unseal_begin(Message &r);
  uint16_t op_unseal_share(const Session &s, const Caller &c, const Message &q, Message &r);
  uint16_t op_peer_unseal(const Session &s, const Caller &c, const Message &q, Message &r);
  uint16_t op_unwrap(const Session &s, const Caller &c, const Message &q, Message &r, bool rewrap);
  uint16_t op_wrap(const Session &s, const Caller &c, const Message &q, Message &r);
  uint16_t op_kek(const Caller &c, const Message &q, Message &r);
  uint16_t op_list(const Message &q, Message &r);
  uint16_t op_client_revoke(const Message &q, Message &r);
  uint16_t propose(const Session &s, const Caller &c, const Message &inner, Message &r);
  uint16_t op_approve(const Session &s, const Caller &c, const Message &q, Message &r);
  uint16_t check_gated(const Message &q, std::string &why);
  uint16_t apply_gated(const Message &q, const std::vector<Fp> &approvers, std::string &why);
  uint16_t op_audit(const Message &q, Message &r);
  uint16_t policy_check(const Session &s, const Caller &c, uint8_t need_op, const std::string &kek,
			const std::string &ctx, std::string &why);
  bool current_kek(const std::string &name, KekRec &k, uint16_t &status);
  bool kek_value(const KekRec &k, SecureBuffer &kek);
  void wrote() { { std::lock_guard<std::mutex> g(pump_lock); pump_dirty = true; } pump_cv.notify_all(); }

private:
  NodeConf conf;
  Store store;
  AuditLog alog;
  gxStreamServer server;
  std::shared_mutex allow_lock;     // handshakes shared, allow list rebuild exclusive
  std::set<Fp> allow_now;
  std::mutex write_lock;             // one store transaction at a time

  std::mutex st_lock;                // the seal state below
  bool is_sealed = true;
  SecureBuffer mk, audit_key;
  EcKey unseal_key;
  std::map<uint8_t, HeldShare> held;
  MetaRec meta;
  bool have_meta = false;

  std::mutex rate_lock;
  std::map<Fp, RateWindow> rate;                      // fp -> its last 60 seconds
  std::map<Fp, uint64_t> peer_asked;                  // fp -> time of the last PeerUnseal

  std::atomic<int> sessions{0}, handshakes{0};
  std::mutex pump_lock;
  std::condition_variable pump_cv;
  bool pump_dirty = false;
  std::thread pump_thread, serve_thread, maint_thread, peer_thread;
};

bool Node::start(const NodeConf &c, std::string &err)
{
  conf = c;
  if(!crypto_check(err)) return false;
  if(conf.fips && !fips_on(err)) return false;
  // No core dumps, no ptrace by other users, key memory locked by SecureBuffer
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  struct rlimit rl = {0, 0};
  setrlimit(RLIMIT_CORE, &rl);
  umask(077);
  mkdir(conf.state_dir.c_str(), 0700);

  if(!alog.open(conf.audit_log, conf.node_name, conf.audit_syslog, err)) return false;

  StoreConfig sc;
  sc.root = conf.state_dir + "/store";
  sc.name = conf.node_name;
  sc.ca = conf.ca;
  sc.cert = conf.cert;
  sc.key = conf.key;
  sc.primary = conf.repl_role != "copy";
  if(conf.repl_role == "primary") sc.copy = conf.repl_copy;
  else if(conf.repl_role == "none") sc.copy = "127.0.0.1:" + std::to_string(conf.repl_listen_port); // never pumped
  sc.allow_cn = conf.repl_peer_cn;
  sc.listen_addr = conf.repl_listen_addr;
  sc.listen_port = conf.repl_listen_port;
  sc.log = [](const std::string &) { };
  if(store.open(sc, err) != 0) return false;
  if(!store.primary()) serve_thread = std::thread([this]() { store.repl().Serve(); });
  if(conf.repl_role == "primary") pump_thread = std::thread([this]() { pump_loop(); });

  if(!unseal_key.generate()) { err = "cannot make the unseal key"; return false; }
  AuditEvent e;
  e.event = "start";
  e.reason = std::string(DRKMS_VERSION) + (fips_mode() ? ", FIPS mode" : "") + ", repl " + conf.repl_role;
  alog.write(e);

  // A copy may have no data yet: wait for the first full send
  while(!g_stop) {
    if(store.get_meta(meta)) { have_meta = true; break; }
    if(store.primary()) { err = "the key store is not initialized (" + sc.root + ")"; return false; }
    usleep(200000);
  }
  if(g_stop) return false;

  server.TLS().SetSSLProto(gxSSL_TLSv1_3);
  server.SetClientCAFile(conf.ca);
  if(!rebuild_allow_list()) { err = "the key store has no enrolled certificates"; return false; }
  {
    std::unique_lock<std::shared_mutex> g(allow_lock);
    if(server.Listen(conf.listen_port, conf.cert, conf.key, "", conf.listen_addr) != 0) {
      err = "listen: " + server.Error();
      return false;
    }
    // TLS 1.3 only, the two suites of the spec, no session tickets, no
    // resumption and no 0-RTT
    SSL_CTX *ctx = server.TLS().GetCTX();
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256");
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_early_data(ctx, 0);
  }
  maint_thread = std::thread([this]() { maintenance(); });
  peer_thread = std::thread([this]() { peer_unseal_loop(); });
  return true;
}

bool Node::rebuild_allow_list()
{
  std::vector<Fp> fps = store.enrolled_fingerprints();
  std::set<Fp> s(fps.begin(), fps.end());
  if(s.empty()) return false;
  std::unique_lock<std::shared_mutex> g(allow_lock);
  if(s == allow_now) return true;
  server.ClearClientAllowList();
  for(const Fp &f : s) server.AllowClientFingerprint(fp_hex(f));
  allow_now = s;
  return true;
}

void Node::refresh_meta()
{
  // Reshare changes meta (k, n and the share check values); a copy gets
  // it by replication
  MetaRec m;
  if(!store.get_meta(m)) return;
  std::lock_guard<std::mutex> g(st_lock);
  meta = m;
  have_meta = true;
}

void Node::maintenance()
{
  // A copy gets enrollments by replication: rebuild the allow list from
  // the store every few seconds. Drop shares older than 15 minutes.
  while(!g_stop) {
    for(int i = 0; i < 20 && !g_stop; i++) usleep(100000);
    rebuild_allow_list();
    refresh_meta();
    std::lock_guard<std::mutex> g(st_lock);
    uint64_t ttl = (uint64_t)hook("DRKMS_TEST_SHARE_TTL", 15 * 60);
    for(auto it = held.begin(); it != held.end();) {
      if(now_s() - it->second.at >= ttl) it = held.erase(it);
      else ++it;
    }
  }
}

void Node::pump_loop()
{
  while(!g_stop) {
    {
      std::unique_lock<std::mutex> g(pump_lock);
      pump_cv.wait_for(g, std::chrono::seconds(2), [this]() { return pump_dirty || g_stop.load(); });
      pump_dirty = false;
    }
    if(g_stop) break;
    store.repl().Pump();
  }
}

int Node::run()
{
  std::thread acc([this]() { accept_loop(); });
  while(!g_stop) usleep(100000);
  acc.join();
  seal("stop");
  AuditEvent e;
  e.event = "stop";
  alog.write(e);
  if(!store.primary()) store.repl().Stop();
  pump_cv.notify_all();
  if(pump_thread.joinable()) pump_thread.join();
  if(serve_thread.joinable()) serve_thread.join();
  if(maint_thread.joinable()) maint_thread.join();
  if(peer_thread.joinable()) peer_thread.join();
  for(int i = 0; i < 50 && sessions > 0; i++) usleep(100000);
  server.Close();
  store.close();
  alog.close();
  return 0;
}

void Node::accept_loop()
{
  int lfd = (int)server.Listener().GetSocket();
  while(!g_stop) {
    struct pollfd p = { lfd, POLLIN, 0 };
    int n = poll(&p, 1, 200);
    if(n <= 0) continue;
    gxSocket client = server.Listener().Accept();
    if(!client.IsOpen()) continue;
    std::string ip = normalize_ip(client.PeerIPAddress());
    int port = client.PeerPort();
    if(sessions >= conf.max_clients || handshakes >= conf.max_handshakes) {
      AuditEvent e;
      e.event = "handshake_refused";
      e.src = ip + ":" + std::to_string(port);
      e.reason = "session or handshake limit";
      alog.write(e);
      client.Close();
      continue;
    }
    sessions++;
    handshakes++;
    std::thread(&Node::session, this, std::move(client), ip, port).detach();
  }
}

Caller Node::lookup(const Fp &fp)
{
  Caller c;
  if(store.find_operator(fp, c.op)) { c.role = c.op.state == ITEM_ACTIVE ? ROLE_OPERATOR : ROLE_REVOKED; return c; }
  if(store.find_client(fp, c.client)) { c.role = c.client.usable(now_s()) ? ROLE_CLIENT : ROLE_REVOKED; return c; }
  if(store.find_peer(fp, c.peer)) { c.role = ROLE_PEER; return c; }
  return c;
}

// A new certificate, or a client certificate that was revoked or whose
// timed enrollment ended (ID is then its record, which is written again)
bool Node::can_enroll_client(const Fp &fp, uint64_t &id, std::string &why)
{
  id = 0;
  Caller c = lookup(fp);
  if(c.role == ROLE_NONE) return true;
  ClientRec old;
  if(c.role == ROLE_REVOKED && store.find_client(fp, old, &id)) return true;
  id = 0;
  why = c.role == ROLE_CLIENT ? "the certificate is enrolled already: revoke it first" : "the certificate is enrolled already";
  return false;
}

void Node::session(gxSocket client, std::string ip, int port)
{
  Session s;
  s.ip = ip;
  s.port = port;
  gxStream stream;
  stream.SetMaxBlockSize((gxUINT32)MAX_BODY);
  stream.Connection().SetTimeout(10);           // the handshake
  int hs;
  {
    std::shared_lock<std::shared_mutex> g(allow_lock);
    hs = server.Handshake(stream.Connection(), std::move(client));
  }
  handshakes--;
  if(hs != 0) {
    AuditEvent e;
    e.event = "handshake_refused";
    e.src = ip + ":" + std::to_string(port);
    e.reason = stream.Connection().Error();
    alog.write(e);
    stream.Close();
    sessions--;
    return;
  }
  fp_parse(stream.Connection().PeerFingerprint(), s.fp);
  s.cn = stream.Connection().PeerCN();
  Caller c = lookup(s.fp);
  if(c.role == ROLE_NONE) {
    audit(&s, &c, "handshake_refused", 0, -1, "certificate in no table");
    stream.Close();
    sessions--;
    return;
  }
  stream.Connection().SetTimeout(30);           // each request
  while(!g_stop) {
    gxBlockHeader h;
    if(stream.ReadHeader(h) != 0) break;
    std::vector<unsigned char> buf;
    if(stream.ReadBlock(buf, h) != 0) break;
    Message q, r;
    r.reply = true;
    uint16_t st = msg_decode(buf.data(), buf.size(), false, q);
    if(st != ST_OK) {
      // Echo what can be read of the header
      r.op = OP_HEALTH;
      if(buf.size() >= 8) { uint16_t op = (uint16_t)((buf[6] << 8) | buf[7]); if(op_known(op)) r.op = op; }
      if(buf.size() >= 16) for(int i = 8; i < 16; i++) r.req_id = (r.req_id << 8) | buf[i];
      r.status = ST_BAD_REQUEST;
      audit(&s, &c, "op", 0, ST_BAD_REQUEST, "malformed request");
    }
    else handle(s, q, r);
    Bytes out;
    if(!msg_encode(r, out)) {
      Message e; e.reply = true; e.op = r.op; e.req_id = r.req_id; e.status = ST_INTERNAL;
      msg_encode(e, out);
    }
    if(stream.WriteBlock(out.data(), (int)out.size()) != 0) break;
  }
  stream.Close();
  sessions--;
}

void Node::audit(const Session *s, const Caller *c, const std::string &event, const Message *q, int status,
		 const std::string &reason, const std::string &kek, int64_t ver, const std::string &ctx,
		 const std::string &change)
{
  AuditEvent e;
  e.event = event;
  if(c) e.role = role_name(c->role);
  if(s) {
    e.fp = fp_hex(s->fp);
    e.cn = s->cn;
    e.src = s->ip + ":" + std::to_string(s->port);
  }
  if(q) {
    const char *n = op_name(q->op);
    e.op = n ? n : "?";
    e.req = q->req_id;
    e.has_req = true;
  }
  e.status = status;
  e.reason = reason;
  e.kek = kek;
  e.ver = ver;
  e.ctx = ctx;
  e.change = change;
  alog.write(e);
}

// ----------------------------------------------------------- //
// Seal and unseal
// ----------------------------------------------------------- //
bool Node::sealed()
{
  std::lock_guard<std::mutex> g(st_lock);
  return is_sealed;
}

void Node::seal(const std::string &why)
{
  {
    std::lock_guard<std::mutex> g(st_lock);
    if(is_sealed && mk.empty()) { held.clear(); return; }
    is_sealed = true;
    mk.clear();
    audit_key.clear();
    held.clear();
    unseal_key.generate();
  }
  store.clear_record_key();
  alog.clear_key();
  AuditEvent e;
  e.event = "seal";
  e.reason = why;
  alog.write(e);
}

// Called without st_lock. Checks the MK and every record MAC, then
// unseals.
bool Node::finish_unseal(const SecureBuffer &newmk, const std::string &method, std::string &why)
{
  uint8_t chk[32];
  if(!have_meta && store.get_meta(meta)) have_meta = true;
  if(!have_meta) { why = "no meta record"; return false; }
  if(!mk_check_value(newmk.data(), meta.cluster_id, chk) || !const_time_eq(chk, meta.mk_check, 32)) {
    why = "the MK does not match its check value";
    return false;
  }
  SecureBuffer rk, ak;
  if(!derive_record_mac_key(newmk.data(), rk) || !derive_audit_mac_key(newmk.data(), conf.node_name, ak)) {
    why = "key derivation failed";
    return false;
  }
  std::string bad;
  if(!store.verify_all(rk.data(), bad)) {
    AuditEvent e;
    e.event = "record_mac_failure";
    e.reason = bad;
    alog.write(e);
    why = "record MAC failure: " + bad;
    return false;
  }
  MetaRec m2;
  store.set_record_key(rk.data());
  if(!store.get_meta(m2)) { store.clear_record_key(); why = "meta record unreadable"; return false; }
  {
    std::lock_guard<std::mutex> g(st_lock);
    meta = m2;
    mk.assign(newmk.data(), KEY_LEN);
    audit_key = std::move(ak);
    is_sealed = false;
    held.clear();
    unseal_key.clear();
  }
  alog.set_key(audit_key.data());
  AuditEvent e;
  e.event = "unseal";
  e.method = method;
  alog.write(e);
  return true;
}

uint16_t Node::op_unseal_begin(Message &r)
{
  std::lock_guard<std::mutex> g(st_lock);
  r.add_u8(TAG_NODE_STATE, is_sealed ? 0 : 1);
  r.add_text(TAG_NODE_NAME, conf.node_name);
  if(have_meta) r.add(TAG_CLUSTER_ID, meta.cluster_id, ID_LEN);
  if(!is_sealed) return ST_OK;
  if(!unseal_key.ok() && !unseal_key.generate()) return ST_INTERNAL;
  r.add(TAG_UNSEAL_PUBKEY, unseal_key.pub());
  size_t k = have_meta ? meta.k : 0;
  r.add_u8(TAG_SHARES_LEFT, (uint8_t)(k > held.size() ? k - held.size() : 0));
  return ST_OK;
}

uint16_t Node::op_unseal_share(const Session &s, const Caller &c, const Message &q, Message &r)
{
  const Field *pub = q.find(TAG_UNSEAL_PUBKEY), *pay = q.find(TAG_UNSEAL_PAYLOAD);
  if(!pub || !pay) return ST_BAD_REQUEST;
  SecureBuffer combined;
  {
    std::lock_guard<std::mutex> g(st_lock);
    if(!is_sealed) { r.add_u8(TAG_SHARES_LEFT, 0); return ST_OK; }
    if(!have_meta) return ST_INTERNAL;
    SecureBuffer payload;
    if(!unseal_open(unseal_key, pub->value, meta.cluster_id, conf.node_name, UNSEAL_PURPOSE_SHARE, pay->value, payload)
       || payload.size() != 1 + SHARE_LEN) {
      audit(&s, &c, "share_refused", &q, ST_UNWRAP_FAILED, "share did not open");
      return ST_UNWRAP_FAILED;
    }
    uint8_t x = payload.data()[0];
    uint8_t chk[32];
    if(x < 1 || x > meta.n || !share_check_value(meta.cluster_id, x, payload.data() + 1, chk)
       || !const_time_eq(chk, meta.share_checks[x - 1].data(), 32)) {
      audit(&s, &c, "share_refused", &q, ST_UNWRAP_FAILED, "share check value");
      return ST_UNWRAP_FAILED;
    }
    uint64_t ttl = (uint64_t)hook("DRKMS_TEST_SHARE_TTL", 15 * 60);
    for(auto it = held.begin(); it != held.end();) {
      if(now_s() - it->second.at >= ttl) it = held.erase(it);
      else ++it;
    }
    HeldShare &h = held[x];
    h.y.assign(payload.data() + 1, SHARE_LEN);
    h.at = now_s();
    audit(&s, &c, "share_accepted", &q, ST_OK, "x=" + std::to_string(x));
    if(held.size() < meta.k) {
      r.add_u8(TAG_SHARES_LEFT, (uint8_t)(meta.k - held.size()));
      return ST_OK;
    }
    std::vector<Share> sh;
    for(auto &kv : held) {
      Share one;
      one.x = kv.first;
      one.y.assign(kv.second.y.data(), SHARE_LEN);
      sh.push_back(std::move(one));
    }
    held.clear();
    if(!shamir_combine(sh, combined)) return ST_INTERNAL;
  }
  std::string why;
  if(!finish_unseal(combined, "shares", why)) {
    audit(&s, &c, "unseal_failed", &q, ST_INTERNAL, why);
    return ST_INTERNAL;
  }
  r.add_u8(TAG_SHARES_LEFT, 0);
  return ST_OK;
}

uint16_t Node::op_peer_unseal(const Session &s, const Caller &c, const Message &q, Message &r)
{
  // The answering node: checks the peer, its address, its mode and the
  // 60-second limit, then sends the MK encrypted to the asking node
  const Field *pub = q.find(TAG_UNSEAL_PUBKEY);
  if(!pub) return ST_BAD_REQUEST;
  {
    std::lock_guard<std::mutex> g(rate_lock);
    uint64_t lim = (uint64_t)hook("DRKMS_TEST_PEER_LIMIT", 60);
    auto it = peer_asked.find(s.fp);
    uint64_t t = now_s();
    bool too_soon = it != peer_asked.end() && t - it->second < lim;
    peer_asked[s.fp] = t;
    if(too_soon) { audit(&s, &c, "peer_unseal_asked", &q, ST_RATE_LIMITED, "asked within the limit"); return ST_RATE_LIMITED; }
  }
  bool addr_ok = false;
  for(const std::string &a : c.peer.addrs) if(addr_match(s.ip, a)) addr_ok = true;
  if(!addr_ok) { audit(&s, &c, "peer_unseal_asked", &q, ST_POLICY, "source address not listed for the peer"); return ST_POLICY; }
  NodeCfgRec nc;
  if(!store.find_nodecfg(c.peer.node_name, nc) || !(nc.mode & MODE_PEER)) {
    audit(&s, &c, "peer_unseal_asked", &q, ST_POLICY, "the node's unseal mode does not allow peer unseal");
    return ST_POLICY;
  }
  Bytes sender, ct;
  {
    std::lock_guard<std::mutex> g(st_lock);
    if(is_sealed) return ST_SEALED;
    if(!unseal_seal(pub->value, meta.cluster_id, c.peer.node_name, UNSEAL_PURPOSE_MK, mk.data(), KEY_LEN, sender, ct))
      return ST_BAD_REQUEST;
  }
  r.add(TAG_UNSEAL_PUBKEY, sender);
  r.add(TAG_UNSEAL_PAYLOAD, ct);
  audit(&s, &c, "peer_unseal_answered", &q, ST_OK, "for " + c.peer.node_name);
  return ST_OK;
}

void Node::peer_unseal_loop()
{
  // The asking node: while sealed and its mode allows it, ask each peer
  uint64_t started = now_s();
  bool gave_up = false;
  while(!g_stop) {
    int retry = hook("DRKMS_TEST_PEER_RETRY", 61);
    for(int i = 0; i < retry * 10 && !g_stop; i++) {
      usleep(100000);
      if(i == 9 && now_s() - started < 2) break;   // first try about a second after start
    }
    if(g_stop) break;
    if(!sealed()) { started = now_s(); gave_up = false; continue; }
    NodeCfgRec nc;
    if(conf.peers.empty() || !store.find_nodecfg(conf.node_name, nc) || !(nc.mode & MODE_PEER)) continue;
    if(now_s() - started > (uint64_t)conf.peer_unseal_wait) {
      if(!gave_up) {
	AuditEvent e;
	e.event = "peer_unseal_wait_over";
	e.reason = (nc.mode & MODE_SHARES) ? "waiting for operators" : "no peer answered";
	alog.write(e);
	gave_up = true;
      }
      continue;
    }
    for(const std::string &p : conf.peers) {
      if(!sealed() || g_stop) break;
      std::string host, err;
      int port;
      if(!split_host_port(p, host, port)) continue;
      Bytes mypub;
      uint8_t cid[16];
      {
	std::lock_guard<std::mutex> g(st_lock);
	if(!unseal_key.ok() && !unseal_key.generate()) continue;
	mypub = unseal_key.pub();
	memcpy(cid, meta.cluster_id, 16);
      }
      Client cl;
      Message q, r;
      q.op = OP_PEER_UNSEAL;
      q.add(TAG_UNSEAL_PUBKEY, mypub);
      q.add_text(TAG_NODE_NAME, conf.node_name);
      AuditEvent e;
      e.event = "peer_unseal_ask";
      e.src = p;
      if(!cl.connect(host, port, conf.ca, conf.cert, conf.key, 10, err) || !cl.request(q, r, err)) {
	e.reason = err;
	alog.write(e);
	continue;
      }
      e.status = r.status;
      const Field *spub = r.find(TAG_UNSEAL_PUBKEY), *pay = r.find(TAG_UNSEAL_PAYLOAD);
      if(r.status != ST_OK || !spub || !pay) { alog.write(e); continue; }
      SecureBuffer newmk;
      bool opened;
      {
	std::lock_guard<std::mutex> g(st_lock);
	opened = unseal_open(unseal_key, spub->value, cid, conf.node_name, UNSEAL_PURPOSE_MK, pay->value, newmk)
	  && newmk.size() == KEY_LEN;
      }
      if(!opened) { e.reason = "the answer did not open"; alog.write(e); continue; }
      alog.write(e);
      std::string why;
      if(!finish_unseal(newmk, "peer " + p, why)) {
	AuditEvent f;
	f.event = "unseal_failed";
	f.reason = why;
	alog.write(f);
      }
    }
  }
}

// ----------------------------------------------------------- //
// Dispatcher
// ----------------------------------------------------------- //
void Node::handle(const Session &s, const Message &q, Message &r)
{
  r.reply = true;
  r.op = q.op;
  r.req_id = q.req_id;
  // Roles are checked again on every request, so a revoke works at once
  Caller c = lookup(s.fp);
  uint16_t st = ST_OK;
  bool allowed = false;
  switch(q.op) {
    case OP_HEALTH: allowed = c.role == ROLE_CLIENT || c.role == ROLE_OPERATOR || c.role == ROLE_PEER; break;
    case OP_UNWRAP: case OP_WRAP: case OP_REWRAP: allowed = c.role == ROLE_CLIENT || c.role == ROLE_OPERATOR; break;
    case OP_UNSEAL_BEGIN: allowed = c.role == ROLE_OPERATOR || c.role == ROLE_PEER; break;
    case OP_PEER_UNSEAL: allowed = c.role == ROLE_PEER; break;
    default: allowed = c.role == ROLE_OPERATOR; break;
  }
  if(!allowed) st = ST_NOT_ENROLLED;
  else if(needs_unsealed(q.op) && q.op != OP_PEER_UNSEAL && sealed()) st = ST_SEALED;
  else if(write_op(q.op) && !store.primary()) st = ST_BUSY;
  if(st != ST_OK) {
    r.status = st;
    audit(&s, &c, "op", &q, st);
    return;
  }
  std::string why;
  switch(q.op) {
    case OP_HEALTH:
      r.add_u8(TAG_NODE_STATE, sealed() ? 0 : 1);
      r.add_text(TAG_SERVER_VERSION, DRKMS_VERSION);
      break;
    case OP_STATUS: st = op_status(c, r); break;
    case OP_SEAL: seal("operator " + c.op.name); break;
    case OP_UNSEAL_BEGIN: st = op_unseal_begin(r); break;
    case OP_UNSEAL_SHARE: st = op_unseal_share(s, c, q, r); r.status = st; return;   // audited inside
    case OP_PEER_UNSEAL: st = op_peer_unseal(s, c, q, r); r.status = st; return;
    case OP_UNWRAP: st = op_unwrap(s, c, q, r, false); r.status = st; return;
    case OP_REWRAP: st = op_unwrap(s, c, q, r, true); r.status = st; return;
    case OP_WRAP: st = op_wrap(s, c, q, r); r.status = st; return;
    case OP_KEK_CREATE: case OP_KEK_ROTATE: case OP_KEK_DISABLE: st = op_kek(c, q, r); break;
    case OP_CLIENT_REVOKE: st = op_client_revoke(q, r); break;
    case OP_KEK_LIST: case OP_CLIENT_LIST: case OP_POLICY_LIST: case OP_OPERATOR_LIST: case OP_PEER_LIST:
    case OP_LIST_PENDING:
      st = op_list(q, r); break;
    case OP_PROPOSE: {
      const Field *ob = q.find(TAG_OP_BODY);
      Message inner;
      if(!ob || msg_decode(ob->value.data(), ob->value.size(), false, inner) != ST_OK || !gated_op(inner.op)) {
	st = ST_BAD_REQUEST;
	break;
      }
      st = propose(s, c, inner, r);
      r.status = st;
      return;
    }
    case OP_APPROVE: st = op_approve(s, c, q, r); r.status = st; return;
    case OP_AUDIT_VERIFY: case OP_AUDIT_TAIL: st = op_audit(q, r); break;
    default:
      if(gated_op(q.op)) { st = propose(s, c, q, r); r.status = st; return; }
      st = ST_BAD_REQUEST;
  }
  r.status = st;
  std::string kek;
  int64_t ver = -1;
  const Field *f = q.find(TAG_KEK_NAME);
  if(f) kek = field_text(*f);
  f = q.find(TAG_KEK_VERSION);
  uint32_t v;
  if(f && field_u32(*f, v)) ver = v;
  audit(&s, &c, "op", &q, st, "", kek, ver);
}

uint16_t Node::op_status(const Caller &, Message &r)
{
  std::lock_guard<std::mutex> g(st_lock);
  r.add_u8(TAG_NODE_STATE, is_sealed ? 0 : 1);
  r.add_text(TAG_NODE_NAME, conf.node_name);
  size_t k = have_meta ? meta.k : 0;
  r.add_u8(TAG_SHARES_LEFT, (uint8_t)(is_sealed && k > held.size() ? k - held.size() : 0));
  std::string m = "repl " + conf.repl_role + ", store " + (store.primary() ? "primary" : "copy")
    + ", fips " + (fips_mode() ? "on" : "off") + ", audit seq " + std::to_string(alog.last_seq());
  r.add_text(TAG_MESSAGE, m);
  r.add_text(TAG_SERVER_VERSION, DRKMS_VERSION);
  return ST_OK;
}

// ----------------------------------------------------------- //
// Policy
// ----------------------------------------------------------- //
uint16_t Node::policy_check(const Session &s, const Caller &c, uint8_t need_op, const std::string &kek,
			    const std::string &ctx, std::string &why)
{
  if(c.role == ROLE_OPERATOR) return ST_OK;
  PolicyRec p;
  if(!store.find_policy(c.client.policy, p)) { why = "no policy " + c.client.policy; return ST_POLICY; }
  if(!(p.ops & need_op)) { why = "op not allowed"; return ST_POLICY; }
  bool kok = false;
  for(const std::string &pat : p.kek_patterns) if(fnmatch(pat.c_str(), kek.c_str(), 0) == 0) kok = true;
  if(!kok) { why = "KEK not allowed"; return ST_POLICY; }
  if(!p.ctx_prefixes.empty()) {
    bool cok = false;
    for(const std::string &pre : p.ctx_prefixes) if(ctx.compare(0, pre.size(), pre) == 0) cok = true;
    if(!cok) { why = "context not allowed"; return ST_POLICY; }
  }
  if(!p.sources.empty()) {
    bool sok = false;
    for(const std::string &a : p.sources) if(addr_match(s.ip, a)) sok = true;
    if(!sok) { why = "source address not allowed"; return ST_POLICY; }
  }
  time_t t = time(0);
  struct tm tm;
  gmtime_r(&t, &tm);
  if(tm.tm_hour < p.hour_start || tm.tm_hour >= p.hour_end) { why = "outside the policy hours (UTC)"; return ST_POLICY; }
  uint32_t lim = p.rate ? p.rate : (uint32_t)conf.rate_default;
  {
    std::lock_guard<std::mutex> g(rate_lock);
    uint64_t now = mono_ms();
    // Drop the windows of clients idle for a minute, so the map stays small
    for(auto it = rate.begin(); it != rate.end(); ) {
      if(it->first != s.fp && it->second.idle(now)) it = rate.erase(it); else ++it;
    }
    if(!rate[s.fp].allow(now, lim)) { why = "rate limit"; return ST_RATE_LIMITED; }
  }
  return ST_OK;
}

bool Node::kek_value(const KekRec &k, SecureBuffer &kek)
{
  std::lock_guard<std::mutex> g(st_lock);
  if(is_sealed) return false;
  return unseal_kek(mk.data(), k.name, k.version, k.sealed, kek);
}

bool Node::current_kek(const std::string &name, KekRec &k, uint16_t &status)
{
  auto vs = store.kek_versions(name);
  bool any_disabled = false;
  for(auto it = vs.rbegin(); it != vs.rend(); ++it) {
    if(it->second.state == KEK_ACTIVE) { k = it->second; return true; }
    if(it->second.state == KEK_DISABLED) any_disabled = true;
  }
  status = any_disabled ? ST_DISABLED : ST_NOT_FOUND;
  return false;
}

uint16_t Node::op_unwrap(const Session &s, const Caller &c, const Message &q, Message &r, bool rewrap)
{
  const Field *bf = q.find(TAG_BLOB);
  if(!bf) { audit(&s, &c, "op", &q, ST_BAD_REQUEST); return ST_BAD_REQUEST; }
  Blob b;
  if(!blob_decode(bf->value.data(), bf->value.size(), b)) { audit(&s, &c, "op", &q, ST_BAD_REQUEST); return ST_BAD_REQUEST; }
  auto done = [&](uint16_t st, const std::string &why) {
    audit(&s, &c, "op", &q, st, why, b.kek_name, b.kek_version, b.context);
    return st;
  };
  std::string why;
  uint16_t st = policy_check(s, c, POL_UNWRAP, b.kek_name, b.context, why);
  if(st != ST_OK) return done(st, why);
  {
    std::lock_guard<std::mutex> g(st_lock);
    if(memcmp(b.cluster_id, meta.cluster_id, ID_LEN) != 0) st = ST_UNWRAP_FAILED;
  }
  if(st != ST_OK) return done(st, "");
  KekRec k;
  if(!store.find_kek(b.kek_name, b.kek_version, k) || k.state == KEK_DESTROYED) return done(ST_NOT_FOUND, "");
  if(k.state == KEK_DISABLED) return done(ST_DISABLED, "");
  SecureBuffer kv, secret;
  if(!kek_value(k, kv)) return done(sealed() ? ST_SEALED : ST_INTERNAL, "");
  if(!blob_unwrap(kv.data(), b, secret)) return done(ST_UNWRAP_FAILED, "");
  if(!rewrap) {
    r.add(TAG_SECRET, secret.data(), secret.size());
    return done(ST_OK, "");
  }
  KekRec cur;
  uint16_t cst;
  if(!current_kek(b.kek_name, cur, cst)) return done(cst, "no current version");
  SecureBuffer ckv;
  Blob nb;
  Bytes enc;
  if(!kek_value(cur, ckv) || !blob_wrap(ckv.data(), b.cluster_id, b.kek_name, cur.version, b.context, secret.data(),
				       secret.size(), nb) || !blob_encode(nb, enc)) return done(ST_INTERNAL, "");
  r.add(TAG_BLOB, enc);
  r.add_u32(TAG_KEK_VERSION, cur.version);
  return done(ST_OK, "rewrapped to v" + std::to_string(cur.version));
}

uint16_t Node::op_wrap(const Session &s, const Caller &c, const Message &q, Message &r)
{
  const Field *nf = q.find(TAG_KEK_NAME), *cf = q.find(TAG_CONTEXT), *sf = q.find(TAG_SECRET);
  if(!nf || !sf) { audit(&s, &c, "op", &q, ST_BAD_REQUEST); return ST_BAD_REQUEST; }
  std::string name = field_text(*nf), ctx = cf ? field_text(*cf) : "";
  std::string why;
  uint16_t st = policy_check(s, c, POL_WRAP, name, ctx, why);
  KekRec k;
  if(st == ST_OK && !current_kek(name, k, st)) { }
  if(st != ST_OK) { audit(&s, &c, "op", &q, st, why, name, -1, ctx); return st; }
  SecureBuffer kv;
  Blob b;
  Bytes enc;
  uint8_t cid[16];
  { std::lock_guard<std::mutex> g(st_lock); memcpy(cid, meta.cluster_id, 16); }
  if(!kek_value(k, kv) || !blob_wrap(kv.data(), cid, name, k.version, ctx, sf->value.data(), sf->value.size(), b)
     || !blob_encode(b, enc)) st = ST_INTERNAL;
  else {
    r.add(TAG_BLOB, enc);
    r.add_u32(TAG_KEK_VERSION, k.version);
  }
  audit(&s, &c, "op", &q, st, "", name, k.version, ctx);
  return st;
}

// ----------------------------------------------------------- //
// KEKs, clients, lists
// ----------------------------------------------------------- //
uint16_t Node::op_kek(const Caller &c, const Message &q, Message &r)
{
  const Field *nf = q.find(TAG_KEK_NAME);
  if(!nf) return ST_BAD_REQUEST;
  std::string name = field_text(*nf);
  std::lock_guard<std::mutex> w(write_lock);
  auto vs = store.kek_versions(name);
  if(q.op == OP_KEK_DISABLE) {
    const Field *vf = q.find(TAG_KEK_VERSION);
    uint32_t only = 0;
    if(vf) field_u32(*vf, only);
    if(vs.empty()) return ST_NOT_FOUND;
    if(!store.begin()) return ST_INTERNAL;
    bool any = false;
    for(auto &kv : vs) {
      if(vf && kv.second.version != only) continue;
      if(kv.second.state == KEK_DESTROYED) continue;
      kv.second.state = KEK_DISABLED;
      if(!store.put_kek(kv.first, kv.second)) { store.rollback(); return ST_INTERNAL; }
      any = true;
    }
    if(!any) { store.rollback(); return ST_NOT_FOUND; }
    if(!store.commit()) return ST_INTERNAL;
    wrote();
    return ST_OK;
  }
  if(q.op == OP_KEK_CREATE && !vs.empty()) { r.add_text(TAG_MESSAGE, "the KEK exists: rotate it"); return ST_BAD_REQUEST; }
  if(q.op == OP_KEK_ROTATE && vs.empty()) return ST_NOT_FOUND;
  KekRec k;
  k.name = name;
  k.version = vs.empty() ? 1 : vs.back().second.version + 1;
  k.state = KEK_ACTIVE;
  k.created = now_s();
  k.created_by = c.op.fp;
  SecureBuffer value;
  if(!value.alloc(KEY_LEN) || !random_bytes(value.data(), KEY_LEN)) return ST_INTERNAL;
  {
    std::lock_guard<std::mutex> g(st_lock);
    if(is_sealed || !seal_kek(mk.data(), name, k.version, value.data(), k.sealed)) return ST_SEALED;
  }
  if(!store.begin()) return ST_INTERNAL;
  bool ok = true;
  for(auto &kv : vs) {
    if(kv.second.state == KEK_ACTIVE) {
      kv.second.state = KEK_DECRYPT_ONLY;
      ok = ok && store.put_kek(kv.first, kv.second);
    }
  }
  ok = ok && store.put_kek(0, k);
  if(!ok) { store.rollback(); return ST_INTERNAL; }
  int pause = hook("DRKMS_TEST_ROTATE_PAUSE", 0);
  if(pause > 0 && q.op == OP_KEK_ROTATE) sleep((unsigned)pause);
  if(!store.commit()) return ST_INTERNAL;
  wrote();
  r.add_u32(TAG_KEK_VERSION, k.version);
  return ST_OK;
}

uint16_t Node::op_client_revoke(const Message &q, Message &)
{
  const Field *ff = q.find(TAG_FINGERPRINT);
  if(!ff) return ST_BAD_REQUEST;
  Fp fp;
  memcpy(fp.data(), ff->value.data(), 32);
  std::lock_guard<std::mutex> w(write_lock);
  ClientRec cr;
  uint64_t id;
  if(!store.find_client(fp, cr, &id)) return ST_NOT_FOUND;
  cr.state = ITEM_REVOKED;
  if(!store.begin()) return ST_INTERNAL;
  if(!store.put_client(id, cr)) { store.rollback(); return ST_INTERNAL; }
  if(!store.commit()) return ST_INTERNAL;
  wrote();
  rebuild_allow_list();
  return ST_OK;
}

static std::string pending_detail(const PendingRec &p);   // below, with the approvals

uint16_t Node::op_list(const Message &q, Message &r)
{
  std::string j = "[";
  auto sep = [&]() { if(j.size() > 1) j += ","; };
  switch(q.op) {
    case OP_KEK_LIST:
      for(auto &k : store.list_keks()) {
	sep();
	j += "{\"name\":" + jstr(k.name) + ",\"version\":" + std::to_string(k.version) + ",\"state\":\""
	  + kek_state_name(k.state) + "\",\"created\":" + std::to_string(k.created) + "}";
      }
      break;
    case OP_CLIENT_LIST:
      for(auto &c : store.list_clients()) {
	sep();
	j += "{\"fp\":\"" + fp_hex(c.fp) + "\",\"cn\":" + jstr(c.cn) + ",\"state\":\""
	  + (c.state != ITEM_ACTIVE ? "revoked" : (c.usable(now_s()) ? "active" : "expired")) + "\",\"policy\":" + jstr(c.policy)
	  + (c.expires ? ",\"expires\":" + std::to_string(c.expires) : "") + "}";
      }
      break;
    case OP_POLICY_LIST: {
      // With a name: that policy in full (drkmsctl policy show)
      const Field *pn = q.find(TAG_POLICY_NAME);
      if(pn) {
	PolicyRec p;
	if(!store.find_policy(field_text(*pn), p)) return ST_NOT_FOUND;
	j += policy_json(p);
	break;
      }
      for(auto &p : store.list_policies()) {
	sep();
	j += "{\"name\":" + jstr(p.name) + ",\"ops\":" + std::to_string(p.ops) + ",\"hours\":\""
	  + std::to_string(p.hour_start) + "-" + std::to_string(p.hour_end) + "\",\"rate\":" + std::to_string(p.rate) + "}";
      }
      break;
    }
    case OP_OPERATOR_LIST:
      for(auto &o : store.list_operators()) {
	sep();
	j += "{\"fp\":\"" + fp_hex(o.fp) + "\",\"name\":" + jstr(o.name) + ",\"state\":\""
	  + (o.state == ITEM_ACTIVE ? "active" : "removed") + "\"}";
      }
      break;
    case OP_PEER_LIST:
      for(auto &p : store.list_peers()) {
	sep();
	std::string a;
	for(auto &x : p.addrs) a += (a.empty() ? "" : ",") + x;
	NodeCfgRec nc;
	std::string mode = store.find_nodecfg(p.node_name, nc) ? mode_name(nc.mode) : "";
	j += "{\"fp\":\"" + fp_hex(p.fp) + "\",\"node\":" + jstr(p.node_name) + ",\"addrs\":" + jstr(a)
	  + ",\"mode\":" + jstr(mode) + "}";
      }
      break;
    case OP_LIST_PENDING:
      for(auto &p : store.list_pending()) {
	if(p.state != PENDING_OPEN || now_s() > p.expires) continue;
	sep();
	const char *n = op_name(p.op);
	j += "{\"change\":\"" + hex_bytes(p.change_id, 16) + "\",\"op\":" + jstr(n ? n : "?") + ",\"approvals\":"
	  + std::to_string(p.approvals.size()) + ",\"expires\":" + std::to_string(p.expires) + pending_detail(p) + "}";
      }
      break;
  }
  j += "]";
  if(j.size() > 60 * 1024) { r.add_text(TAG_MESSAGE, "list too long"); return ST_INTERNAL; }
  r.add_text(TAG_LIST, j);
  return ST_OK;
}

uint16_t Node::op_audit(const Message &q, Message &r)
{
  if(q.op == OP_AUDIT_TAIL) {
    uint32_t n = 20;
    const Field *f = q.find(TAG_COUNT);
    if(f) field_u32(*f, n);
    if(n > 200) n = 200;
    std::vector<std::string> lines = audit_tail(alog.path(), n);
    std::string j = "[";
    for(size_t i = 0; i < lines.size(); i++) {
      if(j.size() + lines[i].size() > 60 * 1024 - 2) break;
      if(i) j += ",";
      j += lines[i];
    }
    j += "]";
    r.add_text(TAG_LIST, j);
    return ST_OK;
  }
  SecureBuffer k;
  {
    std::lock_guard<std::mutex> g(st_lock);
    if(audit_key.empty()) return ST_SEALED;
    k.assign(audit_key.data(), KEY_LEN);
  }
  uint64_t bad = 0, lines = 0;
  std::string why;
  bool ok = audit_verify(alog.path(), k.data(), bad, lines, why);
  r.add_u32(TAG_COUNT, (uint32_t)lines);
  if(ok) return ST_OK;
  r.add_u64(TAG_AUDIT_SEQ, bad);
  r.add_text(TAG_MESSAGE, why.substr(0, 1024));
  return ST_INTERNAL;
}

// ----------------------------------------------------------- //
// Approvals
// ----------------------------------------------------------- //
static bool cert_field(const Message &q, std::string &pem, Fp &fp, std::string &cn)
{
  const Field *f = q.find(TAG_CERT);
  if(!f) return false;
  pem.assign((const char *)f->value.data(), f->value.size());
  return cert_fingerprint(pem, fp, &cn);
}

// What a pending change does, so the second operator sees what they
// approve: ,"key":value pairs for the pending list
static std::string pending_detail(const PendingRec &p)
{
  Message q;
  if(msg_decode(p.body.data(), p.body.size(), false, q) != ST_OK) return "";
  std::string j, pem, cn;
  Fp fp;
  if(cert_field(q, pem, fp, cn)) j += ",\"cn\":" + jstr(cn) + ",\"fp\":\"" + fp_hex(fp) + "\"";
  else if(q.find(TAG_FINGERPRINT)) j += ",\"fp\":\"" + hex_bytes(q.find(TAG_FINGERPRINT)->value.data(), 32) + "\"";
  static const struct { uint16_t tag; const char *name; } texts[] = {
    { TAG_KEK_NAME, "kek" }, { TAG_POLICY_NAME, "policy" }, { TAG_OPERATOR_NAME, "operator" },
    { TAG_NODE_NAME, "node" }, { TAG_ADDRESS, "address" }, { TAG_UNSEAL_MODE, "mode" } };
  for(auto &t : texts) if(q.find(t.tag)) j += std::string(",\"") + t.name + "\":" + jstr(field_text(*q.find(t.tag)));
  uint32_t v;
  if(q.find(TAG_KEK_VERSION) && field_u32(*q.find(TAG_KEK_VERSION), v)) j += ",\"version\":" + std::to_string(v);
  if(q.find(TAG_LIFETIME) && field_u32(*q.find(TAG_LIFETIME), v)) j += ",\"for_seconds\":" + std::to_string(v);
  PolicyRec pol;
  std::string why;
  if(q.op == OP_POLICY_SET && q.find(TAG_POLICY_NAME) && q.find(TAG_POLICY_BODY)
     && parse_policy(field_text(*q.find(TAG_POLICY_NAME)), field_text(*q.find(TAG_POLICY_BODY)), pol, why)) {
    j += ",\"set\":" + policy_json(pol);
  }
  return j;
}

uint16_t Node::check_gated(const Message &q, std::string &why)
{
  // Checks a gated request before it is proposed, so a bad one is never
  // pending. apply_gated() checks again when it runs.
  std::string pem, cn;
  Fp fp;
  switch(q.op) {
    case OP_KEK_DESTROY:
      if(!q.find(TAG_KEK_NAME) || !q.find(TAG_KEK_VERSION)) return ST_BAD_REQUEST;
      return ST_OK;
    case OP_KEK_ENABLE:
      if(!q.find(TAG_KEK_NAME)) return ST_BAD_REQUEST;
      return ST_OK;
    case OP_CLIENT_ADD: case OP_OPERATOR_ADD: case OP_PEER_ADD: {
      if(!cert_field(q, pem, fp, cn)) { why = "no certificate"; return ST_BAD_REQUEST; }
      if(!cert_signed_by(pem, conf.ca, why)) { why = "certificate not from the drkms CA: " + why; return ST_BAD_REQUEST; }
      if(q.op == OP_CLIENT_ADD && !q.find(TAG_POLICY_NAME)) return ST_BAD_REQUEST;
      if(q.op == OP_OPERATOR_ADD && !q.find(TAG_OPERATOR_NAME)) return ST_BAD_REQUEST;
      if(q.op == OP_PEER_ADD && (!q.find(TAG_NODE_NAME) || !q.find(TAG_ADDRESS))) return ST_BAD_REQUEST;
      uint64_t id;
      if(q.op == OP_CLIENT_ADD) return can_enroll_client(fp, id, why) ? ST_OK : ST_BAD_REQUEST;
      Caller c = lookup(fp);
      bool same_table = (q.op == OP_PEER_ADD && c.role == ROLE_PEER);
      if(c.role != ROLE_NONE && !same_table) { why = "the certificate is enrolled already"; return ST_BAD_REQUEST; }
      return ST_OK;
    }
    case OP_POLICY_SET: {
      const Field *n = q.find(TAG_POLICY_NAME), *b = q.find(TAG_POLICY_BODY);
      PolicyRec p;
      if(!n || !b || !parse_policy(field_text(*n), field_text(*b), p, why)) return ST_BAD_REQUEST;
      return ST_OK;
    }
    case OP_OPERATOR_REMOVE:
      if(!q.find(TAG_FINGERPRINT)) return ST_BAD_REQUEST;
      return ST_OK;
    case OP_UNSEAL_MODE_SET:
      if(!q.find(TAG_NODE_NAME) || !q.find(TAG_UNSEAL_MODE)) return ST_BAD_REQUEST;
      return ST_OK;
    case OP_RESHARE: {
      // New shares of the same MK, made by drkmsctl from k old shares; the
      // MK check value proves drkmsctl rebuilt the right MK
      const Field *f = q.find(TAG_RESHARE);
      if(!f) return ST_BAD_REQUEST;
      std::lock_guard<std::mutex> g(st_lock);
      if(!have_meta || !const_time_eq(f->value.data() + 2, meta.mk_check, 32)) {
	why = "the MK check value does not match this cluster";
	return ST_UNWRAP_FAILED;
      }
      if(f->value[0] < 2) { why = "k must be 2 or more"; return ST_BAD_REQUEST; }
      return ST_OK;
    }
  }
  return ST_BAD_REQUEST;
}

uint16_t Node::apply_gated(const Message &q, const std::vector<Fp> &approvers, std::string &why)
{
  // Under write_lock, inside begin(); the caller commits
  std::string pem, cn;
  Fp fp;
  switch(q.op) {
    case OP_KEK_DESTROY: {
      uint32_t v = 0;
      field_u32(*q.find(TAG_KEK_VERSION), v);
      KekRec k;
      uint64_t id;
      if(!store.find_kek(field_text(*q.find(TAG_KEK_NAME)), v, k, &id)) return ST_NOT_FOUND;
      k.state = KEK_DESTROYED;
      k.sealed.clear();
      return store.put_kek(id, k) ? ST_OK : ST_INTERNAL;
    }
    case OP_KEK_ENABLE: {
      // Undoes a disable: the newest version is active again, an older one
      // unwraps only
      uint32_t only = 0;
      const Field *vf = q.find(TAG_KEK_VERSION);
      if(vf) field_u32(*vf, only);
      auto vs = store.kek_versions(field_text(*q.find(TAG_KEK_NAME)));
      bool any = false;
      for(auto &kv : vs) {
	if((vf && kv.second.version != only) || kv.second.state != KEK_DISABLED) continue;
	kv.second.state = kv.second.version == vs.back().second.version ? KEK_ACTIVE : KEK_DECRYPT_ONLY;
	if(!store.put_kek(kv.first, kv.second)) return ST_INTERNAL;
	any = true;
      }
      if(!any) { why = "no disabled version"; return ST_NOT_FOUND; }
      return ST_OK;
    }
    case OP_CLIENT_ADD: {
      cert_field(q, pem, fp, cn);
      std::string pol = field_text(*q.find(TAG_POLICY_NAME));
      PolicyRec p;
      if(!store.find_policy(pol, p)) { why = "no policy " + pol; return ST_NOT_FOUND; }
      uint64_t id;
      if(!can_enroll_client(fp, id, why)) return ST_BAD_REQUEST;
      ClientRec c;
      c.fp = fp; c.cn = cn.substr(0, 256); c.enrolled = now_s(); c.state = ITEM_ACTIVE; c.policy = pol;
      c.enrolled_by = approvers;
      // The time runs from the last approval, not from the proposal
      uint32_t life = 0;
      if(q.find(TAG_LIFETIME) && field_u32(*q.find(TAG_LIFETIME), life)) c.expires = c.enrolled + life;
      return store.put_client(id, c) ? ST_OK : ST_INTERNAL;
    }
    case OP_OPERATOR_ADD: {
      cert_field(q, pem, fp, cn);
      if(lookup(fp).role != ROLE_NONE) { why = "enrolled already"; return ST_BAD_REQUEST; }
      OperatorRec o;
      o.fp = fp; o.name = field_text(*q.find(TAG_OPERATOR_NAME)); o.state = ITEM_ACTIVE;
      return store.put_operator(0, o) ? ST_OK : ST_INTERNAL;
    }
    case OP_PEER_ADD: {
      cert_field(q, pem, fp, cn);
      PeerRec p;
      uint64_t id = 0;
      Caller c = lookup(fp);
      if(c.role == ROLE_PEER) store.find_peer(fp, p, &id);
      else if(c.role != ROLE_NONE) { why = "enrolled already"; return ST_BAD_REQUEST; }
      p.fp = fp;
      p.node_name = field_text(*q.find(TAG_NODE_NAME));
      p.addrs.clear();
      std::stringstream ss(field_text(*q.find(TAG_ADDRESS)));
      std::string a;
      while(std::getline(ss, a, ',')) if(!a.empty() && p.addrs.size() < MAX_PEER_ADDRS) p.addrs.push_back(a);
      return store.put_peer(id, p) ? ST_OK : ST_INTERNAL;
    }
    case OP_POLICY_SET: {
      PolicyRec p, old;
      uint64_t id = 0;
      if(!parse_policy(field_text(*q.find(TAG_POLICY_NAME)), field_text(*q.find(TAG_POLICY_BODY)), p, why)) return ST_BAD_REQUEST;
      store.find_policy(p.name, old, &id);
      return store.put_policy(id, p) ? ST_OK : ST_INTERNAL;
    }
    case OP_OPERATOR_REMOVE: {
      Fp f;
      memcpy(f.data(), q.find(TAG_FINGERPRINT)->value.data(), 32);
      OperatorRec o;
      uint64_t id;
      if(!store.find_operator(f, o, &id)) return ST_NOT_FOUND;
      size_t active = 0;
      for(auto &x : store.list_operators()) if(x.state == ITEM_ACTIVE) active++;
      if(active <= meta.approve_k) { why = "fewer than approve_k operators would remain"; return ST_POLICY; }
      o.state = ITEM_REVOKED;
      return store.put_operator(id, o) ? ST_OK : ST_INTERNAL;
    }
    case OP_RESHARE: {
      const Field *f = q.find(TAG_RESHARE);
      MetaRec m;
      if(!f || !store.get_meta(m)) return ST_INTERNAL;
      if(!const_time_eq(f->value.data() + 2, m.mk_check, 32)) { why = "the MK check value does not match"; return ST_UNWRAP_FAILED; }
      m.k = f->value[0];
      m.n = f->value[1];
      m.share_checks.assign(m.n, Fp());
      for(size_t i = 0; i < m.n; i++) memcpy(m.share_checks[i].data(), f->value.data() + 34 + i * 32, 32);
      return store.put_meta(store.meta_id(), m) ? ST_OK : ST_INTERNAL;
    }
    case OP_UNSEAL_MODE_SET: {
      NodeCfgRec n;
      uint64_t id = 0;
      std::string node = field_text(*q.find(TAG_NODE_NAME)), mode = field_text(*q.find(TAG_UNSEAL_MODE));
      store.find_nodecfg(node, n, &id);
      n.node_name = node;
      n.mode = mode == "shares" ? MODE_SHARES : (mode == "peer" ? MODE_PEER : MODE_PEER_SHARES);
      return store.put_nodecfg(id, n) ? ST_OK : ST_INTERNAL;
    }
  }
  return ST_BAD_REQUEST;
}

uint16_t Node::propose(const Session &s, const Caller &c, const Message &inner, Message &r)
{
  std::string why;
  uint16_t st = check_gated(inner, why);
  if(st != ST_OK) {
    if(!why.empty()) r.add_text(TAG_MESSAGE, why.substr(0, 1024));
    audit(&s, &c, "approval_proposed", &inner, st, why);
    return st;
  }
  PendingRec p;
  if(!random_bytes(p.change_id, ID_LEN)) return ST_INTERNAL;
  p.op = inner.op;
  p.state = PENDING_OPEN;
  p.created = now_s();
  p.expires = p.created + PENDING_LIFETIME;
  p.proposer = s.fp;
  p.approvals.push_back(s.fp);
  if(!msg_encode(inner, p.body) || p.body.size() > MAX_PENDING_BODY) return ST_BAD_REQUEST;
  std::string change = hex_bytes(p.change_id, ID_LEN);
  std::lock_guard<std::mutex> w(write_lock);
  if(!store.begin()) return ST_INTERNAL;
  bool apply_now = p.approvals.size() >= meta.approve_k;
  if(apply_now) {
    st = apply_gated(inner, p.approvals, why);
    if(st != ST_OK) { store.rollback(); audit(&s, &c, "approval_applied", &inner, st, why, "", -1, "", change); return st; }
    p.state = PENDING_APPLIED;
  }
  if(!store.put_pending(0, p) || !store.commit()) { store.rollback(); return ST_INTERNAL; }
  wrote();
  r.add(TAG_CHANGE_ID, p.change_id, ID_LEN);
  audit(&s, &c, "approval_proposed", &inner, apply_now ? ST_OK : ST_PENDING, "", "", -1, "", change);
  if(apply_now) { rebuild_allow_list(); refresh_meta(); audit(&s, &c, "approval_applied", &inner, ST_OK, "", "", -1, "", change); return ST_OK; }
  return ST_PENDING;
}

uint16_t Node::op_approve(const Session &s, const Caller &c, const Message &q, Message &r)
{
  const Field *cf = q.find(TAG_CHANGE_ID);
  if(!cf) return ST_BAD_REQUEST;
  std::string change = hex_bytes(cf->value.data(), ID_LEN);
  std::lock_guard<std::mutex> w(write_lock);
  PendingRec p;
  uint64_t id;
  if(!store.find_pending(cf->value.data(), p, &id)) { audit(&s, &c, "op", &q, ST_NOT_FOUND, "", "", -1, "", change); return ST_NOT_FOUND; }
  r.add(TAG_CHANGE_ID, p.change_id, ID_LEN);
  if(p.state != PENDING_OPEN) { audit(&s, &c, "op", &q, ST_BAD_REQUEST, "not open", "", -1, "", change); return ST_BAD_REQUEST; }
  if(now_s() > p.expires) {
    if(store.begin()) {
      p.state = PENDING_EXPIRED;
      if(store.put_pending(id, p) && store.commit()) wrote(); else store.rollback();
    }
    audit(&s, &c, "approval_expired", &q, ST_POLICY, "", "", -1, "", change);
    return ST_POLICY;
  }
  for(const Fp &f : p.approvals) {
    if(f == s.fp) { audit(&s, &c, "approval_approved", &q, ST_POLICY, "already approved by this operator", "", -1, "", change); return ST_POLICY; }
  }
  p.approvals.push_back(s.fp);
  Message inner;
  if(msg_decode(p.body.data(), p.body.size(), false, inner) != ST_OK) return ST_INTERNAL;
  if(!store.begin()) return ST_INTERNAL;
  std::string why;
  uint16_t st = ST_PENDING;
  if(p.approvals.size() >= meta.approve_k) {
    st = apply_gated(inner, p.approvals, why);
    if(st != ST_OK) { store.rollback(); audit(&s, &c, "approval_applied", &inner, st, why, "", -1, "", change); return st; }
    p.state = PENDING_APPLIED;
  }
  if(!store.put_pending(id, p) || !store.commit()) { store.rollback(); return ST_INTERNAL; }
  wrote();
  audit(&s, &c, "approval_approved", &q, st, "", "", -1, "", change);
  if(st == ST_OK) { rebuild_allow_list(); refresh_meta(); audit(&s, &c, "approval_applied", &inner, ST_OK, "", "", -1, "", change); }
  return st;
}

} // namespace drkms

int main(int argc, char **argv)
{
  using namespace drkms;
  std::string conf_file = "/etc/drkms/drkms.conf";
  for(int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if(a == "-c" && i + 1 < argc) conf_file = argv[++i];
    else if(a.compare(0, 7, "--conf=") == 0) conf_file = a.substr(7);
    else if(a == "--version") { printf("%s\n", DRKMS_VERSION); return 0; }
    else { fprintf(stderr, "usage: drkms [-c drkms.conf]\n"); return 1; }
  }
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigaction(SIGTERM, &sa, 0);
  sigaction(SIGINT, &sa, 0);
  signal(SIGPIPE, SIG_IGN);
  NodeConf c;
  std::string err;
  if(!conf_load(conf_file, c, err)) { fprintf(stderr, "drkms: %s\n", err.c_str()); return 1; }
  Node *node = new Node;
  if(!node->start(c, err)) {
    fprintf(stderr, "drkms: %s\n", err.c_str());
    _exit(1);
  }
  fprintf(stderr, "drkms: %s listening on %s:%d\n", c.node_name.c_str(), c.listen_addr.c_str(), c.listen_port);
  int rv = node->run();
  delete node;
  crypto_cleanup();
  return rv;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
