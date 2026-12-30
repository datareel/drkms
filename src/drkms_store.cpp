// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_store.cpp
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

The drkms key store on gxObjRepl. See drkms_store.h.
*/
// ----------------------------------------------------------- //
#include "drkms_store.h"
#include "drkms_blob.h"
#include "drkms_shamir.h"

#include <string.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include <algorithm>

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/err.h>

#include "gxobjrepl.h"

using datareel::gxObjRepl;
using datareel::gxObjReplConfig;

namespace drkms {

const char *const Store::DATABASES[8] = { "meta", "kek", "client", "policy", "operator", "peer", "nodecfg", "pending" };

std::string Store::index_spec()
{
  // B-tree indexes from the spec: kek by name and version, client,
  // operator and peer by fingerprint, pending by change id
  return "kek_ix:kek:B:0:32,client_fp:client:B:0:32,operator_fp:operator:B:0:32,"
    "peer_fp:peer:B:0:32,pending_id:pending:B:0:16";
}

// ----------------------------------------------------------- //
// Fixed layout helpers
// ----------------------------------------------------------- //
static void put_fixed_text(Bytes &b, const std::string &s, size_t cap)
{
  size_t n = std::min(s.size(), cap);
  put_u16(b, (uint16_t)n);
  put_raw(b, (const uint8_t *)s.data(), n);
  b.insert(b.end(), cap - n, 0);
}

static bool get_fixed_text(Reader &r, size_t cap, std::string &s)
{
  uint16_t n;
  if(!r.u16(n) || n > cap || r.remaining() < cap) return false;
  s.assign((const char *)r.pos(), n);
  for(size_t i = n; i < cap; i++) if(r.pos()[i] != 0) return false;   // canonical padding
  return r.skip(cap) && valid_utf8((const uint8_t *)s.data(), s.size());
}

static void put_fp(Bytes &b, const Fp &f) { put_raw(b, f.data(), f.size()); }
static bool get_fp(Reader &r, Fp &f) { return r.raw(f.data(), f.size()); }

static bool put_fp_list(Bytes &b, const std::vector<Fp> &v, size_t cap)
{
  if(v.size() > cap) return false;
  put_u8(b, (uint8_t)v.size());
  for(size_t i = 0; i < cap; i++) {
    if(i < v.size()) put_fp(b, v[i]);
    else b.insert(b.end(), 32, 0);
  }
  return true;
}

static bool get_fp_list(Reader &r, std::vector<Fp> &v, size_t cap)
{
  uint8_t n;
  if(!r.u8(n) || n > cap) return false;
  v.clear();
  for(size_t i = 0; i < cap; i++) {
    Fp f;
    if(!get_fp(r, f)) return false;
    if(i < n) v.push_back(f);
  }
  return true;
}

static bool put_text_list(Bytes &b, const std::vector<std::string> &v, size_t count, size_t cap)
{
  if(v.size() > count) return false;
  put_u8(b, (uint8_t)v.size());
  for(size_t i = 0; i < count; i++) {
    if(i < v.size()) { if(v[i].size() > cap) return false; put_fixed_text(b, v[i], cap); }
    else put_fixed_text(b, "", cap);
  }
  return true;
}

static bool get_text_list(Reader &r, std::vector<std::string> &v, size_t count, size_t cap)
{
  uint8_t n;
  if(!r.u8(n) || n > count) return false;
  v.clear();
  for(size_t i = 0; i < count; i++) {
    std::string s;
    if(!get_fixed_text(r, cap, s)) return false;
    if(i < n) v.push_back(s);
    else if(!s.empty()) return false;
  }
  return true;
}

void kek_index_key(const std::string &name, uint32_t version, uint8_t key[32])
{
  // The first 28 bytes of SHA-256(name), then the version, so a prefix
  // search on 28 bytes finds every version of a name
  uint8_t h[32];
  sha256((const uint8_t *)name.data(), name.size(), h);
  memcpy(key, h, 28);
  key[28] = (uint8_t)(version >> 24); key[29] = (uint8_t)(version >> 16);
  key[30] = (uint8_t)(version >> 8); key[31] = (uint8_t)version;
}

// ----------------------------------------------------------- //
// Records
// ----------------------------------------------------------- //
bool encode_meta(const MetaRec &r, Bytes &b)
{
  b.clear();
  if(r.share_checks.size() != r.n || r.n > MAX_SHARES) return false;
  put_u16(b, STORE_FORMAT);
  put_raw(b, r.cluster_id, ID_LEN);
  put_u8(b, r.k); put_u8(b, r.n); put_u8(b, r.approve_k); put_u8(b, 0);
  put_u64(b, r.created);
  put_raw(b, r.mk_check, 32);
  for(size_t i = 0; i < MAX_SHARES; i++) {
    if(i < r.share_checks.size()) put_fp(b, r.share_checks[i]);
    else b.insert(b.end(), 32, 0);
  }
  return true;
}

bool decode_meta(const Bytes &b, MetaRec &r)
{
  r = MetaRec();
  Reader rd(b.data(), b.size());
  uint16_t fmt;
  uint8_t pad;
  if(!rd.u16(fmt) || fmt != STORE_FORMAT || !rd.raw(r.cluster_id, ID_LEN)) return false;
  if(!rd.u8(r.k) || !rd.u8(r.n) || !rd.u8(r.approve_k) || !rd.u8(pad) || pad) return false;
  if(r.k < 2 || r.k > r.n || r.approve_k < 1 || r.approve_k > MAX_APPROVERS) return false;
  if(!rd.u64(r.created) || !rd.raw(r.mk_check, 32)) return false;
  for(size_t i = 0; i < MAX_SHARES; i++) {
    Fp f;
    if(!get_fp(rd, f)) return false;
    if(i < r.n) r.share_checks.push_back(f);
  }
  return rd.remaining() == 0;
}

bool encode_kek(const KekRec &r, Bytes &b)
{
  b.clear();
  if(!valid_name(r.name) || r.state > KEK_DESTROYED) return false;
  if(!(r.sealed.size() == 40 || (r.sealed.empty() && r.state == KEK_DESTROYED))) return false;
  uint8_t key[32];
  kek_index_key(r.name, r.version, key);
  put_raw(b, key, 32);
  put_fixed_text(b, r.name, MAX_KEK_NAME);
  put_u32(b, r.version);
  put_u8(b, r.state); put_u8(b, 0); put_u8(b, 0); put_u8(b, 0);
  put_u64(b, r.created);
  put_fp(b, r.created_by);
  put_u16(b, (uint16_t)r.sealed.size());
  put_raw(b, r.sealed.data(), r.sealed.size());
  b.insert(b.end(), 40 - r.sealed.size(), 0);
  return true;
}

bool decode_kek(const Bytes &b, KekRec &r)
{
  r = KekRec();
  Reader rd(b.data(), b.size());
  uint8_t key[32], want[32], pad[3];
  uint16_t sl;
  if(!rd.raw(key, 32) || !get_fixed_text(rd, MAX_KEK_NAME, r.name) || !valid_name(r.name)) return false;
  if(!rd.u32(r.version) || !rd.u8(r.state) || r.state > KEK_DESTROYED || !rd.raw(pad, 3)) return false;
  if(pad[0] | pad[1] | pad[2]) return false;
  if(!rd.u64(r.created) || !get_fp(rd, r.created_by) || !rd.u16(sl) || (sl != 40 && sl != 0)) return false;
  if(!rd.bytes(sl, r.sealed) || !rd.skip(40 - sl)) return false;
  kek_index_key(r.name, r.version, want);
  return memcmp(key, want, 32) == 0 && rd.remaining() == 0;
}

bool encode_client(const ClientRec &r, Bytes &b)
{
  b.clear();
  if(r.cn.size() > 256 || !valid_name(r.policy) || r.state > ITEM_REVOKED) return false;
  put_fp(b, r.fp);
  put_fixed_text(b, r.cn, 256);
  put_u64(b, r.enrolled);
  put_u8(b, r.state);
  if(!put_fp_list(b, r.enrolled_by, MAX_APPROVERS)) return false;
  put_fixed_text(b, r.policy, MAX_KEK_NAME);
  // Only a timed enrollment has the field, so records without one stay
  // as alpha 2 wrote and reads them
  if(r.expires) put_u64(b, r.expires);
  return true;
}

bool decode_client(const Bytes &b, ClientRec &r)
{
  r = ClientRec();
  Reader rd(b.data(), b.size());
  return get_fp(rd, r.fp) && get_fixed_text(rd, 256, r.cn) && rd.u64(r.enrolled) && rd.u8(r.state)
    && r.state <= ITEM_REVOKED && get_fp_list(rd, r.enrolled_by, MAX_APPROVERS)
    && get_fixed_text(rd, MAX_KEK_NAME, r.policy) && valid_name(r.policy)
    && (rd.remaining() == 0 || (rd.u64(r.expires) && r.expires != 0 && rd.remaining() == 0));
}

bool encode_policy(const PolicyRec &r, Bytes &b)
{
  b.clear();
  if(!valid_name(r.name) || r.hour_start > 23 || r.hour_end > 24 || r.hour_end <= r.hour_start) return false;
  if((r.ops & ~(POL_UNWRAP | POL_WRAP)) != 0) return false;
  put_fixed_text(b, r.name, MAX_KEK_NAME);
  if(!put_text_list(b, r.kek_patterns, MAX_POLICY_ITEMS, MAX_KEK_NAME)) return false;
  put_u8(b, r.ops);
  if(!put_text_list(b, r.ctx_prefixes, MAX_POLICY_ITEMS, MAX_CONTEXT)) return false;
  if(!put_text_list(b, r.sources, MAX_POLICY_ITEMS, 64)) return false;
  put_u8(b, r.hour_start); put_u8(b, r.hour_end);
  put_u32(b, r.rate);
  return true;
}

bool decode_policy(const Bytes &b, PolicyRec &r)
{
  r = PolicyRec();
  Reader rd(b.data(), b.size());
  return get_fixed_text(rd, MAX_KEK_NAME, r.name) && valid_name(r.name)
    && get_text_list(rd, r.kek_patterns, MAX_POLICY_ITEMS, MAX_KEK_NAME) && rd.u8(r.ops)
    && (r.ops & ~(POL_UNWRAP | POL_WRAP)) == 0
    && get_text_list(rd, r.ctx_prefixes, MAX_POLICY_ITEMS, MAX_CONTEXT)
    && get_text_list(rd, r.sources, MAX_POLICY_ITEMS, 64)
    && rd.u8(r.hour_start) && rd.u8(r.hour_end) && r.hour_start <= 23 && r.hour_end <= 24
    && r.hour_end > r.hour_start && rd.u32(r.rate) && rd.remaining() == 0;
}

bool encode_operator(const OperatorRec &r, Bytes &b)
{
  b.clear();
  if(!valid_name(r.name) || r.state > ITEM_REVOKED) return false;
  put_fp(b, r.fp);
  put_fixed_text(b, r.name, MAX_KEK_NAME);
  put_u8(b, r.state);
  return true;
}

bool decode_operator(const Bytes &b, OperatorRec &r)
{
  r = OperatorRec();
  Reader rd(b.data(), b.size());
  return get_fp(rd, r.fp) && get_fixed_text(rd, MAX_KEK_NAME, r.name) && valid_name(r.name)
    && rd.u8(r.state) && r.state <= ITEM_REVOKED && rd.remaining() == 0;
}

bool encode_peer(const PeerRec &r, Bytes &b)
{
  b.clear();
  if(!valid_name(r.node_name)) return false;
  put_fp(b, r.fp);
  put_fixed_text(b, r.node_name, MAX_KEK_NAME);
  return put_text_list(b, r.addrs, MAX_PEER_ADDRS, 64);
}

bool decode_peer(const Bytes &b, PeerRec &r)
{
  r = PeerRec();
  Reader rd(b.data(), b.size());
  return get_fp(rd, r.fp) && get_fixed_text(rd, MAX_KEK_NAME, r.node_name) && valid_name(r.node_name)
    && get_text_list(rd, r.addrs, MAX_PEER_ADDRS, 64) && rd.remaining() == 0;
}

bool encode_nodecfg(const NodeCfgRec &r, Bytes &b)
{
  b.clear();
  if(!valid_name(r.node_name) || r.mode < MODE_SHARES || r.mode > MODE_PEER_SHARES) return false;
  put_fixed_text(b, r.node_name, MAX_KEK_NAME);
  put_u8(b, r.mode);
  return true;
}

bool decode_nodecfg(const Bytes &b, NodeCfgRec &r)
{
  r = NodeCfgRec();
  Reader rd(b.data(), b.size());
  return get_fixed_text(rd, MAX_KEK_NAME, r.node_name) && valid_name(r.node_name) && rd.u8(r.mode)
    && r.mode >= MODE_SHARES && r.mode <= MODE_PEER_SHARES && rd.remaining() == 0;
}

bool encode_pending(const PendingRec &r, Bytes &b)
{
  b.clear();
  if(r.body.size() > MAX_PENDING_BODY || r.state > PENDING_EXPIRED) return false;
  put_raw(b, r.change_id, ID_LEN);
  put_u16(b, r.op);
  put_u8(b, r.state);
  put_u64(b, r.created);
  put_u64(b, r.expires);
  put_fp(b, r.proposer);
  if(!put_fp_list(b, r.approvals, MAX_APPROVERS)) return false;
  put_u32(b, (uint32_t)r.body.size());
  put_raw(b, r.body.data(), r.body.size());
  b.insert(b.end(), MAX_PENDING_BODY - r.body.size(), 0);
  return true;
}

bool decode_pending(const Bytes &b, PendingRec &r)
{
  r = PendingRec();
  Reader rd(b.data(), b.size());
  uint32_t bl;
  if(!rd.raw(r.change_id, ID_LEN) || !rd.u16(r.op) || !rd.u8(r.state) || r.state > PENDING_EXPIRED) return false;
  if(!rd.u64(r.created) || !rd.u64(r.expires) || !get_fp(rd, r.proposer)) return false;
  if(!get_fp_list(rd, r.approvals, MAX_APPROVERS) || !rd.u32(bl) || bl > MAX_PENDING_BODY) return false;
  if(!rd.bytes(bl, r.body) || !rd.skip(MAX_PENDING_BODY - bl)) return false;
  return rd.remaining() == 0;
}

// ----------------------------------------------------------- //
// Store
// ----------------------------------------------------------- //
Store::Store() { }
Store::~Store() { close(); }

int Store::open(const StoreConfig &cfg, std::string &e)
{
  close();
  gxObjReplConfig rc;
  rc.name = cfg.name;
  rc.peer_name = cfg.peer_name;
  rc.ca = cfg.ca;
  rc.cert = cfg.cert;
  rc.key = cfg.key;
  rc.allow_cn = cfg.allow_cn;
  rc.copy = cfg.copy;
  rc.listen_addr = cfg.listen_addr;
  rc.listen_port = cfg.listen_port;
  rc.index = index_spec();
  rc.schema = "drkms-store-1";
  rc.idle_timeout = 120;
  rc.ack_timeout = 30;
  if(cfg.log) rc.log = cfg.log;
  else rc.log = [](const std::string &) { };
  // The store folder is the node's alone: made 0700, or tightened to it
  if(mkdir(cfg.root.c_str(), 0700) != 0 && errno != EEXIST) {
    e = "key store " + cfg.root + ": cannot make the folder";
    return -1;
  }
  struct stat st;
  if(stat(cfg.root.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)
     || ((st.st_mode & 077) && chmod(cfg.root.c_str(), 0700) != 0)) {
    e = "key store " + cfg.root + ": not a private folder";
    return -1;
  }
  node.reset(new gxObjRepl);
  is_primary = cfg.primary;
  int rv = node->Open(cfg.root, rc, cfg.primary ? gxObjRepl::PRIMARY : gxObjRepl::COPY);
  if(rv != 0) {
    e = "key store " + cfg.root + ": " + node->Error();
    node.reset();
    return -1;
  }
  if(cfg.primary) {
    for(const char *db : DATABASES) {
      if(node->OpenDatabase(db) != 0) {
	e = "key store database " + std::string(db) + ": " + node->Error();
	close();
	return -1;
      }
    }
  }
  return 0;
}

void Store::close()
{
  if(node) node->Close();
  node.reset();
  clear_record_key();
}

bool Store::is_open() const
{
  return node && node->IsOpen();
}

void Store::set_record_key(const uint8_t rk[32])
{
  std::lock_guard<std::mutex> g(key_lock);
  record_key.assign(rk, KEY_LEN);
}

void Store::clear_record_key()
{
  std::lock_guard<std::mutex> g(key_lock);
  record_key.clear();
}

bool Store::has_record_key() const
{
  std::lock_guard<std::mutex> g(key_lock);
  return !record_key.empty();
}

bool Store::mac(const uint8_t rk[32], const std::string &db, uint64_t id, const uint8_t *body, size_t n,
		uint8_t out[32])
{
  Bytes in;
  in.reserve(n + db.size() + 10);
  put_text16(in, db);
  put_u64(in, id);
  put_raw(in, body, n);
  return hmac_sha256(rk, KEY_LEN, in.data(), in.size(), out);
}

bool Store::check_and_strip(const std::string &db, uint64_t id, Bytes &raw)
{
  if(raw.size() < 32) return false;
  size_t n = raw.size() - 32;
  {
    std::lock_guard<std::mutex> g(key_lock);
    if(!record_key.empty()) {
      uint8_t m[32];
      if(!mac(record_key.data(), db, id, raw.data(), n, m) || !const_time_eq(m, raw.data() + n, 32)) {
	err = "record MAC failure: " + db + " " + std::to_string(id);
	return false;
      }
    }
  }
  raw.resize(n);
  return true;
}

bool Store::verify_all(const uint8_t rk[32], std::string &bad)
{
  bad.clear();
  if(!node) { bad = "store not open"; return false; }
  std::vector<std::string> dbs = node->Databases();
  for(const std::string &db : dbs) {
    for(uint64_t id : node->Ids(db)) {
      std::vector<unsigned char> b;
      if(node->Get(db, id, b) != 0) { bad = db + " " + std::to_string(id) + " (unreadable)"; return false; }
      if(b.size() < 32) { bad = db + " " + std::to_string(id) + " (short)"; return false; }
      uint8_t m[32];
      if(!mac(rk, db, id, b.data(), b.size() - 32, m) || !const_time_eq(m, b.data() + b.size() - 32, 32)) {
	bad = db + " " + std::to_string(id);
	return false;
      }
    }
  }
  return true;
}

bool Store::get_record(const std::string &db, uint64_t id, Bytes &body)
{
  body.clear();
  if(!node) return false;
  std::vector<unsigned char> b;
  if(node->Get(db, id, b) != 0) return false;
  body.assign(b.begin(), b.end());
  return check_and_strip(db, id, body);
}

std::vector<uint64_t> Store::ids(const std::string &db)
{
  if(!node) return std::vector<uint64_t>();
  return node->Ids(db);
}

std::vector<uint64_t> Store::find(const std::string &index, const uint8_t *key, unsigned n)
{
  std::vector<uint64_t> out;
  if(node) node->FindKey(index, key, n, out);
  return out;
}

bool Store::begin()
{
  if(!node || !is_primary) { err = "the key store is a copy: writes go to the primary"; return false; }
  if(!has_record_key()) { err = "sealed: no record key"; return false; }
  if(node->Begin() != 0) { err = node->Error(); return false; }
  return true;
}

bool Store::put_record(const std::string &db, uint64_t id, const Bytes &body, uint64_t *new_id)
{
  if(!node) return false;
  if(!id) id = node->NewId();
  Bytes rec = body;
  uint8_t m[32];
  {
    std::lock_guard<std::mutex> g(key_lock);
    if(record_key.empty() || !mac(record_key.data(), db, id, body.data(), body.size(), m)) {
      err = "no record key";
      return false;
    }
  }
  put_raw(rec, m, 32);
  if(node->Put(db, id, rec.data(), (uint32_t)rec.size()) != 0) { err = node->Error(); return false; }
  if(new_id) *new_id = id;
  return true;
}

bool Store::commit()
{
  if(!node || node->Commit() != 0) { err = node ? node->Error() : "store not open"; return false; }
  return true;
}

void Store::rollback()
{
  if(node) node->Rollback();
}

// ----------------------------------------------------------- //
// Typed access
// ----------------------------------------------------------- //
template <class R, class D>
static bool get_typed(Store &s, const std::string &db, uint64_t id, R &r, D decode)
{
  Bytes b;
  return s.get_record(db, id, b) && decode(b, r);
}

uint64_t Store::meta_id()
{
  std::vector<uint64_t> v = ids("meta");
  return v.size() == 1 ? v[0] : 0;
}

bool Store::get_meta(MetaRec &r)
{
  uint64_t id = meta_id();
  return id && get_typed(*this, "meta", id, r, decode_meta);
}

bool Store::find_kek(const std::string &name, uint32_t version, KekRec &r, uint64_t *id)
{
  uint8_t key[32];
  kek_index_key(name, version, key);
  for(uint64_t i : find("kek_ix", key, 32)) {
    if(get_typed(*this, "kek", i, r, decode_kek) && r.name == name && r.version == version) {
      if(id) *id = i;
      return true;
    }
  }
  return false;
}

std::vector<std::pair<uint64_t, KekRec>> Store::kek_versions(const std::string &name)
{
  std::vector<std::pair<uint64_t, KekRec>> out;
  uint8_t key[32];
  kek_index_key(name, 0, key);
  for(uint64_t i : find("kek_ix", key, 28)) {
    KekRec r;
    if(get_typed(*this, "kek", i, r, decode_kek) && r.name == name) out.push_back(std::make_pair(i, r));
  }
  std::sort(out.begin(), out.end(), [](const std::pair<uint64_t, KekRec> &a, const std::pair<uint64_t, KekRec> &b) {
    return a.second.version < b.second.version; });
  return out;
}

std::vector<KekRec> Store::list_keks()
{
  std::vector<KekRec> out;
  for(uint64_t i : ids("kek")) { KekRec r; if(get_typed(*this, "kek", i, r, decode_kek)) out.push_back(r); }
  return out;
}

template <class R, class D>
static bool find_by_fp(Store &s, const char *index, const char *db, const Fp &fp, R &r, uint64_t *id, D decode)
{
  for(uint64_t i : s.find(index, fp.data(), 32)) {
    if(get_typed(s, db, i, r, decode) && r.fp == fp) {
      if(id) *id = i;
      return true;
    }
  }
  return false;
}

bool Store::find_client(const Fp &fp, ClientRec &r, uint64_t *id)
{
  return find_by_fp(*this, "client_fp", "client", fp, r, id, decode_client);
}

bool Store::find_operator(const Fp &fp, OperatorRec &r, uint64_t *id)
{
  return find_by_fp(*this, "operator_fp", "operator", fp, r, id, decode_operator);
}

bool Store::find_peer(const Fp &fp, PeerRec &r, uint64_t *id)
{
  return find_by_fp(*this, "peer_fp", "peer", fp, r, id, decode_peer);
}

bool Store::find_policy(const std::string &name, PolicyRec &r, uint64_t *id)
{
  for(uint64_t i : ids("policy")) {
    if(get_typed(*this, "policy", i, r, decode_policy) && r.name == name) { if(id) *id = i; return true; }
  }
  return false;
}

bool Store::find_nodecfg(const std::string &node_name, NodeCfgRec &r, uint64_t *id)
{
  for(uint64_t i : ids("nodecfg")) {
    if(get_typed(*this, "nodecfg", i, r, decode_nodecfg) && r.node_name == node_name) { if(id) *id = i; return true; }
  }
  return false;
}

bool Store::find_pending(const uint8_t change_id[16], PendingRec &r, uint64_t *id)
{
  for(uint64_t i : find("pending_id", change_id, 16)) {
    if(get_typed(*this, "pending", i, r, decode_pending) && memcmp(r.change_id, change_id, 16) == 0) {
      if(id) *id = i;
      return true;
    }
  }
  return false;
}

template <class R, class D>
static std::vector<R> list_all(Store &s, const char *db, D decode)
{
  std::vector<R> out;
  for(uint64_t i : s.ids(db)) { R r; if(get_typed(s, db, i, r, decode)) out.push_back(r); }
  return out;
}

std::vector<ClientRec> Store::list_clients() { return list_all<ClientRec>(*this, "client", decode_client); }
std::vector<PolicyRec> Store::list_policies() { return list_all<PolicyRec>(*this, "policy", decode_policy); }
std::vector<OperatorRec> Store::list_operators() { return list_all<OperatorRec>(*this, "operator", decode_operator); }
std::vector<PeerRec> Store::list_peers() { return list_all<PeerRec>(*this, "peer", decode_peer); }
std::vector<PendingRec> Store::list_pending() { return list_all<PendingRec>(*this, "pending", decode_pending); }

std::vector<Fp> Store::enrolled_fingerprints()
{
  std::vector<Fp> out;
  for(auto &c : list_clients()) if(c.usable((uint64_t)time(0))) out.push_back(c.fp);
  for(auto &o : list_operators()) if(o.state == ITEM_ACTIVE) out.push_back(o.fp);
  for(auto &p : list_peers()) out.push_back(p.fp);
  return out;
}

#define PUT_TYPED(fn, T, enc, db) \
  bool Store::fn(uint64_t id, const T &r) { Bytes b; if(!enc(r, b)) { err = "bad " db " record"; return false; } \
    return put_record(db, id, b); }
PUT_TYPED(put_meta, MetaRec, encode_meta, "meta")
PUT_TYPED(put_kek, KekRec, encode_kek, "kek")
PUT_TYPED(put_client, ClientRec, encode_client, "client")
PUT_TYPED(put_policy, PolicyRec, encode_policy, "policy")
PUT_TYPED(put_operator, OperatorRec, encode_operator, "operator")
PUT_TYPED(put_peer, PeerRec, encode_peer, "peer")
PUT_TYPED(put_nodecfg, NodeCfgRec, encode_nodecfg, "nodecfg")
PUT_TYPED(put_pending, PendingRec, encode_pending, "pending")
#undef PUT_TYPED

// ----------------------------------------------------------- //
// Certificates and fingerprints
// ----------------------------------------------------------- //
std::string fp_hex(const Fp &fp)
{
  static const char hx[] = "0123456789abcdef";
  std::string s;
  for(uint8_t c : fp) { s += hx[c >> 4]; s += hx[c & 15]; }
  return s;
}

bool fp_parse(const std::string &s, Fp &fp)
{
  std::string h;
  for(char c : s) if(c != ':') h += c;
  if(h.size() != 64) return false;
  for(size_t i = 0; i < 32; i++) {
    int v = 0;
    for(int j = 0; j < 2; j++) {
      char c = h[2 * i + j];
      int d;
      if(c >= '0' && c <= '9') d = c - '0';
      else if(c >= 'a' && c <= 'f') d = c - 'a' + 10;
      else if(c >= 'A' && c <= 'F') d = c - 'A' + 10;
      else return false;
      v = v * 16 + d;
    }
    fp[i] = (uint8_t)v;
  }
  return true;
}

static X509 *read_pem_cert(const std::string &pem)
{
  BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
  if(!bio) return 0;
  X509 *x = PEM_read_bio_X509(bio, 0, 0, 0);
  BIO_free(bio);
  ERR_clear_error();
  return x;
}

static bool x509_fp(X509 *x, Fp &fp, std::string *cn)
{
  unsigned char *der = 0;
  int len = i2d_X509(x, &der);
  if(len <= 0) return false;
  bool ok = sha256(der, (size_t)len, fp.data());
  OPENSSL_free(der);
  if(ok && cn) {
    cn->clear();
    char buf[257];
    int n = X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, buf, sizeof(buf));
    if(n > 0) cn->assign(buf, (size_t)n);
  }
  return ok;
}

bool cert_fingerprint(const std::string &pem, Fp &fp, std::string *cn)
{
  X509 *x = read_pem_cert(pem);
  if(!x) return false;
  bool ok = x509_fp(x, fp, cn);
  X509_free(x);
  return ok;
}

bool cert_file_fingerprint(const std::string &fname, Fp &fp, std::string *cn)
{
  FILE *f = fopen(fname.c_str(), "rb");
  if(!f) return false;
  std::string pem;
  char buf[4096];
  size_t n;
  while((n = fread(buf, 1, sizeof(buf), f)) > 0 && pem.size() < 64 * 1024) pem.append(buf, n);
  fclose(f);
  return cert_fingerprint(pem, fp, cn);
}

bool cert_signed_by(const std::string &pem, const std::string &ca_file, std::string &why)
{
  X509 *x = read_pem_cert(pem);
  if(!x) { why = "not a PEM certificate"; return false; }
  X509_STORE *st = X509_STORE_new();
  X509_STORE_CTX *ctx = X509_STORE_CTX_new();
  bool ok = false;
  if(st && ctx && X509_STORE_load_file(st, ca_file.c_str()) == 1 && X509_STORE_CTX_init(ctx, st, x, 0) == 1) {
    ok = X509_verify_cert(ctx) == 1;
    if(!ok) why = X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx));
  }
  else why = "cannot load the CA file";
  X509_STORE_CTX_free(ctx);
  X509_STORE_free(st);
  X509_free(x);
  ERR_clear_error();
  return ok;
}

// ----------------------------------------------------------- //
// Init helper
// ----------------------------------------------------------- //
bool store_init(const StoreConfig &cfg, const InitParams &p, uint8_t cluster_id[16],
		SecureBuffer &mk, std::vector<Share> &shares, std::string &e)
{
  if(!cfg.primary) { e = "init writes a primary store"; return false; }
  if(p.k < 2 || p.k > p.n || p.approve_k < 1 || p.approve_k > MAX_APPROVERS) { e = "bad k, n or approve_k"; return false; }
  if(p.operators.empty()) { e = "init needs at least one operator"; return false; }
  Store s;
  mode_t old_mask = umask(077);   // the store files are made private
  int orv = s.open(cfg, e);
  umask(old_mask);
  if(orv != 0) return false;
  if(!s.ids("meta").empty()) { e = "the store is already initialized"; return false; }
  if(!random_bytes(cluster_id, ID_LEN) || !mk.alloc(KEY_LEN) || !random_bytes(mk.data(), KEY_LEN)) {
    e = "random bytes failed";
    return false;
  }
  if(!shamir_split(mk.data(), p.k, p.n, shares)) { e = "split failed"; return false; }
  MetaRec m;
  memcpy(m.cluster_id, cluster_id, ID_LEN);
  m.k = p.k; m.n = p.n; m.approve_k = p.approve_k;
  m.created = (uint64_t)time(0);
  if(!mk_check_value(mk.data(), cluster_id, m.mk_check)) { e = "check value failed"; return false; }
  for(const Share &sh : shares) {
    Fp f;
    if(!share_check_value(cluster_id, sh.x, sh.y.data(), f.data())) { e = "check value failed"; return false; }
    m.share_checks.push_back(f);
  }
  SecureBuffer rk;
  if(!derive_record_mac_key(mk.data(), rk)) { e = "record key failed"; return false; }
  s.set_record_key(rk.data());
  if(!s.begin()) { e = s.error(); return false; }
  bool ok = s.put_meta(0, m);
  for(const InitNode &n : p.nodes) {
    NodeCfgRec r; r.node_name = n.node_name; r.mode = n.mode;
    ok = ok && s.put_nodecfg(0, r);
  }
  for(const InitOperator &o : p.operators) {
    OperatorRec r; r.name = o.name;
    if(!cert_file_fingerprint(o.cert_file, r.fp)) { e = "cannot read " + o.cert_file; s.rollback(); return false; }
    ok = ok && s.put_operator(0, r);
  }
  for(const InitPeer &pe : p.peers) {
    PeerRec r; r.node_name = pe.node_name; r.addrs = pe.addrs;
    if(!cert_file_fingerprint(pe.cert_file, r.fp)) { e = "cannot read " + pe.cert_file; s.rollback(); return false; }
    ok = ok && s.put_peer(0, r);
  }
  if(!ok) { e = s.error(); s.rollback(); return false; }
  if(!s.commit()) { e = s.error(); return false; }
  s.close();
  return true;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
