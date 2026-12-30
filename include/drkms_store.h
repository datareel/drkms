// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_store.h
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

The drkms key store (docs/protocol.md, Key store): a gxObjRepl node with
the databases meta, kek, client, policy, operator, peer, nodecfg and
pending. Every record has a fixed binary layout (big-endian integers,
text as a u16 length and a zero-padded fixed field, no pointers) and
ends with a 32-byte HMAC-SHA256 keyed with the record MAC key over
u16 len(db) || db || u64 object id || the record bytes before the MAC.

While the node is sealed there is no record key: records are read
unchecked (spec threat 7). At unseal verify_all() checks every MAC; with
a record key set every read checks the MAC again.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_STORE_HPP__
#define __DRKMS_STORE_HPP__

#include "drkms_crypto.h"
#include "drkms_proto.h"

#include <array>
#include <functional>
#include <memory>
#include <mutex>

namespace datareel { class gxObjRepl; }

namespace drkms {

const uint16_t STORE_FORMAT = 1;
const size_t MAX_SHARES = 255;
const size_t MAX_APPROVERS = 16;
const size_t MAX_POLICY_ITEMS = 8;
const size_t MAX_PEER_ADDRS = 4;
const size_t MAX_PENDING_BODY = 60 * 1024;
const uint64_t PENDING_LIFETIME = 24 * 3600;   // seconds

typedef std::array<uint8_t, 32> Fp;   // SHA-256 certificate fingerprint

enum KekState : uint8_t { KEK_ACTIVE = 0, KEK_DECRYPT_ONLY = 1, KEK_DISABLED = 2, KEK_DESTROYED = 3 };
enum ItemState : uint8_t { ITEM_ACTIVE = 0, ITEM_REVOKED = 1 };
enum PendingState : uint8_t { PENDING_OPEN = 0, PENDING_APPLIED = 1, PENDING_EXPIRED = 2 };
enum UnsealMode : uint8_t { MODE_SHARES = 1, MODE_PEER = 2, MODE_PEER_SHARES = 3 };
enum PolicyOps : uint8_t { POL_UNWRAP = 1, POL_WRAP = 2 };   // Rewrap needs POL_UNWRAP

struct MetaRec {
  uint8_t cluster_id[ID_LEN] = {0};
  uint8_t k = 0, n = 0, approve_k = 0;
  uint64_t created = 0;
  uint8_t mk_check[32] = {0};
  std::vector<Fp> share_checks;      // n entries, share x at x-1
};

struct KekRec {
  std::string name;
  uint32_t version = 0;
  uint8_t state = KEK_ACTIVE;
  uint64_t created = 0;
  Fp created_by = {};
  Bytes sealed;                      // 40 bytes, or empty once destroyed
};

struct ClientRec {
  Fp fp = {};
  std::string cn;
  uint64_t enrolled = 0;
  uint8_t state = ITEM_ACTIVE;
  std::vector<Fp> enrolled_by;       // the approving operators
  std::string policy;
  uint64_t expires = 0;              // UTC seconds; 0: until revoked
  // Enrolled now: not revoked, and a timed enrollment has not ended
  bool usable(uint64_t now) const { return state == ITEM_ACTIVE && (expires == 0 || now < expires); }
};

struct PolicyRec {
  std::string name;
  std::vector<std::string> kek_patterns;  // fnmatch patterns
  uint8_t ops = 0;                        // PolicyOps bits
  std::vector<std::string> ctx_prefixes;  // empty: any context
  std::vector<std::string> sources;       // addresses or CIDR; empty: any
  uint8_t hour_start = 0, hour_end = 24;  // UTC, [start, end)
  uint32_t rate = 0;                      // per minute; 0: rate_default
};

struct OperatorRec {
  Fp fp = {};
  std::string name;
  uint8_t state = ITEM_ACTIVE;
};

struct PeerRec {
  Fp fp = {};
  std::string node_name;
  std::vector<std::string> addrs;
};

struct NodeCfgRec {
  std::string node_name;
  uint8_t mode = MODE_SHARES;
};

struct PendingRec {
  uint8_t change_id[ID_LEN] = {0};
  uint16_t op = 0;
  uint8_t state = PENDING_OPEN;
  uint64_t created = 0, expires = 0;
  Fp proposer = {};
  std::vector<Fp> approvals;          // the proposer is the first
  Bytes body;                         // the request body proposed
};

// Fixed layouts (exposed for the tests)
bool encode_meta(const MetaRec &r, Bytes &b);
bool decode_meta(const Bytes &b, MetaRec &r);
bool encode_kek(const KekRec &r, Bytes &b);
bool decode_kek(const Bytes &b, KekRec &r);
bool encode_client(const ClientRec &r, Bytes &b);
bool decode_client(const Bytes &b, ClientRec &r);
bool encode_policy(const PolicyRec &r, Bytes &b);
bool decode_policy(const Bytes &b, PolicyRec &r);
bool encode_operator(const OperatorRec &r, Bytes &b);
bool decode_operator(const Bytes &b, OperatorRec &r);
bool encode_peer(const PeerRec &r, Bytes &b);
bool decode_peer(const Bytes &b, PeerRec &r);
bool encode_nodecfg(const NodeCfgRec &r, Bytes &b);
bool decode_nodecfg(const Bytes &b, NodeCfgRec &r);
bool encode_pending(const PendingRec &r, Bytes &b);
bool decode_pending(const Bytes &b, PendingRec &r);
void kek_index_key(const std::string &name, uint32_t version, uint8_t key[32]);

struct StoreConfig {
  std::string root;                  // the gxObjRepl node folder
  std::string name, peer_name;       // node names
  std::string ca, cert, key;         // replication TLS (the node's own certificate)
  std::string allow_cn;              // copy: the primary's certificate CN
  std::string copy;                  // primary: the copy's HOST:PORT
  std::string listen_addr = "127.0.0.1";
  int listen_port = 52074;
  bool primary = true;
  std::function<void(const std::string &)> log;
};

class Store {
public:
  Store();
  ~Store();
  Store(const Store &) = delete;
  Store &operator=(const Store &) = delete;

  static const char *const DATABASES[8];
  static std::string index_spec();

  int open(const StoreConfig &cfg, std::string &err);  // 0, or -1 with err
  void close();
  bool is_open() const;
  bool primary() const { return is_primary; }
  datareel::gxObjRepl &repl() { return *node; }

  // The record MAC key: set at unseal, cleared at seal
  void set_record_key(const uint8_t rk[32]);
  void clear_record_key();
  bool has_record_key() const;
  // Every record of every database against RK. False with the first bad
  // one in BAD ("db id"), or the error
  bool verify_all(const uint8_t rk[32], std::string &bad);

  // Generic records. get_record() checks the MAC when a key is set
  bool get_record(const std::string &db, uint64_t id, Bytes &body);
  std::vector<uint64_t> ids(const std::string &db);
  std::vector<uint64_t> find(const std::string &index, const uint8_t *key, unsigned n);
  // Writes: primary only, under begin()/commit(), with a record key
  bool begin();
  bool put_record(const std::string &db, uint64_t id, const Bytes &body, uint64_t *new_id = 0);
  bool commit();
  void rollback();
  std::string error() const { return err; }

  // Typed reads
  bool get_meta(MetaRec &r);
  bool find_kek(const std::string &name, uint32_t version, KekRec &r, uint64_t *id = 0);
  std::vector<std::pair<uint64_t, KekRec>> kek_versions(const std::string &name);
  std::vector<KekRec> list_keks();
  bool find_client(const Fp &fp, ClientRec &r, uint64_t *id = 0);
  bool find_operator(const Fp &fp, OperatorRec &r, uint64_t *id = 0);
  bool find_peer(const Fp &fp, PeerRec &r, uint64_t *id = 0);
  bool find_policy(const std::string &name, PolicyRec &r, uint64_t *id = 0);
  bool find_nodecfg(const std::string &node, NodeCfgRec &r, uint64_t *id = 0);
  bool find_pending(const uint8_t change_id[16], PendingRec &r, uint64_t *id = 0);
  std::vector<ClientRec> list_clients();
  std::vector<PolicyRec> list_policies();
  std::vector<OperatorRec> list_operators();
  std::vector<PeerRec> list_peers();
  std::vector<PendingRec> list_pending();
  // Every enrolled fingerprint (usable clients, active operators, peers)
  std::vector<Fp> enrolled_fingerprints();

  // Typed writes (inside begin()/commit()); id 0 adds a record
  bool put_meta(uint64_t id, const MetaRec &r);
  bool put_kek(uint64_t id, const KekRec &r);
  bool put_client(uint64_t id, const ClientRec &r);
  bool put_policy(uint64_t id, const PolicyRec &r);
  bool put_operator(uint64_t id, const OperatorRec &r);
  bool put_peer(uint64_t id, const PeerRec &r);
  bool put_nodecfg(uint64_t id, const NodeCfgRec &r);
  bool put_pending(uint64_t id, const PendingRec &r);
  uint64_t meta_id();

private:
  bool mac(const uint8_t rk[32], const std::string &db, uint64_t id, const uint8_t *body, size_t n, uint8_t out[32]);
  bool check_and_strip(const std::string &db, uint64_t id, Bytes &raw);

private:
  std::unique_ptr<datareel::gxObjRepl> node;
  mutable std::mutex key_lock;
  SecureBuffer record_key;
  bool is_primary = true;
  std::string err;
};

// Fingerprint helpers
std::string fp_hex(const Fp &fp);                   // lower case hex, no colons
bool fp_parse(const std::string &s, Fp &fp);        // hex with or without colons
bool cert_fingerprint(const std::string &pem, Fp &fp, std::string *cn = 0);
bool cert_file_fingerprint(const std::string &fname, Fp &fp, std::string *cn = 0);
// The certificate chains to the CA in CA_FILE
bool cert_signed_by(const std::string &pem, const std::string &ca_file, std::string &why);

// First setup of a store (the internal init helper; drkmsctl init later):
// makes the cluster id and the MK, splits the MK k-of-n, writes meta,
// nodecfg for each node, the first operators and the peers. Returns the
// MK and the shares to the caller.
struct InitOperator { std::string name, cert_file; };
struct InitPeer { std::string node_name, cert_file; std::vector<std::string> addrs; };
struct InitNode { std::string node_name; uint8_t mode = MODE_SHARES; };
struct InitParams {
  uint8_t k = 2, n = 3, approve_k = 2;
  std::vector<InitOperator> operators;
  std::vector<InitPeer> peers;
  std::vector<InitNode> nodes;
};
struct Share;
bool store_init(const StoreConfig &cfg, const InitParams &params, uint8_t cluster_id[16],
		SecureBuffer &mk, std::vector<Share> &shares, std::string &err);

} // namespace drkms

#endif // __DRKMS_STORE_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
