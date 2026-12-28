// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_client.cpp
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

drkms client side. See drkms_client.h.
*/
// ----------------------------------------------------------- //
#include "drkms_client.h"
#include "drkms_shamir.h"
#include "drkms_unseal.h"

#include <stdlib.h>
#include <string.h>

#include "gxstream.h"

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/evp.h>

using namespace datareel;

namespace drkms {

Client::Client() { }
Client::~Client() { close(); }

bool split_host_port(const std::string &s, std::string &host, int &port)
{
  size_t c = s.rfind(':');
  if(c == std::string::npos) return false;
  host = s.substr(0, c);
  if(host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
  std::string p = s.substr(c + 1);
  if(p.empty() || p.size() > 5) return false;
  for(char ch : p) if(ch < '0' || ch > '9') return false;
  port = atoi(p.c_str());
  return port > 0 && port < 65536;
}

bool Client::connect(const std::string &host, int port, const std::string &ca, const std::string &cert,
		     const std::string &key, int timeout_sec, std::string &err)
{
  close();
  stream.reset(new gxStream);
  gxsTLSConnection &c = stream->Connection();
  c.SetProtocol(gxSSL_TLSv1_3);
  c.SetCAFile(ca);
  c.SetVerifyPeer(true);
  c.SetTimeout(timeout_sec);
  stream->SetClientCert(cert, key);
  stream->SetMaxBlockSize((gxUINT32)MAX_BODY);
  if(stream->Connect(host, port) != 0) {
    err = "cannot connect to " + host + ":" + std::to_string(port) + ": " + c.Error();
    stream.reset();
    return false;
  }
  return true;
}

bool Client::server_fingerprint(uint8_t fp[32]) const
{
  if(!stream) return false;
  SSL *ssl = (SSL *)stream->Connection().TLS().GetSSL();
  if(!ssl) return false;
  X509 *x = SSL_get1_peer_certificate(ssl);
  if(!x) return false;
  unsigned int n = 0;
  bool ok = X509_digest(x, EVP_sha256(), fp, &n) == 1 && n == 32;
  X509_free(x);
  return ok;
}

void Client::close()
{
  if(stream) stream->Close();
  stream.reset();
}

bool Client::connected() const
{
  return stream && stream->Connection().IsOpen();
}

bool Client::request(Message &req, Message &reply, std::string &err)
{
  if(!stream) { err = "not connected"; return false; }
  while(req.req_id == 0) random_bytes((uint8_t *)&req.req_id, sizeof(req.req_id));
  req.reply = false;
  Bytes body;
  if(!msg_encode(req, body)) { err = "cannot encode the request"; return false; }
  gxBlockHeader rq, rp;
  rq.block_length = (__ULWORD__)body.size();
  std::vector<unsigned char> out;
  if(stream->RequestBlock(body.data(), rq, rp, out) != 0) {
    err = std::string("request failed: ") + stream->SocketExceptionMessage();
    close();
    return false;
  }
  if(msg_decode(out.data(), out.size(), true, reply) != ST_OK) { err = "bad reply"; close(); return false; }
  if(reply.op != req.op || reply.req_id != req.req_id) { err = "reply does not match the request"; close(); return false; }
  return true;
}

bool Client::unseal_with_share(const Share &s, uint8_t &shares_left, uint16_t &status, std::string &err)
{
  Message q, r;
  q.op = OP_UNSEAL_BEGIN;
  if(!request(q, r, err)) return false;
  status = r.status;
  if(r.status != ST_OK) return true;
  const Field *pub = r.find(TAG_UNSEAL_PUBKEY), *cid = r.find(TAG_CLUSTER_ID), *nn = r.find(TAG_NODE_NAME);
  if(!pub || !cid || !nn) { err = "UnsealBegin reply is missing fields"; return false; }
  SecureBuffer payload;
  if(!payload.alloc(1 + SHARE_LEN)) return false;
  payload.data()[0] = s.x;
  memcpy(payload.data() + 1, s.y.data(), SHARE_LEN);
  Bytes sender_pub, c;
  if(!unseal_seal(pub->value, cid->value.data(), field_text(*nn), UNSEAL_PURPOSE_SHARE, payload.data(),
		  payload.size(), sender_pub, c)) {
    err = "cannot encrypt the share to the node";
    return false;
  }
  Message q2, r2;
  q2.op = OP_UNSEAL_SHARE;
  q2.add(TAG_UNSEAL_PUBKEY, sender_pub);
  q2.add(TAG_UNSEAL_PAYLOAD, c);
  if(!request(q2, r2, err)) return false;
  status = r2.status;
  shares_left = 0;
  const Field *left = r2.find(TAG_SHARES_LEFT);
  if(left) field_u8(*left, shares_left);
  return true;
}

} // namespace drkms
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
