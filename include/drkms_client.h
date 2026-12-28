// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_client.h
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

drkms client side: one mutual TLS 1.3 gxStream connection to a node and
one request and reply per block (docs/protocol.md, Wire protocol). Used
by the node for peer unseal and by the tests; drkmsctl and drkms-get
build on it later.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_CLIENT_HPP__
#define __DRKMS_CLIENT_HPP__

#include "drkms_msg.h"

#include <memory>

namespace datareel { class gxStream; }

namespace drkms {

struct Share;

class Client {
public:
  Client();
  ~Client();
  Client(const Client &) = delete;
  Client &operator=(const Client &) = delete;

  // HOST is checked against the node certificate (DNS or IP SAN)
  bool connect(const std::string &host, int port, const std::string &ca, const std::string &cert,
	       const std::string &key, int timeout_sec, std::string &err);
  void close();
  bool connected() const;
  // Sends REQ (a random request id is set when it is 0) and reads the
  // reply, which must echo the op and the request id
  bool request(Message &req, Message &reply, std::string &err);

  // The node certificate's SHA-256 fingerprint (DER), for pinning
  bool server_fingerprint(uint8_t fp[32]) const;

  // Helpers on top of request()
  bool unseal_with_share(const Share &s, uint8_t &shares_left, uint16_t &status, std::string &err);

private:
  std::unique_ptr<datareel::gxStream> stream;
};

// Splits "HOST:PORT", "[V6]:PORT" or ":PORT" (host empty)
bool split_host_port(const std::string &s, std::string &host, int &port);

} // namespace drkms

#endif // __DRKMS_CLIENT_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
