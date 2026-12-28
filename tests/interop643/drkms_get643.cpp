// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Source Code File Name: drkms_get643.cpp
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

The DataReel 6.4.3 interop client: a minimal drkms-get built on DataReel
6.4.3's gxStream (TLS with a client certificate) and drkms's message and
blob codec, which use no DataReel code. It unwraps a blob from a node
built on DataReel 7.5.2, which the spec requires before phase 2.

  drkms_get643 HOST PORT SERVER_NAME CA CERT KEY BLOB.drkms

Writes the secret to stdout. Exit 0 ok, 2 refused (prints the status),
4 no answer, 1 usage. Built by tests/interop643/build643.sh, never into
the repo: the 6.4.3 sources come from a git archive of the DataReel
clone's 6.4.3 tag under ~/tmp/drkms-tests.
*/
// ----------------------------------------------------------- //
#include "drkms_crypto.h"
#include "drkms_proto.h"
#include "drkms_msg.h"
#include "drkms_blob.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <fstream>
#include <sstream>

#include "gxstream.h"

using namespace drkms;

int main(int argc, char **argv)
{
  if(argc != 8) {
    fprintf(stderr, "usage: drkms_get643 HOST PORT SERVER_NAME CA CERT KEY BLOB.drkms\n");
    return 1;
  }
  std::string err;
  if(!crypto_check(err)) { fprintf(stderr, "drkms_get643: %s\n", err.c_str()); return 1; }
  std::ifstream in(argv[7]);
  std::stringstream ss;
  ss << in.rdbuf();
  Bytes bin;
  Blob b;
  if(!blob_dearmor(ss.str(), bin) || !blob_decode(bin.data(), bin.size(), b)) {
    fprintf(stderr, "drkms_get643: %s is not an armored drkms blob\n", argv[7]);
    return 1;
  }

  gxStream s;
  s.SetClientCert(argv[5], argv[6]);
  s.SetServerCAFile(argv[4]);
  s.SetServerName(argv[3]);
  s.SetMaxBlockSize((gxUINT32)MAX_BODY);
  if(s.StreamClient(atoi(argv[2]), argv[1]) != 0) {
    fprintf(stderr, "drkms_get643: cannot connect: %s %s\n", s.SocketExceptionMessage(), s.TLSError());
    return 4;
  }
  Message q;
  q.op = OP_UNWRAP;
  q.req_id = 0x0643064306430643ULL;
  q.add(TAG_BLOB, bin);
  Bytes body;
  if(!msg_encode(q, body)) return 1;
  gxBlockHeader rq, rp;
  rq.block_length = (__ULWORD__)body.size();
  char *reply = (char *)s.RequestBlock(body.data(), rq, rp);
  if(!reply) {
    fprintf(stderr, "drkms_get643: no reply: %s %s\n", s.SocketExceptionMessage(), s.TLSError());
    return 4;
  }
  Message r;
  uint16_t st = msg_decode((const uint8_t *)reply, (size_t)rp.block_length, true, r);
  if(st != ST_OK || r.op != OP_UNWRAP || r.req_id != q.req_id) {
    memset(reply, 0, (size_t)rp.block_length);
    delete[] reply;
    fprintf(stderr, "drkms_get643: bad reply\n");
    return 4;
  }
  memset(reply, 0, (size_t)rp.block_length);
  delete[] reply;
  s.Close();
  if(r.status != ST_OK) { fprintf(stderr, "drkms_get643: status %u\n", r.status); return 2; }
  const Field *f = r.find(TAG_SECRET);
  if(!f) return 2;
  if(fwrite(f->value.data(), 1, f->value.size(), stdout) != f->value.size()) return 7;
  crypto_cleanup();
  return 0;
}
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
