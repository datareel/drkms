// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_tool.h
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

Helpers shared by drkmsctl and drkms-get: passphrases from a prompt
(no echo) or a file descriptor, whole-file reads, new mode 600 files,
status names and the fcrypt-style exit codes.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_TOOL_HPP__
#define __DRKMS_TOOL_HPP__

#include "drkms_crypto.h"

#include <string>

namespace drkms {

const char *const DRKMS_TOOLS_VERSION = "2026.112";

// Exit codes, as fcrypt: 0 ok, 1 usage or bad request, 2 refused or
// unwrap failed, 3 not found, 4 no node could answer, 7 read or write error
enum ToolExit { EXIT_OK = 0, EXIT_USAGE = 1, EXIT_REFUSED = 2, EXIT_NOT_FOUND = 3, EXIT_NO_NODE = 4,
		EXIT_IO = 7 };

const char *status_name(uint16_t st);
int status_exit(uint16_t st);

// A passphrase: one line from FD (fd >= 0; the newline is dropped), or a
// prompt on /dev/tty with echo off. Never from the command line.
bool read_passphrase(int fd, const std::string &prompt, SecureBuffer &out, std::string &err);
// The same, asked twice on a terminal and compared (new passphrases)
bool read_new_passphrase(int fd, const std::string &prompt, size_t min_len, SecureBuffer &out, std::string &err);

bool read_whole_file(const std::string &fname, Bytes &out, size_t max, std::string &err);
bool read_whole_fd(int fd, SecureBuffer &out, size_t max, std::string &err);
// Creates FNAME (it must not exist) with mode 600 and writes N bytes
bool write_new_file(const std::string &fname, const uint8_t *p, size_t n, std::string &err);
// Lower case hex, and its reverse (even length, hex digits only)
std::string hex_bytes(const uint8_t *p, size_t n);
bool hex_decode(const std::string &s, Bytes &out);
// Writes all N bytes to FD
bool write_all(int fd, const uint8_t *p, size_t n);
// The file exists, is a regular file and has no group or other bits
bool private_file(const std::string &fname, std::string &err);

} // namespace drkms

#endif // __DRKMS_TOOL_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
