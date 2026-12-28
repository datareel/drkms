// ------------------------------- //
// -------- Start of File -------- //
// ------------------------------- //
// ----------------------------------------------------------- //
// C++ Header File Name: drkms_rate.h
// Compiler Used: GCC
// Produced By: DataReel Software Development Team
// File Creation Date: 12/28/2026
// Date Last Modified: 12/28/2026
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

The per-client rate limit: at most N requests in any 60 seconds, a
sliding window. The 2026.1 test builds counted per clock minute, so a burst that
crossed a minute boundary got up to 2N and a test that crossed one
failed. Times are milliseconds from a monotonic clock.
*/
// ----------------------------------------------------------- //
#ifndef __DRKMS_RATE_HPP__
#define __DRKMS_RATE_HPP__

#include <stdint.h>
#include <deque>

namespace drkms {

const uint64_t RATE_WINDOW_MS = 60000;

// One client's window: the times of its accepted requests in the last
// 60 seconds, oldest first. Holds at most lim entries.
struct RateWindow {
  std::deque<uint64_t> at;

  // true and the request counted when fewer than lim were accepted in
  // the 60 seconds before now_ms; false (not counted) otherwise
  bool allow(uint64_t now_ms, uint32_t lim) {
    while(!at.empty() && now_ms - at.front() >= RATE_WINDOW_MS) at.pop_front();
    if(at.size() >= lim) return false;
    at.push_back(now_ms);
    return true;
  }
  bool idle(uint64_t now_ms) const { return at.empty() || now_ms - at.back() >= RATE_WINDOW_MS; }
};

} // namespace drkms

#endif // __DRKMS_RATE_HPP__
// ----------------------------------------------------------- //
// ------------------------------- //
// --------- End of File --------- //
// ------------------------------- //
