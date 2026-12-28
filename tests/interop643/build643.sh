#!/bin/sh
# Builds the DataReel 6.4.3 interop client, drkms_get643, outside the repo.
#
#   tests/interop643/build643.sh DATAREEL_GIT DEST
#
# DATAREEL_GIT is a DataReel clone with the 6.4.3 tag; it is only read
# (git archive). DEST (for example ~/tmp/drkms-tests/dr643) gets the 6.4.3
# include and src folders, the objects and the program. Nothing from 6.4.3
# goes into the drkms repo.
set -e
[ $# -eq 2 ] || { echo "usage: build643.sh DATAREEL_GIT DEST" >&2; exit 1; }
DRGIT=$1
DEST=$2
HERE=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$DEST/obj"
TAG=$(git -C "$DRGIT" rev-parse "6.4.3^{commit}")
if [ "$(cat "$DEST/DATAREEL_COMMIT" 2>/dev/null)" != "$TAG" ]; then
  rm -rf "$DEST/include" "$DEST/src"
  git -C "$DRGIT" archive 6.4.3 include src | tar -x -C "$DEST"
  echo "$TAG" > "$DEST/DATAREEL_COMMIT"
fi
# The 6.4.3 env/linux.env defaults, with SSL
D="-DGNU -D__UNIX__ -D__LINUX__ -D__X86__ -D_LARGEFILE64_SOURCE -D_FILE_OFFSET_BITS=64 -D_LARGE_FILES
 -D__64_BIT_DATABASE_ENGINE__ -D__ENABLE_64_BIT_INTEGERS__ -D__USE_NATIVE_INT_TYPES__ -D__USE_NATIVE_FLOAT_TYPES__
 -D__USE_ANSI_CPP__ -D__USE_CPP_IOSTREAM__ -D__NO_DEBUG_OPTIONS__ -D__CONSOLE__ -D__REENTRANT__ -D_REENTRANT
 -D__POSIX__ -D_POSIX_PTHREAD_SEMANTICS -D__USE_GX_SSL_EXTENSIONS__"
CXX=${CXX:-g++}
for f in gxstream gxsocket gxssl ustring membuf strutil; do
  $CXX -std=c++17 -O2 $D -I"$DEST/include" -c "$DEST/src/$f.cpp" -o "$DEST/obj/$f.o"
done
# drkms's codec uses no DataReel code
for f in drkms_crypto drkms_shamir drkms_blob drkms_msg; do
  $CXX -std=c++17 -O2 -Wall -Wextra -I"$HERE/include" -c "$HERE/src/$f.cpp" -o "$DEST/obj/$f.o"
done
$CXX -std=c++17 -O2 -Wall -Wextra $D -I"$HERE/include" -I"$DEST/include" "$HERE/tests/interop643/drkms_get643.cpp" \
  "$DEST"/obj/*.o -lssl -lcrypto -lpthread -o "$DEST/drkms_get643"
echo "built $DEST/drkms_get643 on DataReel 6.4.3"
