#!/bin/bash
# 12/28/2026: Makes the drkms RPMs from an unpacked Linux binaries package
# (rhel10, rhel9, rhel8_openssl35, etc/, docs/); nothing is compiled.
#   make_rpms.sh <unpacked package folder> [output folder]
# Makes drkms-<v>-1.el10, .el9 and .el8 x86_64 RPMs. xz payload, so the
# RHEL 8 rpm reads packages made on RHEL 10.
set -e
SPEC=$(cd $(dirname $0) && pwd)/drkms.spec
PKG=$(cd "${1:?usage: $0 <unpacked package folder> [output folder]}" && pwd)
OUT=$(mkdir -p "${2:-.}" && cd "${2:-.}" && pwd)
VERSION=$(sed -n 's/^drkms \([0-9.]*\) .*/\1/p' $PKG/README.txt | head -1)
# "drkms 2026.112 alpha 2 ..." makes RPM release 2; no alpha, release 1
RELEASE=$(sed -n 's/^drkms [0-9.]* alpha \([0-9]*\) .*/\1/p' $PKG/README.txt | head -1); RELEASE=${RELEASE:-1}
[ -n "$VERSION" ] || { echo "ERROR: cannot read the version from $PKG/README.txt"; exit 1; }
[ -f $PKG/docs/LICENSE ] || { echo "ERROR: $PKG/docs/LICENSE is missing"; exit 1; }
command -v rpmbuild >/dev/null || { echo "ERROR: rpmbuild not found: sudo dnf install rpm-build"; exit 1; }
TOP=$(mktemp -d); trap 'rm -rf $TOP' EXIT
made=0
for b in rhel10:el10 rhel9:el9 rhel8_openssl35:el8; do
  build=${b%%:*}; dist=${b#*:}
  [ -f $PKG/$build/drkms ] || continue
  (cd $PKG/$build && sha256sum -c --quiet sha256sum.txt) || { echo "ERROR: sha256 check of $PKG/$build failed"; exit 1; }
  rpmbuild -bb --quiet --define "_topdir $TOP" --define "dist .$dist" --define "pkgdir $PKG" \
    --define "drkms_build $build" --define "drkms_version $VERSION" --define "drkms_release $RELEASE" $SPEC
  made=$((made+1))
done
find $TOP/RPMS -name '*.rpm' -exec cp -v {} $OUT/ \;
(cd $OUT && for r in drkms-$VERSION-$RELEASE.el*.rpm; do sha256sum $r > $r.sha256sum; done)
echo "Made $made RPMs of $VERSION-$RELEASE in $OUT"
