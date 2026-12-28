drkms packaging (RHEL 8, 9 and 10 x86_64)

  drkms.spec            the RPM, made from an unpacked binaries package by
                        make_rpms.sh; nothing is compiled
  make_rpms.sh          make_rpms.sh <unpacked package folder> [output folder]
  install_drkms.sh      the binaries package's installer (dry run unless
                        --install)
  drkms.conf            the shipped /etc/drkms/drkms.conf, all comments
  client.conf.example   a drkms-get client.conf
  sysctl-90-drkms.conf  reserves 52073-52074 (in the ephemeral range)
  README_package.txt    the binaries package's README.txt (@V@ = version)
  build_openssl35.sh    the static OpenSSL 3.5.9 for the RHEL 8 build

Builds, each in a clean Rocky container from a git archive of the source:
  RHEL 10, 9   dnf install gcc-c++ make openssl-devel; make; make test
               (RHEL 9 needs openssl-devel 3.5, RHEL 9.7 or later)
  RHEL 8       build_openssl35.sh /opt/openssl-3.5, then
               make OPENSSL35_PREFIX=/opt/openssl-3.5 (and make test the
               same way; the FIPS rounds have no provider and fail)
Strip drkms, drkmsctl and drkms-get (strip --strip-unneeded) before
packaging. The tests make their certificates with the openssl tool; on
RHEL 8 use the 3.5 tool (PATH=/opt/openssl-3.5/bin:$PATH with a minimal
openssl.cnf), because RHEL 8's 1.1.1 doubles basicConstraints in the
test CA and OpenSSL 3.5 refuses it.

The binaries package layout: rhel10/, rhel9/, rhel8_openssl35/ (drkms,
drkmsctl, drkms-get, sha256sum.txt), etc/ (drkms_server.service from
../etc, drkms.conf, client.conf.example, sysctl-90-drkms.conf), docs/
(README.txt, drkms_README.txt = ../README.txt, protocol.md, LICENSE),
install_drkms.sh and README.txt.
