# 12/28/2026: RPM of the drkms key server for RHEL 8, 9 and 10 (and their
# rebuilds), made from the programs of the Linux binaries package by
# make_rpms.sh; nothing is compiled here. It installs drkms, drkmsctl and
# drkms-get in /usr/bin, the systemd unit drkms_server.service (not
# enabled, not started), the drkms user and group, /etc/drkms with a
# commented drkms.conf, /var/lib/drkms and /var/log/drkms, and
# /usr/lib/sysctl.d/90-drkms.conf, which reserves ports 52073-52074.
#
# Defined by make_rpms.sh:
#   pkgdir        the unpacked Linux binaries package
#   drkms_build   its build folder: rhel10, rhel9 or rhel8_openssl35
#   drkms_version the release (2026.112)
#   drkms_release the RPM release: 1 = alpha 1, 2 = alpha 2,
#                 3 = alpha 3 (default 1)

%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none
%global _binary_payload w9.xzdio
%{!?drkms_release:%global drkms_release 1}

Name:           drkms
Version:        %{drkms_version}
Release:        %{drkms_release}%{?dist}
Summary:        DataReel key server for EPDB and fcrypt KMS slots
License:        GPL-3.0-or-later
URL:            https://datareel.com/drkms/
ExclusiveArch:  x86_64
%if "%{drkms_build}" == "rhel9" || "%{drkms_build}" == "rhel10"
# The system OpenSSL must be 3.5 or later
Requires:       openssl-libs >= 1:3.5.0
%endif
Requires(pre):  shadow-utils
%{?systemd_requires}
BuildRequires:  systemd-rpm-macros

%description
drkms is a self-hosted key server for DataReel's Encrypted Password
Database (EPDB) and fcrypt. A server keeps a small wrapped blob instead
of a password or key file; drkms-get asks a drkms node to unwrap it over
mutual TLS 1.3 and pipes the secret into the -fd options. The node keeps
its key encryption keys sealed by a master key that operators unseal
with k-of-n shares. drkmsctl is the admin tool.
%if "%{drkms_build}" == "rhel8_openssl35"

This RHEL 8 build has OpenSSL 3.5.9 built in. It has no FIPS provider,
so fips on in drkms.conf or client.conf does not work with it.
%endif

%prep

%build

%install
B=%{pkgdir}/%{drkms_build}
install -d %{buildroot}%{_bindir}
install -m 755 $B/drkms $B/drkmsctl $B/drkms-get %{buildroot}%{_bindir}/
install -d %{buildroot}%{_unitdir}
sed -e 's|^# Not installed by the build.*|# Installed by the drkms RPM and not enabled. Before the first start an|' \
    -e 's|^# /etc/systemd/system/.*|# administrator writes /etc/drkms/drkms.conf and the certificates and|' \
    -e 's|^# systemctl daemon-reload and systemctl enable.*|# runs drkmsctl init (/usr/share/doc/drkms/README.txt).|' \
    %{pkgdir}/etc/drkms_server.service > %{buildroot}%{_unitdir}/drkms_server.service
chmod 644 %{buildroot}%{_unitdir}/drkms_server.service
install -d -m 755 %{buildroot}%{_sysconfdir}/drkms %{buildroot}%{_sysconfdir}/drkms/operators
install -m 640 %{pkgdir}/etc/drkms.conf %{buildroot}%{_sysconfdir}/drkms/drkms.conf
install -d -m 700 %{buildroot}%{_sharedstatedir}/drkms %{buildroot}%{_localstatedir}/log/drkms
install -d %{buildroot}%{_docdir}/%{name} %{buildroot}%{_licensedir}/%{name}
for f in README.txt protocol.md admin_guide.md examples.md AGENTS.md CLAUDE.md GEMINI.md drkms_README.txt; do
  install -m 644 %{pkgdir}/docs/$f %{buildroot}%{_docdir}/%{name}/
done
install -m 644 %{pkgdir}/etc/client.conf.example %{buildroot}%{_docdir}/%{name}/
install -d %{buildroot}%{_sysctldir}
install -m 644 %{pkgdir}/etc/sysctl-90-drkms.conf %{buildroot}%{_sysctldir}/90-drkms.conf
install -m 644 %{pkgdir}/docs/LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE

%pre
getent group drkms >/dev/null || groupadd -r drkms
getent passwd drkms >/dev/null || useradd -r -g drkms -d /var/lib/drkms -s /sbin/nologin -c "drkms key server" drkms
exit 0

%post
%systemd_post drkms_server.service
# Reserve 52073-52074 now, added to any ports already reserved (the file
# above does it at boot)
cur=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)
case ",$cur," in
  *,52073-52074,*) ;;
  *) sysctl -q -w net.ipv4.ip_local_reserved_ports="${cur:+$cur,}52073-52074" >/dev/null 2>&1 || : ;;
esac

%preun
%systemd_preun drkms_server.service

%postun
# No restart on upgrade: a restarted node starts sealed and needs the
# operators' shares again. Restart it by hand when the operators are ready.
%systemd_postun drkms_server.service

%files
%license %{_licensedir}/%{name}/LICENSE
%doc %{_docdir}/%{name}
%{_bindir}/drkms
%{_bindir}/drkmsctl
%{_bindir}/drkms-get
%{_unitdir}/drkms_server.service
%{_sysctldir}/90-drkms.conf
%dir %{_sysconfdir}/drkms
%dir %{_sysconfdir}/drkms/operators
%config(noreplace) %attr(640,root,drkms) %{_sysconfdir}/drkms/drkms.conf
%dir %attr(700,drkms,drkms) %{_sharedstatedir}/drkms
%dir %attr(700,drkms,drkms) %{_localstatedir}/log/drkms

%changelog
* Tue Dec 29 2026 DataReel Software Development <datareel@datareel.com> - 2026.112-3
- 2026.112 alpha 3: timed enrollments (client add --for), kek enable, policy
  show, pending lists what each change does, and a revoked certificate can be
  enrolled again. Upgrade the copy node before the first timed enrollment

* Mon Dec 28 2026 DataReel Software Development <datareel@datareel.com> - 2026.112-2
- 2026.112 alpha 2: the administrator guide (admin_guide.md), worked
  examples (examples.md) and the AI-assisted guide (AGENTS.md, CLAUDE.md,
  GEMINI.md) in /usr/share/doc/drkms; the programs are the same as alpha 1

* Mon Dec 28 2026 DataReel Software Development <datareel@datareel.com> - 2026.112-1
- Test package: drkms phase 1 (milestones 1-3), bundled DataReel 7.5.2; numbered
  2026.112 to match fcrypt and EPDB 2026.112;
  default ports 52073 and 52074 (reserved by sysctl), rate limit over a
  sliding 60-second window
