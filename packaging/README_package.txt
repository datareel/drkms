drkms @V@ @A@ (phase 1), the DataReel key server, for Linux x86_64

ALPHA RELEASE, for testing: do not use it with real secrets. Known
limits are in docs/protocol.md and docs/admin_guide.md.

drkms is a self-hosted key server for the Encrypted Password Database
(EPDB) and fcrypt 2026.112 KMS slots. A server keeps a small wrapped
blob instead of a password or key file; drkms-get asks a drkms node to
unwrap it over mutual TLS 1.3. The node's KEKs are sealed by a master
key that operators unseal with k-of-n share files (default 2 of 3).

  drkms       the key server (systemd unit drkms_server.service)
  drkmsctl    the admin tool: init, unseal, seal, status, KEKs, clients,
              policies, operators, approvals, wrap, audit
  drkms-get   the client helper (/etc/drkms/client.conf)

Builds and their OpenSSL:
  rhel10/           RHEL 10, the system OpenSSL 3.5
  rhel9/            RHEL 9, the system OpenSSL 3.5 (RHEL 9.7 or later)
  rhel8_openssl35/  RHEL 8, OpenSSL 3.5.9 LTS built in, no FIPS provider
                    (fips on does not work); also the generic build for
                    other distributions with glibc 2.28 or later
Each folder has sha256sum.txt. On RHEL, the RPMs drkms-@V@-@R@.el10, .el9
and .el8 install the same programs in /usr/bin for you, with these docs
in /usr/share/doc/drkms.

Install without the RPM:  ./install_drkms.sh  (dry run), then
sudo ./install_drkms.sh --install. It installs in /usr/local/bin, makes
the drkms user, /etc/drkms, /var/lib/drkms, /var/log/drkms, the unit and
/etc/sysctl.d/90-drkms.conf, and does not enable or start the service,
open a port or run init.

PORTS: 52073 for unlocks, admin and peer unseal ("listen"), 52074 for
replication ("repl_listen", a copy node only). Both are in the Linux
ephemeral range (32768-60999), so the RPM (/usr/lib/sysctl.d/90-drkms.conf)
and install_drkms.sh (/etc/sysctl.d/90-drkms.conf) reserve them with
net.ipv4.ip_local_reserved_ports. If another sysctl file also sets that
key, list all the ports in /etc/sysctl.d/90-drkms.conf: the last file
wins. Open 52073/tcp in the firewall, for example:
  firewall-cmd --permanent --add-port=52073/tcp && firewall-cmd --reload

FIRST START (docs/admin_guide.md walks through it; docs/examples.md has
worked examples; docs/protocol.md has the full syntax):
  1. Make a drkms CA, a node certificate and key (/etc/drkms/ca.crt,
     node.crt, node.key mode 600 owned by drkms), and one certificate per
     operator in /etc/drkms/operators/.
     On RHEL 8, make the CA with a config that adds basicConstraints
     once: "openssl req -x509 -addext basicConstraints=..." with the
     system openssl 1.1.1 doubles it (its v3_ca section adds one too),
     and drkms (OpenSSL 3.5) then refuses the CA as invalid.
  2. sudo -u drkms drkmsctl init -c /etc/drkms/drkms.conf \
       --share-dir=/var/lib/drkms/init-shares \
       --operator=op1:/etc/drkms/operators/op1.crt ... (one per operator)
     Move the share files off the node, one to each operator.
  3. systemctl enable --now drkms_server
  4. Each of k operators: drkmsctl --node=HOST:52073 --cert=.. --key=.. \
       unseal --share=share-N.drks
  5. drkmsctl kek create, policy set, client add (a second operator
     approves), then clients use drkms-get, fcrypt --kms or EPDB KMS
     blocks with /etc/drkms/client.conf (etc/client.conf.example).
The node starts SEALED after every restart or reboot; the RPM does not
restart it on upgrade for that reason.

Rate limits: a policy's "rate N" (or rate_default, 60) allows N requests
from a client in any 60 seconds, a sliding window.

docs/:
  admin_guide.md    the administrator guide: install, certificates, init,
                    unseal, KEKs, policies, clients, backups, upgrades
  examples.md       worked examples, from a first node to fcrypt and EPDB
  protocol.md       the spec and every choice made while building
  AGENTS.md         the guide for AI agents that assist administrators
                    (CLAUDE.md and GEMINI.md import it)
  drkms_README.txt  build and test
  LICENSE           GNU GPL v3 or later
