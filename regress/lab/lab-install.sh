#!/usr/bin/env bash
# Runs ON a lab VM as root, from a bundle directory holding:
#   trissh.tar.gz (opt/trissh/... from the root/trissh build:test job), REVISION,
#   files/ (regress/lab/switch/*), authorized_keys (lab keys)
# Installs trissh and the sshd-impl switch (trissh as the system sshd on port 22), then applies it.
set -euo pipefail
B="$(cd "$(dirname "$0")" && pwd)"
tar -tzf "$B/trissh.tar.gz" | grep -qv '^opt/trissh' && { echo "bad tarball"; exit 2; }
rm -rf /opt/trissh.new; mkdir -p /opt/trissh.new
tar -xzf "$B/trissh.tar.gz" -C /opt/trissh.new --no-same-owner
chown -R root:root /opt/trissh.new; chmod -R go-w /opt/trissh.new
find /opt/trissh.new -perm /6000 -type f -exec chmod ug-s {} +
cp "$B/REVISION" /opt/trissh.new/opt/trissh/REVISION
rm -rf /opt/trissh.prev; [ -d /opt/trissh ] && mv /opt/trissh /opt/trissh.prev
mv /opt/trissh.new/opt/trissh /opt/trissh; rm -rf /opt/trissh.new
install -m 0755 "$B/files/sshd-impl-apply" /usr/local/sbin/sshd-impl-apply
install -m 0755 "$B/files/sshd-impl-watch" /usr/local/sbin/sshd-impl-watch
install -d -m 0755 /etc/trissh
install -m 0644 "$B/files/sshd_config" /etc/trissh/sshd_config
for u in trissh-sshd.service sshd-impl.service sshd-impl-watch.service sshd-impl-enforce.service sshd-impl-enforce.timer trissh-sshd-reload.path trissh-sshd-reload.service; do
  install -m 0644 "$B/files/$u" "/etc/systemd/system/$u"
done
[ -f /etc/trissh/ssh_host_tripod_key ] || /opt/trissh/bin/ssh-keygen -q -t tripod -N '' -C "$(hostname) host key" -f /etc/trissh/ssh_host_tripod_key
install -d -m 0700 -o trtest -g trtest /home/trtest/.ssh
cat "$B/authorized_keys" >> /home/trtest/.ssh/authorized_keys
sort -u -o /home/trtest/.ssh/authorized_keys /home/trtest/.ssh/authorized_keys
chown trtest:trtest /home/trtest/.ssh/authorized_keys; chmod 600 /home/trtest/.ssh/authorized_keys
systemctl daemon-reload
systemctl enable sshd-impl.service sshd-impl-watch.service sshd-impl-enforce.timer trissh-sshd-reload.path >/dev/null
systemctl start trissh-sshd-reload.path
systemctl restart sshd-impl-watch.service; systemctl start sshd-impl-enforce.timer
/usr/local/sbin/sshd-impl-apply apply || true
/usr/local/sbin/sshd-impl-apply --status
