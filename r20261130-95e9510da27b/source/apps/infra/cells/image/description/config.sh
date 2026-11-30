#!/bin/bash
# Runs inside the image root during the KIWI build (docs/decisions/2026-11-28-cells-image-pipeline.html).
set -euo pipefail

# From the Amazon Linux example: the hostname comes from instance metadata, in place of cloud-init.
echo "enable set-hostname-imds.service" >> /usr/lib/systemd/system-preset/80-amzn-overrides.preset
systemctl preset set-hostname-imds

# The cell's own units (root/etc/systemd/system): storage and the company binding first, then k3s.
systemctl enable diolog-node-role.service diolog-holder-inputs.service diolog-holder.service diolog-holder-refresh.timer diolog-node-storage.service diolog-node-bind.service diolog-node-data.service diolog-node-secrets.service diolog-k3s.service diolog-node-agent.timer diolog-disk-metric.timer diolog-log-shipper.timer diolog-query.service
# Nothing but diolog-node-bind measures into the PCRs after boot: systemd's phase measurements are masked (the
# trust-bootstrap decision keeps every runtime measurement out of the image but the binding's).
systemctl mask systemd-pcrphase.service systemd-pcrphase-sysinit.service systemd-pcrphase-initrd.service
chmod 0755 /usr/local/sbin/diolog-node-role /usr/local/sbin/diolog-holder-root /usr/local/sbin/diolog-node-storage /usr/local/sbin/diolog-node-bind /usr/local/sbin/diolog-node-data /usr/local/sbin/diolog-node-secrets /usr/local/sbin/diolog-node-agent /usr/local/sbin/diolog-k3s /usr/local/sbin/diolog-disk-metric
chmod 0755 /usr/local/bin/k3s
