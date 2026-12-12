#!/usr/bin/env bash
# Copyright 2026 Ying Xie (sonic-attestz)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Supervisord-managed service mode for docker-sonic-attestz (test-infra container).
# Launches both enrollz-sut and attestz-sut controllers, generating ephemeral
# Vendor/Owner CAs and a default PCR manifest under ATTESTZ_DATA_DIR if not
# already provided via volume mount.

set -euo pipefail

DATA_DIR="${ATTESTZ_DATA_DIR:-/var/lib/sonic-attestz}"
CERTS_DIR="${DATA_DIR}/certs"
PCR_MANIFEST="${ATTESTZ_PCR_MANIFEST:-${DATA_DIR}/pcr_manifest.json}"
ENROLLZ_PORT="${ENROLLZ_PORT:-9998}"
ATTESTZ_PORT="${ATTESTZ_PORT:-9999}"
SUPERVISOR_CONF="/tmp/sonic-attestz-supervisord.conf"

mkdir -p "${CERTS_DIR}"

# Generate Vendor CA and Switch Owner CA if not pre-mounted.
for prefix in vendorca ownerca; do
	key="${CERTS_DIR}/${prefix}.key"
	crt="${CERTS_DIR}/${prefix}.crt"
	if [[ ! -s "${key}" || ! -s "${crt}" ]]; then
		echo "[sonic-attestz-service] Generating ${prefix} key/cert in ${CERTS_DIR}"
		openssl ecparam -name secp384r1 -genkey -noout -out "${key}"
		chmod 600 "${key}"
		openssl req -x509 -new -key "${key}" -sha384 -days 30 \
			-subj "/O=SONiC-AttestZ-Infra/CN=${prefix}" -out "${crt}"
	fi
done

# Seed a valid default PCR manifest if none is mounted so attestz-sut starts
# cleanly and hot-reloads whenever tests update ${PCR_MANIFEST}.
if [[ ! -s "${PCR_MANIFEST}" ]]; then
	echo "[sonic-attestz-service] Seeding default PCR manifest at ${PCR_MANIFEST}"
	cat >"${PCR_MANIFEST}" <<'EOF'
{
  "devices": {
    "example-device": {
      "0": ["0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"]
    }
  }
}
EOF
fi

cat >"${SUPERVISOR_CONF}" <<EOF
[supervisord]
nodaemon=true
logfile=/dev/stderr
logfile_maxbytes=0
pidfile=/tmp/supervisord.pid
childlogdir=/tmp

[program:enrollz-sut]
command=/usr/local/bin/enrollz-sut --controller_port=${ENROLLZ_PORT} --vendor_ca_cert_path=${CERTS_DIR}/vendorca.crt --owner_ca_cert_path=${CERTS_DIR}/ownerca.crt --owner_ca_key_path=${CERTS_DIR}/ownerca.key --alsologtostderr
autostart=true
autorestart=true
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0

[program:attestz-sut]
command=/usr/local/bin/attestz-sut --controller_port=${ATTESTZ_PORT} --owner_ca_cert_path=${CERTS_DIR}/ownerca.crt --owner_ca_key_path=${CERTS_DIR}/ownerca.key --pcr_manifest_path=${PCR_MANIFEST} --alsologtostderr
autostart=true
autorestart=true
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0
EOF

echo "[sonic-attestz-service] Starting supervisord (enrollz-sut :${ENROLLZ_PORT}, attestz-sut :${ATTESTZ_PORT}, data=${DATA_DIR})"
exec /usr/bin/supervisord -c "${SUPERVISOR_CONF}"
