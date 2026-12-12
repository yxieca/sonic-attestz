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
# End-to-end runner for the official OpenConfig EnrollZ and AttestZ SUT
# integration test suites (./test/enrollz and ./test/attestz) against a live
# SONiC DUT with /dev/tpmrm0.
#
# Usage:
#   DUT_IP=10.250.0.201 DUT_USER=admin DUT_PASS=YourPaSsWoRd ./scripts/run_sut_tests.sh
#
# Optional environment variables:
#   DUT_PORT        (default: 4321)
#   HASH_ALGO       (default: SHA256; SHA256 or SHA384)
#   IMAGE           (default: sonic-attestz:latest)
#   GO_IMAGE        (default: golang:1.26)
#   ENROLLZ_PORT    (default: 9998)
#   ATTESTZ_PORT    (default: 9999)

set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." &>/dev/null && pwd)
DUT_IP="${DUT_IP:?Set DUT_IP to the SONiC DUT management IP}"
DUT_USER="${DUT_USER:-admin}"
DUT_PASS="${DUT_PASS:?Set DUT_PASS to the SONiC DUT SSH password}"
DUT_PORT="${DUT_PORT:-4321}"
HASH_ALGO="${HASH_ALGO:-SHA256}"
IMAGE="${IMAGE:-sonic-attestz:latest}"
GO_IMAGE="${GO_IMAGE:-golang:1.26}"
ENROLLZ_PORT="${ENROLLZ_PORT:-9998}"
ATTESTZ_PORT="${ATTESTZ_PORT:-9999}"

case "${HASH_ALGO}" in
SHA256)
	TPM_BANK="sha256"
	DIGEST_LEN=64
	;;
SHA384)
	TPM_BANK="sha384"
	DIGEST_LEN=96
	;;
*)
	echo "Unsupported HASH_ALGO=${HASH_ALGO} (use SHA256 or SHA384)" >&2
	exit 1
	;;
esac

WORKDIR=$(mktemp -d /tmp/sonic-sut-e2e-XXXXXX)
ENROLLZ_PID=""
ATTESTZ_PID=""
REMOTE_DIR="/tmp/sonic-sut-agent"

ssh_dut() {
	sshpass -p "${DUT_PASS}" ssh -n -o StrictHostKeyChecking=no "${DUT_USER}@${DUT_IP}" "$@"
}

scp_dut() {
	sshpass -p "${DUT_PASS}" scp -o StrictHostKeyChecking=no "$@"
}

cleanup() {
	if [[ -n "${ENROLLZ_PID}" ]]; then
		kill "${ENROLLZ_PID}" 2>/dev/null || true
	fi
	if [[ -n "${ATTESTZ_PID}" ]]; then
		kill "${ATTESTZ_PID}" 2>/dev/null || true
	fi
	ssh_dut "sudo pkill -f '[s]onic-attestz-agent' || true; sudo rm -rf '${REMOTE_DIR}'" 2>/dev/null || true
	rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "=== [1/6] Generating ephemeral Vendor CA and Switch Owner CA ==="
for prefix in vendorca ownerca; do
	openssl ecparam -name secp384r1 -genkey -noout -out "${WORKDIR}/${prefix}.key"
	openssl req -x509 -new -key "${WORKDIR}/${prefix}.key" -sha384 -days 7 \
		-subj "/O=SONiC-SUT-Test/CN=${prefix}" -out "${WORKDIR}/${prefix}.crt"
done

echo "=== [2/6] Extracting sonic-attestz-agent, enrollz-sut, attestz-sut from ${IMAGE} ==="
CID=$(docker create "${IMAGE}")
docker cp "${CID}:/usr/local/bin/sonic-attestz-agent" "${WORKDIR}/sonic-attestz-agent"
docker cp "${CID}:/usr/local/bin/enrollz-sut" "${WORKDIR}/enrollz-sut"
docker cp "${CID}:/usr/local/bin/attestz-sut" "${WORKDIR}/attestz-sut"
docker rm -f "${CID}" >/dev/null
chmod 700 "${WORKDIR}/sonic-attestz-agent" "${WORKDIR}/enrollz-sut" "${WORKDIR}/attestz-sut"

echo "=== [3/6] Staging and starting sonic-attestz-agent on ${DUT_IP}:${DUT_PORT} ==="
CARD_SERIAL=$(ssh_dut "hostname")
ssh_dut "sudo pkill -f '[s]onic-attestz-agent' || true; mkdir -p '${REMOTE_DIR}'"
scp_dut "${WORKDIR}/sonic-attestz-agent" "${WORKDIR}/ownerca.crt" "${WORKDIR}/vendorca.crt" "${WORKDIR}/vendorca.key" \
	"${DUT_USER}@${DUT_IP}:${REMOTE_DIR}/"
ssh_dut "chmod 700 '${REMOTE_DIR}/sonic-attestz-agent' && sudo sh -c 'nohup ${REMOTE_DIR}/sonic-attestz-agent \
  --listen=0.0.0.0:${DUT_PORT} \
  --tpm_path=/dev/tpmrm0 \
  --owner_ca_cert=${REMOTE_DIR}/ownerca.crt \
  --vendor_ca_cert=${REMOTE_DIR}/vendorca.crt \
  --vendor_ca_key=${REMOTE_DIR}/vendorca.key \
  --card_serial=${CARD_SERIAL} \
  --san_ips=127.0.0.1,${DUT_IP} \
  --san_dns=localhost,${CARD_SERIAL} \
  --iak_hash_algo=${HASH_ALGO} \
  --alsologtostderr >${REMOTE_DIR}/agent.log 2>&1 < /dev/null &'"

for _ in $(seq 1 15); do
	if nc -z "${DUT_IP}" "${DUT_PORT}" 2>/dev/null; then
		break
	fi
	sleep 1
done

echo "=== [4/6] Reading live ${TPM_BANK} PCR[0..7] from ${DUT_IP} into golden PCR manifest ==="
PCR_LINES=$(ssh_dut "sudo tpm2_pcrread ${TPM_BANK}:0,1,2,3,4,5,6,7")
python3 - "${WORKDIR}/pcr_manifest.json" "${DUT_IP}" "${DIGEST_LEN}" "${PCR_LINES}" <<'PYEOF'
import json
import sys

out_path, dut_ip, digest_len, raw = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
pcrs = {}
for line in raw.splitlines():
    line = line.strip()
    if ":" not in line:
        continue
    k, v = line.split(":", 1)
    k = k.strip()
    if not k.isdigit():
        continue
    v = v.strip().lower()
    if v.startswith("0x"):
        v = v[2:]
    if len(v) == digest_len:
        pcrs[k] = [v]
if not pcrs:
    raise SystemExit("No PCR digests parsed from tpm2_pcrread output")
manifest = {"devices": {dut_ip: pcrs, "default": pcrs}}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
print(f"Loaded {len(pcrs)} PCR digests into {out_path}")
PYEOF

echo "=== [5/6] Starting bare-metal enrollz-sut (:${ENROLLZ_PORT}) and attestz-sut (:${ATTESTZ_PORT}) ==="
"${WORKDIR}/enrollz-sut" \
	--controller_port="${ENROLLZ_PORT}" \
	--vendor_ca_cert_path="${WORKDIR}/vendorca.crt" \
	--owner_ca_cert_path="${WORKDIR}/ownerca.crt" \
	--owner_ca_key_path="${WORKDIR}/ownerca.key" \
	--alsologtostderr >"${WORKDIR}/enrollz-sut.log" 2>&1 &
ENROLLZ_PID=$!

"${WORKDIR}/attestz-sut" \
	--controller_port="${ATTESTZ_PORT}" \
	--owner_ca_cert_path="${WORKDIR}/ownerca.crt" \
	--owner_ca_key_path="${WORKDIR}/ownerca.key" \
	--pcr_manifest_path="${WORKDIR}/pcr_manifest.json" \
	--alsologtostderr >"${WORKDIR}/attestz-sut.log" 2>&1 &
ATTESTZ_PID=$!
sleep 1

echo "=== [6/6] Running official OpenConfig test/enrollz and test/attestz suites ==="
docker run --rm --network=host -v "${ROOT_DIR}:/src" -w /src \
	-e DUT_HOST="${DUT_IP}" -e DUT_PORT="${DUT_PORT}" \
	"${GO_IMAGE}" go test -v ./test/enrollz \
	-run TestEnrollz_InitialEnrollment_TPM20_IDevID_SingleControlCard \
	-sut_addr="127.0.0.1:${ENROLLZ_PORT}"

docker run --rm --network=host -v "${ROOT_DIR}:/src" -w /src \
	-e DUT_HOST="${DUT_IP}" -e DUT_PORT="${DUT_PORT}" -e ATTESTZ_HASH_ALGO="${HASH_ALGO}" \
	"${GO_IMAGE}" go test -v ./test/attestz \
	-run TestAttestz_InitialAttestation_TPM20_IDevID_SingleControlCard \
	-sut_addr="127.0.0.1:${ATTESTZ_PORT}"

echo "=== OFFICIAL OPENCONFIG ENROLLZ + ATTESTZ SUT TESTS PASSED ==="
