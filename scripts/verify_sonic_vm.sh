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
# Live end-to-end EnrollZ + AttestZ (+ TCG Crypto Agile event log replay)
# verification script against a running SONiC switch with /dev/tpmrm0.
#
# Usage:
#   DUT_IP=10.250.0.200 DUT_USER=admin DUT_PASS=YourPaSsWoRd ./scripts/verify_sonic_vm.sh

set -euo pipefail

DUT_IP="${DUT_IP:?Set DUT_IP to the SONiC management IP (e.g. 10.250.0.200)}"
DUT_USER="${DUT_USER:-admin}"
DUT_PASS="${DUT_PASS:-YourPaSsWoRd}"
DUT_PORT="${DUT_PORT:-4321}"
CARD_SERIAL="${CARD_SERIAL:-sonic-tpm-test}"
IMAGE="${SONIC_ATTESTZ_IMAGE:-sonic-attestz:latest}"

SSH_OPTS=(-n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
SCP_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
WORKDIR="$(mktemp -d)"
chmod 755 "$WORKDIR"

cleanup() {
	sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" \
		"sudo pkill -f '[s]onic-attestz-agent' || true; sudo rm -rf /tmp/sonic-attestz-live" >/dev/null 2>&1 || true
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "=== 1. Generate Vendor CA & Owner CA (ECC P-384) ==="
openssl ecparam -name secp384r1 -genkey -noout -out "$WORKDIR/vendor_ca.key"
openssl req -x509 -new -key "$WORKDIR/vendor_ca.key" -sha384 -days 7 \
	-subj "/O=SONiC-Vendor/CN=SONiC Vendor Root CA" -out "$WORKDIR/vendor_ca.crt"
openssl ecparam -name secp384r1 -genkey -noout -out "$WORKDIR/owner_ca.key"
openssl req -x509 -new -key "$WORKDIR/owner_ca.key" -sha384 -days 7 \
	-subj "/O=SONiC-Owner/CN=SONiC Owner Root CA" -out "$WORKDIR/owner_ca.crt"
chmod 644 "$WORKDIR"/*.crt "$WORKDIR"/*.key

echo "=== 2. Extract static sonic-attestz-agent from $IMAGE ==="
CID="$(docker create "$IMAGE")"
docker cp "$CID:/usr/local/bin/sonic-attestz-agent" "$WORKDIR/sonic-attestz-agent"
docker rm -f "$CID" >/dev/null

echo "=== 3. Stage sonic-attestz-agent & PKI onto SONiC switch ($DUT_IP) ==="
sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" "mkdir -p /tmp/sonic-attestz-live"
sshpass -p "$DUT_PASS" scp "${SCP_OPTS[@]}" \
	"$WORKDIR/sonic-attestz-agent" "$WORKDIR/owner_ca.crt" "$WORKDIR/vendor_ca.crt" "$WORKDIR/vendor_ca.key" \
	"$DUT_USER@$DUT_IP:/tmp/sonic-attestz-live/"
sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" "chmod +x /tmp/sonic-attestz-live/sonic-attestz-agent"

EVENTLOG_FLAG=""
VERIFY_EVENTLOG="false"
if sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" "sudo test -r /sys/kernel/security/tpm0/binary_bios_measurements"; then
	EVENTLOG_FLAG="--eventlog_path=/sys/kernel/security/tpm0/binary_bios_measurements"
	VERIFY_EVENTLOG="true"
fi

echo "=== 4. Start sonic-attestz-agent on SONiC switch (/dev/tpmrm0, verify_eventlog=$VERIFY_EVENTLOG) ==="
sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" "sudo pkill -f '[s]onic-attestz-agent' || true"
sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" "sudo nohup /tmp/sonic-attestz-live/sonic-attestz-agent \
  --listen=0.0.0.0:$DUT_PORT \
  --tpm_path=/dev/tpmrm0 \
  $EVENTLOG_FLAG \
  --owner_ca_cert=/tmp/sonic-attestz-live/owner_ca.crt \
  --vendor_ca_cert=/tmp/sonic-attestz-live/vendor_ca.crt \
  --vendor_ca_key=/tmp/sonic-attestz-live/vendor_ca.key \
  --card_serial=$CARD_SERIAL \
  --san_ips=127.0.0.1,$DUT_IP \
  --san_dns=localhost,$CARD_SERIAL \
  --iak_hash_algo=SHA256 \
  --alsologtostderr >/tmp/sonic-attestz-live/agent.log 2>&1 </dev/null &"
sleep 2

echo "=== 5. Run EnrollZ (enrollz-cli) against $DUT_IP:$DUT_PORT ==="
docker run --rm --network=host -v "$WORKDIR:$WORKDIR:ro" "$IMAGE" enrollz-cli \
	--client_ip="$DUT_IP" \
	--port="$DUT_PORT" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--vendor_ca_trust_bundle="$WORKDIR/vendor_ca.crt" \
	--alsologtostderr

echo "=== 6. Read live measured PCR[0..7] from SONiC switch ==="
EXPECTED_PCRS="$(sshpass -p "$DUT_PASS" ssh "${SSH_OPTS[@]}" "$DUT_USER@$DUT_IP" "sudo tpm2_pcrread sha256:0,1,2,3,4,5,6,7" | python3 -c '
import sys, json, re
pcrs = {}
for line in sys.stdin:
    m = re.match(r"\s*(\d+)\s*:\s*0x([0-9a-fA-F]{64})", line)
    if m:
        pcrs[m.group(1)] = m.group(2).lower()
print(json.dumps(pcrs))
')"
echo "Measured PCR[0..7]: $EXPECTED_PCRS"

echo "=== 7. Run AttestZ (attest-cli --verify_eventlog=$VERIFY_EVENTLOG) over rotated Owner mTLS ==="
docker run --rm --network=host -v "$WORKDIR:$WORKDIR:ro" "$IMAGE" attest-cli \
	--addr="$DUT_IP:$DUT_PORT" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--hash_algo=SHA256 \
	--control_card_role=CONTROL_CARD_ROLE_ACTIVE \
	--expected_pcrs="$EXPECTED_PCRS" \
	--verify_eventlog="$VERIFY_EVENTLOG" \
	--alsologtostderr

echo "=== 8. Negative test: tampered PCR[0] must be rejected ==="
TAMPERED_PCRS='{"0":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}'
if docker run --rm --network=host -v "$WORKDIR:$WORKDIR:ro" "$IMAGE" attest-cli \
	--addr="$DUT_IP:$DUT_PORT" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--hash_algo=SHA256 \
	--control_card_role=CONTROL_CARD_ROLE_ACTIVE \
	--expected_pcrs="$TAMPERED_PCRS" \
	--alsologtostderr 2>&1; then
	echo "ERROR: tampered PCR[0] should have been rejected!"
	exit 1
else
	echo "Tampered PCR[0] properly rejected!"
fi

echo "=== LIVE SONiC VM ATTESTATION PASSED ==="
