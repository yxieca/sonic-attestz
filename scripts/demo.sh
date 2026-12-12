#!/usr/bin/env bash
set -euo pipefail

WORKDIR="$(mktemp -d)"
cleanup() {
	if [[ -n "${DEV_PID:-}" ]]; then
		kill "$DEV_PID" 2>/dev/null || true
		wait "$DEV_PID" 2>/dev/null || true
	fi
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "=== [1/5] Generating Vendor CA and Switch Owner CA (ECC P-384) ==="
openssl ecparam -name secp384r1 -genkey -noout -out "$WORKDIR/vendor_ca.key"
openssl req -new -x509 -key "$WORKDIR/vendor_ca.key" -out "$WORKDIR/vendor_ca.crt" \
	-days 1 -subj "/O=SONiC Vendor/CN=SONiC Vendor Root CA"

openssl ecparam -name secp384r1 -genkey -noout -out "$WORKDIR/owner_ca.key"
openssl req -new -x509 -key "$WORKDIR/owner_ca.key" -out "$WORKDIR/owner_ca.crt" \
	-days 1 -subj "/O=SONiC Owner/CN=SONiC Owner Root CA"

PORT=4321
echo "=== [2/5] Starting emulated SONiC switch (EnrollZ + AttestZ mTLS on 127.0.0.1:${PORT}) ==="
device-emulator \
	--port="127.0.0.1:${PORT}" \
	--ca_cert="$WORKDIR/vendor_ca.crt" \
	--ca_key="$WORKDIR/vendor_ca.key" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--alsologtostderr >"$WORKDIR/device.log" 2>&1 &
DEV_PID=$!

for _ in $(seq 1 50); do
	if (echo >/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then
		break
	fi
	sleep 0.1
done

echo "=== [3/5] Running EnrollZ (verifying Vendor IDevID/IAK & rotating Owner oIAK/oIDevID) ==="
enrollz-cli \
	--client_ip=127.0.0.1 \
	--port="$PORT" \
	--vendor_ca_trust_bundle="$WORKDIR/vendor_ca.crt" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--alsologtostderr

GOOD_PCRS='{"0":"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30","1":"1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40","2":"2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50"}'

echo "=== [4/5] Running AttestZ (Active card over rotated Owner mTLS, SHA-384) ==="
attest-cli \
	--addr="127.0.0.1:${PORT}" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--hash_algo=SHA384 \
	--control_card_role=CONTROL_CARD_ROLE_ACTIVE \
	--expected_pcrs="$GOOD_PCRS" \
	--alsologtostderr

echo "=== [5/5] Negative tests: tampered PCR[0] & unenrolled Standby card ==="
BAD_PCRS='{"0":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}'
if attest-cli \
	--addr="127.0.0.1:${PORT}" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--hash_algo=SHA384 \
	--control_card_role=CONTROL_CARD_ROLE_ACTIVE \
	--expected_pcrs="$BAD_PCRS" \
	--alsologtostderr 2>"$WORKDIR/neg_pcr.log"; then
	echo "ERROR: tampered PCR unexpectedly passed!" >&2
	exit 1
else
	grep -m1 "policy failure: PCR 0" "$WORKDIR/neg_pcr.log" || cat "$WORKDIR/neg_pcr.log"
	echo "OK: tampered PCR[0] was rejected as expected."
fi

if attest-cli \
	--addr="127.0.0.1:${PORT}" \
	--owner_ca_cert="$WORKDIR/owner_ca.crt" \
	--owner_ca_key="$WORKDIR/owner_ca.key" \
	--hash_algo=SHA384 \
	--control_card_role=CONTROL_CARD_ROLE_STANDBY \
	--expected_pcrs="$GOOD_PCRS" \
	--alsologtostderr 2>"$WORKDIR/neg_standby.log"; then
	echo "ERROR: unenrolled standby card unexpectedly passed!" >&2
	exit 1
else
	grep -m1 "not enrolled" "$WORKDIR/neg_standby.log" || cat "$WORKDIR/neg_standby.log"
	echo "OK: unenrolled standby card was rejected as expected."
fi

echo "=== DEMO PASSED ==="
