#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat <<'EOF'
sonic-attestz container entrypoint

Modes:
  service              Run supervisord-managed enrollz-sut (:9998) & attestz-sut (:9999)
  demo                 Run self-contained EnrollZ -> AttestZ positive & negative demo
  enrollz-sut [args]   Run the EnrollZ SUT gRPC controller (default port 9999)
  attestz-sut [args]   Run the AttestZ SUT gRPC controller (default port 9999)
  enrollz-cli [args]   Run the switch-owner EnrollZ CLI against a target DUT
  attest-cli  [args]   Run the switch-owner AttestZ CLI against a target DUT
  device-emulator ...  Run the emulated dual-card EnrollZ + AttestZ switch
  tpm-agent   [args]   Run sonic-attestz-agent backed by real TPM 2.0 (/dev/tpmrm0 or swtpm)
EOF
}

mode="${1:-demo}"
shift || true

case "$mode" in
service)
	exec /usr/local/bin/sonic-attestz-service "$@"
	;;
demo)
	exec /usr/local/bin/sonic-attestz-demo "$@"
	;;
enrollz-sut)
	exec /usr/local/bin/enrollz-sut "$@"
	;;
attestz-sut)
	exec /usr/local/bin/attestz-sut "$@"
	;;
enrollz-cli)
	exec /usr/local/bin/enrollz-cli "$@"
	;;
attest-cli)
	exec /usr/local/bin/attest-cli "$@"
	;;
device-emulator)
	exec /usr/local/bin/device-emulator "$@"
	;;
tpm-agent)
	exec /usr/local/bin/sonic-attestz-agent "$@"
	;;
-h | --help | help)
	usage
	;;
*)
	echo "Unknown mode: $mode" >&2
	usage >&2
	exit 2
	;;
esac
