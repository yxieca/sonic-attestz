# SONiC TPM 2.0 Remote Attestation (EnrollZ & AttestZ) Guide

This document describes how to build, run, and verify OpenConfig **EnrollZ** (TPM 2.0 device identity enrollment) and **AttestZ** (measured-boot remote attestation + TCG Crypto Agile event log PCR replay) against a SONiC switch or KVM VM.

## Architecture

- **Device side (`sonic-attestz-agent`)**: Standalone static Go daemon
  (`cmd/sonic-attestz-agent`) using `device/tpmagent` (`go-tpm`) bound to
  `/dev/tpmrm0` (hardware TPM 2.0 or KVM `swtpm` `tpm-crb`) and
  `/sys/kernel/security/tpm0/binary_bios_measurements` (when present). Serves
  `TpmEnrollzService` and `TpmAttestzService` over gRPC mTLS and live-rotates
  its TLS server certificate from Vendor `IDevID` to Switch Owner `oIDevID`
  upon `RotateOIakCert`.
- **Verifier / SUT side**:
  - `enrollz-cli` / `attest-cli` (CLI reference verifiers, supporting `--verify_eventlog=true` for TCG Crypto Agile `Spec ID Event03` + `TCG_PCR_EVENT2` PCR replay).
  - `enrollz-sut` / `attestz-sut` (OpenConfig SUT gRPC controllers driven by the official `./test/enrollz` and `./test/attestz` test suites).
- **Packaging (`Dockerfile`)**: Builds the unified `sonic-attestz:latest` image containing all binaries (`sonic-attestz-agent`, `enrollz-cli`, `attest-cli`, `enrollz-sut`, `attestz-sut`, `device-emulator`).

## Build the Docker Image

```bash
docker build -t sonic-attestz:latest .
```

## 1. Self-Contained Local Demo (No DUT Required)

Runs the full Vendor CA / Owner CA generation -> EnrollZ -> live mTLS rotation -> AttestZ SHA-384 quote verification -> negative tampered PCR and unenrolled standby card rejection against the built-in device emulator:

```bash
docker run --rm sonic-attestz:latest demo
```

## 2. Unit & End-to-End Go Test Suite

Run all non-Kubernetes Go unit and end-to-end tests (including `device/tpmagent`, `service/attest/reference` strict + eventlog replay, `test/caservice`, `test/attestz/pcrprovider`, `test/attestz/tpmutil`, `test/dut`, and `test/e2e`):

```bash
go test -v ./service/... ./device/... ./cmd/... ./test/caservice ./test/dut ./test/e2e \
  ./test/attestz/pcrprovider ./test/attestz/tpmutil ./test/attestz/sut/controller \
  ./test/enrollz/sut/controller
```

## 3. Live SONiC VM / Switch Verification (`verify_sonic_vm.sh`)

Against a SONiC switch or UEFI Secure Boot + `swtpm` KVM VM exposing `/dev/tpmrm0` (and optionally `/sys/kernel/security/tpm0/binary_bios_measurements`):

```bash
DUT_IP=10.250.0.201 DUT_USER=admin DUT_PASS=YourPaSsWoRd \
  ./scripts/verify_sonic_vm.sh
```

What this verifies:

1. Stages `sonic-attestz-agent` onto the DUT bound to `/dev/tpmrm0` + `/sys/kernel/security/tpm0/binary_bios_measurements`.
2. Runs `enrollz-cli` to verify Vendor IAK/IDevID and rotate the DUT TLS certificate to Switch Owner `oIDevID`.
3. Reads live `PCR[0..7]` via `tpm2_pcrread` and runs `attest-cli --verify_eventlog=true` over Owner-only mTLS.
4. Runs a fail-closed negative test with a tampered `PCR[0]` digest and asserts `policy failure: PCR 0`.

## 4. Official OpenConfig `test/enrollz` & `test/attestz` SUT Suites (`run_sut_tests.sh`)

Runs the official OpenConfig integration test packages (`./test/enrollz` and `./test/attestz`) via bare-metal `enrollz-sut` and `attestz-sut` controllers against a live SONiC DUT:

```bash
DUT_IP=10.250.0.201 DUT_USER=admin DUT_PASS=YourPaSsWoRd \
  ./scripts/run_sut_tests.sh
```

Key environment variables:

- `DUT_IP`, `DUT_USER`, `DUT_PASS`, `DUT_PORT` (default `4321`)
- `HASH_ALGO` (`SHA256` or `SHA384`, default `SHA256`)
- `IMAGE` (default `sonic-attestz:latest`), `GO_IMAGE` (default `golang:1.26`)

## 5. `sonic-mgmt` Integration (`run_tests.sh`)

When running via `sonic-mgmt` (PR #29856, `tests/attestz/test_attestz.py`), invoke through the standard `run_tests.sh` wrapper inside `docker-sonic-mgmt`:

```bash
cd /data/src/sonic-mgmt/tests
./run_tests.sh \
  -n <testbed-name> \
  -d <dut-hostname> \
  -c attestz/test_attestz.py \
  -f <testbed.yaml> \
  -i <inventory> \
  -t any \
  -e "--disable_loganalyzer"
```
