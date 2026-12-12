// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"strings"
	"testing"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
)

func buildTestEventLog(t *testing.T, withLocality bool, locality byte, events []EventLogEntry) []byte {
	t.Helper()
	var buf bytes.Buffer

	writeLE := func(w *bytes.Buffer, v any) {
		if err := binary.Write(w, binary.LittleEndian, v); err != nil {
			t.Fatalf("binary.Write() failed: %v", err)
		}
	}

	// Build Spec ID Event03 payload supporting SHA-256 and SHA-384.
	var spec bytes.Buffer
	spec.Write(specIDEvent03Signature)
	writeLE(&spec, uint32(0))      // platformClass
	spec.Write([]byte{0, 2, 0, 2}) // minor, major, errata, uintnSize
	writeLE(&spec, uint32(2))      // numberOfAlgorithms
	writeLE(&spec, tpmAlgSHA256)
	writeLE(&spec, uint16(sha256.Size))
	writeLE(&spec, tpmAlgSHA384)
	writeLE(&spec, uint16(sha512.Size384))
	spec.WriteByte(0) // vendorInfoSize

	// Legacy TCG_PCR_EVENT header
	writeLE(&buf, uint32(0))
	writeLE(&buf, evNoAction)
	buf.Write(make([]byte, 20))
	writeLE(&buf, uint32(spec.Len()))
	buf.Write(spec.Bytes())

	writeEvent2 := func(ev EventLogEntry) {
		writeLE(&buf, ev.PCRIndex)
		writeLE(&buf, ev.EventType)
		writeLE(&buf, uint32(len(ev.Digests)))
		for _, alg := range []uint16{tpmAlgSHA256, tpmAlgSHA384} {
			if d, ok := ev.Digests[alg]; ok {
				writeLE(&buf, alg)
				buf.Write(d)
			}
		}
		writeLE(&buf, uint32(len(ev.EventData)))
		buf.Write(ev.EventData)
	}

	if withLocality {
		locData := append(append([]byte{}, startupLocalitySignature...), locality)
		writeEvent2(EventLogEntry{
			PCRIndex:  0,
			EventType: evNoAction,
			Digests: map[uint16][]byte{
				tpmAlgSHA256: make([]byte, sha256.Size),
				tpmAlgSHA384: make([]byte, sha512.Size384),
			},
			EventData: locData,
		})
	}

	for _, ev := range events {
		writeEvent2(ev)
	}
	return buf.Bytes()
}

func TestEventLogReplay_SHA256AndSHA384(t *testing.T) {
	ev0Data := []byte("OVMF_SECBOOT_FIRMWARE")
	ev7Data := []byte("SecureBoot=1")
	d0_256 := sha256.Sum256(ev0Data)
	d0_384 := sha512.Sum384(ev0Data)
	d7_256 := sha256.Sum256(ev7Data)
	d7_384 := sha512.Sum384(ev7Data)

	rawLog := buildTestEventLog(t, true, 0x03, []EventLogEntry{
		{
			PCRIndex:  0,
			EventType: 0x00000008, // EV_S_CRTM_VERSION
			Digests: map[uint16][]byte{
				tpmAlgSHA256: d0_256[:],
				tpmAlgSHA384: d0_384[:],
			},
			EventData: ev0Data,
		},
		{
			PCRIndex:  7,
			EventType: 0x80000001, // EV_EFI_VARIABLE_DRIVER_CONFIG
			Digests: map[uint16][]byte{
				tpmAlgSHA256: d7_256[:],
				tpmAlgSHA384: d7_384[:],
			},
			EventData: ev7Data,
		},
	})

	// Compute expected SHA-256 PCR[0] (starting from locality 3) and PCR[7].
	init0_256 := make([]byte, sha256.Size)
	init0_256[sha256.Size-1] = 0x03
	pcr0_256 := sha256.Sum256(append(init0_256, d0_256[:]...))
	pcr7_256 := sha256.Sum256(append(make([]byte, sha256.Size), d7_256[:]...))

	reported256 := map[int32][]byte{
		0: pcr0_256[:],
		7: pcr7_256[:],
	}
	if err := VerifyEventLogReplay(rawLog, cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256, []int32{0, 7}, reported256); err != nil {
		t.Fatalf("VerifyEventLogReplay(SHA256) failed: %v", err)
	}

	// Compute expected SHA-384 PCR[0] and PCR[7].
	init0_384 := make([]byte, sha512.Size384)
	init0_384[sha512.Size384-1] = 0x03
	pcr0_384 := sha512.Sum384(append(init0_384, d0_384[:]...))
	pcr7_384 := sha512.Sum384(append(make([]byte, sha512.Size384), d7_384[:]...))

	reported384 := map[int32][]byte{
		0: pcr0_384[:],
		7: pcr7_384[:],
	}
	if err := VerifyEventLogReplay(rawLog, cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384, []int32{0, 7}, reported384); err != nil {
		t.Fatalf("VerifyEventLogReplay(SHA384) failed: %v", err)
	}

	// Negative: tamper reported PCR[7]
	tampered := map[int32][]byte{
		0: pcr0_384[:],
		7: bytes.Repeat([]byte{0xAA}, sha512.Size384),
	}
	err := VerifyEventLogReplay(rawLog, cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384, []int32{0, 7}, tampered)
	if err == nil || !strings.Contains(err.Error(), "replay mismatch on PCR 7") {
		t.Fatalf("expected replay mismatch on PCR 7, got: %v", err)
	}
}

func TestEventLogReplay_RejectsMalformed(t *testing.T) {
	if err := VerifyEventLogReplay(nil, cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256, []int32{0}, nil); err == nil {
		t.Fatal("expected error for empty event log")
	}
	if err := VerifyEventLogReplay([]byte("not-a-valid-event-log"), cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256, []int32{0}, nil); err == nil {
		t.Fatal("expected error for garbage event log")
	}
}
