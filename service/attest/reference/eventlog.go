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
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	cpb "github.com/openconfig/attestz/proto/common_definitions"
)

const (
	evNoAction uint32 = 0x00000003

	tpmAlgSHA1   uint16 = 0x0004
	tpmAlgSHA256 uint16 = 0x000B
	tpmAlgSHA384 uint16 = 0x000C
	tpmAlgSHA512 uint16 = 0x000D

	maxEventLogEvents = 100000
	maxEventDataSize  = 16 * 1024 * 1024
)

var (
	specIDEvent03Signature   = []byte("Spec ID Event03\x00")
	startupLocalitySignature = []byte("StartupLocality\x00")
)

// EventLogEntry represents a single parsed TCG_PCR_EVENT2 entry.
type EventLogEntry struct {
	PCRIndex  uint32
	EventType uint32
	Digests   map[uint16][]byte
	EventData []byte
}

// ParsedEventLog contains the Spec ID Event03 header metadata and subsequent Crypto Agile entries.
type ParsedEventLog struct {
	DigestSizes     map[uint16]uint16
	StartupLocality byte
	HasLocality     bool
	Events          []EventLogEntry
}

func defaultDigestSize(alg uint16) (uint16, bool) {
	switch alg {
	case tpmAlgSHA1:
		return 20, true
	case tpmAlgSHA256:
		return 32, true
	case tpmAlgSHA384:
		return 48, true
	case tpmAlgSHA512:
		return 64, true
	default:
		return 0, false
	}
}

func protoHashToTCGAlg(algo cpb.Tpm20HashAlgo) (uint16, crypto.Hash, int, error) {
	switch algo {
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA256:
		return tpmAlgSHA256, crypto.SHA256, sha256.Size, nil
	case cpb.Tpm20HashAlgo_TPM_2_0_HASH_ALGO_SHA384:
		return tpmAlgSHA384, crypto.SHA384, sha512.Size384, nil
	default:
		return 0, 0, 0, fmt.Errorf("unsupported event log replay hash algorithm %v", algo)
	}
}

// ParseCryptoAgileEventLog parses a TCG PC Client Platform Firmware Profile
// TPM 2.0 Crypto Agile event log (Spec ID Event03 header + TCG_PCR_EVENT2 entries).
func ParseCryptoAgileEventLog(raw []byte) (*ParsedEventLog, error) {
	if len(raw) == 0 {
		return nil, errors.New("event log is empty")
	}
	r := bytes.NewReader(raw)

	// 1. Parse legacy TCG_PCR_EVENT header carrying Spec ID Event03.
	var hdrPCR uint32
	var hdrType uint32
	var hdrDigest [20]byte
	var hdrEventSize uint32
	if err := binary.Read(r, binary.LittleEndian, &hdrPCR); err != nil {
		return nil, fmt.Errorf("failed reading Spec ID header PCR index: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &hdrType); err != nil {
		return nil, fmt.Errorf("failed reading Spec ID header event type: %w", err)
	}
	if _, err := io.ReadFull(r, hdrDigest[:]); err != nil {
		return nil, fmt.Errorf("failed reading Spec ID header digest: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &hdrEventSize); err != nil {
		return nil, fmt.Errorf("failed reading Spec ID header event size: %w", err)
	}
	if hdrPCR != 0 || hdrType != evNoAction {
		return nil, fmt.Errorf("invalid Spec ID header: pcr=%d type=0x%x", hdrPCR, hdrType)
	}
	if hdrEventSize == 0 || int(hdrEventSize) > r.Len() || hdrEventSize > maxEventDataSize {
		return nil, fmt.Errorf("invalid Spec ID header event size %d", hdrEventSize)
	}
	specBytes := make([]byte, hdrEventSize)
	if _, err := io.ReadFull(r, specBytes); err != nil {
		return nil, fmt.Errorf("failed reading Spec ID header payload: %w", err)
	}

	digestSizes, err := parseSpecIDEvent03(specBytes)
	if err != nil {
		return nil, err
	}

	parsed := &ParsedEventLog{
		DigestSizes: digestSizes,
	}

	// 2. Parse subsequent TCG_PCR_EVENT2 entries until EOF.
	for r.Len() > 0 {
		if len(parsed.Events) >= maxEventLogEvents {
			return nil, fmt.Errorf("event log exceeds max entries (%d)", maxEventLogEvents)
		}
		var pcrIdx uint32
		var eventType uint32
		var digestCount uint32
		if err := binary.Read(r, binary.LittleEndian, &pcrIdx); err != nil {
			return nil, fmt.Errorf("failed reading TCG_PCR_EVENT2 PCR index: %w", err)
		}
		if err := binary.Read(r, binary.LittleEndian, &eventType); err != nil {
			return nil, fmt.Errorf("failed reading TCG_PCR_EVENT2 event type: %w", err)
		}
		if err := binary.Read(r, binary.LittleEndian, &digestCount); err != nil {
			return nil, fmt.Errorf("failed reading TCG_PCR_EVENT2 digest count: %w", err)
		}
		if digestCount > 16 {
			return nil, fmt.Errorf("unreasonable digest count %d in TCG_PCR_EVENT2", digestCount)
		}

		digests := make(map[uint16][]byte, digestCount)
		for i := uint32(0); i < digestCount; i++ {
			var alg uint16
			if err := binary.Read(r, binary.LittleEndian, &alg); err != nil {
				return nil, fmt.Errorf("failed reading digest algorithm: %w", err)
			}
			dSize, ok := digestSizes[alg]
			if !ok {
				dSize, ok = defaultDigestSize(alg)
			}
			if !ok || dSize == 0 {
				return nil, fmt.Errorf("unknown digest algorithm 0x%x in TCG_PCR_EVENT2", alg)
			}
			digest := make([]byte, dSize)
			if _, err := io.ReadFull(r, digest); err != nil {
				return nil, fmt.Errorf("failed reading digest bytes for alg 0x%x: %w", alg, err)
			}
			digests[alg] = digest
		}

		var eventSize uint32
		if err := binary.Read(r, binary.LittleEndian, &eventSize); err != nil {
			return nil, fmt.Errorf("failed reading TCG_PCR_EVENT2 event size: %w", err)
		}
		if int(eventSize) > r.Len() || eventSize > maxEventDataSize {
			return nil, fmt.Errorf("invalid TCG_PCR_EVENT2 event size %d (remaining=%d)", eventSize, r.Len())
		}
		eventData := make([]byte, eventSize)
		if _, err := io.ReadFull(r, eventData); err != nil {
			return nil, fmt.Errorf("failed reading TCG_PCR_EVENT2 event data: %w", err)
		}

		// Handle StartupLocality EV_NO_ACTION record (sets initial PCR[0] locality byte).
		if eventType == evNoAction && pcrIdx == 0 && len(eventData) >= len(startupLocalitySignature)+1 &&
			bytes.Equal(eventData[:len(startupLocalitySignature)], startupLocalitySignature) {
			parsed.StartupLocality = eventData[len(startupLocalitySignature)]
			parsed.HasLocality = true
		}

		parsed.Events = append(parsed.Events, EventLogEntry{
			PCRIndex:  pcrIdx,
			EventType: eventType,
			Digests:   digests,
			EventData: eventData,
		})
	}

	return parsed, nil
}

func parseSpecIDEvent03(b []byte) (map[uint16]uint16, error) {
	// Minimum size: 16 (sig) + 4 (platformClass) + 4 (versions/uintnSize) + 4 (numAlgs) + 1 (vendorInfoSize) = 29
	if len(b) < 29 {
		return nil, fmt.Errorf("spec ID Event03 too short: %d bytes", len(b))
	}
	if !bytes.Equal(b[:16], specIDEvent03Signature) {
		return nil, fmt.Errorf("unexpected Spec ID signature %q (expected Spec ID Event03)", string(b[:16]))
	}
	r := bytes.NewReader(b[16:])
	var platformClass uint32
	var minor, major, errata, uintnSize uint8
	var numAlgs uint32
	if err := binary.Read(r, binary.LittleEndian, &platformClass); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &minor); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &major); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &errata); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &uintnSize); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &numAlgs); err != nil {
		return nil, err
	}
	if numAlgs == 0 || numAlgs > 16 {
		return nil, fmt.Errorf("invalid Spec ID numberOfAlgorithms: %d", numAlgs)
	}
	sizes := make(map[uint16]uint16, numAlgs)
	for i := uint32(0); i < numAlgs; i++ {
		var algID, dSize uint16
		if err := binary.Read(r, binary.LittleEndian, &algID); err != nil {
			return nil, fmt.Errorf("failed reading Spec ID algorithm %d: %w", i, err)
		}
		if err := binary.Read(r, binary.LittleEndian, &dSize); err != nil {
			return nil, fmt.Errorf("failed reading Spec ID digest size %d: %w", i, err)
		}
		sizes[algID] = dSize
	}
	return sizes, nil
}

// ReplayPCRs replays the parsed Crypto Agile event log for the given hash algorithm
// and returns the final PCR values for PCR indices 0..23.
func (p *ParsedEventLog) ReplayPCRs(hashAlgo cpb.Tpm20HashAlgo) (map[int32][]byte, error) {
	algID, cryptoHash, digestLen, err := protoHashToTCGAlg(hashAlgo)
	if err != nil {
		return nil, err
	}
	if _, ok := p.DigestSizes[algID]; !ok {
		return nil, fmt.Errorf("event log does not contain digest bank 0x%x (%v)", algID, hashAlgo)
	}

	pcrs := make(map[int32][]byte, 24)
	for i := int32(0); i < 24; i++ {
		pcrs[i] = make([]byte, digestLen)
	}
	if p.HasLocality {
		pcrs[0][digestLen-1] = p.StartupLocality
	}

	for idx, ev := range p.Events {
		if ev.EventType == evNoAction {
			continue
		}
		if ev.PCRIndex >= 24 {
			continue
		}
		digest, ok := ev.Digests[algID]
		if !ok {
			return nil, fmt.Errorf("event %d (pcr=%d type=0x%x) missing digest for alg 0x%x", idx, ev.PCRIndex, ev.EventType, algID)
		}
		if len(digest) != digestLen {
			return nil, fmt.Errorf("event %d digest length %d != expected %d", idx, len(digest), digestLen)
		}
		h := cryptoHash.New()
		h.Write(pcrs[int32(ev.PCRIndex)])
		h.Write(digest)
		pcrs[int32(ev.PCRIndex)] = h.Sum(nil)
	}

	return pcrs, nil
}

// VerifyEventLogReplay parses eventLogBytes, replays the PCR bank for hashAlgo,
// and verifies that every PCR in requestedIndices matches reportedPCRs.
func VerifyEventLogReplay(eventLogBytes []byte, hashAlgo cpb.Tpm20HashAlgo, requestedIndices []int32, reportedPCRs map[int32][]byte) error {
	parsed, err := ParseCryptoAgileEventLog(eventLogBytes)
	if err != nil {
		return fmt.Errorf("event log parse failed: %w", err)
	}
	replayed, err := parsed.ReplayPCRs(hashAlgo)
	if err != nil {
		return fmt.Errorf("event log replay failed: %w", err)
	}
	for _, idx := range requestedIndices {
		reported, ok := reportedPCRs[idx]
		if !ok {
			return fmt.Errorf("event log replay: reported PCR %d missing", idx)
		}
		exp, ok := replayed[idx]
		if !ok {
			return fmt.Errorf("event log replay: PCR %d out of range", idx)
		}
		if !bytes.Equal(exp, reported) {
			return fmt.Errorf("event log replay mismatch on PCR %d: replayed %x, reported %x", idx, exp, reported)
		}
	}
	return nil
}
