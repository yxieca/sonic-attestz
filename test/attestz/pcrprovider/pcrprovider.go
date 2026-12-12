//
// Copyright 2026 Google LLC
// Modifications Copyright 2026 Ying Xie (sonic-attestz)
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
//

// Package pcrprovider provides expected Platform Configuration Register (PCR) measurements.
package pcrprovider

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
)

// Manifest represents a JSON file mapping device identifiers (IP, hostname, or "default")
// to their expected PCR index -> list of acceptable hex-encoded digests.
type Manifest struct {
	Devices map[string]map[string][]string `json:"devices"`
}

// TestPCRProvider supplies expected Platform Configuration Register (PCR) values
// to the Attestz SUT controller, backed by either a JSON manifest file or an
// in-memory map. When backed by a file, ExpectedPCRs automatically reloads the
// manifest whenever the file's modification time or size changes.
type TestPCRProvider struct {
	mu           sync.RWMutex
	devices      map[string]map[int32][][]byte
	manifestPath string
	lastModTime  time.Time
	lastSize     int64
}

// NewTestPCRProvider returns a provider preloaded with the reference "example-device"
// golden PCRs for unit tests and quick demos.
func NewTestPCRProvider() *TestPCRProvider {
	p, err := NewStaticPCRProvider(map[string]map[int32][]string{
		"example-device": {
			0: {"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"},
			1: {"1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"},
			2: {"2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50"},
		},
	})
	if err != nil {
		panic(fmt.Sprintf("failed to initialize default TestPCRProvider: %v", err))
	}
	return p
}

// NewStaticPCRProvider constructs a provider from an in-memory map of
// device -> pcrIndex -> acceptable hex digest strings.
func NewStaticPCRProvider(golden map[string]map[int32][]string) (*TestPCRProvider, error) {
	if len(golden) == 0 {
		return nil, errors.New("golden PCR map cannot be empty")
	}
	devices := make(map[string]map[int32][][]byte, len(golden))
	for device, pcrMap := range golden {
		if len(pcrMap) == 0 {
			return nil, fmt.Errorf("device %q has no PCR entries", device)
		}
		decoded := make(map[int32][][]byte, len(pcrMap))
		for idx, hexDigests := range pcrMap {
			if idx < 0 || idx > 23 {
				return nil, fmt.Errorf("device %q has out-of-range PCR index %d", device, idx)
			}
			if len(hexDigests) == 0 {
				return nil, fmt.Errorf("device %q PCR[%d] has no digests", device, idx)
			}
			for _, hexDigest := range hexDigests {
				b, err := hex.DecodeString(hexDigest)
				if err != nil {
					return nil, fmt.Errorf("failed to decode golden PCR hex for device %q at PCR[%d]: %w", device, idx, err)
				}
				if len(b) == 0 {
					return nil, fmt.Errorf("device %q PCR[%d] contains an empty digest", device, idx)
				}
				decoded[idx] = append(decoded[idx], b)
			}
		}
		devices[device] = decoded
	}
	return &TestPCRProvider{devices: devices}, nil
}

// parseManifestFile reads and validates a JSON PCR manifest from disk.
func parseManifestFile(path string) (map[string]map[int32][][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read PCR manifest %q: %w", path, err)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("failed to parse PCR manifest %q: %w", path, err)
	}
	if len(manifest.Devices) == 0 {
		return nil, fmt.Errorf("PCR manifest %q contains no devices", path)
	}

	golden := make(map[string]map[int32][]string, len(manifest.Devices))
	for device, rawPCRs := range manifest.Devices {
		pcrMap := make(map[int32][]string, len(rawPCRs))
		for idxStr, digests := range rawPCRs {
			idx, err := strconv.ParseInt(idxStr, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("device %q has invalid PCR index %q: %w", device, idxStr, err)
			}
			pcrMap[int32(idx)] = digests
		}
		golden[device] = pcrMap
	}
	tmp, err := NewStaticPCRProvider(golden)
	if err != nil {
		return nil, err
	}
	return tmp.devices, nil
}

// NewFilePCRProvider loads a JSON Manifest from disk and returns a TestPCRProvider
// that automatically reloads the file when it changes on disk.
func NewFilePCRProvider(path string) (*TestPCRProvider, error) {
	if path == "" {
		return nil, errors.New("manifest path cannot be empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to stat PCR manifest %q: %w", path, err)
	}
	devices, err := parseManifestFile(path)
	if err != nil {
		return nil, err
	}
	return &TestPCRProvider{
		devices:      devices,
		manifestPath: path,
		lastModTime:  info.ModTime(),
		lastSize:     info.Size(),
	}, nil
}

// reloadIfChanged re-parses the backing manifest file if its mtime or size changed.
func (p *TestPCRProvider) reloadIfChanged() error {
	if p.manifestPath == "" {
		return nil
	}
	info, err := os.Stat(p.manifestPath)
	if err != nil {
		return fmt.Errorf("failed to stat PCR manifest %q: %w", p.manifestPath, err)
	}
	p.mu.RLock()
	unchanged := info.ModTime().Equal(p.lastModTime) && info.Size() == p.lastSize
	p.mu.RUnlock()
	if unchanged {
		return nil
	}

	devices, err := parseManifestFile(p.manifestPath)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.devices = devices
	p.lastModTime = info.ModTime()
	p.lastSize = info.Size()
	p.mu.Unlock()
	return nil
}

// ExpectedPCRs returns the expected PCR index-to-digests mapping for a target device.
// If an exact match for device is not found, it falls back to the "default" entry when present.
func (p *TestPCRProvider) ExpectedPCRs(_ context.Context, device string) (map[int32][][]byte, error) {
	if err := p.reloadIfChanged(); err != nil {
		return nil, err
	}

	p.mu.RLock()
	pcrs, ok := p.devices[device]
	if !ok {
		pcrs, ok = p.devices["default"]
	}
	if !ok {
		p.mu.RUnlock()
		return nil, fmt.Errorf("no golden PCRs configured for device %q: please populate goldenPCRs or provide a PCR manifest", device)
	}

	// Return a deep copy so callers cannot mutate provider state.
	res := make(map[int32][][]byte, len(pcrs))
	for idx, digests := range pcrs {
		cloned := make([][]byte, len(digests))
		for i, d := range digests {
			cp := make([]byte, len(d))
			copy(cp, d)
			cloned[i] = cp
		}
		res[idx] = cloned
	}
	p.mu.RUnlock()
	return res, nil
}
