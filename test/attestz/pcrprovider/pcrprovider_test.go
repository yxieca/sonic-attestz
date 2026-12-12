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

package pcrprovider

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExpectedPCRs_Success(t *testing.T) {
	tests := []struct {
		name        string
		device      string
		hashAlgo    crypto.Hash
		wantIndices []int32
	}{
		{
			name:        "example-device using SHA-384",
			device:      "example-device",
			hashAlgo:    crypto.SHA384,
			wantIndices: []int32{0, 1, 2},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			provider := NewTestPCRProvider()

			pcrs, err := provider.ExpectedPCRs(ctx, tc.device)
			if err != nil {
				t.Fatalf("ExpectedPCRs(ctx, %q) returned unexpected error: %v", tc.device, err)
			}

			if len(pcrs) != len(tc.wantIndices) {
				t.Errorf("ExpectedPCRs returned %d PCRs, want %d", len(pcrs), len(tc.wantIndices))
			}

			wantLen := tc.hashAlgo.Size()
			for _, idx := range tc.wantIndices {
				digests, ok := pcrs[idx]
				if !ok || len(digests) == 0 {
					t.Errorf("ExpectedPCRs missing PCR index %d", idx)
					continue
				}
				for _, digest := range digests {
					if len(digest) != wantLen {
						t.Errorf("PCR index %d has digest length %d, want %d (%s)", idx, len(digest), wantLen, tc.hashAlgo)
					}
				}
			}
		})
	}
}

func TestExpectedPCRs_Failure(t *testing.T) {
	tests := []struct {
		name       string
		device     string
		wantSubstr string
	}{
		{
			name:       "unknown device",
			device:     "unknown-device",
			wantSubstr: `no golden PCRs configured for device "unknown-device"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			provider := NewTestPCRProvider()

			_, err := provider.ExpectedPCRs(ctx, tc.device)
			if err == nil {
				t.Fatalf("ExpectedPCRs(ctx, %q) returned nil error, want error", tc.device)
			}

			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("ExpectedPCRs(ctx, %q) error = %q, want substring %q", tc.device, err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestNewFilePCRProvider(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pcrs.json")
	content := `{
  "devices": {
    "10.0.0.1": {
      "0": ["01020304"],
      "7": ["aabbccdd", "11223344"]
    },
    "default": {
      "0": ["deadbeef"]
    }
  }
}`
	if err := os.WriteFile(manifestPath, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() failed: %v", err)
	}

	provider, err := NewFilePCRProvider(manifestPath)
	if err != nil {
		t.Fatalf("NewFilePCRProvider() failed: %v", err)
	}

	pcrs, err := provider.ExpectedPCRs(t.Context(), "10.0.0.1")
	if err != nil {
		t.Fatalf("ExpectedPCRs(10.0.0.1) failed: %v", err)
	}
	if len(pcrs[7]) != 2 {
		t.Errorf("len(pcrs[7]) = %d, want 2", len(pcrs[7]))
	}

	// Unknown device falls back to "default".
	fallback, err := provider.ExpectedPCRs(t.Context(), "10.0.0.99")
	if err != nil {
		t.Fatalf("ExpectedPCRs(fallback) failed: %v", err)
	}
	if len(fallback[0]) != 1 || len(fallback[0][0]) != 4 {
		t.Errorf("unexpected fallback PCR[0]: %x", fallback[0])
	}
}

func TestNewFilePCRProvider_InvalidInputs(t *testing.T) {
	dir := t.TempDir()

	for _, tc := range []struct {
		name    string
		content string
	}{
		{"invalid JSON", "{not-json"},
		{"empty devices", `{"devices":{}}`},
		{"out of range PCR", `{"devices":{"d":{"24":["aabb"]}}}`},
		{"invalid hex", `{"devices":{"d":{"0":["zzzz"]}}}`},
		{"empty digest list", `{"devices":{"d":{"0":[]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("WriteFile() failed: %v", err)
			}
			if _, err := NewFilePCRProvider(p); err == nil {
				t.Errorf("NewFilePCRProvider(%s) expected error, got nil", tc.name)
			}
		})
	}
}

func TestFilePCRProvider_HotReload(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pcrs.json")
	initial := `{"devices":{"10.0.0.1":{"0":["01020304"]}}}`
	if err := os.WriteFile(manifestPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("WriteFile(initial) failed: %v", err)
	}

	provider, err := NewFilePCRProvider(manifestPath)
	if err != nil {
		t.Fatalf("NewFilePCRProvider() failed: %v", err)
	}

	// Update manifest with a new digest and advance mtime to guarantee reload detection.
	updated := `{"devices":{"10.0.0.1":{"0":["deadbeef"]}}}`
	if err := os.WriteFile(manifestPath, []byte(updated), 0o600); err != nil {
		t.Fatalf("WriteFile(updated) failed: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(manifestPath, future, future); err != nil {
		t.Fatalf("Chtimes() failed: %v", err)
	}

	pcrs, err := provider.ExpectedPCRs(t.Context(), "10.0.0.1")
	if err != nil {
		t.Fatalf("ExpectedPCRs() after reload failed: %v", err)
	}
	want, err := hex.DecodeString("deadbeef")
	if err != nil {
		t.Fatalf("hex.DecodeString() failed: %v", err)
	}
	if !bytes.Equal(pcrs[0][0], want) {
		t.Fatalf("ExpectedPCRs()[0] = %x, want %x", pcrs[0][0], want)
	}

	// Negative: corrupting the manifest on disk must fail closed rather than silently serving stale PCRs.
	if err := os.WriteFile(manifestPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("WriteFile(corrupt) failed: %v", err)
	}
	future2 := future.Add(2 * time.Second)
	if err := os.Chtimes(manifestPath, future2, future2); err != nil {
		t.Fatalf("Chtimes(corrupt) failed: %v", err)
	}
	if _, err := provider.ExpectedPCRs(t.Context(), "10.0.0.1"); err == nil {
		t.Fatalf("ExpectedPCRs() on corrupt updated manifest returned nil error, want error")
	}
}
