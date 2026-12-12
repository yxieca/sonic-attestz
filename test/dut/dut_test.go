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

package dut

import (
	"testing"
)

func TestPrepareDUT_Defaults(t *testing.T) {
	t.Setenv(EnvDUTHost, "")
	t.Setenv(EnvDUTPort, "")

	target, err := PrepareDUT()
	if err != nil {
		t.Fatalf("PrepareDUT() unexpected error: %v", err)
	}
	if target.Host != DefaultDUTHost || target.Port != DefaultDUTPort {
		t.Fatalf("PrepareDUT() = %+v, want %s:%s", target, DefaultDUTHost, DefaultDUTPort)
	}
}

func TestPrepareDUT_EnvOverride(t *testing.T) {
	t.Setenv(EnvDUTHost, "10.250.0.201")
	t.Setenv(EnvDUTPort, "4321")

	target, err := PrepareDUT()
	if err != nil {
		t.Fatalf("PrepareDUT() unexpected error: %v", err)
	}
	if target.Host != "10.250.0.201" || target.Port != "4321" {
		t.Fatalf("PrepareDUT() = %+v, want 10.250.0.201:4321", target)
	}
}

func TestPrepareDUT_InvalidPort(t *testing.T) {
	t.Setenv(EnvDUTHost, "10.250.0.201")
	t.Setenv(EnvDUTPort, "not-a-valid-port-xyz")

	if _, err := PrepareDUT(); err == nil {
		t.Fatal("PrepareDUT() expected error for invalid port, got nil")
	}
}
