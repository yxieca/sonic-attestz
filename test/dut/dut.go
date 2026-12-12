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

// Package dut provides DUT target resolution for Enrollz/Attestz integration tests.
package dut

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/golang/glog"
)

const (
	// EnvDUTHost overrides the target DUT management IP or hostname.
	EnvDUTHost = "DUT_HOST"
	// EnvDUTPort overrides the target DUT gNSI / EnrollZ / AttestZ port.
	EnvDUTPort = "DUT_PORT"
	// DefaultDUTHost is used when EnvDUTHost is unset.
	DefaultDUTHost = "127.0.0.1"
	// DefaultDUTPort is used when EnvDUTPort is unset.
	DefaultDUTPort = "9339"
)

// Target contains connection parameters for reaching the DUT's gNSI service.
type Target struct {
	Host string // Management IP or hostname of the switch chassis
	Port string // Port of the gNSI service on the switch (default: "9339")
}

// PrepareDUT resolves the target switch chassis connection parameters from
// DUT_HOST / DUT_PORT environment variables (defaulting to 127.0.0.1:9339).
func PrepareDUT() (*Target, error) {
	glog.Infof("=============================================================================")
	glog.Infof("Preparing the DUT for Enrollz/Attestz TPM 2.0 testing")
	glog.Infof("=============================================================================")

	host := strings.TrimSpace(os.Getenv(EnvDUTHost))
	if host == "" {
		host = DefaultDUTHost
	}
	port := strings.TrimSpace(os.Getenv(EnvDUTPort))
	if port == "" {
		port = DefaultDUTPort
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return nil, fmt.Errorf("invalid %s %q: %w", EnvDUTPort, port, err)
	}

	glog.Infof("Resolved DUT target: %s", net.JoinHostPort(host, port))
	return &Target{
		Host: host,
		Port: port,
	}, nil
}
