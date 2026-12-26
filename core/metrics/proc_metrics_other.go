//go:build !linux

package metrics

import "bytes"

func renderProcessMetrics(_ *bytes.Buffer) {}
