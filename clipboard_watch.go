package main

import (
	"strings"
	"time"

	"github.com/atotto/clipboard"
)

// watchClipboard polls the clipboard every second for a new PEM certificate.
// enabled is checked on every tick so the feature can be toggled at runtime
// without restarting the poll loop; while disabled the clipboard is never
// read.
func watchClipboard(enabled func() bool, onChain func([]CertData)) {
	last := ""
	for {
		if enabled() {
			text, err := clipboard.ReadAll()
			if err == nil && text != last && strings.Contains(text, "-----BEGIN CERTIFICATE-----") {
				last = text
				onChain(parseCertChain(text))
			}
		}
		time.Sleep(1 * time.Second)
	}
}
