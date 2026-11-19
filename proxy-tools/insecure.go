package main

import (
	"fmt"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// patchInsecure flips AllowInsecure on the built protobuf for the outbound tags
// the caller collected while rendering JSON.
//
// xray-core removed the JSON key "allowInsecure" on 2026-06-01: it still parses
// the field but Build() refuses the whole configuration with
//
//	The feature "allowInsecure" has been removed and migrated to
//	"pinnedPeerCertSha256".
//
// The protobuf field itself keeps working (transport/internet/tls/config.go
// copies it into InsecureSkipVerify), and users of a self-signed VLESS or
// Hysteria2 server have no certificate to pin, so the flag has to be applied
// after decoding instead of inside the document.
//
// TypedMessage.GetInstance() unmarshals a fresh copy on every call, so the
// patched message has to be written back into the slice rather than mutated in
// place.
func patchInsecure(config *core.Config, insecureTags map[string]bool) error {
	if len(insecureTags) == 0 {
		return nil
	}

	for _, outbound := range config.Outbound {
		if !insecureTags[outbound.Tag] || outbound.SenderSettings == nil {
			continue
		}

		message, err := outbound.SenderSettings.GetInstance()
		if err != nil {
			return fmt.Errorf("proxy %s: reading sender settings: %v", outbound.Tag, err)
		}
		sender, ok := message.(*proxyman.SenderConfig)
		if !ok || sender.StreamSettings == nil {
			continue
		}

		settings := sender.StreamSettings
		patched := false
		for i, securitySetting := range settings.SecuritySettings {
			securityMessage, err := securitySetting.GetInstance()
			if err != nil {
				return fmt.Errorf("proxy %s: reading security settings: %v", outbound.Tag, err)
			}
			tlsConfig, ok := securityMessage.(*tls.Config)
			if !ok {
				// REALITY carries its own Config type; it never needs this flag.
				continue
			}
			tlsConfig.AllowInsecure = true
			settings.SecuritySettings[i] = serial.ToTypedMessage(tlsConfig)
			patched = true
		}
		if !patched {
			continue
		}
		outbound.SenderSettings = serial.ToTypedMessage(sender)
	}
	return nil
}
