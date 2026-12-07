package main

import (
	"os"
	"strings"
)

// detectLang picks "de" if the user's locale env vars say German,
// otherwise "en". Checked in the order glibc itself uses.
func detectLang() string {
	for _, v := range []string{os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")} {
		if strings.HasPrefix(strings.ToLower(v), "de") {
			return "de"
		}
	}
	return "en"
}

// langNames lists the selectable language codes, in UI order. "auto" keeps
// the LANG/LC_ALL-based detection.
var langNames = []string{"auto", "en", "de"}

// resolveLang turns a settings value ("auto", "en", "de") into the actual
// language used by tr().
func resolveLang(pref string) string {
	if pref == "en" || pref == "de" {
		return pref
	}
	return detectLang()
}

// lang is set once in main() from the persisted preference before any UI
// strings are built via tr().
var lang = detectLang()

// tr returns the UI string for key in the detected language, falling back
// to the English text (or the key itself) if unset.
func tr(key string) string {
	if lang == "de" {
		if v, ok := stringsDE[key]; ok {
			return v
		}
	}
	if v, ok := stringsEN[key]; ok {
		return v
	}
	return key
}

var stringsEN = map[string]string{
	"waiting":                "Waiting for a PEM certificate on the clipboard ...",
	"desktop_label":          "Desktop: ",
	"desktop_unknown":        "unknown",
	"parse_dash":             "Parse: -",
	"parse_ok":               "Parse: ok",
	"parse_error":            "Parse: ",
	"auto_open":              "Auto-open on detected certificate",
	"auto_open_hint":         "This setting is saved automatically.",
	"clipboard_watch":        "Watch clipboard for certificates",
	"clipboard_watch_hint":   "When on, CertPeek checks the clipboard once a second for a PEM certificate and parses it automatically. Turn off if you don't want background clipboard access.",
	"btn_refresh":            "Check again",
	"btn_open_file":          "Open certificate file",
	"btn_live_check":         "Check live deployment",
	"live_check_running":     "Connecting to %s ...",
	"live_check_match":       "✓ %s is serving this exact certificate.",
	"live_check_mismatch":    "⚠ %s is serving a different certificate (valid until %s, fingerprint %s). Rotation not live yet?",
	"live_check_error":       "Could not connect to %s: %s",
	"btn_dummy_bundle":       "Load dummy chain",
	"btn_quit":               "Quit",
	"btn_check_update":       "Check for updates",
	"btn_checking_update":    "Checking for updates ...",
	"drop_hint":              "Drag & drop a certificate file here",
	"tray_open":              "Open",
	"tray_check_update":      "Check for updates",
	"tray_quit":              "Quit",
	"update_none":            "CertPeek is up to date.",
	"update_confirm_title":   "Update available",
	"update_confirm_message": "CertPeek %s is available. Install it now?",
	"update_installing":      "Update %s found - downloading and installing ...",
	"update_check_failed":    "Update check failed: %s",
	"update_failed":          "Update failed: %s",
	"notif_title":            "Certificate found",
	"notif_single":           "A matching certificate was found on the clipboard.",
	"notif_chain":            "A chain with %d certificates was found on the clipboard.",
	"color_scheme":           "Color scheme",
	"language":               "Language",
	"lang_auto":              "Auto (system)",
	"lang_en":                "English",
	"lang_de":                "German",
	"tab_overview":           "Overview",
	"tab_chain":              "Chain",
	"tab_raw":                "Raw",
	"tab_settings":           "Settings",
	"preview":                "Preview",
	"raw":                    "Raw",
	"clipboard_unreadable":   "Clipboard does not contain a readable certificate",
	"cert_detected":          "PEM certificate detected",
	"clipboard_error":        "Clipboard error: ",
	"clipboard_no_pem":       "No PEM certificate on the clipboard",
	"file_too_large":         "File too large (%d bytes, max %d bytes)",
	"single_cert_only":       "Only one certificate found (not a bundle).",
	"no_pem_found":           "no PEM certificate found",
	"no_readable_cert":       "No readable certificate",
	"chain_check":            "Chain check",
	"link_self_signed":       "✓ self-signed (root)",
	"link_missing_root":      "⚠ not self-signed - root missing from chain",
	"link_next_broken":       "⚠ next certificate is invalid",
	"link_signed_by":         "✓ signed by #%d (%s)",
	"link_broken":            "✗ NOT signed by #%d - chain broken",
	"error_badge":            "Error",
	"copy_all":               "Copy all",
	"section_general":        "General",
	"section_fingerprints":   "Fingerprints",
	"section_extensions":     "Extensions",
	"base64_snippet":         "Base64 snippet",
	"f_subject":              "Subject",
	"f_issuer":               "Issuer",
	"f_serial":               "Serial",
	"f_version":              "Version",
	"f_valid_from":           "Valid from",
	"f_valid_until":          "Valid until",
	"f_sig_algo":             "Signature algorithm",
	"f_pubkey":               "Public key",
	"f_is_ca":                "Is CA",
	"f_san":                  "SAN",
	"badge_expired":          "Expired",
	"badge_expiring_soon":    "Expiring soon",
	"badge_valid":            "Valid",
	"badge_csr":              "Certificate Request",
	"expired_since_days":     "  [EXPIRED %d days ago]",
	"expires_in_days":        "  [expires in %d days]",
	"autostart_login":        "Start CertPeek automatically at login",
	"autostart_hint":         "Uses the systemd --user service installed by install.sh. Run install.sh first if this fails.",
	"autostart_error":        "Could not change autostart: ",
	"show_on_startup":        "Show window at startup",
	"show_on_startup_hint":   "When off, CertPeek starts minimized in the tray.",
}

var stringsDE = map[string]string{
	"waiting":                "Warte auf PEM-Zertifikat in der Zwischenablage ...",
	"desktop_label":          "Desktop: ",
	"desktop_unknown":        "unbekannt",
	"parse_dash":             "Parse: -",
	"parse_ok":               "Parse: ok",
	"parse_error":            "Parse: ",
	"auto_open":              "Auto öffnen bei erkanntem Zertifikat",
	"auto_open_hint":         "Die Einstellung wird automatisch gespeichert.",
	"clipboard_watch":        "Clipboard auf Zertifikate überwachen",
	"clipboard_watch_hint":   "Wenn aktiv, prüft CertPeek einmal pro Sekunde das Clipboard auf ein PEM-Zertifikat und übernimmt es automatisch. Deaktivieren, wenn kein Hintergrundzugriff aufs Clipboard gewünscht ist.",
	"btn_refresh":            "Neu prüfen",
	"btn_open_file":          "Zertifikatsdatei öffnen",
	"btn_live_check":         "Server-Zertifikat prüfen",
	"live_check_running":     "Verbinde zu %s ...",
	"live_check_match":       "✓ %s liefert genau dieses Zertifikat aus.",
	"live_check_mismatch":    "⚠ %s liefert ein anderes Zertifikat aus (gültig bis %s, Fingerprint %s). Rollout noch nicht live?",
	"live_check_error":       "Verbindung zu %s fehlgeschlagen: %s",
	"btn_dummy_bundle":       "Dummy-Kette laden",
	"btn_quit":               "Beenden",
	"btn_check_update":       "Nach Updates suchen",
	"btn_checking_update":    "Suche nach Updates ...",
	"drop_hint":              "Zertifikatsdatei hier ablegen",
	"tray_open":              "Öffnen",
	"tray_check_update":      "Nach Updates suchen",
	"tray_quit":              "Beenden",
	"update_none":            "CertPeek ist aktuell.",
	"update_confirm_title":   "Update verfügbar",
	"update_confirm_message": "CertPeek %s ist verfügbar. Jetzt installieren?",
	"update_installing":      "Update %s gefunden - wird heruntergeladen und installiert ...",
	"update_check_failed":    "Update-Prüfung fehlgeschlagen: %s",
	"update_failed":          "Update fehlgeschlagen: %s",
	"notif_title":            "Zertifikat gefunden",
	"notif_single":           "Ein passendes Zertifikat wurde in der Zwischenablage erkannt.",
	"notif_chain":            "Eine Kette mit %d Zertifikaten wurde in der Zwischenablage erkannt.",
	"color_scheme":           "Farbschema",
	"language":               "Sprache",
	"lang_auto":              "Automatisch (System)",
	"lang_en":                "Englisch",
	"lang_de":                "Deutsch",
	"tab_overview":           "Übersicht",
	"tab_chain":              "Kette",
	"tab_raw":                "Raw",
	"tab_settings":           "Einstellungen",
	"preview":                "Preview",
	"raw":                    "Raw",
	"clipboard_unreadable":   "Clipboard enthält kein lesbares Zertifikat",
	"cert_detected":          "PEM-Zertifikat erkannt",
	"clipboard_error":        "Clipboard-Fehler: ",
	"clipboard_no_pem":       "Kein PEM-Zertifikat im Clipboard",
	"file_too_large":         "Datei zu groß (%d Bytes, max. %d Bytes)",
	"single_cert_only":       "Nur ein Zertifikat gefunden (kein Bundle).",
	"no_pem_found":           "kein PEM-Zertifikat gefunden",
	"no_readable_cert":       "Kein lesbares Zertifikat",
	"chain_check":            "Kettenprüfung",
	"link_self_signed":       "✓ selbstsigniert (Root)",
	"link_missing_root":      "⚠ nicht selbstsigniert - Root fehlt in der Kette",
	"link_next_broken":       "⚠ nächstes Zertifikat fehlerhaft",
	"link_signed_by":         "✓ signiert von #%d (%s)",
	"link_broken":            "✗ NICHT signiert von #%d - Kette gebrochen",
	"error_badge":            "Fehler",
	"copy_all":               "Alles kopieren",
	"section_general":        "Allgemein",
	"section_fingerprints":   "Fingerabdrücke",
	"section_extensions":     "Erweiterungen",
	"base64_snippet":         "Base64-Schnipsel",
	"f_subject":              "Subject",
	"f_issuer":               "Aussteller",
	"f_serial":               "Seriennummer",
	"f_version":              "Version",
	"f_valid_from":           "Gültig von",
	"f_valid_until":          "Gültig bis",
	"f_sig_algo":             "Signaturalgorithmus",
	"f_pubkey":               "Public Key",
	"f_is_ca":                "Ist CA",
	"f_san":                  "SAN",
	"badge_expired":          "Abgelaufen",
	"badge_expiring_soon":    "Läuft bald ab",
	"badge_valid":            "Gültig",
	"badge_csr":              "Zertifikatsanfrage",
	"expired_since_days":     "  [ABGELAUFEN seit %d Tagen]",
	"expires_in_days":        "  [läuft in %d Tagen ab]",
	"autostart_login":        "CertPeek automatisch beim Login starten",
	"autostart_hint":         "Nutzt den von install.sh eingerichteten systemd --user Service. Falls das fehlschlägt, zuerst install.sh ausführen.",
	"autostart_error":        "Autostart konnte nicht geändert werden: ",
	"show_on_startup":        "Fenster beim Start zeigen",
	"show_on_startup_hint":   "Wenn aus, startet CertPeek minimiert im Tray.",
}
