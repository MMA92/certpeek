package main

import (
	"fmt"
	"image/color"
	"os"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/atotto/clipboard"
)

func loadIcon() fyne.Resource {
	return fyne.NewStaticResource("icon.png", iconBytes)
}

func detectDesktop() string {
	candidates := []string{
		os.Getenv("XDG_CURRENT_DESKTOP"),
		os.Getenv("DESKTOP_SESSION"),
		os.Getenv("GDMSESSION"),
	}
	s := strings.ToLower(strings.Join(candidates, " "))
	switch {
	case strings.Contains(s, "kde"), strings.Contains(s, "plasma"):
		return "KDE"
	case strings.Contains(s, "gnome"):
		return "GNOME"
	case strings.Contains(s, "hyprland"):
		return "Hyprland"
	default:
		return tr("desktop_unknown")
	}
}

// expirySuffix returns a short human-readable hint appended to the validity
// text, e.g. "(abgelaufen)" or "(läuft in 5 Tagen ab)".
func expirySuffix(notAfter time.Time) string {
	if notAfter.IsZero() {
		return ""
	}
	remaining := time.Until(notAfter)
	days := int(remaining.Hours() / 24)
	switch {
	case remaining < 0:
		return fmt.Sprintf(tr("expired_since_days"), -days)
	case remaining < expiryWarnDays*24*time.Hour:
		return fmt.Sprintf(tr("expires_in_days"), days)
	default:
		return ""
	}
}

// badge renders a small colored pill label, e.g. for "Valid"/"Expired".
func badge(text string, bg color.Color) fyne.CanvasObject {
	rect := canvas.NewRectangle(bg)
	rect.CornerRadius = 8
	lbl := widget.NewLabelWithStyle(text, fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	return container.NewStack(rect, container.NewPadded(lbl))
}

// metaRow renders a small italic, accent-colored row for tool-generated
// helper info (like the PEM snippet) that is NOT an actual certificate
// field - visually distinct from the gray-chip rows in kvSection so it's
// obvious this value doesn't come from the certificate itself.
func metaRow(label, value string) fyne.CanvasObject {
	accent := activePalette.Loud
	muted := color.NRGBA{R: accent.R, G: accent.G, B: accent.B, A: 0xB0}
	l := canvas.NewText(label+":", muted)
	l.TextStyle = fyne.TextStyle{Italic: true}
	v := canvas.NewText(value, muted)
	v.TextStyle = fyne.TextStyle{Italic: true}
	copyBtn := widget.NewButtonWithIcon("", theme.ContentCopyIcon(), func() {
		_ = clipboard.WriteAll(value)
	})
	copyBtn.Importance = widget.LowImportance
	return container.NewHBox(l, v, copyBtn)
}

// kvFormRow returns the (label, content) pair for one row of a form-layout
// section: a dimmed label on the left and the value plus an orange copy
// icon on the right, value left-aligned and stretched to fill the column.
func kvFormRow(label, value string) (fyne.CanvasObject, fyne.CanvasObject) {
	l := widget.NewLabel(label)
	l.Importance = widget.LowImportance
	labelChip := canvas.NewRectangle(lighten(activePalette.Main, 0x1E))
	labelChip.CornerRadius = 6
	labelCell := container.NewStack(labelChip, container.NewPadded(l))

	v := widget.NewLabel(value)
	v.Wrapping = fyne.TextWrapWord
	copyBtn := widget.NewButtonWithIcon("", theme.ContentCopyIcon(), func() {
		_ = clipboard.WriteAll(value)
	})
	copyBtn.Importance = widget.HighImportance // tints the icon with the Loud accent

	// Reserve a minimum width for short values (e.g. "V3", "false") so the
	// copy icon doesn't sit right next to the text; long values (Subject,
	// SAN, ...) simply grow past it and push the icon further right still.
	spacer := canvas.NewRectangle(color.Transparent)
	spacer.SetMinSize(fyne.NewSize(380, 1))

	return labelCell, container.NewBorder(nil, nil, nil, copyBtn, container.NewStack(spacer, v))
}

// kvSection renders a bold section title followed by a compact two-column
// form of label/value rows (each with its own copy button), set against a
// lighter "category panel" background so the grouping is visible at a glance.
func kvSection(title string, rows [][2]string) fyne.CanvasObject {
	form := container.New(layout.NewFormLayout())
	for _, r := range rows {
		l, v := kvFormRow(r[0], r[1])
		form.Add(l)
		form.Add(v)
	}
	panel := canvas.NewRectangle(lighten(activePalette.Main, 0x12))
	panel.CornerRadius = 8
	// Wrapped in an HBox so the panel hugs the form's natural width instead
	// of stretching edge-to-edge like its VBox parent would otherwise do.
	panelRow := container.NewHBox(container.NewStack(panel, container.NewPadded(form)))
	if title == "" {
		return panelRow
	}
	return container.NewVBox(
		widget.NewLabelWithStyle(title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		panelRow,
	)
}

// certStatus classifies a certificate's validity into a short label and
// the color it should be shown with (valid/warning/error).
func certStatus(c CertData) (string, color.Color) {
	if c.ParseError != "" {
		return tr("error_badge"), theme.Color(theme.ColorNameError)
	}
	if c.IsCSR {
		return tr("badge_csr"), activePalette.Loud
	}
	remaining := time.Until(c.NotAfterTime)
	switch {
	case remaining < 0:
		return tr("badge_expired"), theme.Color(theme.ColorNameError)
	case remaining < expiryWarnDays*24*time.Hour:
		// Red, same as Expired - a cert expiring in under 30 days needs to
		// stand out immediately, not blend in as a mild yellow warning.
		return tr("badge_expiring_soon"), theme.Color(theme.ColorNameError)
	default:
		return tr("badge_valid"), activePalette.Valid
	}
}

// renderCertCard builds the full "Übersicht" card for one certificate:
// a header with common name, status badge and a "Copy all" button, plus
// General/Fingerprints/Extensions sections with per-field copy buttons.
func renderCertCard(c CertData) fyne.CanvasObject {
	if c.ParseError != "" {
		return container.NewVBox(
			widget.NewLabelWithStyle(tr("no_readable_cert"), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
			widget.NewLabel(c.ParseError),
		)
	}

	statusText, statusColor := certStatus(c)
	title := widget.NewLabelWithStyle(commonName(c.Subject), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	title.TextStyle.Bold = true

	generalRows := [][2]string{{tr("f_subject"), c.Subject}}
	if !c.IsCSR {
		generalRows = append(generalRows,
			[2]string{tr("f_issuer"), c.Issuer},
			[2]string{tr("f_serial"), c.Serial},
			[2]string{tr("f_version"), c.Version},
			[2]string{tr("f_valid_from"), c.NotBefore},
			[2]string{tr("f_valid_until"), c.NotAfter + expirySuffix(c.NotAfterTime)},
		)
	}
	generalRows = append(generalRows,
		[2]string{tr("f_sig_algo"), c.SigAlgo},
		[2]string{tr("f_pubkey"), c.PubKeyAlgo},
	)
	if !c.IsCSR {
		generalRows = append(generalRows, [2]string{tr("f_is_ca"), c.IsCA})
	}
	general := kvSection(tr("section_general"), generalRows)

	fingerprints := kvSection(tr("section_fingerprints"), [][2]string{
		{"SHA-256", c.Fingerprint},
		{"SHA-1", c.FingerprintSHA1},
	})

	extensions := kvSection(tr("section_extensions"), [][2]string{
		{tr("f_san"), sanSummary(c)},
	})

	copyAll := widget.NewButtonWithIcon(tr("copy_all"), theme.ContentCopyIcon(), func() {
		var b strings.Builder
		for _, row := range generalRows {
			fmt.Fprintf(&b, "%s: %s\n", row[0], row[1])
		}
		fmt.Fprintf(&b, "SHA-256: %s\nSHA-1: %s\n%s: %s", c.Fingerprint, c.FingerprintSHA1, tr("f_san"), sanSummary(c))
		_ = clipboard.WriteAll(b.String())
	})
	copyAll.Importance = widget.HighImportance

	header := container.NewBorder(nil, nil,
		container.NewHBox(title, badge(statusText, statusColor)),
		copyAll,
	)

	return container.NewVBox(header, metaRow(tr("base64_snippet"), c.ShortID), widget.NewSeparator(), general, widget.NewSeparator(), fingerprints, widget.NewSeparator(), extensions)
}

// sanSummary joins all subject alternative names into one comma-separated
// string, prefixed by type like a typical certificate viewer.
func sanSummary(c CertData) string {
	var parts []string
	for _, d := range c.DNSNames {
		parts = append(parts, "DNS:"+d)
	}
	for _, e := range c.Emails {
		parts = append(parts, "email:"+e)
	}
	for _, ip := range c.IPs {
		parts = append(parts, "IP Address:"+ip)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

// chainSummaryCard renders a compact summary of one certificate in a chain,
// labelled with its position (e.g. "1/4 (Leaf)") and how it links to the
// next certificate (signature verified, broken, or self-signed root).
func chainSummaryCard(pos, total int, c CertData, linkStatus string) fyne.CanvasObject {
	role := "Intermediate"
	if pos == 1 {
		role = "Leaf"
	} else if pos == total {
		role = "Root"
	}
	heading := widget.NewLabelWithStyle(fmt.Sprintf("#%d/%d", pos, total), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	header := container.NewHBox(heading, badge(role, activePalette.Loud))

	if c.ParseError != "" {
		return container.NewVBox(header, widget.NewLabel(c.ParseError), widget.NewSeparator())
	}

	rows := [][2]string{
		{tr("f_subject"), c.Subject},
		{tr("f_issuer"), c.Issuer},
		{tr("f_valid_until"), c.NotAfter + expirySuffix(c.NotAfterTime)},
		{"SHA-256", c.Fingerprint},
	}
	if linkStatus != "" {
		rows = append(rows, [2]string{tr("chain_check"), linkStatus})
	}

	box := container.NewVBox(header, metaRow(tr("base64_snippet"), c.ShortID), kvSection("", rows))
	if pos < total {
		box.Add(widget.NewLabel("  ↓"))
	}
	box.Add(widget.NewSeparator())
	return box
}
