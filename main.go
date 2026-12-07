package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"image/color"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/atotto/clipboard"
)

//go:embed icon.png
var iconBytes []byte

//go:embed testdata/dummy_cert.pem
var dummyCertPEM string

//go:embed testdata/dummy_bundle.pem
var dummyBundlePEM string

//go:embed testdata/dummy_csr.pem
var dummyCSRPEM string

// expiryWarnDays defines how many days before expiry a certificate is
// considered "expiring soon" and highlighted in orange.
const expiryWarnDays = 30

// maxCertFileSize rejects absurdly large drops/opens before they're read
// into memory. Real cert/chain/bundle files are a few KB.
const maxCertFileSize = 1 << 20 // 1 MiB

// readCertFile reads path, refusing anything bigger than maxCertFileSize.
func readCertFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxCertFileSize {
		return nil, fmt.Errorf(tr("file_too_large"), info.Size(), maxCertFileSize)
	}
	return os.ReadFile(path)
}

type CertData struct {
	ParseError      string
	Subject         string
	Issuer          string
	Serial          string
	Version         string
	NotBefore       string
	NotAfter        string
	NotAfterTime    time.Time
	SigAlgo         string
	Fingerprint     string // SHA-256
	FingerprintSHA1 string
	PubKeyAlgo      string // e.g. "RSA 2048 bit" or "ECDSA P-256"
	IsCA            string
	DNSNames        []string
	Emails          []string
	IPs             []string
	Raw             string
	// ShortID is a quick visual identifier built from the PEM body's
	// base64 text: the first 8 and last 4 characters, e.g.
	// "MIID0TCC...p/JY". Useful for eyeballing
	// which certificate is which in a bundle without comparing fingerprints.
	ShortID string

	// IsCSR marks this CertData as parsed from a PEM "CERTIFICATE REQUEST"
	// block rather than an issued certificate: no validity period, issuer,
	// or CA flag exist yet, only what was requested.
	IsCSR bool

	// cert holds the parsed certificate for chain-link verification
	// (CheckSignatureFrom). Not used for display.
	cert *x509.Certificate
}

// commonName extracts the CN= value from a Subject/Issuer string, falling
// back to the full string if no CN is present (e.g. empty subject).
func commonName(dn string) string {
	for _, part := range strings.Split(dn, ",") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			return v
		}
	}
	return dn
}

// shortID re-encodes der as PEM to get its base64 body text, then returns
// the first 8 and last 4 characters joined by "...", e.g.
// "MIID0TCC...p/JY".
func shortID(der []byte) string {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	lines := strings.Split(strings.TrimSpace(string(block)), "\n")
	if len(lines) < 3 {
		return ""
	}
	body := strings.Join(lines[1:len(lines)-1], "")
	if len(body) <= 16 {
		return body
	}
	return body[:8] + "..." + body[len(body)-4:]
}

// pubKeyDescription returns a human-readable public key summary like
// "RSA 2048 bit" or "ECDSA P-256", matching common certificate viewers.
func pubKeyDescription(cert *x509.Certificate) string {
	return pubKeyDescriptionFor(cert.PublicKey, cert.PublicKeyAlgorithm)
}

// pubKeyDescriptionFor is the algorithm shared by certificates and CSRs:
// both expose a PublicKey plus a PublicKeyAlgorithm fallback.
func pubKeyDescriptionFor(pubKey any, algo x509.PublicKeyAlgorithm) string {
	switch pub := pubKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bit", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + pub.Curve.Params().Name
	default:
		return algo.String()
	}
}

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

func firstNLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) <= n {
		return s
	}
	return strings.Join(lines[:n], "\n") + "\n\n[...]"
}

// normalizePEM repairs two common copy-paste artifacts that break pem.Decode's
// strict line-based parsing: literal "\n"/"\r\n" escape sequences (e.g. pasted
// from a .env/JSON/YAML file instead of a raw .pem) and per-line indentation
// (e.g. pasted from an indented config block).
func normalizePEM(s string) string {
	if !strings.Contains(s, "\n") && strings.Contains(s, "\\n") {
		s = strings.ReplaceAll(s, "\\r\\n", "\n")
		s = strings.ReplaceAll(s, "\\n", "\n")
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.Join(lines, "\n")
}

// parseCertChain parses every CERTIFICATE PEM block in pemText (a bundle of
// leaf + intermediate + root certs, in any order) and returns one CertData
// per block. Non-certificate PEM blocks (e.g. private keys) are skipped.
// If pemText contains no certificate block at all, a single CertData with
// ParseError set is returned so callers can still show a "not found" state.
func parseCertChain(pemText string) []CertData {
	rest := []byte(normalizePEM(pemText))
	var out []CertData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			out = append(out, certDataFromDER(block.Bytes, pemText))
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			out = append(out, csrDataFromDER(block.Bytes, pemText))
		}
	}
	if len(out) == 0 {
		c := CertData{ParseError: tr("no_pem_found"), Raw: firstNLines(pemText, 12)}
		out = append(out, c)
	}
	return out
}

// parseCert parses the first certificate found in pemText. Use
// parseCertChain to inspect a bundle containing multiple certificates.
func parseCert(pemText string) CertData {
	return parseCertChain(pemText)[0]
}

// csrDataFromDER parses a PKCS#10 certificate signing request and maps it
// onto CertData so it can reuse the same cards/sections as an issued
// certificate. Fields that don't exist yet (issuer, validity, CA flag,
// serial) are left empty; renderCertCard hides them when IsCSR is set.
func csrDataFromDER(der []byte, rawSource string) CertData {
	out := CertData{Raw: firstNLines(rawSource, 20), IsCSR: true}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		out.ParseError = err.Error()
		out.Raw = firstNLines(rawSource, 12)
		return out
	}

	sum256 := sha256.Sum256(csr.Raw)
	sum1 := sha1.Sum(csr.Raw)
	ips := make([]string, 0, len(csr.IPAddresses))
	for _, ip := range csr.IPAddresses {
		ips = append(ips, ip.String())
	}

	out.Subject = csr.Subject.String()
	out.SigAlgo = csr.SignatureAlgorithm.String()
	out.Fingerprint = fmt.Sprintf("%X", sum256[:])
	out.FingerprintSHA1 = fmt.Sprintf("%X", sum1[:])
	out.PubKeyAlgo = pubKeyDescriptionFor(csr.PublicKey, csr.PublicKeyAlgorithm)
	out.DNSNames = append([]string(nil), csr.DNSNames...)
	out.Emails = append([]string(nil), csr.EmailAddresses...)
	out.IPs = ips
	out.ShortID = shortID(der)

	return out
}

// leafHostname picks the hostname a leaf certificate is meant for, so the
// live-deployment check knows what to connect to: the first SAN DNS name,
// falling back to the Subject's CN.
func leafHostname(c CertData) string {
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	return commonName(c.Subject)
}

// fetchLiveLeafCert connects to host:443 over TLS and returns the leaf
// certificate the server actually presents, so it can be compared against
// a locally loaded certificate (e.g. to confirm a rotation went live).
// Verification is intentionally skipped (InsecureSkipVerify): the point is
// to see *what* is being served, not whether it's trusted.
func fetchLiveLeafCert(host string) (CertData, error) {
	addr := host
	if !strings.Contains(addr, ":") {
		addr += ":443"
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return CertData{}, err
	}
	defer conn.Close()

	peers := conn.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return CertData{}, fmt.Errorf("server presented no certificate")
	}
	der := peers[0].Raw
	raw := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return certDataFromDER(der, raw), nil
}

func certDataFromDER(der []byte, rawSource string) CertData {
	out := CertData{Raw: firstNLines(rawSource, 20)}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		out.ParseError = err.Error()
		out.Raw = firstNLines(rawSource, 12)
		return out
	}

	sum256 := sha256.Sum256(cert.Raw)
	sum1 := sha1.Sum(cert.Raw)
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}

	out.Subject = cert.Subject.String()
	out.Issuer = cert.Issuer.String()
	out.Serial = fmt.Sprintf("%X", cert.SerialNumber)
	out.Version = fmt.Sprintf("V%d", cert.Version)
	out.NotBefore = cert.NotBefore.Format(time.RFC1123Z)
	out.NotAfter = cert.NotAfter.Format(time.RFC1123Z)
	out.NotAfterTime = cert.NotAfter
	out.SigAlgo = cert.SignatureAlgorithm.String()
	out.Fingerprint = fmt.Sprintf("%X", sum256[:])
	out.FingerprintSHA1 = fmt.Sprintf("%X", sum1[:])
	out.PubKeyAlgo = pubKeyDescription(cert)
	out.IsCA = fmt.Sprintf("%v", cert.IsCA)
	out.DNSNames = append([]string(nil), cert.DNSNames...)
	out.Emails = append([]string(nil), cert.EmailAddresses...)
	out.IPs = ips
	out.cert = cert
	out.ShortID = shortID(der)

	return out
}

// chainLinkStatus describes how certificate chain[i] relates to chain[i+1]
// (its presumed issuer in the bundle), or whether it is a self-signed root.
func chainLinkStatus(chain []CertData, i int) string {
	c := chain[i]
	if c.cert == nil {
		return ""
	}
	if i == len(chain)-1 {
		if c.cert.CheckSignatureFrom(c.cert) == nil {
			return tr("link_self_signed")
		}
		return tr("link_missing_root")
	}
	next := chain[i+1]
	if next.cert == nil {
		return tr("link_next_broken")
	}
	if c.cert.CheckSignatureFrom(next.cert) == nil {
		return fmt.Sprintf(tr("link_signed_by"), i+2, next.Subject)
	}
	return fmt.Sprintf(tr("link_broken"), i+2)
}

// expiryColor determines the highlight color for a certificate's validity
// based on its NotAfter timestamp: red if expired, orange if expiring soon
// (within expiryWarnDays), and the default theme color otherwise.
func expiryColor(notAfter time.Time) color.Color {
	if notAfter.IsZero() {
		return theme.Color(theme.ColorNameForeground)
	}
	remaining := time.Until(notAfter)
	switch {
	case remaining < 0:
		return theme.Color(theme.ColorNameError)
	case remaining < expiryWarnDays*24*time.Hour:
		// Expiring soon is shown in the same red as expired - it needs to
		// be impossible to miss, not just "a bit yellow".
		return theme.Color(theme.ColorNameError)
	default:
		return theme.Color(theme.ColorNameForeground)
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

// kvFormRow returns the (label, content) pair for one row of a form-layout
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

// openGLDetectingWriter passes every log line through unchanged, but adds
// one extra, certpeek-specific line as soon as it sees Fyne/GLFW's generic
// "driver does not appear to support OpenGL" failure (WGL/GLX/NSGL - the
// phrasing is the same across platforms). Without this, that failure
// otherwise leaves the process running invisibly forever: no window, no
// tray icon, nothing but an easy-to-miss line buried in the log - common on
// VMs whose graphics device has no 3D acceleration (e.g. plain QXL/VGA).
type openGLDetectingWriter struct {
	out io.Writer
}

func newOpenGLDetectingWriter(out io.Writer) *openGLDetectingWriter {
	return &openGLDetectingWriter{out: out}
}

func (w *openGLDetectingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("does not appear to support OpenGL")) {
		fmt.Fprintln(w.out, "certpeek: startup failed - no OpenGL support detected. "+
			"CertPeek needs OpenGL to draw its window and tray icon, so nothing will "+
			"appear on screen. On a VM, give it a display device with 3D acceleration "+
			"(e.g. virtio-gpu with accel3d) or install a software OpenGL driver (Mesa3D).")
	}
	return w.out.Write(p)
}

func main() {
	lock, err := acquireSingleInstanceLock()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer lock.Close()
	lockFile = lock
	var logOut io.Writer = os.Stderr
	if runtime.GOOS == "windows" {
		// The -H=windowsgui build has no console, so log to a file instead.
		dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "CertPeek")
		os.MkdirAll(dir, 0o755)
		if lf, err := os.OpenFile(filepath.Join(dir, "certpeek.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			defer lf.Close()
			logOut = lf
		}
	}
	log.SetOutput(newOpenGLDetectingWriter(logOut))
	log.Printf("certpeek %s starting", version)

	a := app.NewWithID("io.github.mma92.certpeek")
	a.Settings().SetTheme(certPeekTheme{})
	icon := loadIcon()
	a.SetIcon(icon)

	prefs := a.Preferences()
	autoOpenKey := "auto_open"
	clipboardWatchKey := "clipboard_watch"
	themeKey := "theme_palette"
	langKey := "ui_lang"
	showOnStartupKey := "show_on_startup"
	activePalette = paletteByName(prefs.StringWithFallback(themeKey, "Charcoal"))
	lang = resolveLang(prefs.StringWithFallback(langKey, "auto"))

	w := a.NewWindow("CertPeek")
	w.SetIcon(icon)
	w.Resize(fyne.NewSize(1100, 800))

	// retranslate holds one callback per static piece of UI text. Running
	// all of them (see applyLanguage below) re-sets every label/button to
	// the newly selected language without restarting the app. Labels whose
	// text reflects live state (status, parseState, liveCheckStatus) are
	// deliberately left out: they catch up to the new language next time
	// that state changes, which is good enough and avoids tracking which
	// dynamic phrase is currently shown.
	var retranslate []func()

	status := widget.NewLabel(tr("waiting"))
	desktopLabel := widget.NewLabel(tr("desktop_label") + detectDesktop())
	parseState := widget.NewLabel(tr("parse_dash"))
	retranslate = append(retranslate, func() {
		desktopLabel.SetText(tr("desktop_label") + detectDesktop())
	})

	raw := widget.NewMultiLineEntry()
	raw.Disable()
	preview := widget.NewMultiLineEntry()
	preview.Disable()

	autoOpen := widget.NewCheck(tr("auto_open"), func(v bool) {
		prefs.SetBool(autoOpenKey, v)
	})
	autoOpen.SetChecked(prefs.BoolWithFallback(autoOpenKey, false))
	retranslate = append(retranslate, func() {
		autoOpen.Text = tr("auto_open")
		autoOpen.Refresh()
	})

	clipboardWatch := widget.NewCheck(tr("clipboard_watch"), func(v bool) {
		prefs.SetBool(clipboardWatchKey, v)
	})
	clipboardWatch.SetChecked(prefs.BoolWithFallback(clipboardWatchKey, true))
	retranslate = append(retranslate, func() {
		clipboardWatch.Text = tr("clipboard_watch")
		clipboardWatch.Refresh()
	})

	showOnStartup := widget.NewCheck(tr("show_on_startup"), func(v bool) {
		prefs.SetBool(showOnStartupKey, v)
	})
	showOnStartup.SetChecked(prefs.BoolWithFallback(showOnStartupKey, false))
	retranslate = append(retranslate, func() {
		showOnStartup.Text = tr("show_on_startup")
		showOnStartup.Refresh()
	})

	// autostart (Linux systemd --user service) is only offered where it's
	// actually wired up; elsewhere the checkbox is simply left out of the
	// settings tab instead of showing a control that can never work.
	var autostart *widget.Check
	if autostartSupported() {
		autostart = widget.NewCheck(tr("autostart_login"), nil)
		autostart.SetChecked(isAutostartEnabled())
		autostart.OnChanged = func(v bool) {
			if err := setAutostartEnabled(v); err != nil {
				status.SetText(tr("autostart_error") + err.Error())
				autostart.SetChecked(!v) // reflect the failed change
				return
			}
		}
		retranslate = append(retranslate, func() {
			autostart.Text = tr("autostart_login")
			autostart.Refresh()
		})
	}

	overviewBox := container.NewVBox()
	chainBox := container.NewVBox()
	var lastChain []CertData

	var updateFromChain func(chain []CertData)
	updateFromChain = func(chain []CertData) {
		lastChain = chain
		c := chain[0]
		if c.ParseError != "" {
			status.SetText(tr("clipboard_unreadable"))
			parseState.SetText(tr("parse_error") + c.ParseError)
			// Logged without any certificate content - only that parsing failed.
			log.Printf("certificate data unreadable")
		} else {
			status.SetText(tr("cert_detected"))
			parseState.SetText(tr("parse_ok"))
			// Logged without any certificate content (no subject, SAN,
			// fingerprint, serial or raw PEM) - only the chain length.
			log.Printf("certificate detected (chain length=%d)", len(chain))
		}
		raw.SetText(c.Raw)
		preview.SetText(c.Raw)

		overviewBox.RemoveAll()
		overviewBox.Add(renderCertCard(c))
		overviewBox.Refresh()

		chainBox.RemoveAll()
		if len(chain) > 1 {
			for i, cc := range chain {
				chainBox.Add(chainSummaryCard(i+1, len(chain), cc, chainLinkStatus(chain, i)))
			}
		} else {
			chainBox.Add(widget.NewLabel(tr("single_cert_only")))
		}
		chainBox.Refresh()
	}

	btnRefresh := widget.NewButton(tr("btn_refresh"), func() {
		text, err := clipboard.ReadAll()
		if err != nil {
			status.SetText(tr("clipboard_error") + err.Error())
			return
		}
		if !strings.Contains(text, "-----BEGIN CERTIFICATE-----") {
			status.SetText(tr("clipboard_no_pem"))
			parseState.SetText(tr("parse_dash"))
			raw.SetText(firstNLines(text, 20))
			return
		}
		updateFromChain(parseCertChain(text))
	})
	retranslate = append(retranslate, func() { btnRefresh.SetText(tr("btn_refresh")) })

	btnOpenFile := widget.NewButton(tr("btn_open_file"), func() {
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			data, readErr := readCertFile(reader.URI().Path())
			if readErr != nil {
				status.SetText(tr("clipboard_error") + readErr.Error())
				return
			}
			updateFromChain(parseCertChain(string(data)))
		}, w)
	})
	retranslate = append(retranslate, func() { btnOpenFile.SetText(tr("btn_open_file")) })

	btnQuit := widget.NewButton(tr("btn_quit"), func() {
		a.Quit()
	})
	retranslate = append(retranslate, func() { btnQuit.SetText(tr("btn_quit")) })

	liveCheckStatus := widget.NewLabel("")
	var btnLiveCheck *widget.Button
	btnLiveCheck = widget.NewButton(tr("btn_live_check"), func() {
		if lastChain == nil {
			return
		}
		host := leafHostname(lastChain[0])
		btnLiveCheck.Disable()
		liveCheckStatus.SetText(fmt.Sprintf(tr("live_check_running"), host))
		log.Printf("live check: connecting to %s", host)
		go func() {
			live, err := fetchLiveLeafCert(host)
			fyne.Do(func() {
				defer btnLiveCheck.Enable()
				if err != nil {
					liveCheckStatus.SetText(fmt.Sprintf(tr("live_check_error"), host, err.Error()))
					// err is a dial/network error only (TLS verification is
					// skipped on purpose), so it never contains cert content.
					log.Printf("live check: connecting to %s failed: %v", host, err)
					return
				}
				// Only the hostname and match/mismatch result are logged -
				// never the fingerprint, dates or any other cert field.
				if live.Fingerprint == lastChain[0].Fingerprint {
					liveCheckStatus.SetText(fmt.Sprintf(tr("live_check_match"), host))
					log.Printf("live check: %s match", host)
				} else {
					liveCheckStatus.SetText(fmt.Sprintf(tr("live_check_mismatch"), host, live.NotAfter, live.Fingerprint))
					log.Printf("live check: %s mismatch", host)
				}
			})
		}()
	})
	retranslate = append(retranslate, func() { btnLiveCheck.SetText(tr("btn_live_check")) })

	buttonRow := container.NewHBox(btnRefresh, btnOpenFile, btnLiveCheck, btnQuit)
	if os.Getenv("CERTPEEK_DEBUG") != "" {
		btnDummyBundle := widget.NewButton(tr("btn_dummy_bundle"), func() {
			updateFromChain(parseCertChain(dummyBundlePEM))
		})
		buttonRow.Add(btnDummyBundle)
	}

	themeRow := container.NewHBox()
	var rebuildThemeRow func()
	selectPalette := func(name string) {
		activePalette = paletteByName(name)
		prefs.SetString(themeKey, name)
		a.Settings().SetTheme(certPeekTheme{})
		rebuildThemeRow()
		if lastChain != nil {
			updateFromChain(lastChain)
		}
	}
	rebuildThemeRow = func() {
		current := prefs.StringWithFallback(themeKey, "Charcoal")
		themeRow.RemoveAll()
		for _, name := range paletteNames {
			name := name // capture for closure
			p := paletteByName(name)
			themeRow.Add(newPaletteSwatch(p, name, name == current, func() { selectPalette(name) }))
		}
		themeRow.Refresh()
	}
	rebuildThemeRow()

	langLabels := []string{tr("lang_auto"), tr("lang_en"), tr("lang_de")}
	var langSelect *widget.Select
	// applyLanguage switches the UI language immediately, without
	// restarting the app: it updates the global lang, re-runs every
	// registered retranslate callback, re-renders the current cert
	// (its labels are generated fresh from tr() on each render), and
	// refreshes the tab titles and the language dropdown's own options.
	applyLanguage := func(name string) {
		prefs.SetString(langKey, name)
		lang = resolveLang(name)

		langLabels = []string{tr("lang_auto"), tr("lang_en"), tr("lang_de")}
		langSelect.Options = langLabels
		for i, n := range langNames {
			if n == name {
				langSelect.Selected = langLabels[i]
			}
		}
		langSelect.Refresh()

		for _, f := range retranslate {
			f()
		}
		if lastChain != nil {
			updateFromChain(lastChain)
		}
	}
	langSelect = widget.NewSelect(langLabels, func(label string) {
		for i, l := range langLabels {
			if l == label {
				applyLanguage(langNames[i])
				return
			}
		}
	})
	for i, name := range langNames {
		if name == prefs.StringWithFallback(langKey, "auto") {
			langSelect.Selected = langLabels[i]
		}
	}
	if langSelect.Selected == "" {
		langSelect.Selected = langLabels[0]
	}

	// runUpdateCheck looks for a newer release and, if found, asks the user
	// via a confirm dialog before downloading, verifying and installing it
	// (which then restarts the process in place). Choosing "ignore" just
	// closes the dialog - the next periodic or manual check asks again.
	// silent suppresses the "you're up to date" / error notifications for
	// the periodic background check, so only user-triggered checks are
	// chatty; the update-available dialog itself is never silenced.
	runUpdateCheck := func(silent bool) {
		log.Printf("update check: contacting GitHub (current version %s)", version)
		rel, err := checkForUpdate()
		if err != nil {
			log.Printf("update check failed: %v", err)
			if !silent {
				a.SendNotification(&fyne.Notification{Title: "CertPeek", Content: fmt.Sprintf(tr("update_check_failed"), err.Error())})
			}
			return
		}
		if rel == nil {
			log.Printf("update check: up to date")
			if !silent {
				a.SendNotification(&fyne.Notification{Title: "CertPeek", Content: tr("update_none")})
			}
			return
		}
		log.Printf("update check: %s available, asking user", rel.TagName)
		fyne.Do(func() {
			dialog.ShowConfirm(tr("update_confirm_title"), fmt.Sprintf(tr("update_confirm_message"), rel.TagName), func(install bool) {
				if !install {
					log.Printf("update check: %s available, user chose to ignore", rel.TagName)
					return
				}
				a.SendNotification(&fyne.Notification{Title: "CertPeek", Content: fmt.Sprintf(tr("update_installing"), rel.TagName)})
				go func() {
					if err := applyUpdate(rel); err != nil {
						log.Printf("update install failed: %v", err)
						a.SendNotification(&fyne.Notification{Title: "CertPeek", Content: fmt.Sprintf(tr("update_failed"), err.Error())})
					}
					// On success applyUpdate never returns (the process re-execs).
				}()
			}, w)
		})
	}

	btnCheckUpdate := widget.NewButton(tr("btn_check_update"), nil)
	retranslate = append(retranslate, func() {
		if btnCheckUpdate.Disabled() {
			return
		}
		btnCheckUpdate.SetText(tr("btn_check_update"))
	})
	btnCheckUpdate.OnTapped = func() {
		btnCheckUpdate.Disable()
		btnCheckUpdate.SetText(tr("btn_checking_update"))
		go func() {
			runUpdateCheck(false)
			btnCheckUpdate.SetText(tr("btn_check_update"))
			btnCheckUpdate.Enable()
		}()
	}

	autoOpenHint := widget.NewLabel(tr("auto_open_hint"))
	clipboardWatchHint := widget.NewLabel(tr("clipboard_watch_hint"))
	showOnStartupHint := widget.NewLabel(tr("show_on_startup_hint"))
	colorSchemeLabel := widget.NewLabel(tr("color_scheme"))
	languageLabel := widget.NewLabel(tr("language"))
	retranslate = append(retranslate, func() {
		autoOpenHint.SetText(tr("auto_open_hint"))
		clipboardWatchHint.SetText(tr("clipboard_watch_hint"))
		showOnStartupHint.SetText(tr("show_on_startup_hint"))
		colorSchemeLabel.SetText(tr("color_scheme"))
		languageLabel.SetText(tr("language"))
	})

	settingsTab := container.NewVBox(
		autoOpen,
		autoOpenHint,
		widget.NewSeparator(),
		clipboardWatch,
		clipboardWatchHint,
		widget.NewSeparator(),
		showOnStartup,
		showOnStartupHint,
		widget.NewSeparator(),
		colorSchemeLabel,
		themeRow,
		widget.NewSeparator(),
		languageLabel,
		langSelect,
		widget.NewSeparator(),
		btnCheckUpdate,
	)
	if autostart != nil {
		autostartHint := widget.NewLabel(tr("autostart_hint"))
		retranslate = append(retranslate, func() { autostartHint.SetText(tr("autostart_hint")) })
		settingsTab.Add(widget.NewSeparator())
		settingsTab.Add(autostart)
		settingsTab.Add(autostartHint)
	}

	dropZoneRect := canvas.NewRectangle(color.Transparent)
	dropZoneRect.StrokeColor = activePalette.Loud
	dropZoneRect.StrokeWidth = 2
	dropZoneRect.CornerRadius = 8
	dropHintLabel := widget.NewLabel(tr("drop_hint"))
	retranslate = append(retranslate, func() { dropHintLabel.SetText(tr("drop_hint")) })
	dropZone := container.NewStack(
		dropZoneRect,
		container.NewCenter(dropHintLabel),
	)
	dropZoneSized := container.New(layout.NewGridWrapLayout(fyne.NewSize(1060, 48)), dropZone)

	top := container.NewVBox(
		desktopLabel,
		status,
		parseState,
		buttonRow,
		liveCheckStatus,
		dropZoneSized,
	)

	overview := container.NewVScroll(container.NewPadded(overviewBox))

	previewLabel := widget.NewLabel(tr("preview"))
	rawLabel := widget.NewLabel(tr("raw"))
	retranslate = append(retranslate, func() {
		previewLabel.SetText(tr("preview"))
		rawLabel.SetText(tr("raw"))
	})
	rawTab := container.NewVScroll(container.NewVBox(
		previewLabel,
		preview,
		widget.NewSeparator(),
		rawLabel,
		raw,
	))

	chainTab := container.NewVScroll(chainBox)

	tabs := container.NewAppTabs(
		container.NewTabItem(tr("tab_overview"), overview),
		container.NewTabItem(tr("tab_chain"), chainTab),
		container.NewTabItem(tr("tab_raw"), rawTab),
		container.NewTabItem(tr("tab_settings"), settingsTab),
	)
	retranslate = append(retranslate, func() {
		tabs.Items[0].Text = tr("tab_overview")
		tabs.Items[1].Text = tr("tab_chain")
		tabs.Items[2].Text = tr("tab_raw")
		tabs.Items[3].Text = tr("tab_settings")
		tabs.Refresh()
	})

	w.SetContent(container.NewBorder(top, nil, nil, nil, tabs))
	w.SetCloseIntercept(func() {
		w.Hide()
	})
	w.SetOnDropped(func(_ fyne.Position, uris []fyne.URI) {
		if len(uris) == 0 {
			return
		}
		data, err := readCertFile(uris[0].Path())
		if err != nil {
			status.SetText(tr("clipboard_error") + err.Error())
			return
		}
		updateFromChain(parseCertChain(string(data)))
	})

	if desk, ok := interface{}(a).(desktop.App); ok {
		openItem := fyne.NewMenuItem(tr("tray_open"), func() {
			log.Printf("tray: open clicked")
			// Systray callbacks run off the UI thread; Fyne needs fyne.Do for window calls.
			fyne.Do(func() {
				log.Printf("tray: showing window")
				w.Show()
				w.RequestFocus()
			})
		})
		openItem.Icon = theme.ViewFullScreenIcon()

		updateItem := fyne.NewMenuItem(tr("tray_check_update"), func() {
			go runUpdateCheck(false)
		})

		quitItem := fyne.NewMenuItem(tr("tray_quit"), func() {
			a.Quit()
		})

		desk.SetSystemTrayIcon(icon)
		desk.SetSystemTrayMenu(fyne.NewMenu("CertPeek", openItem, updateItem, quitItem))
		desk.SetSystemTrayWindow(w)

		retranslate = append(retranslate, func() {
			openItem.Label = tr("tray_open")
			updateItem.Label = tr("tray_check_update")
			quitItem.Label = tr("tray_quit")
			desk.SetSystemTrayMenu(fyne.NewMenu("CertPeek", openItem, updateItem, quitItem))
		})
	}

	// Check for updates once shortly after startup, then every 12h while
	// running. Silent: only a found-and-installed update sends a
	// notification, nothing on "up to date" or transient network errors.
	go func() {
		time.Sleep(10 * time.Second)
		for {
			runUpdateCheck(true)
			time.Sleep(12 * time.Hour)
		}
	}()

	if !prefs.BoolWithFallback(showOnStartupKey, false) {
		w.Hide()
	}

	go watchClipboard(func() bool {
		return prefs.BoolWithFallback(clipboardWatchKey, true)
	}, func(chain []CertData) {
		fyne.Do(func() {
			updateFromChain(chain)
			if chain[0].ParseError == "" {
				content := tr("notif_single")
				if len(chain) > 1 {
					content = fmt.Sprintf(tr("notif_chain"), len(chain))
				}
				a.SendNotification(&fyne.Notification{
					Title:   tr("notif_title"),
					Content: content,
				})
				if prefs.BoolWithFallback(autoOpenKey, false) {
					w.Show()
					w.RequestFocus()
				}
			}
		})
	})

	w.ShowAndRun()
}
