package main

import (
	_ "embed"
	"fmt"
	"image/color"
	"io"
	"log"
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

	// Window starts hidden (tray only) unless the user asked for it. Hiding
	// before a.Run() would be useless: Run/ShowAndRun shows the window anyway.
	if prefs.BoolWithFallback(showOnStartupKey, false) {
		w.Show()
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

	a.Run()
}
