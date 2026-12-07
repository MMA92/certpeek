package main

import (
	"bytes"
	"fmt"
	"io"
)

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
