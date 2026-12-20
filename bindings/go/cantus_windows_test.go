//go:build windows && (amd64 || arm64)

package cantus

import "testing"

func TestNativeLibOverrideMustBeAbsolute(t *testing.T) {
	t.Setenv("CANTUS_NATIVE_LIB", `relative\cantus_ffi.dll`)
	if path, err := resolveNativeDLLPath(); err == nil {
		t.Fatalf("relative CANTUS_NATIVE_LIB must be rejected, resolved to %q", path)
	}
	t.Setenv("CANTUS_NATIVE_LIB", `C:\cantus\cantus_ffi.dll`)
	if path, err := resolveNativeDLLPath(); err != nil || path != `C:\cantus\cantus_ffi.dll` {
		t.Fatalf("absolute CANTUS_NATIVE_LIB must be used verbatim, got %q err=%v", path, err)
	}
}
