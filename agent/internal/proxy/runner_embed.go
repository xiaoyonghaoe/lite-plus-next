//go:build embed_cores

package proxy

// Embedded core build-tag extension point (`-tags embed_cores`).
// Upstream sing-box and xray-core packages are linked only when built with
// `-tags embed_cores` so default `CGO_ENABLED=0` builds stay lightweight and
// never modify upstream source code or require extra go.mod replacements.
func init() {
	RegisterEmbeddedCoreFactory(CoreSingBox, func(name string) CoreRunner {
		return NewManagedCoreRunner(name, "v1.14.3-embed")
	})
	RegisterEmbeddedCoreFactory(CoreXray, func(name string) CoreRunner {
		return NewManagedCoreRunner(name, "v26.6.27-embed")
	})
}
