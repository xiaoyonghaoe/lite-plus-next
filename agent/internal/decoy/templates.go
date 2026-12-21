package decoy

import (
	"archive/zip"
	"bytes"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	TemplateCorporate = "corporate"
	TemplateBlog      = "blog"
	TemplateSaaS      = "saas"
	TemplateStatus    = "status"
)

const sharedAssetsCSS = `:root{color-scheme:light;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a}
body{margin:0;line-height:1.6}
header{background:#0f172a;color:#fff;padding:1.25rem 2rem;display:flex;justify-content:space-between;align-items:center}
main{max-width:960px;margin:2.5rem auto;padding:0 1.5rem}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1.5rem;margin-bottom:1.25rem}
.badge{display:inline-block;padding:.2rem .6rem;border-radius:999px;background:#dcfce7;color:#166534;font-size:.85rem;font-weight:600}
footer{max-width:960px;margin:3rem auto 2rem;padding:1rem 1.5rem;border-top:1px solid #e2e8f0;color:#64748b;font-size:.875rem}
`

// RenderTemplate returns realistic static HTML for the requested built-in template.
func RenderTemplate(templateName, domain string) (string, string) {
	if domain == "" {
		domain = "cloud-edge.local"
	}
	safeDomain := html.EscapeString(domain)
	brand := strings.Split(domain, ".")[0]
	if brand == "" {
		brand = "Cloud"
	}
	brand = html.EscapeString(strings.ToUpper(brand[:1]) + brand[1:])

	switch strings.ToLower(strings.TrimSpace(templateName)) {
	case TemplateBlog:
		body := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s Engineering Notes</title><link rel="stylesheet" href="/assets/style.css"></head>
<body><header><strong>%s Engineering</strong><span>%s</span></header>
<main>
<article class="card"><h1>Distributed Storage Compaction Tuning</h1><p>Practical notes on LSM write amplification, NVMe queue depth, and tail-latency budgeting across regional clusters.</p></article>
<article class="card"><h2>Zero-Downtime TLS Certificate Rotation</h2><p>Atomic in-memory certificate handoff eliminates connection resets during scheduled renewals.</p></article>
</main><footer>&copy; %s Engineering Blog</footer></body></html>`, brand, brand, safeDomain, brand)
		return body, "text/html; charset=utf-8"

	case TemplateSaaS:
		body := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s Cloud Platform — Documentation</title><link rel="stylesheet" href="/assets/style.css"></head>
<body><header><strong>%s Docs</strong><span>v2.4 Reference</span></header>
<main>
<section class="card"><h1>API &amp; SDK Overview</h1><p>Build resilient multi-region services on %s with declarative routing and deterministic telemetry.</p></section>
<section class="card"><h2>Quick Start</h2><p>Authenticate requests via mutual TLS or scoped bearer tokens and inspect structured error responses.</p></section>
</main><footer>&copy; %s Cloud Platform · %s</footer></body></html>`, brand, brand, safeDomain, brand, safeDomain)
		return body, "text/html; charset=utf-8"

	case TemplateStatus:
		body := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s System Status</title><link rel="stylesheet" href="/assets/style.css"></head>
<body><header><strong>%s Status</strong><span class="badge">All Systems Operational</span></header>
<main>
<section class="card"><h1>Service Availability</h1><p>Core API Gateway, Edge Compute, and Telemetry Ingestion on %s are operating normally.</p></section>
<section class="card"><h2>Regional Nodes</h2><p>US-East: Operational · EU-Central: Operational · AP-Northeast: Operational</p></section>
</main><footer>Status page for %s</footer></body></html>`, brand, brand, safeDomain, safeDomain)
		return body, "text/html; charset=utf-8"

	default: // TemplateCorporate
		body := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s Technologies</title><link rel="stylesheet" href="/assets/style.css"></head>
<body><header><strong>%s Technologies</strong><span>%s</span></header>
<main>
<section class="card"><h1>Enterprise Infrastructure &amp; Cloud Services</h1><p>%s delivers high-availability cloud architecture, observability tooling, and global content acceleration.</p></section>
<section class="card"><h2>Security &amp; Compliance</h2><p>Defense-in-depth operational standards with automated auditing and regional data residency.</p></section>
</main><footer>&copy; %s Technologies Inc.</footer></body></html>`, brand, brand, safeDomain, brand, brand)
		return body, "text/html; charset=utf-8"
	}
}

// ExtractCustomZip safely extracts a custom static site ZIP archive into destDir
// with strict Zip-Slip traversal protection and size limits (16 MiB total, max 256 files).
func ExtractCustomZip(zipBytes []byte, destDir string) error {
	const (
		maxFiles     = 256
		maxTotalSize = 16 * 1024 * 1024
	)
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	if len(zr.File) > maxFiles {
		return fmt.Errorf("zip contains too many files (%d > %d)", len(zr.File), maxFiles)
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("resolve dest dir: %w", err)
	}
	if err := os.MkdirAll(cleanDest, 0o750); err != nil {
		return fmt.Errorf("mkdir dest dir: %w", err)
	}

	var totalWritten int64
	for _, f := range zr.File {
		rel := filepath.Clean(f.Name)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("zip entry escapes destination: %q", f.Name)
		}
		target := filepath.Join(cleanDest, rel)
		if target != cleanDest && !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("zip entry path traversal blocked: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
		if err != nil {
			_ = rc.Close()
			return err
		}
		remaining := maxTotalSize - totalWritten + 1
		n, copyErr := io.Copy(out, io.LimitReader(rc, remaining))
		_ = rc.Close()
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		totalWritten += n
		if totalWritten > maxTotalSize {
			return fmt.Errorf("zip extracted size exceeds %d bytes", maxTotalSize)
		}
	}
	return nil
}
