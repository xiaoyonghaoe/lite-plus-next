package nodemgt_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lite-plus/lite-plus-next/panel/internal/api"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
)

func buildTestDecoyZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func TestCustomDecoyTemplateUploadSnapshotAndAgentDownload(t *testing.T) {
	ctx := context.Background()
	store, keys, _, _, svc := setupTestEnv(t)
	svc.SetDataDir(t.TempDir())

	rawAgentToken := "agent-secret-token-decoy-test"
	tokenHash, err := keys.HMACToken(crypto.PurposeAgentTokenHMAC, rawAgentToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB.ExecContext(ctx, `
		UPDATE servers SET token_hash = ? WHERE uuid = 'node-relay'
	`, tokenHash); err != nil {
		t.Fatal(err)
	}

	// 1. Reject ZIP missing index.html
	badZip := buildTestDecoyZip(t, map[string]string{"readme.txt": "hello"})
	if _, err := svc.UploadDecoyTemplate(ctx, badZip, "bad", "Bad", ""); err == nil {
		t.Fatalf("expected error for zip missing index.html")
	}

	// 2. Upload valid ZIP with nested wrapper directory + __MACOSX junk
	goodZip := buildTestDecoyZip(t, map[string]string{
		"__MACOSX/._index.html":     "junk",
		"my-landing/index.html":     `<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"></head><body>CUSTOM_DECOY_OK</body></html>`,
		"my-landing/assets/app.css": `body { color: #111; }`,
	})
	tpl, err := svc.UploadDecoyTemplate(ctx, goodZip, "my-landing", "我的落地页", "静态官网")
	if err != nil {
		t.Fatalf("upload custom decoy template: %v", err)
	}
	if tpl.ID != "custom:my-landing" || tpl.FileCount != 2 || tpl.SHA256 == "" {
		t.Fatalf("unexpected uploaded template: %+v", tpl)
	}

	// 3. Create decoy site referencing custom:my-landing
	decoy, _, err := svc.CreateDecoySite(ctx, nodemgt.DecoySiteInput{
		NodeUUID:      "node-relay",
		Domain:        "landing.example.com",
		Template:      tpl.ID,
		DisableCFAuto: true,
	})
	if err != nil {
		t.Fatalf("create decoy with custom template: %v", err)
	}
	if decoy.Template != "custom:my-landing" {
		t.Fatalf("expected template custom:my-landing, got %q", decoy.Template)
	}

	// 4. Compile snapshot -> verify DecoySiteSpec carries Template="custom", TemplateID, BundleURL, BundleSHA256
	snap, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Decoys) != 1 {
		t.Fatalf("expected 1 decoy in snapshot, got %d", len(snap.Decoys))
	}
	spec := snap.Decoys[0]
	if spec.Template != "custom" || spec.TemplateID != "my-landing" || spec.BundleURL != "/api/agent/decoy-templates/my-landing/bundle.zip" || spec.BundleSHA256 != tpl.SHA256 {
		t.Fatalf("unexpected snapshot decoy spec: %+v", spec)
	}

	// 5. Agent download endpoint requires valid Bearer token and serves matching SHA256 ZIP
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux, api.RouteDeps{})

	rec401 := httptest.NewRecorder()
	mux.ServeHTTP(rec401, httptest.NewRequest(http.MethodGet, spec.BundleURL, nil))
	if rec401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec401.Code)
	}

	reqOK := httptest.NewRequest(http.MethodGet, spec.BundleURL, nil)
	reqOK.Header.Set("Authorization", "Bearer "+rawAgentToken)
	recOK := httptest.NewRecorder()
	mux.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid agent token, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	gotSum := sha256.Sum256(recOK.Body.Bytes())
	if hex.EncodeToString(gotSum[:]) != tpl.SHA256 {
		t.Fatalf("downloaded bundle sha256 mismatch")
	}

	// 6. Delete protection while in use -> 409; after deleting decoy -> succeeds
	if err := svc.DeleteDecoyTemplate(ctx, "my-landing"); err == nil {
		t.Fatalf("expected conflict error deleting in-use template")
	}
	if err := svc.DeleteDecoySite(ctx, decoy.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteDecoyTemplate(ctx, "my-landing"); err != nil {
		t.Fatalf("expected clean delete after unreferencing: %v", err)
	}
}
