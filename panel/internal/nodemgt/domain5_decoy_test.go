package nodemgt_test

import (
	"context"
	"testing"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/cf"
	"github.com/lite-plus/lite-plus-next/panel/internal/nodemgt"
)

func TestDomain5DecoyClearCertDisableCFAutoAndFileCertSnapshotPaths(t *testing.T) {
	ctx := context.Background()
	_, _, _, _, svc := setupTestEnv(t)

	// 1. Register a local file certificate ONLY referenced by a decoy site (no inbound!)
	cert, _, err := svc.CreateCert(ctx, nodemgt.CertInput{
		NodeUUID: "node-relay",
		Mode:     "file",
		Domain:   "decoy.example.com",
		CertPath: "/etc/ssl/decoy.crt",
		KeyPath:  "/etc/ssl/decoy.key",
	})
	if err != nil {
		t.Fatalf("CreateCert file: %v", err)
	}

	// 2. Create decoy referencing that file cert + DisableCFAuto=true
	decoy, _, err := svc.CreateDecoySite(ctx, nodemgt.DecoySiteInput{
		NodeUUID:      "node-relay",
		Domain:        "decoy.example.com",
		CertID:        cert.ID,
		DisableCFAuto: true,
		Template:      "corporate",
	})
	if err != nil {
		t.Fatalf("CreateDecoySite: %v", err)
	}
	if decoy.CFCredentialID != "" || decoy.CertID != cert.ID {
		t.Fatalf("expected cf_credential_id empty & cert_id=%s, got %+v", cert.ID, decoy)
	}

	// 3. Snapshot for node-relay MUST carry cert_path & key_path on DecoySiteSpec!
	snap, err := svc.CompileNodeSnapshot(ctx, "node-relay")
	if err != nil {
		t.Fatalf("CompileNodeSnapshot: %v", err)
	}
	if len(snap.Decoys) != 1 || snap.Decoys[0].CertPath != "/etc/ssl/decoy.crt" || snap.Decoys[0].KeyPath != "/etc/ssl/decoy.key" {
		t.Fatalf("expected file cert paths on DecoySiteSpec, got %+v", snap.Decoys)
	}

	// 4. UpdateDecoySite rejects wildcard & invalid cert_id, and ClearCert=true clears cert_id!
	if _, _, err := svc.UpdateDecoySite(ctx, decoy.ID, nodemgt.DecoySiteInput{Domain: "*.example.com"}); err == nil {
		t.Fatalf("expected wildcard decoy domain rejection on update")
	}
	if _, _, err := svc.UpdateDecoySite(ctx, decoy.ID, nodemgt.DecoySiteInput{CertID: "non-existent-cert"}); err == nil {
		t.Fatalf("expected unknown cert_id rejection on update")
	}
	updated, _, err := svc.UpdateDecoySite(ctx, decoy.ID, nodemgt.DecoySiteInput{
		ClearCert:     true,
		DisableCFAuto: true,
	})
	if err != nil {
		t.Fatalf("UpdateDecoySite ClearCert: %v", err)
	}
	if updated.CertID != "" || updated.CFCredentialID != "" {
		t.Fatalf("expected cleared cert_id and cf_credential_id, got %+v", updated)
	}
}

func TestCreateDecoySiteAsyncAutoIssuesAndBindsRootCert(t *testing.T) {
	ctx := context.Background()
	_, _, _, cfSvc, svc := setupTestEnv(t)

	if _, err := cfSvc.CreateCredential(ctx, cf.CredentialInput{
		Name:       "Primary CF",
		RootDomain: "example.com",
		ZoneID:     "zone-example",
		Token:      "cf-test-token",
	}); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}

	decoy, _, err := svc.CreateDecoySite(ctx, nodemgt.DecoySiteInput{
		NodeUUID: "node-relay",
		Domain:   "edge1.example.com",
		SyncDNS:  true,
		Async:    true,
		Template: "corporate",
	})
	if err != nil {
		t.Fatalf("CreateDecoySite async: %v", err)
	}
	if decoy.CFCredentialID == "" {
		t.Fatalf("expected matched cf_credential_id on decoy, got empty")
	}

	// Wait for background goroutine to issue root wildcard cert, bind node child cert, and link decoy_sites.cert_id.
	deadline := time.Now().Add(5 * time.Second)
	var latest *nodemgt.DecoySite
	for time.Now().Before(deadline) {
		latest, err = svc.GetDecoySite(ctx, decoy.ID)
		if err == nil && latest != nil && latest.CertID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if latest == nil || latest.CertID == "" {
		t.Fatalf("expected decoy cert_id to be asynchronously issued and bound, got %+v", latest)
	}

	boundCert, err := svc.GetCert(ctx, latest.CertID)
	if err != nil {
		t.Fatalf("GetCert(%s): %v", latest.CertID, err)
	}
	if boundCert.Mode != "root" || boundCert.Status != "issued" || boundCert.ShareDomain != "edge1.example.com" || boundCert.NodeUUID != "node-relay" {
		t.Fatalf("unexpected auto-bound cert: %+v", boundCert)
	}
	if boundCert.RootCertID == "" {
		t.Fatalf("expected child cert referencing parent root cert, got %+v", boundCert)
	}
}
