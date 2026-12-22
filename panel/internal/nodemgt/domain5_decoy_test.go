package nodemgt_test

import (
	"context"
	"testing"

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
