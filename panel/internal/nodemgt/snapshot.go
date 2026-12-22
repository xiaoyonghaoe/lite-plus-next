package nodemgt

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lite-plus/lite-plus-next/panel/internal/db"
	"github.com/lite-plus/lite-plus-next/shared/crypto"
	"github.com/lite-plus/lite-plus-next/shared/georule"
	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// CompileNodeSnapshot builds a complete wsproto.ProxyConfigApplyPayload for nodeUUID.
// Every credential is resolved explicitly from user_grants + user_inbound_credentials into plaintext
// ExplicitCredential{AuthUser, UUID, Password, ...} — ZERO derivation logic runs on Agent!
// NEVER includes any CF API Token.
func (s *Service) CompileNodeSnapshot(ctx context.Context, nodeUUID string) (wsproto.ProxyConfigApplyPayload, error) {
	srv, err := s.loadServer(ctx, nodeUUID)
	if err != nil {
		return wsproto.ProxyConfigApplyPayload{}, err
	}

	payload := wsproto.ProxyConfigApplyPayload{
		Revision:  s.now().UnixMilli(),
		DialStack: srv.DialStack,
		StatsOn:   s.GetStatsEnabled(ctx),
		Inbounds:  make([]wsproto.ProxyInboundSpec, 0),
		Outbounds: make([]wsproto.ProxyOutboundSpec, 0),
		Routes:    make([]wsproto.ProxyRouteSpec, 0),
		GeoAssets: make([]wsproto.GeoAssetRef, 0),
		Decoys:    make([]wsproto.DecoySiteSpec, 0),
	}

	// 1. Compile enabled Inbounds + explicit plaintext credentials.
	inbounds, err := s.ListInbounds(ctx, nodeUUID, "")
	if err != nil {
		return payload, err
	}
	// Track auth_users per (inboundID, virtualInboundID) for route source compilation.
	type sourceKey struct {
		inboundID string
		vid       int64 // 0 for bare physical inbound
	}
	authUsersBySource := make(map[sourceKey][]string)
	inboundTagByID := make(map[string]string)

	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		tag := "inb-" + inb.ID
		inboundTagByID[inb.ID] = tag

		settingsMap := make(map[string]any)
		rawSt, _ := json.Marshal(inb.Settings)
		_ = json.Unmarshal(rawSt, &settingsMap)
		// Align key names with Agent proxy compiler (agent/internal/proxy/compiler.go).
		if inb.Settings.RealityDest != "" {
			settingsMap["reality_target"] = inb.Settings.RealityDest
		}
		if inb.Settings.SSMethod != "" {
			settingsMap["method"] = inb.Settings.SSMethod
		}

		// Include decrypted inbound-level server secrets (REALITY private key, SS-2022 server key, HTTP/SOCKS accounts).
		var staticAccounts []StaticAccount
		var secEnc string
		_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM inbounds WHERE id = ?`, inb.ID).Scan(&secEnc)
		if secEnc != "" {
			if sec, derr := s.decryptInboundSecrets(inb.ID, secEnc); derr == nil {
				if sec.RealityPrivateKey != "" {
					settingsMap["reality_private_key"] = sec.RealityPrivateKey
				}
				if sec.SSServerKey != "" {
					settingsMap["ss_server_key"] = sec.SSServerKey
					settingsMap["server_password"] = sec.SSServerKey
				}
				if len(sec.Accounts) > 0 {
					settingsMap["accounts"] = sec.Accounts
					staticAccounts = sec.Accounts
				}
			}
		}
		if inb.CertID != "" {
			settingsMap["cert_id"] = inb.CertID
			var mode, certPath, keyPath string
			if err := s.db.QueryRowContext(ctx, `SELECT mode, cert_path, key_path FROM certs WHERE id = ?`, inb.CertID).
				Scan(&mode, &certPath, &keyPath); err == nil && mode == "file" {
				settingsMap["cert_path"] = certPath
				settingsMap["key_path"] = keyPath
			}
		}

		creds, err := s.compileInboundCredentials(ctx, inb.ID, inb.Protocol)
		if err != nil {
			return payload, err
		}
		// Append HTTP/SOCKS static accounts into ExplicitCredential list expected by Agent compiler.
		if (inb.Protocol == "http" || inb.Protocol == "socks") && len(staticAccounts) > 0 {
			seenAuth := make(map[string]struct{}, len(creds))
			for _, c := range creds {
				seenAuth[c.AuthUser] = struct{}{}
			}
			for _, a := range staticAccounts {
				if a.User == "" {
					continue
				}
				if _, dup := seenAuth[a.User]; dup {
					continue
				}
				seenAuth[a.User] = struct{}{}
				creds = append(creds, wsproto.ExplicitCredential{
					AuthUser: a.User,
					Password: a.Pass,
				})
			}
		}
		for _, c := range creds {
			var vid int64
			if c.VirtualInboundID != "" {
				fmt.Sscanf(c.VirtualInboundID, "%d", &vid)
			}
			k := sourceKey{inboundID: inb.ID, vid: vid}
			authUsersBySource[k] = append(authUsersBySource[k], c.AuthUser)
		}

		payload.Inbounds = append(payload.Inbounds, wsproto.ProxyInboundSpec{
			ID:          inb.ID,
			Tag:         tag,
			Core:        inb.Core,
			Protocol:    inb.Protocol,
			Listen:      inb.Listen,
			Stack:       inb.Stack,
			Port:        inb.Port,
			Transport:   inb.Transport,
			Security:    inb.Security,
			Flow:        inb.Flow,
			Settings:    settingsMap,
			Credentials: creds,
		})
	}

	// 2. Compile enabled single-hop Outbounds bound to nodeUUID.
	outbounds, err := s.ListOutbounds(ctx, nodeUUID)
	if err != nil {
		return payload, err
	}
	for _, ob := range outbounds {
		if !ob.Enabled {
			continue
		}
		merged := make(map[string]any, len(ob.Settings))
		for k, v := range ob.Settings {
			merged[k] = v
		}
		var secEnc string
		_ = s.db.QueryRowContext(ctx, `SELECT secrets_enc FROM outbounds WHERE id = ?`, ob.ID).Scan(&secEnc)
		if secEnc != "" {
			if raw, derr := s.keys.Decrypt(crypto.PurposeDBSecrets, secEnc, outboundSecretsAAD(ob.ID)); derr == nil {
				var secMap map[string]any
				if json.Unmarshal(raw, &secMap) == nil {
					for k, v := range secMap {
						merged[k] = v
					}
				}
			}
		}
		// Normalize outbound keys for Agent proxy compiler (method & password).
		if _, hasMethod := merged["method"]; !hasMethod {
			if sm, ok := merged["ss_method"]; ok && sm != "" {
				merged["method"] = sm
			}
		}
		if _, hasPassword := merged["password"]; !hasPassword {
			if sk, ok := merged["server_key"]; ok && sk != "" {
				merged["password"] = sk
			}
		}
		payload.Outbounds = append(payload.Outbounds, wsproto.ProxyOutboundSpec{
			ID:       ob.ID,
			Tag:      ob.Tag,
			Protocol: ob.Protocol,
			Address:  ob.Address,
			Port:     ob.Port,
			Settings: merged,
		})
	}

	// 3. Compile enabled Routes for nodeUUID, translating virtual_inbound sources into exact auth_users.
	routes, err := s.ListRoutes(ctx, nodeUUID)
	if err != nil {
		return payload, err
	}
	geoRefsSeen := make(map[string]struct{})
	for _, rt := range routes {
		if !rt.Enabled {
			continue
		}
		spec := wsproto.ProxyRouteSpec{
			ID:             rt.ID,
			Priority:       rt.Priority,
			Domains:        rt.Domains,
			IPs:            rt.IPs,
			Ports:          rt.Ports,
			Network:        rt.Network,
			Protocols:      rt.Protocols,
			Sources:        rt.SourceCIDRs,
			OutboundTag:    rt.TargetOutboundTag,
			FailoverPolicy: rt.FailoverPolicy,
			BackupOutbound: rt.BackupOutboundTag,
		}
		if len(rt.Sources) > 0 {
			var tags, authUsers []string
			for _, rs := range rt.Sources {
				if t, ok := inboundTagByID[rs.InboundID]; ok {
					tags = append(tags, t)
				}
				var vid int64
				if rs.VirtualInboundID != nil {
					vid = *rs.VirtualInboundID
				}
				// Spec 2.3.3: virtual inbound rules match auth_users=<user>@v<vid>;
				// bare physical inbound rules match non-virtual auth_users=<user>.
				authUsers = append(authUsers, authUsersBySource[sourceKey{inboundID: rs.InboundID, vid: vid}]...)
			}
			spec.InboundTags = dedupStrings(tags)
			spec.AuthUsers = dedupStrings(authUsers)
		}
		payload.Routes = append(payload.Routes, spec)

		// Collect referenced geo assets from manifest.
		for _, d := range rt.Domains {
			if dr, err := georule.ParseDomainRule(d); err == nil && dr.Kind == georule.DomainKindGeosite {
				key := "geosite_srs:" + dr.Value
				if _, seen := geoRefsSeen[key]; !seen {
					geoRefsSeen[key] = struct{}{}
					if a, ok := s.findManifestAsset(ctx, "geosite_srs", dr.Value); ok {
						payload.GeoAssets = append(payload.GeoAssets, a)
					}
				}
			}
		}
		for _, ip := range rt.IPs {
			if ir, err := georule.ParseIPRule(ip); err == nil && (ir.Kind == georule.IPKindGeoIP || ir.Kind == georule.IPKindGeoIPPrivate) {
				key := "geoip_srs:" + ir.Value
				if _, seen := geoRefsSeen[key]; !seen {
					geoRefsSeen[key] = struct{}{}
					if a, ok := s.findManifestAsset(ctx, "geoip_srs", ir.Value); ok {
						payload.GeoAssets = append(payload.GeoAssets, a)
					}
				}
			}
		}
	}

	// 4. Compile enabled Decoy sites for nodeUUID (ZERO CF credentials included!).
	decoys, err := s.ListDecoySites(ctx, nodeUUID)
	if err != nil {
		return payload, err
	}
	for _, dc := range decoys {
		if !dc.Enabled {
			continue
		}
		var certPath, keyPath string
		if dc.CertID != "" {
			var mode, cp, kp string
			if err := s.db.QueryRowContext(ctx, `
				SELECT mode, COALESCE(cert_path, ''), COALESCE(key_path, '')
				FROM certs WHERE id = ?
			`, dc.CertID).Scan(&mode, &cp, &kp); err == nil && mode == "file" {
				certPath = cp
				keyPath = kp
			}
		}
		payload.Decoys = append(payload.Decoys, wsproto.DecoySiteSpec{
			ID:           dc.ID,
			Domain:       dc.Domain,
			CertID:       dc.CertID,
			CertPath:     certPath,
			KeyPath:      keyPath,
			Template:     normalizeDecoyTemplate(dc.Template),
			EnableHTTP80: dc.EnableHTTP80,
			MaxConns:     dc.MaxConns,
		})
	}

	return payload, nil
}

// compileInboundCredentials joins user_grants + user_inbound_credentials + proxy_users
// and decrypts credentials into explicit plaintext wsproto.ExplicitCredential entries.
func (s *Service) compileInboundCredentials(ctx context.Context, inboundID, protocol string) ([]wsproto.ExplicitCredential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.user_id, g.virtual_inbound_id,
		       c.uuid, c.secret_enc,
		       u.quota_bytes, u.used_bytes, u.rate_limit_bps, u.device_limit, u.expires_at
		FROM user_grants g
		JOIN proxy_users u ON u.id = g.user_id
		JOIN user_inbound_credentials c
		  ON c.user_id = g.user_id
		 AND c.inbound_id = g.inbound_id
		 AND ((g.virtual_inbound_id IS NULL AND c.virtual_inbound_id IS NULL)
		      OR g.virtual_inbound_id = c.virtual_inbound_id)
		WHERE g.inbound_id = ? AND u.status = 'active' AND c.enabled = 1
		ORDER BY g.id ASC
	`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := s.now()
	out := make([]wsproto.ExplicitCredential, 0)
	for rows.Next() {
		var userID, uidVal, secEnc string
		var vid sql.NullInt64
		var quota, used, rateLimit int64
		var devLimit int
		var expAt sql.NullString
		if err := rows.Scan(&userID, &vid, &uidVal, &secEnc, &quota, &used, &rateLimit, &devLimit, &expAt); err != nil {
			return nil, err
		}
		var expUnix int64
		if expAt.Valid && expAt.String != "" {
			if t, perr := db.ParseUTC(expAt.String); perr == nil {
				if !t.After(now) {
					continue // skip expired users
				}
				expUnix = t.Unix()
			}
		}

		var vidPtr *int64
		authUser := userID
		vidStr := ""
		if vid.Valid {
			v := vid.Int64
			vidPtr = &v
			vidStr = fmt.Sprintf("%d", v)
			// Stable auth key <user_id>@v<virtual_inbound_id> (Spec 2.3.1)
			authUser = fmt.Sprintf("%s@v%d", userID, v)
		}

		plainBytes, err := s.keys.Decrypt(crypto.PurposeUserCreds, secEnc, userCredAAD(userID, inboundID, vidPtr))
		if err != nil {
			continue
		}
		plainSecret := string(plainBytes)

		ec := wsproto.ExplicitCredential{
			UserID:           userID,
			VirtualInboundID: vidStr,
			AuthUser:         authUser,
			QuotaBytes:       quota,
			UsedBytes:        used,
			RateLimitBPS:     rateLimit,
			DeviceLimit:      devLimit,
			ExpiresAt:        expUnix,
		}
		switch protocol {
		case "vless", "vmess":
			ec.UUID = uidVal
			if ec.UUID == "" {
				ec.UUID = plainSecret
			}
		case "tuic":
			ec.UUID = uidVal
			ec.Password = plainSecret
		default:
			ec.Password = plainSecret
		}
		out = append(out, ec)
	}
	return out, rows.Err()
}

// PushNodeSnapshot compiles and dispatches proxy.config.apply to nodeUUID if currently online.
func (s *Service) PushNodeSnapshot(ctx context.Context, nodeUUID string) error {
	if s.hub == nil || !s.isNodeOnline(nodeUUID) {
		return nil
	}
	payload, err := s.CompileNodeSnapshot(ctx, nodeUUID)
	if err != nil {
		return err
	}
	frame, err := wsproto.NewFrame(wsproto.TypeProxyConfigApply, "", 0, payload)
	if err != nil {
		return err
	}
	// Send asynchronously via PriorityQueue (RequestID == "" enables snapshot coalescing).
	_ = s.hub.SendFrame(nodeUUID, frame)
	_ = time.Now()
	return nil
}

// AuthUserKey formats the canonical stable auth key for a user on a physical or virtual inbound.
func AuthUserKey(userID string, virtualInboundID *int64) string {
	if virtualInboundID == nil {
		return strings.TrimSpace(userID)
	}
	return fmt.Sprintf("%s@v%d", strings.TrimSpace(userID), *virtualInboundID)
}
