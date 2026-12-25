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
	authUsersByUserID := make(map[string][]string)
	inboundTagByID := make(map[string]string)
	inboundHasVirtuals := make(map[string]bool)

	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		tag := "inb-" + inb.ID
		inboundTagByID[inb.ID] = tag
		inboundHasVirtuals[inb.ID] = len(inb.VirtualInbounds) > 0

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
				if sec.MTProtoSecret != "" {
					settingsMap["mtproto_secret"] = sec.MTProtoSecret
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
		// Inject dedicated system-managed internal relay credentials for any enabled outbounds
		// referencing this inbound via source_inbound_id (zero user coupling, zero double-counting).
		if relayCreds := s.compileLinkedRelayCredentialsForInbound(ctx, inb.ID); len(relayCreds) > 0 {
			seenAuth := make(map[string]struct{}, len(creds))
			for _, c := range creds {
				seenAuth[c.AuthUser] = struct{}{}
			}
			for _, rc := range relayCreds {
				if rc.AuthUser == "" {
					continue
				}
				if _, dup := seenAuth[rc.AuthUser]; dup {
					continue
				}
				seenAuth[rc.AuthUser] = struct{}{}
				creds = append(creds, rc)
			}
		}
		for _, c := range creds {
			var vid int64
			if c.VirtualInboundID != "" {
				fmt.Sscanf(c.VirtualInboundID, "%d", &vid)
			}
			k := sourceKey{inboundID: inb.ID, vid: vid}
			authUsersBySource[k] = append(authUsersBySource[k], c.AuthUser)
			if wsproto.IsInternalRelayUser(c.AuthUser) {
				continue
			}
			if uid := strings.SplitN(c.AuthUser, "@", 2)[0]; uid != "" {
				authUsersByUserID[uid] = append(authUsersByUserID[uid], c.AuthUser)
			}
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

	// 2. Compile enabled Outbounds bound to nodeUUID + recursively bundle any upstream via_outbound hops.
	outbounds, err := s.ListOutbounds(ctx, nodeUUID)
	if err != nil {
		return payload, err
	}
	includedOutboundIDs := make(map[string]struct{})
	includedOutboundTags := make(map[string]struct{})
	var addOutboundWithChain func(ob *Outbound, depth int)
	addOutboundWithChain = func(ob *Outbound, depth int) {
		if ob == nil || !ob.Enabled || depth > maxOutboundChainDepth+1 {
			return
		}
		if _, seen := includedOutboundIDs[ob.ID]; seen {
			return
		}
		includedOutboundIDs[ob.ID] = struct{}{}
		if ob.ViaOutboundID != "" {
			if viaOb, verr := s.GetOutbound(ctx, ob.ViaOutboundID); verr == nil && viaOb != nil && viaOb.Enabled {
				addOutboundWithChain(viaOb, depth+1)
			}
		}
		if _, tagDup := includedOutboundTags[strings.ToLower(ob.Tag)]; tagDup {
			return
		}
		includedOutboundTags[strings.ToLower(ob.Tag)] = struct{}{}
		payload.Outbounds = append(payload.Outbounds, s.buildOutboundRuntimeSpec(ctx, ob))
	}
	for i := range outbounds {
		addOutboundWithChain(&outbounds[i], 0)
	}

	// 3. Compile enabled Routes for nodeUUID:
	//    Band 1 (prio < 0): System-managed routes (panel lockdown)
	//    Band 2 (prio 1..99999): Bound 1:1 RouteGroups (Global Base if inherited -> Group Rules -> Group Final)
	//    Band 3 (prio 100000+): Legacy flat routes (group_id IS NULL)
	routes, err := s.ListRoutes(ctx, nodeUUID)
	if err != nil {
		return payload, err
	}
	hasXrayInbound := false
	hasSingBoxInbound := false
	for _, inb := range payload.Inbounds {
		switch strings.ToLower(inb.Core) {
		case "xray":
			hasXrayInbound = true
		case "sing-box":
			hasSingBoxInbound = true
		}
	}
	geoRefsSeen := make(map[string]struct{})
	collectRouteGeoAssets := func(domains, ips []string) {
		for _, d := range domains {
			if dr, err := georule.ParseDomainRule(d); err == nil && dr.Kind == georule.DomainKindGeosite {
				if hasXrayInbound || !hasSingBoxInbound {
					if _, seenDat := geoRefsSeen["geosite_dat"]; !seenDat {
						geoRefsSeen["geosite_dat"] = struct{}{}
						if a, ok := s.findManifestAsset(ctx, "geosite_dat", "geosite"); ok {
							payload.GeoAssets = append(payload.GeoAssets, a)
						}
					}
				}
				if hasSingBoxInbound || !hasXrayInbound {
					key := "geosite_srs:" + dr.Value
					if _, seen := geoRefsSeen[key]; !seen {
						geoRefsSeen[key] = struct{}{}
						if a, ok := s.findManifestAsset(ctx, "geosite_srs", dr.Value); ok {
							payload.GeoAssets = append(payload.GeoAssets, a)
						}
					}
				}
			}
		}
		for _, ip := range ips {
			if ir, err := georule.ParseIPRule(ip); err == nil && (ir.Kind == georule.IPKindGeoIP || ir.Kind == georule.IPKindGeoIPPrivate) {
				if hasXrayInbound || !hasSingBoxInbound {
					if _, seenDat := geoRefsSeen["geoip_dat"]; !seenDat {
						geoRefsSeen["geoip_dat"] = struct{}{}
						if a, ok := s.findManifestAsset(ctx, "geoip_dat", "geoip"); ok {
							payload.GeoAssets = append(payload.GeoAssets, a)
						}
					}
				}
				if hasSingBoxInbound || !hasXrayInbound {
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
	}

	// Band 2: Compile 1:1 bound RouteGroups for every enabled physical/virtual inbound on this node.
	globalBaseRules := s.loadGlobalBaseRules(ctx)
	groupSeq := 1
	emitGroupForSource := func(inbID string, vid int64, isVirtual bool) {
		var vidPtr *int64
		if isVirtual {
			v := vid
			vidPtr = &v
		}
		grp, gerr := s.findBoundRouteGroup(ctx, inbID, vidPtr)
		if gerr != nil || grp == nil {
			return
		}
		tag, ok := inboundTagByID[inbID]
		if !ok {
			return
		}
		authUsers := dedupStrings(authUsersBySource[sourceKey{inboundID: inbID, vid: vid}])
		if len(authUsers) == 0 && (isVirtual || inboundHasVirtuals[inbID]) {
			return
		}
		emitRule := func(rt Route) {
			if !rt.Enabled {
				return
			}
			spec := wsproto.ProxyRouteSpec{
				ID:             fmt.Sprintf("rg:%s:%s:%d:%s", grp.ID, inbID, vid, rt.ID),
				Priority:       groupSeq,
				InboundTags:    []string{tag},
				AuthUsers:      authUsers,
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
			groupSeq++
			payload.Routes = append(payload.Routes, spec)
			collectRouteGeoAssets(rt.Domains, rt.IPs)
		}
		if grp.InheritGlobalBase {
			for _, gr := range globalBaseRules {
				emitRule(gr)
			}
		}
		for _, gr := range grp.Rules {
			emitRule(gr)
		}
		finalTag := strings.TrimSpace(grp.FinalOutboundTag)
		if finalTag == "" {
			finalTag = "direct"
		}
		payload.Routes = append(payload.Routes, wsproto.ProxyRouteSpec{
			ID:          fmt.Sprintf("rg:%s:%s:%d:final", grp.ID, inbID, vid),
			Priority:    groupSeq,
			InboundTags: []string{tag},
			AuthUsers:   authUsers,
			OutboundTag: finalTag,
		})
		groupSeq++
	}
	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		emitGroupForSource(inb.ID, 0, false)
		for _, v := range inb.VirtualInbounds {
			emitGroupForSource(inb.ID, v.ID, true)
		}
	}

	isValidOutboundOnNode := func(tag string) bool {
		t := strings.ToLower(strings.TrimSpace(tag))
		if t == "" || t == "direct" || t == "block" {
			return true
		}
		_, ok := includedOutboundTags[t]
		return ok
	}

	for _, rt := range routes {
		if !rt.Enabled {
			continue
		}
		// Never emit a legacy route referencing a deleted/unbound outbound tag that would fail sing-box/xray validation.
		if !isValidOutboundOnNode(rt.TargetOutboundTag) {
			continue
		}
		prio := rt.Priority
		if !rt.SystemManaged && groupSeq > 1 {
			prio = 100000 + rt.Priority
		}
		spec := wsproto.ProxyRouteSpec{
			ID:             rt.ID,
			Priority:       prio,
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
			hasVirtualSource := false
			hasInboundWithVirtuals := false
			for _, rs := range rt.Sources {
				t, ok := inboundTagByID[rs.InboundID]
				if !ok {
					continue
				}
				tags = append(tags, t)
				if inboundHasVirtuals[rs.InboundID] {
					hasInboundWithVirtuals = true
				}
				var vid int64
				if rs.VirtualInboundID != nil {
					vid = *rs.VirtualInboundID
					hasVirtualSource = true
				}
				// Spec 2.3.3: virtual inbound rules match auth_users=<user>@v<vid>;
				// bare physical inbound rules match non-virtual auth_users=<user>.
				authUsers = append(authUsers, authUsersBySource[sourceKey{inboundID: rs.InboundID, vid: vid}]...)
			}
			spec.InboundTags = dedupStrings(tags)
			spec.AuthUsers = dedupStrings(authUsers)
			// Never widen a source-restricted route into a global or cross-virtual-inbound match
			// when none of its source inbounds exist on this node or its virtual/bare source has 0 active users.
			if len(spec.InboundTags) == 0 {
				continue
			}
			if len(spec.AuthUsers) == 0 && (hasVirtualSource || hasInboundWithVirtuals) {
				continue
			}
		}
		if len(rt.UserIDs) > 0 {
			var uidAuthUsers []string
			for _, uid := range rt.UserIDs {
				uidAuthUsers = append(uidAuthUsers, authUsersByUserID[uid]...)
			}
			spec.AuthUsers = dedupStrings(append(spec.AuthUsers, uidAuthUsers...))
			// Never widen a user-restricted rule into a global match if none of those users have active credentials on this node.
			if len(spec.AuthUsers) == 0 {
				continue
			}
		}
		// System-managed panel access routes carry both Domains and IPs; since sing-box and xray treat
		// domain + ip inside one rule as logical AND, split them into two same-priority rules (OR semantics)
		// so both domain access and raw-IP access to the panel port are matched reliably.
		if rt.SystemManaged && len(spec.Domains) > 0 && len(spec.IPs) > 0 {
			domSpec := spec
			domSpec.ID = spec.ID + ":dom"
			domSpec.IPs = nil
			ipSpec := spec
			ipSpec.ID = spec.ID + ":ip"
			ipSpec.Domains = nil
			payload.Routes = append(payload.Routes, domSpec, ipSpec)
		} else {
			payload.Routes = append(payload.Routes, spec)
		}

		// Collect referenced geo assets from manifest (both sing-box .srs and xray .dat).
		collectRouteGeoAssets(rt.Domains, rt.IPs)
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
		spec := wsproto.DecoySiteSpec{
			ID:           dc.ID,
			Domain:       dc.Domain,
			CertID:       dc.CertID,
			CertPath:     certPath,
			KeyPath:      keyPath,
			Template:     normalizeDecoyTemplate(dc.Template),
			EnableHTTP80: dc.EnableHTTP80,
			MaxConns:     dc.MaxConns,
		}
		if slug, ok := extractCustomTemplateSlug(dc.Template); ok {
			spec.Template = "custom"
			spec.TemplateID = slug
			if _, shaHex, exists := s.GetDecoyTemplateBundle(slug); exists {
				spec.BundleURL = "/api/agent/decoy-templates/" + slug + "/bundle.zip"
				spec.BundleSHA256 = shaHex
			}
		}
		payload.Decoys = append(payload.Decoys, spec)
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

const settingKeyNodeProxySyncStates = "node_proxy_sync_states_json"

// NodeSyncState records the last real proxy.config.apply execution result reported by a node Agent.
type NodeSyncState struct {
	Status    string `json:"status"` // synced | syncing | failed | offline | pending
	Detail    string `json:"detail,omitempty"`
	Revision  int64  `json:"revision,omitempty"`
	SyncedAt  string `json:"synced_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

func (s *Service) loadNodeSyncStates(ctx context.Context) {
	if s.db == nil {
		return
	}
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, settingKeyNodeProxySyncStates).Scan(&raw); err != nil || strings.TrimSpace(raw) == "" {
		return
	}
	var loaded map[string]NodeSyncState
	if err := json.Unmarshal([]byte(raw), &loaded); err != nil || loaded == nil {
		return
	}
	s.syncMu.Lock()
	for k, v := range loaded {
		s.nodeSyncStates[k] = v
	}
	s.syncMu.Unlock()
}

func (s *Service) setNodeSyncState(ctx context.Context, nodeUUID string, st NodeSyncState) {
	if strings.TrimSpace(nodeUUID) == "" {
		return
	}
	nowStr := db.FormatUTC(s.now())
	st.UpdatedAt = nowStr
	s.syncMu.Lock()
	s.nodeSyncStates[nodeUUID] = st
	snapBytes, err := json.Marshal(s.nodeSyncStates)
	s.syncMu.Unlock()
	if err == nil && s.db != nil {
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO system_settings(key, value, updated_at)
			VALUES(?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, settingKeyNodeProxySyncStates, string(snapBytes), nowStr)
	}
}

func (s *Service) getNodeSyncState(nodeUUID string) (NodeSyncState, bool) {
	s.syncMu.RLock()
	st, ok := s.nodeSyncStates[nodeUUID]
	s.syncMu.RUnlock()
	return st, ok
}

func (s *Service) attachInboundSyncState(inb *Inbound) {
	if inb == nil {
		return
	}
	online := s.isNodeOnline(inb.NodeUUID)
	st, hasState := s.getNodeSyncState(inb.NodeUUID)

	syncedCoversUpdate := false
	if hasState && st.SyncedAt != "" {
		syncedTime, errS := db.ParseUTC(st.SyncedAt)
		updatedTime, errU := db.ParseUTC(inb.UpdatedAt)
		if errS == nil && errU == nil {
			// Allow 1s tolerance for same-second DB write & RPC completion.
			syncedCoversUpdate = !syncedTime.Add(time.Second).Before(updatedTime)
		} else {
			syncedCoversUpdate = st.SyncedAt >= inb.UpdatedAt
		}
	}

	if hasState && st.Status == "syncing" && online {
		inb.SyncStatus = "syncing"
		inb.SyncDetail = st.Detail
		inb.SyncedAt = st.SyncedAt
		return
	}
	if hasState && st.Status == "failed" {
		inb.SyncStatus = "failed"
		inb.SyncDetail = st.Detail
		inb.SyncedAt = st.SyncedAt
		return
	}
	if !online {
		inb.SyncStatus = "offline"
		if syncedCoversUpdate {
			inb.SyncDetail = "节点当前离线（上次配置已生效）"
		} else {
			inb.SyncDetail = "节点离线，上线后将自动下发执行"
		}
		inb.SyncedAt = st.SyncedAt
		return
	}
	if hasState && st.Status == "synced" && syncedCoversUpdate {
		inb.SyncStatus = "synced"
		inb.SyncDetail = st.Detail
		inb.SyncedAt = st.SyncedAt
		return
	}
	inb.SyncStatus = "pending"
	inb.SyncDetail = "配置已保存，待节点同步执行"
	inb.SyncedAt = st.SyncedAt
}

// PushNodeSnapshot compiles and executes proxy.config.apply RPC on nodeUUID if online.
// It waits briefly (up to 150ms) so fast healthy nodes return real "synced"/"failed" status
// synchronously in the HTTP response, while slow/stalled nodes remain non-blocking ("syncing")
// and complete asynchronously in the background up to 10s.
func (s *Service) PushNodeSnapshot(ctx context.Context, nodeUUID string) error {
	if s.hub == nil || !s.isNodeOnline(nodeUUID) {
		prev, _ := s.getNodeSyncState(nodeUUID)
		s.setNodeSyncState(ctx, nodeUUID, NodeSyncState{
			Status:   "offline",
			Detail:   "节点离线，上线后将自动下发执行",
			Revision: prev.Revision,
			SyncedAt: prev.SyncedAt,
		})
		return nil
	}
	payload, err := s.CompileNodeSnapshot(ctx, nodeUUID)
	if err != nil {
		prev, _ := s.getNodeSyncState(nodeUUID)
		s.setNodeSyncState(ctx, nodeUUID, NodeSyncState{
			Status:   "failed",
			Detail:   "编译节点配置失败: " + err.Error(),
			Revision: prev.Revision,
			SyncedAt: prev.SyncedAt,
		})
		return err
	}

	prev, _ := s.getNodeSyncState(nodeUUID)
	s.setNodeSyncState(ctx, nodeUUID, NodeSyncState{
		Status:   "syncing",
		Detail:   "正在下发节点执行...",
		Revision: payload.Revision,
		SyncedAt: prev.SyncedAt,
	})

	done := make(chan error, 1)
	go func() {
		rpcCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		respFrame, callErr := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeProxyConfigApply, payload)
		if callErr != nil {
			s.setNodeSyncState(context.Background(), nodeUUID, NodeSyncState{
				Status:   "failed",
				Detail:   "下发或等待节点回执失败: " + callErr.Error(),
				Revision: payload.Revision,
				SyncedAt: prev.SyncedAt,
			})
			done <- callErr
			return
		}

		var ack wsproto.GenericAckResponse
		if decErr := respFrame.DecodePayload(&ack); decErr != nil {
			s.setNodeSyncState(context.Background(), nodeUUID, NodeSyncState{
				Status:   "failed",
				Detail:   "解析节点执行回执失败: " + decErr.Error(),
				Revision: payload.Revision,
				SyncedAt: prev.SyncedAt,
			})
			done <- decErr
			return
		}
		if !ack.OK {
			// Self-heal once when a node rejects a stale geodata asset SHA256: refresh manifest & retry apply.
			if strings.Contains(strings.ToLower(ack.Detail), "sha256 mismatch") {
				if _, _, mErr := s.SyncGeoManifest(rpcCtx); mErr == nil {
					if retryPayload, cErr := s.CompileNodeSnapshot(context.Background(), nodeUUID); cErr == nil {
						if retryFrame, rErr := s.hub.CallRPC(rpcCtx, nodeUUID, wsproto.TypeProxyConfigApply, retryPayload); rErr == nil {
							var retryAck wsproto.GenericAckResponse
							if retryFrame.DecodePayload(&retryAck) == nil && retryAck.OK {
								nowStr := db.FormatUTC(s.now())
								detail := strings.TrimSpace(retryAck.Detail)
								if detail == "" {
									detail = fmt.Sprintf("rev=%d 已生效", retryPayload.Revision)
								}
								s.setNodeSyncState(context.Background(), nodeUUID, NodeSyncState{
									Status:   "synced",
									Detail:   detail,
									Revision: retryPayload.Revision,
									SyncedAt: nowStr,
								})
								done <- nil
								return
							}
						}
					}
				}
			}
			detail := strings.TrimSpace(ack.Detail)
			if detail == "" {
				detail = "节点应用配置失败"
			}
			if ack.RolledBack {
				detail += "（节点已自动回滚至上一可用快照）"
			}
			s.setNodeSyncState(context.Background(), nodeUUID, NodeSyncState{
				Status:   "failed",
				Detail:   detail,
				Revision: payload.Revision,
				SyncedAt: prev.SyncedAt,
			})
			done <- fmt.Errorf("agent proxy.config.apply failed: %s", detail)
			return
		}

		nowStr := db.FormatUTC(s.now())
		detail := strings.TrimSpace(ack.Detail)
		if detail == "" {
			detail = fmt.Sprintf("rev=%d 已生效", payload.Revision)
		}
		s.setNodeSyncState(context.Background(), nodeUUID, NodeSyncState{
			Status:   "synced",
			Detail:   detail,
			Revision: payload.Revision,
			SyncedAt: nowStr,
		})
		done <- nil
	}()

	select {
	case rpcErr := <-done:
		return rpcErr
	case <-time.After(150 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return nil
	}
}

// AuthUserKey formats the canonical stable auth key for a user on a physical or virtual inbound.
func AuthUserKey(userID string, virtualInboundID *int64) string {
	if virtualInboundID == nil {
		return strings.TrimSpace(userID)
	}
	return fmt.Sprintf("%s@v%d", strings.TrimSpace(userID), *virtualInboundID)
}
