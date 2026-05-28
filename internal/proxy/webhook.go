package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
)

type ResolvedTarget struct {
	URL           string
	WebhookSecret string
}

func (h *ProxyHandler) resolveTarget(customerID, targetName string) (*ResolvedTarget, error) {
	ct, err := h.CustomerStore.GetTarget(customerID, targetName)
	if err == nil && ct != nil {
		return &ResolvedTarget{URL: ct.URL, WebhookSecret: ct.WebhookSecret}, nil
	}
	if err != nil && err != sql.ErrNoRows {
		return nil, fmt.Errorf("target lookup failed: %w", err)
	}

	if url, ok := h.TargetMap[targetName]; ok {
		return &ResolvedTarget{URL: url}, nil
	}

	return nil, fmt.Errorf("target %q not configured for customer %s", targetName, customerID)
}

func (h *ProxyHandler) fireWebhook(ctx context.Context, target *ResolvedTarget, payload []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewBuffer(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	if target.WebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(target.WebhookSecret))
		mac.Write(payload)
		sig := hex.EncodeToString(mac.Sum(nil))
		req.Header.Set("X-Kernel-Signature", "sha256="+sig)
	}

	return http.DefaultClient.Do(req)
}
