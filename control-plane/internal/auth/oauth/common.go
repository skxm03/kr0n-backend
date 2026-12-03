package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
)

func generatePKCEState() (state, codeVerifier, codeChallenge string, err error) {
	state, err = randomBase64URL(32)
	if err != nil {
		return "", "", "", err
	}
	codeVerifier, err = randomBase64URL(32)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return state, codeVerifier, codeChallenge, nil
}

func buildAuthorizeURL(baseURL string, params url.Values) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("parse authorize url: %w", err)
	}
	q := u.Query()
	for k, vals := range params {
		if len(vals) > 0 {
			q.Set(k, vals[0])
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func exchangeOAuthToken(ctx context.Context, client *http.Client, tokenURL string, form url.Values, providerName string, exchangeErr error) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: %v", exchangeErr, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", exchangeErr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		log.Printf("%s oauth token exchange http status %d: %s", providerName, resp.StatusCode, string(bodyBytes))
		return "", exchangeErr
	}

	var tokResp struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(bodyBytes, &tokResp); err != nil {
		log.Printf("%s oauth token exchange json decode error: %v (raw: %s)", providerName, err, string(bodyBytes))
		return "", exchangeErr
	}
	if tokResp.Error != "" || strings.TrimSpace(tokResp.AccessToken) == "" {
		log.Printf("%s oauth token exchange rejected: error=%q description=%q", providerName, tokResp.Error, tokResp.ErrorDescription)
		return "", exchangeErr
	}
	return tokResp.AccessToken, nil
}

func fetchOAuthJSON(ctx context.Context, client *http.Client, endpoint, accessToken, acceptHeader, providerName string, exchangeErr error, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", exchangeErr, err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", acceptHeader)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", exchangeErr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		log.Printf("%s api error: endpoint=%s status=%d body=%s", providerName, endpoint, resp.StatusCode, string(bodyBytes))
		return exchangeErr
	}
	if err := json.Unmarshal(bodyBytes, dst); err != nil {
		log.Printf("%s api decode error: endpoint=%s err=%v", providerName, endpoint, err)
		return exchangeErr
	}
	return nil
}

func randomBase64URL(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
