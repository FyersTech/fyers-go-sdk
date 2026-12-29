package fyersgosdk

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

func SetClientData(appId, appSecret, redirectUrl string) *Client {
	client := &Client{
		appId:       appId,
		appSecret:   appSecret,
		redirectUrl: redirectUrl,
		httpClient:  NewHTTPClient(nil, nil, false),
	}

	return client
}

func (c *Client) SetAccessToken(accessToken string) *Client {
	c.accessToken = accessToken
	return c
}

// GetLoginURL returns the login URL with a new state value, or "" if one cannot be generated.
// Use a separate Client for each user login.
func (c *Client) GetLoginURL() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	c.state = hex.EncodeToString(b)
	return GenerateAuthCodeURL + url.Values{
		"client_id":     {c.appId},
		"redirect_uri":  {c.redirectUrl},
		"response_type": {"code"},
		"state":         {c.state},
	}.Encode()
}

// GetState returns the state sent in the last login URL. Compare it with the state in the redirect.
func (c *Client) GetState() string {
	return c.state
}

func NewFyersModel(appId, accessToken string) *FyersModel {
	return &FyersModel{
		appId:       appId,
		accessToken: accessToken,
		httpClient:  NewHTTPClient(nil, nil, false),
	}
}

func (m *FyersModel) authHeader() http.Header {
	h := http.Header{}
	h.Set("Authorization", fmt.Sprintf("%s:%s", m.appId, m.accessToken))
	return h
}

func (c *Client) GenerateAccessToken(authToken string, fyClient *Client) (string, error) {

	h := sha256.New()
	h.Write([]byte(fyClient.appId + ":" + fyClient.appSecret))

	requestBody, err := json.Marshal(map[string]string{
		"code":       authToken,
		"appIdHash":  hex.EncodeToString(h.Sum(nil)),
		"grant_type": "authorization_code",
	})
	if err != nil {
		return "", err
	}

	response, err := c.httpClient.DoRaw(http.MethodPost, ValidateAuthCodeURL, requestBody, nil)
	if err != nil {
		return "", err
	}

	return string(response.Body), nil
}

func (c *Client) GenerateAccessTokenFromRefreshToken(refreshToken, pin string, fyClient *Client) (string, error) {

	h := sha256.New()
	h.Write([]byte(fyClient.appId + ":" + fyClient.appSecret))

	requestBody, err := json.Marshal(map[string]string{
		"refresh_token": refreshToken,
		"appIdHash":     hex.EncodeToString(h.Sum(nil)),
		"grant_type":    "refresh_token",
		"pin":           pin,
	})
	if err != nil {
		return "", err
	}

	headers := make(http.Header)
	response, err := c.httpClient.DoRaw(http.MethodPost, ValidateRefreshTokenURL, requestBody, headers)
	if err != nil {
		return "", err
	}

	return string(response.Body), nil
}
