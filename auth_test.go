package fyersgosdk

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

type captureClient struct {
	HTTPClient
	body []byte
}

func (c *captureClient) DoRaw(_, _ string, body []byte, _ http.Header) (HTTPResponse, error) {
	c.body = body
	return HTTPResponse{}, nil
}

func TestGetLoginURL(t *testing.T) {
	redirect := "https://example.com/cb?a=1&b=2"
	c := SetClientData("APP-100", "secret", redirect)

	u, err := url.Parse(c.GetLoginURL())
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	first := c.GetState()
	if len(q) != 4 || q.Get("client_id") != "APP-100" || q.Get("redirect_uri") != redirect ||
		q.Get("response_type") != "code" || first == "" || q.Get("state") != first {
		t.Fatalf("unexpected query: %v", q)
	}
	if c.GetLoginURL(); c.GetState() == first {
		t.Fatal("state was reused")
	}
}

func TestTokenRequestBodies(t *testing.T) {
	capture := &captureClient{}
	c := SetClientData("APP-100", "secret", "https://example.com")
	c.httpClient = capture
	value := `a","b":"c`

	check := func(want map[string]string) {
		t.Helper()
		var got map[string]string
		if err := json.Unmarshal(capture.body, &got); err != nil {
			t.Fatal(err)
		}
		if len(got["appIdHash"]) != 64 || len(got) != len(want)+1 {
			t.Fatalf("unexpected body: %v", got)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s = %q, want %q", k, got[k], v)
			}
		}
	}

	if _, err := c.GenerateAccessToken(value, c); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"code": value, "grant_type": "authorization_code"})

	if _, err := c.GenerateAccessTokenFromRefreshToken(value, value, c); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"refresh_token": value, "pin": value, "grant_type": "refresh_token"})
}
