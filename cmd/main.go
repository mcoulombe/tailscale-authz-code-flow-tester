// Command oauth-provision-test (Hydralisk) demonstrates the authorization
// flow device provisioning by actually provisioning a tsnet node.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"tailscale.com/tsnet"
)

var (
	listenAddr  = flag.String("listen", envOr("HYDRALISK_LISTEN", "localhost:31545"), "address to listen on")
	controlURL  = flag.String("control-url", envOr("HYDRALISK_CONTROL_URL", "https://login.tailscale.com"), "control server URL")
	redirectURI = flag.String("redirect-uri", os.Getenv("HYDRALISK_REDIRECT_URI"), "OAuth redirect URI (defaults to http://<listen>/callback)")
	appSecret   = flag.String("secret", os.Getenv("HYDRALISK_SECRET"), "OAuth app secret in the format tskey-app-<clientID>-<secret> (required)")

	clientID     string
	clientSecret string
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type nodeInfo struct {
	Index  int
	Status string
}

// authorizedUser holds the OAuth tokens for a user who has completed the
// consent flow. Refresh tokens are rotated on every use, so the stored
// value is always the most recent one returned by the token endpoint.
type authorizedUser struct {
	Login        string
	AccessToken  string
	RefreshToken string
}

var (
	tsnetNodes []*nodeInfo
	tsnetMu    sync.Mutex

	users   = map[string]*authorizedUser{} // keyed by login
	usersMu sync.Mutex
)

func main() {
	flag.Parse()

	if *appSecret == "" {
		log.Fatal("--secret is required")
	}

	// Parse the app secret: tskey-app-<clientID>-<secret>
	parts := strings.SplitN(*appSecret, "-", 4)
	if len(parts) != 4 || parts[0] != "tskey" || parts[1] != "app" {
		log.Fatal("--secret must be in the format tskey-app-<clientID>-<secret>")
	}
	clientID = parts[2]
	clientSecret = *appSecret

	if *redirectURI == "" {
		*redirectURI = "http://" + *listenAddr + "/callback"
	}

	http.HandleFunc("/", handleHome)
	http.HandleFunc("/authorize", handleAuthorize)
	http.HandleFunc("/callback", handleCallback)
	http.HandleFunc("/status", handleStatus)
	http.HandleFunc("/purge", handlePurge)

	log.Printf("Hydralisk starting on http://%s", *listenAddr)
	log.Printf("Control URL: %s", *controlURL)
	log.Printf("Redirect URI: %s", *redirectURI)
	log.Printf("Client ID: %s", clientID)
	log.Fatal(http.ListenAndServe(*listenAddr, nil))
}

func oauthConfig(scopes []string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint: oauth2.Endpoint{
			AuthURL:   *controlURL + "/a/oauth_authorize",
			TokenURL:  *controlURL + "/api/v2/oauth/token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: *redirectURI,
		Scopes:      scopes,
	}
}

// obfuscate shows the first 12 and last 4 characters of a token with
// a placeholder in between, for display in the UI.
func obfuscate(s string) string {
	if len(s) <= 20 {
		return s
	}
	return s[:12] + "..." + s[len(s)-4:]
}

type userView struct {
	Login        string
	AccessToken  string
	RefreshToken string
	HasAccess    bool
	HasRefresh   bool
}

func handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	tsnetMu.Lock()
	nodes := make([]*nodeInfo, len(tsnetNodes))
	copy(nodes, tsnetNodes)
	tsnetMu.Unlock()

	usersMu.Lock()
	var uv []userView
	for _, u := range users {
		uv = append(uv, userView{
			Login:        u.Login,
			AccessToken:  obfuscate(u.AccessToken),
			RefreshToken: obfuscate(u.RefreshToken),
			HasAccess:    u.AccessToken != "",
			HasRefresh:   u.RefreshToken != "",
		})
	}
	usersMu.Unlock()

	tmpl := template.Must(template.New("home").Parse(homePage))
	tmpl.Execute(w, map[string]interface{}{
		"ClientID":   clientID,
		"ControlURL": *controlURL,
		"Nodes":      nodes,
		"Users":      uv,
	})
}

// Modes:
//   once    - auth_keys:create:once, always consent flow
//   access  - reuse stored access token for a specific user (no server round-trip)
//   refresh - use a specific user's refresh token to get a new access token
//   new     - auth_keys:create, full consent flow ignoring stored tokens
//
// The "access" and "refresh" modes require a "user" query parameter identifying
// whose tokens to use. The "once" and "new" modes require a "login" query
// parameter that will be associated with the resulting tokens.
func handleAuthorize(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode")

	switch mode {
	case "access":
		login := r.URL.Query().Get("user")
		usersMu.Lock()
		u := users[login]
		usersMu.Unlock()
		if u == nil || u.AccessToken == "" {
			renderError(w, fmt.Sprintf("No stored access token for %q", login))
			return
		}
		log.Printf("Reusing stored access token for %s", login)
		provisionAndRespond(w, u.AccessToken)
		return

	case "refresh":
		login := r.URL.Query().Get("user")
		usersMu.Lock()
		u := users[login]
		usersMu.Unlock()
		if u == nil || u.RefreshToken == "" {
			renderError(w, fmt.Sprintf("No stored refresh token for %q", login))
			return
		}
		log.Printf("Using stored refresh token for %s to get new access token", login)
		oldToken := &oauth2.Token{RefreshToken: u.RefreshToken}
		token, err := oauthConfig([]string{"auth_keys:create"}).TokenSource(r.Context(), oldToken).Token()
		if err != nil {
			renderError(w, fmt.Sprintf("Failed to refresh token: %v", err))
			return
		}
		// Refresh tokens are rotated: the old one is invalidated and a new
		// one is returned. We must store the new pair for this user.
		usersMu.Lock()
		u.AccessToken = token.AccessToken
		if token.RefreshToken != "" {
			u.RefreshToken = token.RefreshToken
		}
		usersMu.Unlock()
		log.Printf("Obtained new access token via refresh for %s (refresh token rotated)", login)
		provisionAndRespond(w, token.AccessToken)
		return

	case "once", "new":
		// Fall through to consent flow below.
	default:
		renderError(w, fmt.Sprintf("unknown mode %q", mode))
		return
	}

	login := r.URL.Query().Get("login")
	if login == "" {
		renderError(w, "A login is required for consent flows")
		return
	}

	scope := "auth_keys:create"
	if mode == "once" {
		scope = "auth_keys:create:once"
	}

	stateBytes := make([]byte, 16)
	rand.Read(stateBytes)
	state := base64.URLEncoding.EncodeToString(stateBytes)

	http.SetCookie(w, &http.Cookie{
		Name:     "oauth_state",
		Value:    state,
		Path:     "/",
		HttpOnly: true,
		Secure:   strings.HasPrefix(*redirectURI, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "oauth_scope",
		Value:    scope,
		Path:     "/",
		HttpOnly: true,
		Secure:   strings.HasPrefix(*redirectURI, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "oauth_login",
		Value:    login,
		Path:     "/",
		HttpOnly: true,
		Secure:   strings.HasPrefix(*redirectURI, "https://"),
		SameSite: http.SameSiteLaxMode,
	})

	log.Printf("Redirecting to authorization URL (mode=%s scope=%s login=%s)", mode, scope, login)
	http.Redirect(w, r, oauthConfig([]string{scope}).AuthCodeURL(state), http.StatusFound)
}

func handleCallback(w http.ResponseWriter, r *http.Request) {
	if errCode := r.URL.Query().Get("error"); errCode != "" {
		adminURL := *controlURL + "/admin"
		fontURL := *controlURL + "/fonts/Inter.var.latin.woff2"
		tmpl := template.Must(template.New("callback").Parse(callbackPage))
		if errCode == "access_denied" {
			tmpl.Execute(w, map[string]interface{}{
				"IsCancelled": true,
				"AdminURL":    adminURL,
				"FontURL":     fontURL,
				"Seconds":     10,
			})
		} else {
			errDesc := r.URL.Query().Get("error_description")
			tmpl.Execute(w, map[string]interface{}{
				"IsError":  true,
				"Message":  fmt.Sprintf("%s: %s", errCode, errDesc),
				"AdminURL": adminURL,
				"FontURL":  fontURL,
				"Seconds":  10,
			})
		}
		return
	}

	stateCookie, err := r.Cookie("oauth_state")
	if err != nil {
		renderError(w, "Missing state cookie")
		return
	}
	if r.URL.Query().Get("state") != stateCookie.Value {
		renderError(w, "State mismatch - possible CSRF attack")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		renderError(w, "Missing authorization code")
		return
	}

	log.Printf("Received authorization code: %s", code)

	scope := "auth_keys:create"
	if c, err := r.Cookie("oauth_scope"); err == nil {
		scope = c.Value
	}
	token, err := oauthConfig([]string{scope}).Exchange(r.Context(), code)
	if err != nil {
		renderError(w, fmt.Sprintf("Failed to exchange code: %v", err))
		return
	}

	login := ""
	if c, err := r.Cookie("oauth_login"); err == nil {
		login = c.Value
	}
	if login == "" {
		renderError(w, "Missing login cookie")
		return
	}

	log.Printf("Received access token (type=%s) for %s", token.Type(), login)

	usersMu.Lock()
	u := users[login]
	if u == nil {
		u = &authorizedUser{Login: login}
		users[login] = u
	}
	u.AccessToken = token.AccessToken
	if token.RefreshToken != "" {
		u.RefreshToken = token.RefreshToken
		log.Printf("Stored refresh token for %s", login)
	}
	usersMu.Unlock()

	provisionAndRespond(w, token.AccessToken)
}

func provisionAndRespond(w http.ResponseWriter, accessToken string) {
	tsnetMu.Lock()
	nextIdx := len(tsnetNodes) + 1
	tsnetMu.Unlock()
	go startTsnetServer(accessToken)

	adminURL := *controlURL + "/admin"
	fontURL := *controlURL + "/fonts/Inter.var.latin.woff2"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl := template.Must(template.New("callback").Parse(callbackPage))
	tmpl.Execute(w, map[string]interface{}{
		"IsSuccess":   true,
		"DeviceName":  fmt.Sprintf("hydralisk-%d", nextIdx),
		"MachinesURL": *controlURL + "/admin/machines",
		"AdminURL":    adminURL,
		"FontURL":     fontURL,
		"Seconds":     10,
	})
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	tsnetMu.Lock()
	nodes := make([]*nodeInfo, len(tsnetNodes))
	copy(nodes, tsnetNodes)
	tsnetMu.Unlock()

	type nodeStatus struct {
		Index  int    `json:"index"`
		Status string `json:"status"`
	}
	out := make([]nodeStatus, len(nodes))
	for i, n := range nodes {
		out[i] = nodeStatus{Index: n.Index, Status: n.Status}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"nodes": out})
}

func handlePurge(w http.ResponseWriter, r *http.Request) {
	login := r.URL.Query().Get("user")
	which := r.URL.Query().Get("token")
	usersMu.Lock()
	if login == "" {
		users = map[string]*authorizedUser{}
		log.Printf("Purged all users' tokens")
	} else if u := users[login]; u != nil {
		switch which {
		case "access":
			u.AccessToken = ""
			log.Printf("Purged access token for %s", login)
		case "refresh":
			u.RefreshToken = ""
			log.Printf("Purged refresh token for %s", login)
		default:
			delete(users, login)
			log.Printf("Purged all tokens for %s", login)
		}
	}
	usersMu.Unlock()
	http.Redirect(w, r, "/", http.StatusFound)
}

func startTsnetServer(authKey string) {
	log.Printf("startTsnetServer: authKey prefix: %.20s...", authKey)
	tsnetMu.Lock()
	idx := len(tsnetNodes) + 1
	node := &nodeInfo{Index: idx, Status: "Starting..."}
	tsnetNodes = append(tsnetNodes, node)
	tsnetMu.Unlock()

	updateStatus := func(s string) {
		tsnetMu.Lock()
		node.Status = s
		tsnetMu.Unlock()
		log.Printf("Hydralisk node %d: %s", idx, s)
	}

	dir, err := os.MkdirTemp("", fmt.Sprintf("hydralisk-%d-*", idx))
	if err != nil {
		updateStatus(fmt.Sprintf("Failed to create state dir: %v", err))
		return
	}

	removed := make(chan struct{})
	var removedOnce sync.Once

	srv := &tsnet.Server{
		Dir:      dir,
		Hostname: fmt.Sprintf("hydralisk-%d", idx),
		AuthKey:  authKey,
		ControlURL: *controlURL,
		Logf: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			log.Printf("tsnet[%d]: %s", idx, msg)
			if strings.Contains(msg, "node not found") {
				removedOnce.Do(func() { close(removed) })
			}
		},
	}

	updateStatus("Connecting to tailnet...")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	status, err := srv.Up(ctx)
	if err != nil {
		updateStatus(fmt.Sprintf("Failed to connect: %v", err))
		return
	}

	dnsName := status.Self.DNSName
	addr := status.Self.TailscaleIPs[0].String()
	updateStatus(fmt.Sprintf("Connected as %s (%s)", dnsName, addr))

	ln, err := srv.Listen("tcp", ":80")
	if err != nil {
		updateStatus(fmt.Sprintf("Failed to listen: %v", err))
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "Hello from Hydralisk node %d!\n\nProvisioned via the authorization flow.\n", idx)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Hydralisk %d</title></head>
<body>
<h1>Hydralisk Node %d</h1>
<p>This node was provisioned via the authorization flow.</p>
<p>Try <a href="/hello">/hello</a></p>
</body>
</html>`, idx, idx)
	})

	updateStatus(fmt.Sprintf("Listening on %s (%s)", dnsName, addr))

	// Monitor for removal from the tailnet. The Logf callback detects
	// "node not found" errors from the control server, which indicate the
	// node has been deleted. When detected, we shut everything down.
	go func() {
		<-removed
		updateStatus("Stopped (node removed from tailnet)")
		ln.Close()
		srv.Close()
	}()

	http.Serve(ln, mux)
}

func renderError(w http.ResponseWriter, message string) {
	log.Printf("Error: %s", message)
	adminURL := *controlURL + "/admin"
	fontURL := *controlURL + "/fonts/Inter.var.latin.woff2"
	tmpl := template.Must(template.New("callback").Parse(callbackPage))
	tmpl.Execute(w, map[string]interface{}{
		"IsError":  true,
		"Message":  message,
		"AdminURL": adminURL,
		"FontURL":  fontURL,
		"Seconds":  10,
	})
}

const homePage = `<!DOCTYPE html>
<html>
<head>
    <title>Hydralisk</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
        h2 { margin-top: 24px; margin-bottom: 8px; font-size: 18px; }
        .btn { display: block; width: 100%; padding: 12px 24px; color: white;
               text-decoration: none; border-radius: 6px; font-size: 16px; cursor: pointer;
               border: none; text-align: left; }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; }
        .btn-once { background: #0891b2; }
        .btn-once:hover { background: #0e7490; }
        .btn-access { background: #16a34a; }
        .btn-access:hover { background: #15803d; }
        .btn-refresh { background: #6b21a8; }
        .btn-refresh:hover { background: #581c87; }
        .btn-new { background: #dc2626; }
        .btn-new:hover { background: #b91c1c; }
        .btn small { display: block; font-size: 12px; opacity: 0.8; margin-top: 2px; }
        .info { background: #f5f5f5; padding: 15px; border-radius: 6px; margin: 20px 0; font-size: 14px; }
        .info .row { margin-top: 6px; }
        .user-card { background: #f8fafc; border: 1px solid #cbd5e1; padding: 15px; border-radius: 6px; margin: 8px 0; position: relative; }
        .user-card h3 { margin: 0 0 8px 0; font-size: 15px; }
        .user-card .remove-user { position: absolute; top: 12px; right: 12px; color: #94a3b8; font-size: 16px;
            text-decoration: none; line-height: 1; }
        .user-card .remove-user:hover { color: #d04841; }
        .user-card .row { margin-top: 4px; font-size: 13px; }
        .user-card .user-buttons { display: flex; gap: 6px; margin-top: 10px; }
        .user-card .user-buttons button { flex: 1; padding: 8px; font-size: 13px; border-radius: 4px;
            color: white; border: none; cursor: pointer; }
        .node { background: #ecfdf5; border: 1px solid #6ee7b7; padding: 12px 15px; border-radius: 6px; margin: 8px 0; }
        .node.pending { background: #fefce8; border-color: #fde047; }
        code { background: #e0e0e0; padding: 2px 6px; border-radius: 3px; word-break: break-all; font-size: 13px; }
        .purge { color: #d04841; margin-left: 8px; font-size: 12px; }
        .buttons { display: flex; flex-direction: column; gap: 8px; margin-top: 16px; }
        .none { color: #94a3b8; font-style: italic; }
        .login-row { display: flex; gap: 8px; margin-bottom: 8px; }
        .login-row input { flex: 1; padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 14px; }
    </style>
</head>
<body>
    <h1>Hydralisk</h1>
    <p>Authorization flow device provisioning demo.</p>

    <div class="info">
        <strong>Configuration</strong>
        <div class="row">Control URL: <code>{{.ControlURL}}</code></div>
        <div class="row">Client ID: <code>{{.ClientID}}</code></div>
    </div>

    {{if .Users}}
    <h2>Authorized users</h2>
    {{range .Users}}
    <div class="user-card">
        <a class="remove-user" href="/purge?user={{.Login}}" title="Remove user">&#128465;</a>
        <h3>{{.Login}}</h3>
        <div class="row">Access Token: {{if .HasAccess}}<code>{{.AccessToken}}</code><a class="purge" href="/purge?user={{.Login}}&token=access">[clear]</a>{{else}}<span class="none">none</span>{{end}}</div>
        <div class="row">Refresh Token: {{if .HasRefresh}}<code>{{.RefreshToken}}</code><a class="purge" href="/purge?user={{.Login}}&token=refresh">[clear]</a>{{else}}<span class="none">none</span>{{end}}</div>
        <div class="user-buttons">
            {{if .HasAccess}}<button class="btn-access" onclick="provisionForUser('access','{{.Login}}')">Reuse access token</button>{{end}}
            {{if .HasRefresh}}<button class="btn-refresh" onclick="provisionForUser('refresh','{{.Login}}')">Refresh token</button>{{end}}
        </div>
    </div>
    {{end}}
    {{end}}

    <div id="nodes">
    {{range .Nodes}}
    <div class="node" id="node-{{.Index}}">
        <strong>Node {{.Index}}:</strong> <span>{{.Status}}</span>
    </div>
    {{end}}
    </div>

    <div id="pending-box" class="node pending" style="display:none">
        <strong>New node:</strong> <span id="pending-status">Waiting for authorization&hellip;</span>
    </div>

    <h2>New consent flow</h2>
    <div class="login-row">
        <input type="text" id="login-input" placeholder="User login (e.g. alice@example.com)">
    </div>
    <div class="buttons">
    <button class="btn btn-once" onclick="openConsentFlow('once')">Provision (single use)
        <small>auth_keys:create:once &mdash; new consent flow every time</small>
    </button>
    <button class="btn btn-new" onclick="openConsentFlow('new')">Provision (new consent)
        <small>auth_keys:create &mdash; full consent flow, stores tokens for reuse</small>
    </button>
    </div>

    <script>
    function showPending() {
        document.getElementById('pending-box').style.display = 'block';
        document.getElementById('pending-status').textContent = 'Waiting for authorization\u2026';
    }

    function pollForNewNode() {
        var prevCount = document.getElementById('nodes').children.length;
        var poll = setInterval(function() {
            fetch('/status')
                .then(function(r) { return r.json(); })
                .then(function(data) {
                    var nodes = data.nodes || [];
                    if (nodes.length > prevCount) {
                        var newest = nodes[nodes.length - 1];
                        document.getElementById('pending-status').textContent = newest.status;
                        var inProgress = newest.status.startsWith('Starting') || newest.status.startsWith('Connecting');
                        if (!inProgress) {
                            clearInterval(poll);
                            window.location.reload();
                        }
                    }
                })
                .catch(function() {});
        }, 1000);

        setTimeout(function() {
            clearInterval(poll);
            document.getElementById('pending-box').style.display = 'none';
        }, 3 * 60 * 1000);
    }

    function openConsentFlow(mode) {
        var login = document.getElementById('login-input').value.trim();
        if (!login) {
            alert('Please enter a user login.');
            return;
        }
        showPending();
        window.open('/authorize?mode=' + mode + '&login=' + encodeURIComponent(login), '_blank');
        pollForNewNode();
    }

    function provisionForUser(mode, user) {
        showPending();
        window.open('/authorize?mode=' + mode + '&user=' + encodeURIComponent(user), '_blank');
        pollForNewNode();
    }
    </script>
</body>
</html>`

const callbackPage = `<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Hydralisk</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="refresh" content="{{.Seconds}};url={{.AdminURL}}">
    <link rel="preload" href="{{.FontURL}}" as="font" type="font/woff2" crossorigin>
    <style>
        html,body{height:100%;margin:0;padding:0;}
        *,*:before,*:after{box-sizing:border-box;}
        h1,h2,h3,h4,h5,h6,p,ul,ol{margin:0;padding:0;font-size:inherit;font-weight:normal;}
        :root{--gray0:#f6f4f2;--gray8:#343433;--gray9:#242424;--containerWidth:94%;}
        @font-face{font-family:"Inter";font-weight:100 900;font-style:normal;font-display:swap;src:url("{{.FontURL}}") format("woff2-variations");}
        a{color:inherit;text-decoration:none;}
        body{color:var(--gray9);background:white;font-family:Inter,-apple-system,BlinkMacSystemFont,sans-serif;letter-spacing:-0.0015em;line-height:1.45;-webkit-font-smoothing:antialiased;}
        strong{color:var(--gray9);font-weight:500;}
        main{display:flex;flex-direction:column;align-items:center;padding-top:2rem;padding-bottom:1rem;text-align:center;min-height:100%;margin:0 auto;}
        main header,main section{margin-block:1rem;margin-inline:auto;max-width:35rem;width:var(--containerWidth);}
        main header h1{color:var(--gray9);font-size:1.25rem;font-weight:600;letter-spacing:-0.03em;}
        main p{margin-top:1rem;}
        main header p,main section p{color:var(--gray8);font-size:1rem;}
        main a{text-decoration:underline;text-decoration-color:#676767;text-decoration-skip-ink:auto;text-underline-offset:.1em;}
        .container{max-width:35rem;width:var(--containerWidth);margin:0 auto;}
        .logo{margin-bottom:2.5rem;}
        .mb-4{margin-bottom:1rem;}
        .text-title{font-size:1.25rem;font-weight:600;letter-spacing:-0.03em;}
    </style>
</head>
<body>
<main>
    <div class="container">
        <div class="logo">
            <span style="font-size:1.25rem;font-weight:600;letter-spacing:-0.03em;">Hydralisk</span>
        </div>

        {{if .IsSuccess}}
        <svg class="mb-4" width="30" height="30" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M22 11.0799V11.9999C21.9988 14.1563 21.3005 16.2545 20.0093 17.9817C18.7182 19.7088 16.9033 20.9723 14.8354 21.5838C12.7674 22.1952 10.5573 22.1218 8.53447 21.3744C6.51168 20.6271 4.78465 19.246 3.61096 17.4369C2.43727 15.6279 1.87979 13.4879 2.02168 11.3362C2.16356 9.18443 2.99721 7.13619 4.39828 5.49694C5.79935 3.85768 7.69279 2.71525 9.79619 2.24001C11.8996 1.76477 14.1003 1.9822 16.07 2.85986" stroke="#33C27F" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            <path d="M22 4L12 14.01L9 11.01" stroke="#33C27F" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <h1 class="text-title">Authorization successful</h1>
        <p>Your device <strong>{{.DeviceName}}</strong> is being connected to your tailnet.</p>
        <p>If this is not what you meant to do, you can <a href="{{.MachinesURL}}">remove the device</a> from your tailnet.</p>
        <p>You will be redirected to your console shortly.<br>Or, you can <a href="{{.AdminURL}}">visit the console</a> immediately.</p>

        {{else if .IsCancelled}}
        <h1 class="text-title">Authorization cancelled</h1>
        <p>No device was connected to your tailnet.</p>
        <p>You will be redirected to your console shortly.<br>Or, you can <a href="{{.AdminURL}}">visit the console</a> immediately.</p>

        {{else}}
        <svg class="mb-4" width="30" height="30" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M10.2898 3.8602L1.81978 18.0002C1.64514 18.3026 1.55274 18.6455 1.55177 18.9947C1.55079 19.3439 1.64127 19.6873 1.8142 19.9907C1.98714 20.2941 2.2365 20.547 2.53748 20.7241C2.83847 20.9012 3.18058 20.9964 3.52978 21.0002H20.4698C20.819 20.9964 21.1611 20.9012 21.4621 20.7241C21.7631 20.547 22.0124 20.2941 22.1854 19.9907C22.3583 19.6873 22.4488 19.3439 22.4478 18.9947C22.4468 18.6455 22.3544 18.3026 22.1798 18.0002L13.7098 3.8602C13.5315 3.56631 13.2805 3.32332 12.981 3.15469C12.6814 2.98605 12.3435 2.89746 11.9998 2.89746C11.656 2.89746 11.3181 2.98605 11.0186 3.15469C10.7191 3.32332 10.468 3.56631 10.2898 3.8602Z" stroke="#D04841" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            <path d="M12 17H12.01" stroke="#D04841" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            <path d="M12 9V13" stroke="#D04841" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <h1 class="text-title">Authorization failed</h1>
        <p>{{.Message}}</p>
        <p>You will be redirected to your console shortly.<br>Or, you can <a href="{{.AdminURL}}">visit the console</a> immediately.</p>
        {{end}}
    </div>
</main>
</body>
</html>`
