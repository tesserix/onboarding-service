//go:build identityfixture

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tesserix/onboarding-service/api/customercontract"
	"github.com/tesserix/onboarding-service/api/internal/api"
	"github.com/tesserix/onboarding-service/api/internal/hospitalclaims"
	"github.com/tesserix/onboarding-service/api/internal/onboarding"
	"github.com/tesserix/onboarding-service/api/internal/signupmail"
	"github.com/tesserix/onboarding-service/api/internal/workloadidentity"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"
)

type customerLocalRuntime struct {
	options            []onboarding.Option
	customer, operator api.WorkloadVerifier
	cleanup            func()
}

type joinedLocalVerifier struct{ fixture, workload api.WorkloadVerifier }

func (v joinedLocalVerifier) Verify(ctx context.Context, authorization string) error {
	if v.fixture.Verify(ctx, authorization) == nil {
		return nil
	}
	return v.workload.Verify(ctx, authorization)
}

func prepareLocalCustomers(recoveryDirectory string) (*customerLocalRuntime, error) {
	if os.Getenv("HELIVANTA_ENV") != "dev" || os.Getenv("HELIVANTA_LOCAL_ONBOARDING") != "true" || os.Getenv("ZITADEL_ISSUER_URL") != localIssuer || recoveryDirectory != "/secrets/password-recovery-mailbox" {
		return nil, errors.New("local signup requires explicit isolated development configuration")
	}
	config, err := clientcmd.BuildConfigFromFlags("", "/local/onboarding-api.kubeconfig")
	if err != nil {
		return nil, errors.New("local provisioning workload unavailable")
	}
	if strings.TrimSuffix(config.Host, "/") != "https://local-kube-api:6443" || config.Insecure || config.CAFile != "/local/ca.crt" || config.Proxy != nil || config.Impersonate.UserName != "" || config.ExecProvider != nil || config.AuthProvider != nil || config.BearerTokenFile != "/local/onboarding-api/token" {
		return nil, errors.New("local signup escaped its owned workload authority")
	}
	config.QPS = 50
	config.Burst = 100
	customer, err := workloadidentity.New(config, "helivanta-customer-onboarding", "system:serviceaccount:helivanta:helivanta-api")
	if err != nil {
		return nil, err
	}
	operator, err := workloadidentity.New(config, "onboarding-provisioning", "system:serviceaccount:identity-operator:zitadel-operator")
	if err != nil {
		return nil, err
	}
	kube, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	key, err := os.CreateTemp(recoveryDirectory, ".local-signup-mail-key-")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.Remove(key.Name()) }
	if _, err = key.WriteString("re_local_mailbox_not_a_provider_credential"); err != nil {
		_ = key.Close()
		cleanup()
		return nil, err
	}
	if err = key.Close(); err != nil {
		cleanup()
		return nil, err
	}
	mailer, err := signupmail.NewLocal("dev", localIssuer, key.Name(), localMailTransport{recoveryDirectory})
	if err != nil {
		cleanup()
		return nil, err
	}
	return &customerLocalRuntime{customer: customer, operator: operator, cleanup: cleanup, options: []onboarding.Option{
		onboarding.WithCustomerMail(mailer),
		onboarding.WithHospitals(onboarding.HospitalConfig{Claims: hospitalclaims.New(kube, "identity-operator"), Product: "helivanta", HelivantaURL: "http://127.0.0.1:8080/internal/v1/hospital-enrolments", HelivantaTokenFile: "/local/onboarding-api/helivanta-token", HTTPClient: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}),
	}}, nil
}

func localCustomerHandler(next, fallback http.Handler, customer, operator api.WorkloadVerifier) http.Handler {
	const root = "/internal/v1/customer-signups"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/orgs/") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
			if r.Method == http.MethodPut && len(parts) == 5 && parts[3] == "staff-identities" {
				raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
				var contact struct {
					Email     string `json:"email"`
					GivenName string `json:"given_name"`
				}
				if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &contact) != nil || !strings.HasPrefix(contact.GivenName, "TEST ") || !strings.HasSuffix(strings.ToLower(contact.Email), "@helivanta.invalid") {
					http.Error(w, "use TEST Staff and a synthetic helivanta.invalid contact", 400)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
			}
			next.ServeHTTP(w, r)
			return
		}
		activation := r.Method == http.MethodPost && r.URL.Path == "/internal/v1/hospital-enrolments"
		scoped := r.URL.Path == root && r.Method == http.MethodPost
		if strings.HasPrefix(r.URL.Path, root+"/") {
			rest := strings.TrimPrefix(r.URL.Path, root+"/")
			scoped = r.Method == http.MethodPost && (rest == "verify-email" || rest == "password" || rest == "email-link" || rest == "password-link")
			if r.Method == http.MethodPost && strings.HasPrefix(rest, "staff-invitations/") {
				action := strings.TrimPrefix(rest, "staff-invitations/")
				scoped = action == "status" || action == "email" || action == "password" || action == "resend"
			}
			parts := strings.Split(rest, "/")
			id, err := uuid.Parse(parts[0])
			if err == nil && id.Version() == 7 && id.String() == parts[0] {
				scoped = (r.Method == http.MethodGet && (len(parts) == 1 || len(parts) == 3 && parts[1] == "users" && fixtureMachineID.MatchString(parts[2]))) || (r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "existing-owner")
			}
		}
		if !activation && !scoped {
			fallback.ServeHTTP(w, r)
			return
		}
		verifier := customer
		if activation {
			verifier = operator
		}
		if verifier == nil || len(r.Header.Values("Authorization")) != 1 || verifier.Verify(r.Context(), r.Header.Get("Authorization")) != nil {
			http.Error(w, "local provisioning credential required", 401)
			return
		}
		if r.URL.Path == root {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 8193))
			if err != nil || len(raw) > 8192 {
				http.Error(w, "invalid local signup", 400)
				return
			}
			var in customercontract.Signup
			if json.Unmarshal(raw, &in) != nil || !strings.HasPrefix(in.Name, "TEST ") || in.Owner == nil || !strings.HasSuffix(strings.ToLower(in.Owner.Email), "@helivanta.invalid") {
				http.Error(w, "use a TEST workspace and a synthetic helivanta.invalid owner", 400)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		next.ServeHTTP(w, r)
	})
}

type localMailTransport struct{ recoveryDirectory string }

func (transport localMailTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodPost || request.URL.String() != "https://api.resend.com/emails" {
		return nil, errFixtureMail
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return nil, errFixtureMail
	}
	var message struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		HTML    string   `json:"html"`
		Text    string   `json:"text"`
	}
	if json.Unmarshal(raw, &message) != nil || message.From != "Helivanta <onboarding@helivanta.com>" || len(message.To) != 1 || strings.ContainsAny(message.Subject, "\r\n") {
		return nil, errFixtureMail
	}
	if message.To[0] == "e2e-password-recovery-native-admin@helivanta.dev" || message.To[0] == "e2e-password-recovery-native-pharmacist@helivanta.dev" {
		copy := request.Clone(request.Context())
		copy.Body = io.NopCloser(bytes.NewReader(raw))
		copy.Header.Set("Authorization", "Bearer re_helivanta_fixture_not_a_provider_key")
		return (recoveryMailCapture{dir: transport.recoveryDirectory}).RoundTrip(copy)
	}
	recipient, err := mail.ParseAddress(message.To[0])
	if err != nil || recipient.Name != "" || recipient.Address != message.To[0] || !strings.HasSuffix(strings.ToLower(recipient.Address), "@helivanta.invalid") {
		return nil, errFixtureMail
	}
	id := "local-" + uuid.NewString()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	body.WriteString("From: " + message.From + "\r\nTo: " + recipient.Address + "\r\nSubject: " + mime.QEncoding.Encode("UTF-8", message.Subject) + "\r\nMessage-ID: <" + id + "@mail.helivanta.localhost>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=" + writer.Boundary() + "\r\n\r\n")
	for _, part := range []struct{ kind, content string }{{"text/plain", message.Text}, {"text/html", message.HTML}} {
		header := textproto.MIMEHeader{}
		header.Set("Content-Type", part.kind+"; charset=UTF-8")
		header.Set("Content-Transfer-Encoding", "8bit")
		destination, e := writer.CreatePart(header)
		if e != nil {
			return nil, errFixtureMail
		}
		if _, e = io.WriteString(destination, part.content); e != nil {
			return nil, errFixtureMail
		}
	}
	if writer.Close() != nil {
		return nil, errFixtureMail
	}
	connection, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(request.Context(), "tcp", "mailpit:1025")
	if err != nil {
		return nil, errFixtureMail
	}
	defer connection.Close()
	deadline := time.Now().Add(5 * time.Second)
	if current, ok := request.Context().Deadline(); ok && current.Before(deadline) {
		deadline = current
	}
	_ = connection.SetDeadline(deadline)
	client, err := smtp.NewClient(connection, "mailpit")
	if err != nil {
		return nil, errFixtureMail
	}
	defer client.Close()
	if client.Mail("onboarding@helivanta.com") != nil || client.Rcpt(recipient.Address) != nil {
		return nil, errFixtureMail
	}
	data, err := client.Data()
	if err != nil {
		return nil, errFixtureMail
	}
	if _, err = data.Write(body.Bytes()); err != nil {
		return nil, errFixtureMail
	}
	if data.Close() != nil {
		return nil, errFixtureMail
	}
	response, _ := json.Marshal(map[string]string{"id": id})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(response))}, nil
}
