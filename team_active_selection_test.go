package organization_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func teamActiveSelectionRequest(t testing.TB) organization.TeamActiveSetRequest {
	t.Helper()
	base := teamCreateOperationRequest(t)
	csrf, err := session.ParseCSRFToken("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	return organization.TeamActiveSetRequest{
		Authentication: organization.TeamActiveSetAuthentication{TenantID: base.Authentication.TenantID, Cookie: base.Authentication.Bearer, CSRF: csrf},
		SessionID:      "original-session",
		TeamID:         organization.OptionalTeamID{Present: true, Value: "AQAAAAAAAAAAAAAAAAAAAA"},
		IdempotencyKey: base.IdempotencyKey,
		CorrelationID:  "team-selection",
	}
}

func TestTeamActiveSetRequestPreservesSelectedTeamAndExplicitClear(t *testing.T) {
	selected := teamActiveSelectionRequest(t)
	if err := selected.Validate(); err != nil {
		t.Fatal("valid exact selection syntax rejected", err)
	}
	clear := selected
	clear.TeamID = organization.OptionalTeamID{}
	if err := clear.Validate(); err != nil {
		t.Fatal("explicit none selection rejected", err)
	}
	if err := selected.Validate(); err != nil || !selected.TeamID.Present || selected.TeamID.Value != "AQAAAAAAAAAAAAAAAAAAAA" {
		t.Fatal("clear mutated the original selected intent", err)
	}
	maximum := selected
	maximum.Authentication.TenantID = identity.TenantID(strings.Repeat("t", 128))
	maximum.SessionID = strings.Repeat("s", 128)
	maximum.CorrelationID = strings.Repeat("c", 128)
	if err := maximum.Validate(); err != nil {
		t.Fatal("existing exact-session scope bounds narrowed", err)
	}
	result := organization.TeamActiveSetResult{Selection: organization.ActiveTeamSelection{SessionID: selected.SessionID, TeamID: selected.TeamID}}
	if result.Selection.SessionID != selected.SessionID || result.Selection.TeamID != selected.TeamID {
		t.Fatal("result lost explicit selected dimensions")
	}
	result.Selection.TeamID = organization.OptionalTeamID{}
	if result.Selection.SessionID != selected.SessionID || result.Selection.TeamID.Present || result.Selection.TeamID.Value != "" {
		t.Fatal("clear result lost the stable session or manufactured a default")
	}
}

func TestTeamActiveSetRequestRejectsInvalidIntentAndCustody(t *testing.T) {
	for name, mutate := range map[string]func(*organization.TeamActiveSetRequest){
		"tenant absent":    func(r *organization.TeamActiveSetRequest) { r.Authentication.TenantID = "" },
		"tenant malformed": func(r *organization.TeamActiveSetRequest) { r.Authentication.TenantID = "bad tenant" },
		"cookie absent": func(r *organization.TeamActiveSetRequest) {
			r.Authentication.Cookie = authentication.NewBearerCredential("")
		},
		"cookie malformed": func(r *organization.TeamActiveSetRequest) {
			r.Authentication.Cookie = authentication.NewBearerCredential("bad")
		},
		"CSRF absent":       func(r *organization.TeamActiveSetRequest) { r.Authentication.CSRF = session.CSRFToken{} },
		"session absent":    func(r *organization.TeamActiveSetRequest) { r.SessionID = "" },
		"session too long":  func(r *organization.TeamActiveSetRequest) { r.SessionID = strings.Repeat("s", 129) },
		"session malformed": func(r *organization.TeamActiveSetRequest) { r.SessionID = "bad session" },
		"team hidden in absence": func(r *organization.TeamActiveSetRequest) {
			r.TeamID.Present = false
		},
		"selected team absent":                 func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "" },
		"selected team legacy ID":              func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "team" },
		"selected team zero":                   func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "AAAAAAAAAAAAAAAAAAAAAA" },
		"selected team padded":                 func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "AQAAAAAAAAAAAAAAAAAAAA==" },
		"selected team alternate padding bits": func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "AQAAAAAAAAAAAAAAAAAAAB" },
		"selected team whitespace":             func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "AQAAAAAAAAAAAAAAAAAAA " },
		"selected team malformed":              func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = "AQAAAAAAAAAAAAAAAAAAA!" },
		"selected team too long":               func(r *organization.TeamActiveSetRequest) { r.TeamID.Value = organization.ID(strings.Repeat("a", 129)) },
		"key absent":                           func(r *organization.TeamActiveSetRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"correlation absent":                   func(r *organization.TeamActiveSetRequest) { r.CorrelationID = "" },
		"correlation malformed":                func(r *organization.TeamActiveSetRequest) { r.CorrelationID = "bad correlation" },
		"correlation too long":                 func(r *organization.TeamActiveSetRequest) { r.CorrelationID = strings.Repeat("c", 129) },
	} {
		t.Run(name, func(t *testing.T) {
			request := teamActiveSelectionRequest(t)
			mutate(&request)
			if !errors.Is(request.Validate(), organization.ErrInvalidInput) {
				t.Fatal("invalid selection intent or custody accepted")
			}
		})
	}
}

func TestTeamActiveSetRequestRedactsCredentialKeyAndSelectors(t *testing.T) {
	request := teamActiveSelectionRequest(t)
	for _, item := range []struct {
		value any
		label string
	}{{request, "TeamActiveSetRequest"}, {request.Authentication, "TeamActiveSetAuthentication"}} {
		if _, err := json.Marshal(item.value); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("selection custody exported", err)
		}
		if _, err := item.value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("selection text custody exported", err)
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if got := fmt.Sprintf(format, item.value); got != "organization."+item.label+"(redacted)" {
				t.Fatal("selection diagnostics exposed custody or selectors")
			}
		}
	}
	if err := request.Validate(); err != nil {
		t.Fatal("valid cookie and CSRF syntax rejected", err)
	}
	if _, err := request.Authentication.CSRF.Reveal(); err != nil {
		t.Fatal("validation or redaction consumed the borrowed CSRF custody", err)
	}
}
