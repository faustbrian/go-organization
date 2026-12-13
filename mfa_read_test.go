package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestMFAPasswordReaderDeniesBeforeOrganizationStorage(t *testing.T) {
	reader := &noSession{}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{
		Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock.System{},
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, policy := &rejectingOwner{}, &denyPolicy{}
	config := organization.Config{
		Clock: clock.System{}, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1,
		MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000,
		ValidateCanonicalID: func(context.Context, organization.ID) error { return nil },
	}
	service, err := organization.NewMFAPasswordReader(sessions, owner, policy, config)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []session.CredentialKind{session.CredentialCookie, session.CredentialBearer} {
		credential, err := session.NewCredential(kind, token)
		if err != nil {
			t.Fatal(err)
		}
		request := organization.MFAPasswordReadRequest{TenantID: "tenant-a", Credential: credential, OrganizationID: "organization-a", CorrelationID: "read-test"}
		if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("unauthenticated read was not denied", err)
		}
		request.Limit = 10
		if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("unauthenticated member list was not denied", err)
		}
	}
	if reader.reads != 2 || owner.reads != 0 || owner.writes != 0 || policy.calls != 0 {
		t.Fatal("bearer or unauthenticated cookie reached organization authority")
	}
	if got, err := organization.NewMFAPasswordReader(nil, owner, policy, config); got != nil || !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("missing session owner was accepted", err)
	}
	var zero *organization.MFAPasswordReader
	if _, err := zero.Get(t.Context(), organization.MFAPasswordReadRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("zero reader accepted a request", err)
	}
	if _, err := service.Get(nil, organization.MFAPasswordReadRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context was accepted", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := service.Get(canceled, organization.MFAPasswordReadRequest{TenantID: "tenant-a", OrganizationID: "organization-a", CorrelationID: "read-test"}); !errors.Is(err, context.Canceled) {
		t.Fatal("caller cancellation was lost", err)
	}
}

func TestMFAPasswordReaderRedactsCredentialScope(t *testing.T) {
	request := organization.MFAPasswordReadRequest{TenantID: "private-scope-marker", CorrelationID: "private-scope-marker"}
	for _, value := range []any{request, organization.MFAPasswordReader{}} {
		if strings.Contains(fmt.Sprintf("%+v", value), "private-scope-marker") {
			t.Fatal("implicit formatting disclosed credential scope")
		}
		if _, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("implicit serialization accepted runtime authority", err)
		}
	}
}
