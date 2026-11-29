package organization_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

const lifecycleCascadeID = "AgICAgICAgICAgICAgICAg"

func TestLifecycleCascadeIDUsesCanonicalIdentityEncoding(t *testing.T) {
	id, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.ParseCascadeID(string(id)); err != nil {
		t.Fatalf("generated noncanonical cascade ID: %v", err)
	}
	parsed, err := organization.ParseCascadeID(string(id))
	if err != nil || parsed != id {
		t.Fatalf("generated ID did not round trip: %v", err)
	}
	for _, raw := range []string{
		"", "bad", strings.Repeat("A", 22), lifecycleCascadeID + "=",
		lifecycleCascadeID[:21] + "h", " " + lifecycleCascadeID,
		lifecycleCascadeID + "\n", strings.Repeat("x", 129),
	} {
		t.Run(fmt.Sprintf("invalid-%q", raw), func(t *testing.T) {
			got, err := organization.ParseCascadeID(raw)
			if got != "" || !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatalf("invalid ID accepted: id=%q err=%v", got, err)
			}
		})
	}
}

func FuzzParseLifecycleCascadeID(f *testing.F) {
	f.Add(lifecycleCascadeID)
	f.Add(strings.Repeat("A", 22))
	f.Add(lifecycleCascadeID + "=")
	f.Fuzz(func(t *testing.T, input string) {
		want, referenceErr := identity.ParseCascadeID(input)
		got, err := organization.ParseCascadeID(input)
		if referenceErr != nil {
			if got != "" || !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatal("invalid canonical encoding escaped as an organization ID")
			}
			return
		}
		if err != nil || string(got) != input || string(want) != input {
			t.Fatal("the accepted identifier was normalized or changed")
		}
	})
}

func TestLifecycleCascadeEnumsAreClosedAndNonzero(t *testing.T) {
	statuses := []organization.LifecycleCascadeStatus{
		organization.CascadeArchivePending, organization.CascadeArchived,
		organization.CascadeRestorePending, organization.CascadeActive,
		organization.CascadeDeletionPending, organization.CascadeArchivedHeld,
		organization.CascadeDeleted, organization.CascadeCompletedLocalWithExternalLimitation,
		organization.CascadeUnknown,
	}
	codes := []organization.CascadeExternalLimitationCode{
		organization.CascadeExternalWriteDisablementPending,
		organization.CascadeExternalAuthorityNotRestored,
		organization.CascadeExternalDeleteUnsupported,
		organization.CascadeExternalOutcomeUnknown,
	}
	for raw := 0; raw <= 255; raw++ {
		status := organization.LifecycleCascadeStatus(raw)
		if status.Valid() != containsCascadeValue(statuses, status) {
			t.Fatalf("status %d escaped the closed enum", raw)
		}
		code := organization.CascadeExternalLimitationCode(raw)
		if code.Valid() != containsCascadeValue(codes, code) {
			t.Fatalf("limitation code %d escaped the closed enum", raw)
		}
	}
}

func containsCascadeValue[T comparable](values []T, want T) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestLifecycleCascadeResultPreservesEveryStatusWithoutClaimingDeletion(t *testing.T) {
	for _, status := range []organization.LifecycleCascadeStatus{
		organization.CascadeArchivePending, organization.CascadeArchived,
		organization.CascadeRestorePending, organization.CascadeActive,
		organization.CascadeDeletionPending, organization.CascadeArchivedHeld,
		organization.CascadeDeleted, organization.CascadeUnknown,
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			result := organization.LifecycleCascadeResult{CascadeID: lifecycleCascadeID, Generation: 1, Status: status}
			copy, err := result.Clone()
			if err != nil || !reflect.DeepEqual(copy, result) {
				t.Fatalf("status projection changed: got=%+v err=%v", copy, err)
			}
		})
	}
	result := organization.LifecycleCascadeResult{
		CascadeID: lifecycleCascadeID, Generation: ^uint64(0),
		Status: organization.CascadeCompletedLocalWithExternalLimitation,
		ExternalLimitations: []organization.CascadeExternalLimitation{
			{ConsumerID: "sso", Code: organization.CascadeExternalDeleteUnsupported},
		},
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("unsupported external deletion cannot be projected as limited completion: %v", err)
	}
}

func TestLifecycleCascadeLimitationValidatesBoundedASCIISyntaxNotManifestMembership(t *testing.T) {
	for _, consumer := range []string{"sso", "scim/organization", "future-consumer", strings.Repeat("x", 128)} {
		limitation := organization.CascadeExternalLimitation{ConsumerID: consumer, Code: organization.CascadeExternalOutcomeUnknown}
		if err := limitation.Validate(); err != nil {
			t.Fatalf("bounded consumer %q rejected: %v", consumer, err)
		}
	}
	for _, consumer := range []string{"", strings.Repeat("x", 129), "with space", "\t", "sso\n", "sso\x00", "sso\x7f", "sso-é"} {
		limitation := organization.CascadeExternalLimitation{ConsumerID: consumer, Code: organization.CascadeExternalOutcomeUnknown}
		if err := limitation.Validate(); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatalf("invalid consumer %q accepted: %v", consumer, err)
		}
	}
	for _, code := range []organization.CascadeExternalLimitationCode{0, 255} {
		limitation := organization.CascadeExternalLimitation{ConsumerID: "sso", Code: code}
		if err := limitation.Validate(); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatalf("invalid limitation code %d accepted: %v", code, err)
		}
	}
}

func TestLifecycleCascadeResultRejectsInvalidOrMisleadingClosure(t *testing.T) {
	unsupported := organization.CascadeExternalLimitation{ConsumerID: "sso", Code: organization.CascadeExternalDeleteUnsupported}
	for name, change := range map[string]func(*organization.LifecycleCascadeResult){
		"missing-id": func(r *organization.LifecycleCascadeResult) { r.CascadeID = "" },
		"noncanonical-id": func(r *organization.LifecycleCascadeResult) {
			r.CascadeID = organization.CascadeID(lifecycleCascadeID[:21] + "h")
		},
		"zero-generation": func(r *organization.LifecycleCascadeResult) { r.Generation = 0 },
		"zero-status":     func(r *organization.LifecycleCascadeResult) { r.Status = 0 },
		"unknown-status":  func(r *organization.LifecycleCascadeResult) { r.Status = 255 },
		"invalid-consumer": func(r *organization.LifecycleCascadeResult) {
			r.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "", Code: unsupported.Code}}
		},
		"invalid-code": func(r *organization.LifecycleCascadeResult) {
			r.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "sso", Code: 255}}
		},
		"duplicate-pair": func(r *organization.LifecycleCascadeResult) {
			r.ExternalLimitations = []organization.CascadeExternalLimitation{unsupported, unsupported}
		},
		"too-many-limitations": func(r *organization.LifecycleCascadeResult) { r.ExternalLimitations = makeCascadeLimitations(129) },
		"deleted-with-unsupported": func(r *organization.LifecycleCascadeResult) {
			r.Status = organization.CascadeDeleted
			r.ExternalLimitations = []organization.CascadeExternalLimitation{unsupported}
		},
		"limited-without-limitation": func(r *organization.LifecycleCascadeResult) {
			r.Status = organization.CascadeCompletedLocalWithExternalLimitation
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := organization.LifecycleCascadeResult{CascadeID: lifecycleCascadeID, Generation: 1, Status: organization.CascadeDeletionPending}
			change(&result)
			if err := result.Validate(); !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatalf("invalid lifecycle result accepted: %v", err)
			}
			copy, err := result.Clone()
			if !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(copy, organization.LifecycleCascadeResult{}) {
				t.Fatalf("invalid lifecycle result escaped bounded clone: %+v %v", copy, err)
			}
		})
	}
	for _, code := range []organization.CascadeExternalLimitationCode{
		organization.CascadeExternalWriteDisablementPending,
		organization.CascadeExternalAuthorityNotRestored,
		organization.CascadeExternalDeleteUnsupported,
		organization.CascadeExternalOutcomeUnknown,
	} {
		for _, status := range []organization.LifecycleCascadeStatus{organization.CascadeDeleted, organization.CascadeCompletedLocalWithExternalLimitation} {
			result := organization.LifecycleCascadeResult{
				CascadeID: lifecycleCascadeID, Generation: 1, Status: status,
				ExternalLimitations: []organization.CascadeExternalLimitation{{ConsumerID: "sso", Code: code}},
			}
			wantValid := status == organization.CascadeCompletedLocalWithExternalLimitation && code == organization.CascadeExternalDeleteUnsupported
			if err := result.Validate(); (err == nil) != wantValid {
				t.Fatalf("status %d with limitation %d has misleading closure: %v", status, code, err)
			}
		}
	}
}

func TestLifecycleCascadeResultBoundsAndDetachesLimitations(t *testing.T) {
	result := organization.LifecycleCascadeResult{
		CascadeID: lifecycleCascadeID, Generation: 2, Status: organization.CascadeDeletionPending,
		ExternalLimitations: makeCascadeLimitations(128),
	}
	copy, err := result.Clone()
	if err != nil || !reflect.DeepEqual(copy, result) {
		t.Fatalf("maximum bounded projection failed: %v", err)
	}
	copy.ExternalLimitations[0].ConsumerID = "caller-change"
	if result.ExternalLimitations[0].ConsumerID != "consumer-0" {
		t.Fatal("caller mutated owner's limitation slice")
	}
	result.ExternalLimitations[1].Code = organization.CascadeExternalDeleteUnsupported
	if copy.ExternalLimitations[1].Code != organization.CascadeExternalOutcomeUnknown {
		t.Fatal("owner mutation changed detached projection")
	}
	result.ExternalLimitations = []organization.CascadeExternalLimitation{
		{ConsumerID: "sso", Code: organization.CascadeExternalWriteDisablementPending},
		{ConsumerID: "sso", Code: organization.CascadeExternalOutcomeUnknown},
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("distinct codes for one consumer were collapsed: %v", err)
	}
}

func makeCascadeLimitations(count int) []organization.CascadeExternalLimitation {
	limitations := make([]organization.CascadeExternalLimitation, count)
	for i := range limitations {
		limitations[i] = organization.CascadeExternalLimitation{
			ConsumerID: fmt.Sprintf("consumer-%d", i), Code: organization.CascadeExternalOutcomeUnknown,
		}
	}
	return limitations
}
