package postgres_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestMagicLinkReaderRejectsMissingNativeOwners(t *testing.T) {
	if got, err := organizationpg.NewMagicLinkReader(nil, organizationpg.MagicLinkReaderConfig{}); got != nil || !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("missing current native owners accepted", err)
	}
}

func TestMagicLinkReaderConfigurationRedacts(t *testing.T) {
	config := organizationpg.MagicLinkReaderConfig{}
	config.Session.Profile.GlobalAuthorityID = "private-profile-marker"
	if strings.Contains(fmt.Sprintf("%+v", config), "private-profile-marker") {
		t.Fatal("configuration formatting disclosed profile")
	}
	if _, err := json.Marshal(config); err == nil {
		t.Fatal("configuration serialized native authority")
	}
	if _, err := config.MarshalText(); err == nil {
		t.Fatal("configuration exported native authority as text")
	}
}
