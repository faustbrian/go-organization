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

func TestOTPReaderRequiresNativeCurrentOwners(t *testing.T) {
	if reader, err := organizationpg.NewOTPReader(nil, organizationpg.OTPReaderConfig{}); reader != nil || !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("missing current OTP and organization owners accepted", err)
	}
}

func TestOTPReaderNativeConfigurationRedacts(t *testing.T) {
	config := organizationpg.OTPReaderConfig{}
	config.Session.Profile.GlobalAuthorityID = "private-marker"
	if strings.Contains(fmt.Sprintf("%+v", config), "private-marker") {
		t.Fatal("native OTP reader diagnostics disclosed deployment scope")
	}
	if _, err := json.Marshal(config); err == nil {
		t.Fatal("native OTP reader serialized authority configuration")
	}
	if _, err := config.MarshalText(); err == nil {
		t.Fatal("native OTP reader exported authority configuration as text")
	}
}
