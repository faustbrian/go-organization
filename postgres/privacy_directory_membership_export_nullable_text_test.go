package postgres

import (
	"errors"
	"testing"
)

// This models only the owning adapter's nullable-text row boundary. It neither
// creates native Work nor qualifies SCIM admission or cross-owner staging; the
// genuine Reference integration exercises that original transaction separately.
type directoryPrivacyNullableTextRows struct {
	activity *string
	source   bool
	role     bool
	consumed bool
	closed   bool
}

func (r *directoryPrivacyNullableTextRows) Next() bool {
	if r.consumed || r.closed {
		return false
	}
	r.consumed = true
	return true
}

func (r *directoryPrivacyNullableTextRows) Scan(dest ...any) error {
	if len(dest) != 13 {
		return errors.New("unexpected directory projection width")
	}
	activity, supported := dest[9].(**string)
	if !supported {
		return errors.New("directory activity must use the supported nullable text destination")
	}
	organization, memberVersion := "organization", "1"
	*dest[0].(**string), *dest[1].(**string) = &organization, &memberVersion
	*dest[12].(*bool) = true
	if !r.source {
		*activity = r.activity
		return nil
	}
	*dest[2].(*int32) = 1
	for i, value := range []string{"provider", "connection", "group", "team", "1", "1"} {
		*dest[i+3].(**string) = &value
	}
	*activity = r.activity
	if r.role {
		role, version := "native-role-id", "1"
		*dest[10].(**string), *dest[11].(**string) = &role, &version
	}
	return nil
}

func (*directoryPrivacyNullableTextRows) Err() error { return nil }
func (r *directoryPrivacyNullableTextRows) Close()   { r.closed = true }

func TestPrivacyDirectoryMembershipExportNullableActivityText(t *testing.T) {
	for _, test := range []struct {
		name        string
		activity    string
		null        bool
		source      bool
		role        bool
		unavailable bool
	}{
		{name: "active selected role", activity: "true", source: true, role: true},
		{name: "active membership", activity: "true", source: true},
		{name: "retained withdrawn membership", activity: "false", source: true},
		{name: "absent source", null: true},
		{name: "partial source", null: true, source: true, unavailable: true},
		{name: "activity without source", activity: "false", unavailable: true},
		{name: "retained withdrawn role", activity: "false", source: true, role: true, unavailable: true},
		{name: "empty flag", source: true, unavailable: true},
		{name: "short true", activity: "t", source: true, unavailable: true},
		{name: "short false", activity: "f", source: true, unavailable: true},
		{name: "numeric flag", activity: "1", source: true, unavailable: true},
		{name: "uppercase flag", activity: "TRUE", source: true, unavailable: true},
		{name: "whitespace flag", activity: " true", source: true, unavailable: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows := &directoryPrivacyNullableTextRows{source: test.source, role: test.role}
			if !test.null {
				rows.activity = &test.activity
			}
			content, err := readPrivacyDirectoryMemberships(rows, "tenant", "user", directoryPrivacyTestConfig())
			if !rows.closed {
				t.Fatal("directory decoder retained the borrowed cursor")
			}
			if test.unavailable {
				if err == nil || content != nil {
					t.Fatal("incomplete or unsupported activity became portable content", err)
				}
				return
			}
			if err != nil {
				t.Fatal("supported nullable activity was rejected", err)
			}
			if !test.source {
				if content != nil {
					t.Fatal("an absent source invented portable content")
				}
				return
			}
			record := directoryPrivacyTestRecord()
			record.active = test.activity == "true"
			if test.role {
				role := "native-role-id"
				record.roleID, record.roleGrantVersion = &role, 1
			}
			expected, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{record}, directoryPrivacyTestConfig().MaximumBytes)
			if err != nil || string(content) != string(expected) {
				t.Fatal("nullable activity changed native membership or role output", err)
			}
		})
	}
}
