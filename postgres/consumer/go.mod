module github.com/faustbrian/go-organization/postgres/consumer

go 1.27.0

require (
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261204075819-a12500ec2186
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261215220950-1c2faeaec01d
	github.com/faustbrian/go-capability/v2 v2.1.0
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/delivery v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/email v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/http v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/http/email v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/http/password v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/http/session v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/otp v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/password v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/postgres v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/reference v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/risk v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/session v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261217014514-be9fb1cd4e71
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-openapi/v2 v2.1.0
	github.com/faustbrian/go-organization v0.0.0-20261217035238-77ff5aa76fc8
	github.com/faustbrian/go-organization/postgres v0.0.0-20261217035238-77ff5aa76fc8
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261215113233-5ce9325acc1c
	github.com/jackc/pgx/v5 v5.13.0
)

require (
	filippo.io/age v1.4.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c // indirect
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.1 // indirect
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261215102931-77a925e406d0 // indirect
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261215110759-4dc41f2a1dd4 // indirect
	github.com/faustbrian/go-identity/apikey v0.0.0-20261213071306-724b7402e90b // indirect
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261213083405-3334d0deb8b5 // indirect
	github.com/faustbrian/go-identity/apikey/valkey v0.0.0-20261114073828-edc2a6e33a3e // indirect
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261215103406-e8b4d34e62ec // indirect
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261215125416-496ad8194cc1 // indirect
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261129232516-f70d32512680 // indirect
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261215173406-12e3ce04b004 // indirect
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261216150715-44c7b9fedf12 // indirect
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261215134846-9f47a91ac698 // indirect
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261215144937-fc4f60987e12 // indirect
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261215134231-1ef196e62dda // indirect
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261215150600-ae647ee53794 // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261216091803-deb27db79ad2 // indirect
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/oauth v0.0.0-20261215165534-db9a7f8bd3f3 // indirect
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261215173133-2f51648caa3c // indirect
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261213150137-541ccc9fdf83 // indirect
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261129232516-f70d32512680 // indirect
	github.com/faustbrian/go-identity/phone v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261217014514-be9fb1cd4e71 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-oauth-server v0.0.0-20261216041227-3a77cfb1c34e // indirect
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261216162611-9754ed66a972 // indirect
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261204173851-800afb292d23 // indirect
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261216071316-1476590320da // indirect
	github.com/faustbrian/go-passkey v0.0.0-20261126062737-ca9ab84a0932 // indirect
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261215151418-f23ca640528c // indirect
	github.com/faustbrian/go-scim v0.0.0-20261215123140-6d24855d18b0 // indirect
	github.com/faustbrian/go-scim/organization v0.0.0-20261213014213-10b656a85436 // indirect
	github.com/faustbrian/go-scim/postgres v0.0.0-20261216134755-1360d91dd6fe // indirect
	github.com/faustbrian/go-sso v0.0.0-20261212191918-e5a0f9b0e5ef // indirect
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261130012707-b851ca25b0c2 // indirect
	github.com/faustbrian/go-sso/oidc v0.0.0-20261214064542-c9eefcba70e2 // indirect
	github.com/faustbrian/go-sso/postgres v0.0.0-20261216173836-7e8089ce9a82 // indirect
	github.com/faustbrian/go-sso/saml v0.0.0-20261212090649-5a4015d76d44 // indirect
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2 // indirect
	github.com/faustbrian/go-webauthn v0.0.0-20261128045753-8003cc30c990 // indirect
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261216012921-be93527d137a // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/knroy/go-xml/v2 v2.3.1 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	github.com/valkey-io/valkey-go v1.0.80 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
