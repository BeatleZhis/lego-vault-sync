package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const minimalConfig = `
DNSProvider: regru
vault:
  address: "https://vault.example.com:8200/"
  authType: approle
  roleID: role
  secretID: secret
  mountPath: tls
certs:
  email: admin@example.org
  domains: ["example.com", "*.example.com"]
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("не удалось записать тестовый конфиг: %v", err)
	}

	return path
}

func TestLoadAppliesDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalConfig))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Vault.AccountPath != DefaultAccountSecretPath {
		t.Fatalf("vault.accountPath = %q, ожидался %q", cfg.Vault.AccountPath, DefaultAccountSecretPath)
	}
	if want := "acme-account/staging"; cfg.Vault.AccountSecretPath(cfg.LegoDirectory) != want {
		t.Fatalf("AccountSecretPath() = %q, ожидался %q", cfg.Vault.AccountSecretPath(cfg.LegoDirectory), want)
	}
	if cfg.Vault.RequestTimeout != DefaultRequestTimeoutSec {
		t.Fatalf("requestTimeout = %d, ожидался %d", cfg.Vault.RequestTimeout, DefaultRequestTimeoutSec)
	}
	if cfg.CheckCertIntervalMin != DefaultCheckCertIntervalMin {
		t.Fatalf("checkCertIntervalMin = %d, ожидался %d", cfg.CheckCertIntervalMin, DefaultCheckCertIntervalMin)
	}
	if cfg.CertRefreshIntervalDays != DefaultCertRefreshIntervalDays {
		t.Fatalf("certRefreshIntervalDays = %d, ожидался %d", cfg.CertRefreshIntervalDays, DefaultCertRefreshIntervalDays)
	}
	if !cfg.IsStaging() {
		t.Fatal("без legoDirectory окружение должно быть staging")
	}
}

func TestAccountPathFollowsCertPath(t *testing.T) {
	withCertPath := `
DNSProvider: regru
vault:
  address: "https://vault.example.com:8200/"
  authType: approle
  roleID: role
  secretID: secret
  mountPath: devops
  certPath: tls/
certs:
  email: admin@example.org
  domains: ["example.com"]
legoDirectory: production
`
	cfg, err := Load(writeConfig(t, withCertPath))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if want := "tls/acme-account"; cfg.Vault.AccountPath != want {
		t.Fatalf("vault.accountPath = %q, ожидался %q", cfg.Vault.AccountPath, want)
	}
	if want := "tls/acme-account/production"; cfg.Vault.AccountSecretPath(cfg.LegoDirectory) != want {
		t.Fatalf("AccountSecretPath() = %q, ожидался %q", cfg.Vault.AccountSecretPath(cfg.LegoDirectory), want)
	}
}

func TestAccountSecretPathSeparatesEnvironments(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalConfig+"\nlegoDirectory: production\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if want := "acme-account/production"; cfg.Vault.AccountSecretPath(cfg.LegoDirectory) != want {
		t.Fatalf("AccountSecretPath() = %q, ожидался %q", cfg.Vault.AccountSecretPath(cfg.LegoDirectory), want)
	}
	if cfg.IsStaging() {
		t.Fatal("legoDirectory: production должен отключать staging")
	}
}

func TestLoadRejectsMissingSecretID(t *testing.T) {
	broken := `
DNSProvider: regru
vault:
  address: "https://vault.example.com:8200/"
  authType: approle
  roleID: role
  mountPath: tls
certs:
  email: admin@example.org
  domains: ["example.com"]
`

	if _, err := Load(writeConfig(t, broken)); err == nil {
		t.Fatal("конфиг без secretID должен быть отвергнут")
	}
}

func TestAccountSecretPathNormalization(t *testing.T) {
	cases := map[string]string{
		"":          "staging",
		"/":         "staging",
		"acme":      "acme/staging",
		"acme/":     "acme/staging",
		"/acme/":    "acme/staging",
		"/acme/v2/": "acme/v2/staging",
	}

	for accountPath, want := range cases {
		got := VaultConfig{AccountPath: accountPath}.AccountSecretPath("staging")
		if got != want {
			t.Errorf("accountPath %q: AccountSecretPath() = %q, ожидался %q", accountPath, got, want)
		}
	}
}

func TestCertGroups(t *testing.T) {
	cases := []struct {
		name    string
		domains []string
		want    []CertGroup
	}{
		{
			name:    "wildcard и apex объединяются под именем wildcard",
			domains: []string{"example.com", "*.example.com"},
			want: []CertGroup{
				{Path: "*.example.com", Domains: []string{"*.example.com", "example.com"}},
			},
		},
		{
			name:    "порядок в конфиге не важен",
			domains: []string{"*.example.com", "example.com"},
			want: []CertGroup{
				{Path: "*.example.com", Domains: []string{"*.example.com", "example.com"}},
			},
		},
		{
			name:    "wildcard без apex — отдельный сертификат",
			domains: []string{"*.example.com"},
			want: []CertGroup{
				{Path: "*.example.com", Domains: []string{"*.example.com"}},
			},
		},
		{
			name:    "apex без wildcard — отдельный сертификат",
			domains: []string{"example.com"},
			want: []CertGroup{
				{Path: "example.com", Domains: []string{"example.com"}},
			},
		},
		{
			name:    "вложенный wildcard не цепляет чужой apex",
			domains: []string{"example.com", "*.example.com", "*.sub.example.com", "sub.example.com"},
			want: []CertGroup{
				{Path: "*.example.com", Domains: []string{"*.example.com", "example.com"}},
				{Path: "*.sub.example.com", Domains: []string{"*.sub.example.com", "sub.example.com"}},
			},
		},
		{
			name:    "независимые домены идут по отдельности",
			domains: []string{"a.com", "b.com"},
			want: []CertGroup{
				{Path: "a.com", Domains: []string{"a.com"}},
				{Path: "b.com", Domains: []string{"b.com"}},
			},
		},
		{
			name:    "wildcard с несколькими звёздочками не затирает обычный wildcard",
			domains: []string{"*.*.example.com", "*.example.com", "example.com"},
			want: []CertGroup{
				{Path: "*.*.example.com", Domains: []string{"*.*.example.com"}},
				{Path: "*.example.com", Domains: []string{"*.example.com", "example.com"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{}
			cfg.Certs.Domains = tc.domains

			got := cfg.CertGroups()

			// Каждый домен из конфига должен попасть ровно в одну группу:
			// пропавший домен — это сертификат, который никогда не выпустится.
			var gotDomains []string
			for _, g := range got {
				gotDomains = append(gotDomains, g.Domains...)
			}
			slices.Sort(gotDomains)
			wantDomains := slices.Clone(tc.domains)
			slices.Sort(wantDomains)
			if !slices.Equal(gotDomains, wantDomains) {
				t.Fatalf("домены в группах %v не совпадают с certs.domains %v", gotDomains, wantDomains)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("CertGroups() вернул %d групп, ожидалось %d: %+v", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i].Path != tc.want[i].Path {
					t.Errorf("группа %d: Path = %q, ожидался %q", i, got[i].Path, tc.want[i].Path)
				}
				if len(got[i].Domains) != len(tc.want[i].Domains) {
					t.Errorf("группа %d: Domains = %v, ожидалось %v", i, got[i].Domains, tc.want[i].Domains)
					continue
				}
				for j := range tc.want[i].Domains {
					if got[i].Domains[j] != tc.want[i].Domains[j] {
						t.Errorf("группа %d: Domains[%d] = %q, ожидался %q", i, j, got[i].Domains[j], tc.want[i].Domains[j])
					}
				}
			}
		})
	}
}

func TestSecretPathNormalization(t *testing.T) {
	cases := map[string]string{
		"":        "example.com",
		"/":       "example.com",
		"certs":   "certs/example.com",
		"certs/":  "certs/example.com",
		"/certs/": "certs/example.com",
	}

	for certPath, want := range cases {
		got := VaultConfig{CertPath: certPath}.SecretPath("example.com")
		if got != want {
			t.Errorf("certPath %q: SecretPath() = %q, ожидался %q", certPath, got, want)
		}
	}
}
