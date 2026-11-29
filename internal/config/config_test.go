package config

import "testing"

func TestExposeDevTokens(t *testing.T) {
	for _, tt := range []struct {
		env   string
		email bool
		want  bool
	}{
		{env: "development", want: true},
		{env: "development", email: true},
		{env: "production"},
		{env: "production", email: true},
	} {
		cfg := Config{
			App:   AppConfig{Environment: tt.env},
			Email: EmailConfig{Enabled: tt.email},
		}
		if got := cfg.ExposeDevTokens(); got != tt.want {
			t.Errorf("ExposeDevTokens() = %t with env %q and email enabled %t; want %t", got, tt.env, tt.email, tt.want)
		}
	}
}
