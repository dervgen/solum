package config

import (
	"os"
	"testing"
	"time"
)

type testConfig struct {
	Host    string        `env:"HOST" envDefault:"localhost"`
	Port    int           `env:"PORT" envDefault:"8080"`
	Debug   bool          `env:"DEBUG"`
	Timeout time.Duration `env:"TIMEOUT" envDefault:"5s"`
	DB      dbConfig
}

type dbConfig struct {
	DSN     string `env:"DB_DSN" envDefault:"postgres://localhost/test"`
	MaxConn int    `env:"DB_MAX_CONN" envDefault:"10"`
}

func TestLoadFromEnv(t *testing.T) {
	t.Setenv("APP_HOST", "0.0.0.0")
	t.Setenv("APP_PORT", "9090")
	t.Setenv("APP_DEBUG", "true")

	cfg, err := Load[testConfig]("APP_")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Host != "0.0.0.0" {
		t.Fatalf("expected Host '0.0.0.0', got %q", cfg.Host)
	}
	if cfg.Port != 9090 {
		t.Fatalf("expected Port 9090, got %d", cfg.Port)
	}
	if !cfg.Debug {
		t.Fatal("expected Debug true")
	}
}

func TestLoadDefaults(t *testing.T) {
	// Clear any env vars that might interfere.
	_ = os.Unsetenv("HOST")
	_ = os.Unsetenv("PORT")
	_ = os.Unsetenv("TIMEOUT")

	cfg, err := Load[testConfig]("")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Host != "localhost" {
		t.Fatalf("expected default Host 'localhost', got %q", cfg.Host)
	}
	if cfg.Port != 8080 {
		t.Fatalf("expected default Port 8080, got %d", cfg.Port)
	}
	if cfg.Timeout != 5*time.Second {
		t.Fatalf("expected default Timeout 5s, got %v", cfg.Timeout)
	}
}

func TestLoadNestedStruct(t *testing.T) {
	t.Setenv("DB_DSN", "postgres://prod/mydb")
	t.Setenv("DB_MAX_CONN", "25")

	cfg, err := Load[testConfig]("")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.DB.DSN != "postgres://prod/mydb" {
		t.Fatalf("expected DB.DSN 'postgres://prod/mydb', got %q", cfg.DB.DSN)
	}
	if cfg.DB.MaxConn != 25 {
		t.Fatalf("expected DB.MaxConn 25, got %d", cfg.DB.MaxConn)
	}
}

func TestLoadWithPrefix(t *testing.T) {
	t.Setenv("SVC_HOST", "10.0.0.1")
	t.Setenv("SVC_PORT", "3000")

	cfg, err := Load[testConfig]("SVC_")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Host != "10.0.0.1" {
		t.Fatalf("expected Host '10.0.0.1', got %q", cfg.Host)
	}
	if cfg.Port != 3000 {
		t.Fatalf("expected Port 3000, got %d", cfg.Port)
	}
}

type fileTestConfig struct {
	Host string `env:"HOST" yaml:"host"`
	Port int    `env:"PORT" yaml:"port"`
}

func TestLoadWithFile(t *testing.T) {
	// Create a temp YAML config file.
	tmpFile, err := os.CreateTemp("", "config-*.yaml")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	_, _ = tmpFile.WriteString("host: filehost\nport: 7777\n")
	_ = tmpFile.Close()

	cfg, err := Load[fileTestConfig]("NOPREFIX_", WithFile(tmpFile.Name()))
	if err != nil {
		t.Fatalf("Load with file failed: %v", err)
	}
	// File values are used when env vars are not set and no envDefault.
	if cfg.Host != "filehost" {
		t.Fatalf("expected Host 'filehost' from file, got %q", cfg.Host)
	}
	if cfg.Port != 7777 {
		t.Fatalf("expected Port 7777 from file, got %d", cfg.Port)
	}
}

func TestLoadObservabilityConfigPProf(t *testing.T) {
	t.Setenv("OBS_PPROF_ENABLED", "true")
	t.Setenv("OBS_PPROF_ADDR", "127.0.0.1:18081")

	cfg, err := Load[ObservabilityConfig]("OBS_")
	if err != nil {
		t.Fatalf("Load ObservabilityConfig failed: %v", err)
	}
	if !cfg.PProf.Enabled || cfg.PProf.Addr != "127.0.0.1:18081" || cfg.PProf.AllowNonLoopback {
		t.Fatalf("unexpected PProf config: %+v", cfg.PProf)
	}
}
