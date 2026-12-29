package vfs

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	expectedGoldenSchemaVersion = "1.0.0"
	expectedGoldenContractID    = "DERVGEN-RFC-0169-RESOURCE-URI-GOLDEN-VECTORS"
	expectedGoldenRFCID         = "0169"
	expectedGoldenValidCount    = 32
	expectedGoldenInvalidCount  = 40
)

type resourceURIGoldenSuite struct {
	SchemaVersion string                     `json:"schema_version"`
	ContractID    string                     `json:"contract_id"`
	RFCID         string                     `json:"rfc_id"`
	ValidCases    []resourceURIGoldenValid   `json:"valid_cases"`
	InvalidCases  []resourceURIGoldenInvalid `json:"invalid_cases"`
}

type resourceURIGoldenAST struct {
	Query     map[string]string `json:"query"`
	Scheme    string            `json:"scheme"`
	Profile   string            `json:"profile"`
	Container string            `json:"container"`
	Path      string            `json:"path"`
	Revision  string            `json:"revision"`
	Fragment  string            `json:"fragment"`
}

type resourceURIGoldenValid struct {
	ID        string               `json:"id"`
	Input     string               `json:"input"`
	AST       resourceURIGoldenAST `json:"ast"`
	Canonical string               `json:"canonical"`
	Parent    string               `json:"parent"`
	Basename  string               `json:"basename"`
	Redacted  string               `json:"redacted"`
}

type resourceURIGoldenInvalid struct {
	ID        string `json:"id"`
	Input     string `json:"input"`
	ErrorCode string `json:"error_code"`
	Invariant string `json:"invariant"`
}

var goldenErrorCodeMap = map[string]error{
	"INVALID_URI":          ErrInvalidURI,
	"UNSUPPORTED_SCHEME":   ErrUnsupportedScheme,
	"EMBEDDED_CREDENTIALS": ErrEmbeddedCredentials,
	"INVALID_PROFILE":      ErrInvalidProfile,
	"PROFILE_NOT_ALLOWED":  ErrProfileNotAllowed,
	"PATH_TRAVERSAL":       ErrPathTraversal,
	"INVALID_FRAGMENT":     ErrInvalidFragment,
	"ENCODED_TRAVERSAL":    ErrEncodedTraversal,
	"CONTROL_CHAR":         ErrControlChar,
	"INVALID_SELECTOR":     ErrInvalidSelector,
	"MISSING_CONTAINER":    ErrMissingContainer,
	"INVALID_CONTAINER":    ErrInvalidContainer,
}

func loadResourceURIGoldenSuite(t *testing.T) resourceURIGoldenSuite {
	t.Helper()

	goldenPath := filepath.Join("testdata", "resource_uri_vectors.v1.json")
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden vector file %q: %v", goldenPath, err)
	}

	var suite resourceURIGoldenSuite
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&suite); err != nil {
		t.Fatalf("decode golden vector JSON %q: %v", goldenPath, err)
	}
	if dec.More() {
		t.Fatalf("unexpected trailing JSON data in %q", goldenPath)
	}

	if suite.SchemaVersion != expectedGoldenSchemaVersion {
		t.Fatalf("golden schema_version=%q, want %q", suite.SchemaVersion, expectedGoldenSchemaVersion)
	}
	if suite.ContractID != expectedGoldenContractID {
		t.Fatalf("golden contract_id=%q, want %q", suite.ContractID, expectedGoldenContractID)
	}
	if suite.RFCID != expectedGoldenRFCID {
		t.Fatalf("golden rfc_id=%q, want %q", suite.RFCID, expectedGoldenRFCID)
	}
	if len(suite.ValidCases) != expectedGoldenValidCount {
		t.Fatalf("expected %d valid golden vectors, got %d", expectedGoldenValidCount, len(suite.ValidCases))
	}
	if len(suite.InvalidCases) != expectedGoldenInvalidCount {
		t.Fatalf("expected %d invalid golden vectors, got %d", expectedGoldenInvalidCount, len(suite.InvalidCases))
	}
	return suite
}

func TestResourceURIGoldenValidVectorsV01ToV32(t *testing.T) {
	suite := loadResourceURIGoldenSuite(t)

	for _, tc := range suite.ValidCases {
		if tc.ID == "" {
			t.Fatalf("valid golden vector missing id for input %q", tc.Input)
		}
		t.Run(tc.ID, func(t *testing.T) {
			got, err := ParseResourceURI(tc.Input)
			if err != nil {
				t.Fatalf("ParseResourceURI(%q) unexpected error: %v", tc.Input, err)
			}
			if got.Scheme != tc.AST.Scheme || got.Profile != tc.AST.Profile || got.Container != tc.AST.Container ||
				got.Path != tc.AST.Path || got.Revision != tc.AST.Revision || got.Fragment != tc.AST.Fragment {
				t.Fatalf("AST mismatch:\n got=%+v\nwant=%+v", got, tc.AST)
			}
			wantQuery := tc.AST.Query
			if wantQuery == nil {
				wantQuery = map[string]string{}
			}
			if !reflect.DeepEqual(got.Query, wantQuery) {
				t.Fatalf("Query mismatch: got=%v want=%v", got.Query, wantQuery)
			}
			if got.Canonical() != tc.Canonical {
				t.Fatalf("Canonical mismatch: got=%q want=%q", got.Canonical(), tc.Canonical)
			}
			if got.Redact() != tc.Redacted {
				t.Fatalf("Redact mismatch: got=%q want=%q", got.Redact(), tc.Redacted)
			}
			parent, base, pErr := got.Parent()
			if pErr != nil {
				t.Fatalf("Parent() unexpected error: %v", pErr)
			}
			if parent != tc.Parent || base != tc.Basename {
				t.Fatalf("Parent mismatch: got=(%q, %q) want=(%q, %q)", parent, base, tc.Parent, tc.Basename)
			}
			reparsed, rErr := ParseResourceURI(got.Canonical())
			if rErr != nil {
				t.Fatalf("re-parse canonical %q failed: %v", got.Canonical(), rErr)
			}
			if reparsed.Canonical() != got.Canonical() {
				t.Fatalf("Canonical not idempotent: %q != %q", reparsed.Canonical(), got.Canonical())
			}
		})
	}
}

func TestResourceURIGoldenInvalidVectorsN01ToN40(t *testing.T) {
	suite := loadResourceURIGoldenSuite(t)

	for _, tc := range suite.InvalidCases {
		if tc.ID == "" {
			t.Fatalf("invalid golden vector missing id for input %q", tc.Input)
		}
		if tc.Invariant == "" {
			t.Fatalf("invalid golden vector %q missing invariant", tc.ID)
		}
		wantErr, ok := goldenErrorCodeMap[tc.ErrorCode]
		if !ok {
			t.Fatalf("invalid golden vector %q has unknown error_code %q", tc.ID, tc.ErrorCode)
		}
		t.Run(tc.ID, func(t *testing.T) {
			err := ValidateResourceURI(tc.Input)
			if err == nil {
				t.Fatalf("ValidateResourceURI(%q) expected error %v (%s), got nil", tc.Input, wantErr, tc.ErrorCode)
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("ValidateResourceURI(%q) error mismatch: got %v, want %v (%s)", tc.Input, err, wantErr, tc.ErrorCode)
			}
		})
	}
}

func TestResourceURI_EmbeddedCredentialsNeverEchoedInError(t *testing.T) {
	cases := []struct {
		uri    string
		secret string
	}{
		{"https://ghp_secret@host.example.com/path/asset.exr", "ghp_secret"},
		{"s3://@prod/user:topsecret@bucket/obj.exr", "topsecret"},
		{"s3://ak_leak:sk_leak@bucket/obj.exr", "sk_leak"},
	}
	for _, tc := range cases {
		_, err := ParseResourceURI(tc.uri)
		if !errors.Is(err, ErrEmbeddedCredentials) {
			t.Fatalf("ParseResourceURI(%q) err=%v, want ErrEmbeddedCredentials", tc.uri, err)
		}
		if strings.Contains(err.Error(), tc.secret) {
			t.Fatalf("ParseResourceURI(%q) leaked secret %q in error: %v", tc.uri, tc.secret, err)
		}
	}
}
