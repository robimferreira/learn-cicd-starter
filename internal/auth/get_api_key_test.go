package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	const malformed = "malformed authorization header"

	tests := map[string]struct {
		input      http.Header
		want       string
		wantErr    error  // compared with errors.Is
		wantErrMsg string // for the error that has no exported variable
	}{
		"simple":         {input: http.Header{"Authorization": {"ApiKey abc123"}}, want: "abc123"},
		"no header":      {input: http.Header{}, wantErr: ErrNoAuthHeaderIncluded},
		"empty header":   {input: http.Header{"Authorization": {""}}, wantErr: ErrNoAuthHeaderIncluded},
		"wrong scheme":   {input: http.Header{"Authorization": {"Bearer abc123"}}, wantErrMsg: malformed},
		"lowercase name": {input: http.Header{"Authorization": {"apikey abc123"}}, wantErrMsg: malformed},
		"no key":         {input: http.Header{"Authorization": {"ApiKey"}}, wantErrMsg: malformed},
		"no scheme":      {input: http.Header{"Authorization": {"abc123"}}, wantErrMsg: malformed},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := GetAPIKey(tc.input)

			if tc.wantErrMsg != "" {
				if err == nil || err.Error() != tc.wantErrMsg {
					t.Fatalf("expected error: %q, got: %v", tc.wantErrMsg, err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error: %v, got: %v", tc.wantErr, err)
			}

			if got != tc.want {
				t.Fatalf("expected: %#v, got: %#v", tc.want, got)
			}
		})
	}
}
