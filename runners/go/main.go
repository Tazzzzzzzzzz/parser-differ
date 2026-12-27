// Runs Go JWT libraries over the test cases. Protocol: see runners/README.md.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwa"
	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
)

type job struct {
	Secret string
	Alg    string
	Cases  []struct{ ID, Token string }
}

type result struct {
	OK     bool   `json:"ok"`
	Claims string `json:"claims,omitempty"`
	Error  string `json:"error,omitempty"`
}

type output struct {
	Parser  string            `json:"parser"`
	Mode    string            `json:"mode"`
	Lang    string            `json:"lang"`
	Version string            `json:"version"`
	Typed   bool              `json:"typed"`
	Results map[string]result `json:"results"`
}

// appClaims is how most Go services read a token: a struct, not a map. Struct fields
// are matched to JSON names without regard to case, which a map is not.
type appClaims struct {
	Role string `json:"role,omitempty"`
	jwt.RegisteredClaims
}

func run(parse func(string) (any, error), token string) (r result) {
	defer func() {
		if p := recover(); p != nil {
			r = result{Error: fmt.Sprintf("PANIC: %.180v", p)}
		}
	}()
	claims, err := parse(token)
	if err != nil {
		return result{Error: fmt.Sprintf("%.200s", err.Error())}
	}
	encoded, err := json.Marshal(claims)
	if err != nil {
		return result{Error: fmt.Sprintf("claims not serialisable: %.150s", err.Error())}
	}
	return result{OK: true, Claims: string(encoded)}
}

func version(module string) string {
	info, _ := debug.ReadBuildInfo()
	for _, dep := range info.Deps {
		if dep.Path == module {
			return dep.Version[1:]
		}
	}
	return "unknown"
}

func main() {
	var j job
	if err := json.NewDecoder(os.Stdin).Decode(&j); err != nil {
		panic(err)
	}
	key := []byte(j.Secret)
	keyFunc := func(*jwt.Token) (any, error) { return key, nil }
	methods := jwt.WithValidMethods([]string{j.Alg})

	parsers := []struct {
		name, mode, module string
		typed              bool
		parse              func(string) (any, error)
	}{
		{"golang-jwt", "verify", "github.com/golang-jwt/jwt/v5", false, func(t string) (any, error) {
			claims := jwt.MapClaims{}
			_, err := jwt.ParseWithClaims(t, claims, keyFunc, methods)
			return claims, err
		}},
		{"golang-jwt (struct)", "verify", "github.com/golang-jwt/jwt/v5", true, func(t string) (any, error) {
			claims := &appClaims{}
			_, err := jwt.ParseWithClaims(t, claims, keyFunc, methods)
			return claims, err
		}},
		{"go-jose", "verify", "github.com/go-jose/go-jose/v4", false, func(t string) (any, error) {
			parsed, err := josejwt.ParseSigned(t, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(j.Alg)})
			if err != nil {
				return nil, err
			}
			claims, registered := map[string]any{}, josejwt.Claims{}
			if err := parsed.Claims(key, &claims, &registered); err != nil {
				return nil, err
			}
			return claims, registered.ValidateWithLeeway(josejwt.Expected{Time: time.Now()}, 0)
		}},
		{"jwx", "verify", "github.com/lestrrat-go/jwx/v3", false, func(t string) (any, error) {
			alg, ok := jwa.LookupSignatureAlgorithm(j.Alg)
			if !ok {
				return nil, fmt.Errorf("unknown algorithm")
			}
			return jwxjwt.Parse([]byte(t), jwxjwt.WithKey(alg, key))
		}},
		{"golang-jwt", "decode", "github.com/golang-jwt/jwt/v5", false, func(t string) (any, error) {
			claims := jwt.MapClaims{}
			_, _, err := jwt.NewParser().ParseUnverified(t, claims)
			return claims, err
		}},
	}

	var out []output
	for _, p := range parsers {
		o := output{p.name, p.mode, "go", version(p.module), p.typed, map[string]result{}}
		for _, c := range j.Cases {
			o.Results[c.ID] = run(p.parse, c.Token)
		}
		out = append(out, o)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		panic(err)
	}
}
