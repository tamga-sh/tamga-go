package tamga

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// The trust-anchor rule is documentation, but it is the documentation that
// decides whether an integrator ships a licence check an attacker can bypass:
// these tests keep the rule on the methods that fetch keys, and keep the old
// "just fetch the set again" advice from coming back.

func funcDoc(t *testing.T, file, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	for _, decl := range parsed.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name && fn.Doc != nil {
			return fn.Doc.Text()
		}
	}
	t.Fatalf("no documented func %s in %s", name, file)
	return ""
}

func TestKeyFetchingMethodsDocumentTheTrustAnchorRule(t *testing.T) {
	for _, name := range []string{"GetSigningKeySet", "ListSigningKeys"} {
		doc := strings.ToLower(funcDoc(t, "signing_key.go", name))
		for _, want := range []string{"trust anchor", "compiled into", "vendor"} {
			if !strings.Contains(doc, want) {
				t.Errorf("%s doc comment lacks %q", name, want)
			}
		}
	}
	doc := strings.ToLower(funcDoc(t, "signing_key.go", "GetSigningKeySet"))
	for _, want := range []string{"never merge", "rotation", "before rotating"} {
		if !strings.Contains(doc, want) {
			t.Errorf("GetSigningKeySet doc comment lacks %q", want)
		}
	}
}

func TestReadmeCarriesTheTrustAnchorRuleAndNotTheOldAdvice(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	readme := strings.ToLower(string(raw))
	for _, want := range []string{
		"trust anchor rule",
		"never merge",
		"compiled into its build",
		"secure integration checklist",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README lacks %q", want)
		}
	}
	for _, banned := range []string{
		"one call, cacheable for the life of the process",
		"stale key set: file names",
		"refresh it with",
		"reading the key set without the api",
	} {
		if strings.Contains(readme, banned) {
			t.Errorf("README still carries the pre-hardening advice %q", banned)
		}
	}
}

func TestSigningKeyDocsDoNotTellClientAppsToFetchKeysAgain(t *testing.T) {
	signing, err := os.ReadFile("signing_key.go")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	keySet, err := os.ReadFile("checkout_key_set.go")
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	for file, raw := range map[string][]byte{"signing_key.go": signing, "checkout_key_set.go": keySet} {
		text := strings.ToLower(string(raw))
		for _, banned := range []string{
			"refresh it with",
			"fetch the key set again ((*client).getsigningkeyset) or",
			"is the signal to call this again",
		} {
			if strings.Contains(text, banned) {
				t.Errorf("%s still carries the pre-hardening advice %q", file, banned)
			}
		}
	}
}
