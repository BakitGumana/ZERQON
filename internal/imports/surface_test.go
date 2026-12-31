package imports

import (
	"strings"
	"testing"
)

func TestLoadCurlKeepsCredentialsOutOfEndpoints(t *testing.T) {
	file := "curl 'https://app.test/api/users?token=s3cr3t&page=1' \\\n  -H 'Authorization: Bearer abc.def' \\\n  -b 'sid=42' ;\n" +
		"curl -XPUT https://app.test/api/items -d $'{\"n\":\"it\\'s\"}' -x http://proxy.test:8080\n" +
		"curl 'https://cdn.other.test/x.js' -H 'Cookie: other=1'\n"
	s, err := Load([]byte(file), "app.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Endpoints, "|"); got != "GET /api/users (params: page, token)|PUT /api/items" {
		t.Fatalf("endpoints: %s", got)
	}
	if s.Skipped != 1 || s.Cookie != "sid=42" || s.Bearer != "abc.def" {
		t.Fatalf("%+v", s)
	}
}

func TestCurlShellQuoting(t *testing.T) {
	q, err := ParseCurl(`curl "https://a.test/x" -H "X-Q: say \"hi\"" --data-raw $'a\u0021\nb' -d 'c=d'`)
	if err != nil {
		t.Fatal(err)
	}
	if q.Headers["X-Q"] != `say "hi"` || q.Body != "a!\nb&c=d" || q.Method != "POST" {
		t.Fatalf("%+v", q)
	}
}

func TestLoadSpecsAndHAR(t *testing.T) {
	for name, tc := range map[string][2]string{
		"yaml relative server": {"openapi: 3.0.0\nservers: [{url: /v1}]\npaths:\n  /users/{id}:\n    get:\n      summary: One user\n      responses:\n        200: {description: ok}\n", "GET /v1/users/{id} - One user"},
		"swagger 2":            {`{"swagger":"2.0","host":"app.test","basePath":"/v2","paths":{"/a":{"post":{}}}}`, "POST /v2/a"},
		"har":                  {`{"log":{"entries":[{"request":{"method":"GET","url":"https://app.test/h","headers":[]}}]}}`, "GET /h"},
	} {
		s, err := Load([]byte(tc[0]), "https://app.test")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s.Endpoints[0] != tc[1] {
			t.Errorf("%s: %q, want %q", name, s.Endpoints[0], tc[1])
		}
	}
	if _, err := Load([]byte(`curl https://other.test/`), "app.test"); err == nil {
		t.Error("a file with nothing for the target must be refused")
	}
}
