package enumeratejavascript

import (
	"encoding/json"
	"testing"

	"github.com/Method-Security/webscan/generated/go/enumerate"
)

func assertJSONKeys(t *testing.T, value map[string]any, expected ...string) {
	t.Helper()
	if len(value) != len(expected) {
		t.Fatalf("expected keys %v, got %v", expected, value)
	}
	for _, key := range expected {
		if _, exists := value[key]; !exists {
			t.Fatalf("expected key %q in %v", key, value)
		}
	}
}

func TestJavascriptSignalShape(t *testing.T) {
	exampleValue := "open"
	report := enumerate.EnumerateJavascriptReport{
		Config: &enumerate.EnumerateJavascriptConfig{Targets: []string{"https://app.example.com"}},
		Result: &enumerate.EnumerateJavascriptResult{
			Targets: []string{"https://app.example.com"},
			WebApplications: []*enumerate.JavascriptApplicationDetails{{
				BaseUrl: "https://app.example.com",
				Bundles: &enumerate.JavascriptBundleDetails{
					Local:  []*enumerate.JavascriptArtifact{{Url: "https://app.example.com/main.js", Kind: enumerate.JavascriptArtifactKindEntry, SizeBytes: 1234}},
					Remote: []*enumerate.JavascriptArtifact{{Url: "https://cdn.example.net/chunk.js", Kind: enumerate.JavascriptArtifactKindChunk, SizeBytes: 456}},
				},
				Endpoints: []*enumerate.JavascriptEndpoint{{
					Path:      "/api/orders/{orderId}",
					SourceUrl: "https://app.example.com/main.js",
					PathParams: []*enumerate.JavascriptEndpointParam{{
						Name:         "orderId",
						ExampleValue: &exampleValue,
					}},
					QueryParams: []*enumerate.JavascriptEndpointParam{{
						Name:         "status",
						ExampleValue: &exampleValue,
					}},
					BodyParams: []*enumerate.JavascriptEndpointParam{{Name: "limit"}},
				}},
				Secrets: []*enumerate.JavascriptSecret{{Kind: "api-key", SourceUrl: "https://app.example.com/main.js"}},
			}},
		},
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var signal map[string]any
	if err := json.Unmarshal(encoded, &signal); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}

	assertJSONKeys(t, signal, "config", "result")
	result := signal["result"].(map[string]any)
	assertJSONKeys(t, result, "targets", "webApplications")
	application := result["webApplications"].([]any)[0].(map[string]any)
	assertJSONKeys(t, application, "baseUrl", "bundles", "endpoints", "secrets")
	bundles := application["bundles"].(map[string]any)
	assertJSONKeys(t, bundles, "local", "remote")
	artifact := bundles["local"].([]any)[0].(map[string]any)
	assertJSONKeys(t, artifact, "url", "kind", "sizeBytes")
	endpoint := application["endpoints"].([]any)[0].(map[string]any)
	assertJSONKeys(t, endpoint, "path", "pathParams", "queryParams", "bodyParams", "sourceUrl")
	pathParam := endpoint["pathParams"].([]any)[0].(map[string]any)
	assertJSONKeys(t, pathParam, "name", "exampleValue")
	queryParam := endpoint["queryParams"].([]any)[0].(map[string]any)
	assertJSONKeys(t, queryParam, "name", "exampleValue")
	bodyParam := endpoint["bodyParams"].([]any)[0].(map[string]any)
	assertJSONKeys(t, bodyParam, "name")
	secret := application["secrets"].([]any)[0].(map[string]any)
	assertJSONKeys(t, secret, "kind", "sourceUrl")
}

// owners is the single application the collector tests enqueue against.
var owners = []string{"https://app.example.com"}

// The budget is documented as run-wide, so an explicit target must draw on it too.
func TestCollectorSpendsBudgetOnTargets(t *testing.T) {
	c := testCollector(2)

	if !c.spend() || !c.spend() {
		t.Fatalf("expected the first two retrievals to be allowed")
	}
	if c.spend() {
		t.Fatalf("expected the third retrieval to be refused")
	}
	if c.remaining != 0 {
		t.Fatalf("expected the budget to be spent, got %d", c.remaining)
	}
}

func TestCollectorBudgetIsUnlimitedWhenUnset(t *testing.T) {
	c := testCollector(0)
	for range 50 {
		if !c.spend() {
			t.Fatalf("expected an unset budget to allow every retrieval")
		}
	}
}

// A target another stage already claimed must not be charged, or the budget is spent twice on one
// URL and later targets are dropped for no retrieval.
func TestCollectorDoesNotChargeForAnAlreadyClaimedTarget(t *testing.T) {
	c := testCollector(3)

	// A page target claims the bundle it references.
	c.enqueue("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry, owners)
	before := c.remaining

	// The same bundle named explicitly as a target is already claimed, so it costs nothing.
	if c.claim("https://app.example.com/main.js") {
		t.Fatalf("expected the bundle to be claimed already")
	}
	if c.remaining != before {
		t.Fatalf("expected no budget to be spent on an already-claimed target, got %d", c.remaining)
	}
}

// A target the budget refuses must not stay claimed, or the run records it as handled.
func TestCollectorReleasesATargetTheBudgetRefuses(t *testing.T) {
	c := testCollector(1)
	c.remaining = 0

	if !c.claim("https://app.example.com/main.js") {
		t.Fatalf("expected a fresh claim to succeed")
	}
	if c.spend() {
		t.Fatalf("expected an exhausted budget to refuse")
	}
	delete(c.claimed, "https://app.example.com/main.js")
	if len(c.claimed) != 0 {
		t.Fatalf("expected the refused target to be released, got %v", c.claimed)
	}
}

func testCollector(maxArtifacts int) *collector {
	return newCollector(enumerate.EnumerateJavascriptConfig{Targets: []string{"https://app.example.com"}, MaxArtifacts: maxArtifacts, Timeout: 1})
}

// Pages share entry bundles, so a bundle named by several pages must be queued once.
func TestCollectorQueuesEachBundleOnce(t *testing.T) {
	c := testCollector(0)

	c.enqueue("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry, owners)
	c.enqueue("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry, owners)
	c.enqueue("https://app.example.com/vendor.js", enumerate.JavascriptArtifactKindEntry, owners)

	if len(c.pendingBundles()) != 2 {
		t.Fatalf("expected 2 queued bundles, got %d", len(c.pendingBundles()))
	}
	if len(c.errors) != 0 {
		t.Fatalf("expected a repeated reference to be quiet, got %v", c.errors)
	}
}

// A URL dropped by the budget must not stay claimed, or the run would record it as handled.
func TestCollectorReleasesArtifactsDroppedByTheBudget(t *testing.T) {
	c := testCollector(1)
	for _, u := range []string{"https://app.example.com/a.js", "https://app.example.com/b.js", "https://app.example.com/c.js"} {
		c.enqueue(u, enumerate.JavascriptArtifactKindChunk, owners)
	}

	c.drainQueue(t.Context(), reportFailures)

	if len(c.claimed) != 1 {
		t.Fatalf("expected only the retrieved URL to stay claimed, got %d: %v", len(c.claimed), c.claimed)
	}
	if c.remaining != 0 {
		t.Fatalf("expected the budget to be spent, got %d", c.remaining)
	}
	budget := 0
	for _, e := range c.errors {
		if len(e) > 0 && (e[len(e)-len("max-artifacts reached"):] == "max-artifacts reached") {
			budget++
		}
	}
	if budget != 1 {
		t.Fatalf("expected one budget error, got %v", c.errors)
	}
}

// A budget message survives even when individual retrieval failures are suppressed, or
// --fetch-source-maps could retrieve nothing and still exit clean.
func TestCollectorReportsBudgetEvenWhenFailuresAreQuiet(t *testing.T) {
	c := testCollector(1)
	c.remaining = 0
	c.enqueue("https://app.example.com/main.js.map", enumerate.JavascriptArtifactKindSourceMap, owners)

	c.drainQueue(t.Context(), quietFailures)

	if len(c.errors) != 1 {
		t.Fatalf("expected the budget skip to be reported, got %v", c.errors)
	}
}

// An exhausted budget reports what it skipped rather than failing silently.
func TestCollectorReportsSkippedArtifactsWhenBudgetIsExhausted(t *testing.T) {
	c := testCollector(1)
	c.remaining = 0
	c.enqueue("https://app.example.com/a.js", enumerate.JavascriptArtifactKindChunk, owners)

	c.drainQueue(t.Context(), reportFailures)

	if len(c.errors) != 1 {
		t.Fatalf("expected a skip to be reported, got %v", c.errors)
	}
	if len(c.claimed) != 0 {
		t.Fatalf("expected nothing to stay claimed, got %v", c.claimed)
	}
}

// analyzed adds an artifact to the collector as if it had been retrieved and owned by each owner.
func (c *collector) analyzed(url string, kind enumerate.JavascriptArtifactKind, source string, owners []string) {
	c.addOwners(url, owners)
	c.record(&artifact{url: url, kind: kind, source: []byte(source)})
}

// A bundle the application's own host serves is a local asset; one another host serves is a remote
// asset of that same application, never a local asset of the host serving it.
func TestAnalyzeSplitsBundlesByWhoServesThem(t *testing.T) {
	c := testCollector(0)
	app := []string{"https://app.example.com"}
	c.addOwners("https://app.example.com", app)
	c.record(&artifact{url: "https://app.example.com", isPage: true})
	c.analyzed("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry, `const a=1;`, app)
	c.analyzed("https://cdn.vendor.net/vendor.js", enumerate.JavascriptArtifactKindEntry, `const b=2;`, app)
	c.analyzed("https://cdn.vendor.net/44.chunk.js", enumerate.JavascriptArtifactKindChunk, `const d=3;`, app)

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	if len(result.applications) != 1 {
		t.Fatalf("expected one application, got %d", len(result.applications))
	}

	application := result.applications[0]
	if application.BaseUrl != "https://app.example.com" {
		t.Fatalf("expected the application that loaded the bundles, got %s", application.BaseUrl)
	}
	if len(application.Bundles.Local) != 1 || application.Bundles.Local[0].Url != "https://app.example.com/main.js" {
		t.Fatalf("expected only the same-host bundle to be local, got %v", application.Bundles.Local)
	}
	if len(application.Bundles.Remote) != 2 {
		t.Fatalf("expected the CDN bundle and its chunk to be remote assets, got %v", application.Bundles.Remote)
	}
}

func TestAnalyzeProjectsBundleProvenanceFromCollectorState(t *testing.T) {
	c := testCollector(0)
	c.addOwners("https://app.example.com/main.js", []string{"https://app.example.com"})
	c.record(&artifact{
		url:         "https://app.example.com/main.js",
		kind:        enumerate.JavascriptArtifactKindEntry,
		sizeBytes:   1234,
		contentType: "application/javascript",
		source:      []byte(`fetch("/api/orders")`),
	})

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	application := result.applications[0]
	bundle := application.Bundles.Local[0]
	if bundle.Url != "https://app.example.com/main.js" || bundle.Kind != enumerate.JavascriptArtifactKindEntry || bundle.SizeBytes != 1234 {
		t.Fatalf("expected bundle provenance to survive, got %+v", bundle)
	}
}

func TestAnalyzeExtensionlessScriptWithoutReportingAWebFile(t *testing.T) {
	c := testCollector(0)
	owner := []string{"https://app.example.com"}
	c.analyzed("https://cdn.vendor.net/scripts/loader?version=1", enumerate.JavascriptArtifactKindEntry,
		`fetch("/api/orders")`, owner)

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	if len(result.applications) != 1 {
		t.Fatalf("expected one application, got %d", len(result.applications))
	}
	application := result.applications[0]
	if application.Bundles != nil {
		t.Fatalf("extensionless script must not be reported as a file, got %+v", application.Bundles)
	}
	if len(application.Endpoints) != 1 || application.Endpoints[0].Path != "/api/orders" {
		t.Fatalf("expected to retain endpoints analyzed from the script, got %+v", application.Endpoints)
	}
}

func TestSignalArtifactsRequireFileEnding(t *testing.T) {
	artifacts := []*artifact{
		{url: "https://cdn.example.com/main.js?cache=1"},
		{url: "https://cdn.example.com/main.js.map"},
		{url: "https://cdn.example.com/scripts/loader"},
		{url: "https://cdn.example.com/main.js/"},
		{url: "https://cdn.example.com/index.html"},
		{url: "https://cdn.example.com/.htaccess"},
	}
	got := signalArtifacts(artifacts)
	if len(got) != 3 {
		t.Fatalf("expected three file-shaped artifacts, got %+v", got)
	}
	for _, expected := range []string{
		"https://cdn.example.com/main.js?cache=1",
		"https://cdn.example.com/main.js.map",
		"https://cdn.example.com/.htaccess",
	} {
		found := false
		for _, artifact := range got {
			found = found || artifact.Url == expected
		}
		if !found {
			t.Fatalf("expected %s in %+v", expected, got)
		}
	}
}

func TestHasFileEndingMatchesOntologyDefinition(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"https://example.com/main.js?x=1", true},
		{"https://example.com/main.js;v=1", true},
		{"https://example.com/.htaccess", true},
		{"https://example.com/main.js/", false},
		{"https://example.com/loader", false},
		{"https://example.com/.html", false},
		{"https://example.com/main%2Ejs", false},
		{"https://example.com/loader;v.js", false},
		{"https://example.com/file.123", false},
		{"https://example.com/file.js_more", false},
		{"/relative.js", false},
		{"https://example.com:99999/main.js", false},
	}
	for _, test := range tests {
		t.Run(test.url, func(t *testing.T) {
			if got := hasFileEnding(test.url); got != test.want {
				t.Fatalf("hasFileEnding(%q) = %t, want %t", test.url, got, test.want)
			}
		})
	}
}

// A bundle a CDN serves to two applications belongs to both, rather than to whichever reached it first.
func TestAnalyzeReportsASharedBundleUnderEveryApplication(t *testing.T) {
	c := testCollector(0)
	c.analyzed("https://cdn.vendor.net/shared.js", enumerate.JavascriptArtifactKindEntry, `const a=1;`,
		[]string{"https://one.example.com", "https://two.example.com"})

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	if len(result.applications) != 2 {
		t.Fatalf("expected both applications, got %d", len(result.applications))
	}
	for _, application := range result.applications {
		if len(application.Bundles.Remote) != 1 {
			t.Fatalf("expected %s to hold the shared bundle remotely, got %v", application.BaseUrl, application.Bundles)
		}
	}
}

// A root-relative path resolves against the application that loaded the bundle, so it sits under it.
func TestAnalyzeRootsRelativePathsAgainstTheOwningApplication(t *testing.T) {
	c := testCollector(0)
	c.analyzed("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry,
		`fetch("/serviceapi/v1/User/Read");`, []string{"https://app.example.com"})

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	if len(result.applications) != 1 {
		t.Fatalf("expected the one application, got %d", len(result.applications))
	}
	application := result.applications[0]
	if application.BaseUrl != "https://app.example.com" {
		t.Fatalf("expected the owning application, got %s", application.BaseUrl)
	}
	if len(application.Endpoints) != 1 || application.Endpoints[0].Path != "/serviceapi/v1/User/Read" {
		t.Fatalf("expected the endpoint under the owning application, got %v", application.Endpoints)
	}
}

func TestAnalyzeIgnoresRelativePathsInAVendorScript(t *testing.T) {
	scripts := func(c *collector) {
		app := []string{"https://app.example.com"}
		c.analyzed("https://cdn.vendor.net/sdk.js", enumerate.JavascriptArtifactKindEntry,
			`fetch("/consent/v2/collect");fetch("https://app.example.com/api/v1/orders.json");`, app)
		c.analyzed("https://static.example.com/app.js", enumerate.JavascriptArtifactKindEntry,
			`fetch("/api/v1/users");`, app)
	}
	paths := func(c *collector) map[string]bool {
		out := map[string]bool{}
		for _, application := range c.analyze(enumerate.EnumerateJavascriptConfig{}).applications {
			if application.BaseUrl != "https://app.example.com" {
				continue
			}
			for _, endpoint := range application.Endpoints {
				out[endpoint.Path] = true
			}
		}
		return out
	}

	scoped := testCollector(0)
	scoped.config.ScopeDomains = []string{"app.example.com"}
	scripts(scoped)
	got := paths(scoped)
	if got["/consent/v2/collect"] {
		t.Fatalf("expected the vendor script's relative path to be dropped, got %v", got)
	}
	if !got["/api/v1/orders.json"] || !got["/api/v1/users"] {
		t.Fatalf("expected the vendor's absolute in-scope URL and the first-party CDN path, got %v", got)
	}

	unscoped := testCollector(0)
	scripts(unscoped)
	if got := paths(unscoped); !got["/consent/v2/collect"] {
		t.Fatalf("expected an unscoped run to keep every script's paths, got %v", got)
	}
}

func TestAnalyzeAttachesPathParamExamplesAcrossRootRelativeAndAbsoluteSiblings(t *testing.T) {
	c := testCollector(0)
	c.analyzed("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry,
		`const env = { apiUrl: "https://app.example.com/api" };`+
			`const routes = ["/api/orders/:orderId", "https://app.example.com/api/orders/12"];`,
		[]string{"https://app.example.com"})

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	if len(result.applications) != 1 {
		t.Fatalf("expected one application, got %d", len(result.applications))
	}

	for _, endpoint := range result.applications[0].Endpoints {
		if endpoint.Path != "/api/orders/{orderId}" {
			continue
		}
		if len(endpoint.PathParams) != 1 || endpoint.PathParams[0].ExampleValue == nil || *endpoint.PathParams[0].ExampleValue != "12" {
			t.Fatalf("expected the absolute sibling to provide orderId=12, got %v", endpoint.PathParams)
		}
		return
	}
	t.Fatalf("expected the rooted path template, got %v", result.applications[0].Endpoints)
}

// A bundle calling an API on a sibling host names an application of its own, rather than filing the
// endpoint under whichever application happened to load the bundle.
func TestAnalyzeFilesEndpointsUnderTheHostServingThem(t *testing.T) {
	c := testCollector(0)
	c.config.ScopeDomains = []string{"example.com"}
	c.analyzed("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry,
		`const env={serviceApiEndpoint:"https://app.example.com/serviceapi/v1"};`+
			`fetch("https://api.example.com/v1/User/Read");fetch("https://api.example.com/v1/Order/List");`,
		[]string{"https://app.example.com"})

	result := c.analyze(enumerate.EnumerateJavascriptConfig{})
	byBase := map[string]*enumerate.JavascriptApplicationDetails{}
	for _, application := range result.applications {
		byBase[application.BaseUrl] = application
	}

	if loader := byBase["https://app.example.com"]; loader == nil || len(loader.Endpoints) != 0 {
		t.Fatalf("expected the loading application to hold the bundle but not the endpoint, got %v", loader)
	}
	serving := byBase["https://api.example.com"]
	if serving == nil || len(serving.Endpoints) != 2 {
		t.Fatalf("expected the serving host to hold the endpoint, got %v", serving)
	}
	if serving.Bundles != nil {
		t.Fatalf("expected the serving host to serve no bundles of its own, got %v", serving.Bundles)
	}
}

// An absolute link to an unrelated host is not an endpoint of anything being scanned, so it must not
// stand up an application of its own.
func TestAnalyzeDropsUnscopedEndpoints(t *testing.T) {
	c := newCollector(enumerate.EnumerateJavascriptConfig{
		Targets:      []string{"https://app.example.com"},
		ScopeDomains: []string{"partner.example"},
	})
	c.analyzed("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry,
		`const env={serviceApiEndpoint:"https://app.example.com/serviceapi/v1"};`+
			`fetch("https://facebook.com/nasa/share");fetch("https://api.example.com/v1/User/Read");`,
		[]string{"https://app.example.com"})

	result := c.analyze(enumerate.EnumerateJavascriptConfig{
		Targets:      []string{"https://app.example.com"},
		ScopeDomains: []string{"partner.example"},
	})
	for _, application := range result.applications {
		if application.BaseUrl == "https://facebook.com" {
			t.Fatalf("expected an unrelated host to be dropped, got %v", application)
		}
	}
}

// A base on a sibling host the operator also targeted must still root the relative literals that
// hang off it, the same way an absolute URL to that host is kept.
func TestAnalyzeRootsAgainstABaseOnAnotherTargetedHost(t *testing.T) {
	config := enumerate.EnumerateJavascriptConfig{
		Targets: []string{"https://app.example.com", "https://api.example.com"},
	}
	c := newCollector(config)
	c.analyzed("https://app.example.com/main.js", enumerate.JavascriptArtifactKindEntry,
		`const env={serviceApiEndpoint:"https://api.example.com/v1"};`+
			`class S{read(u){return this.dataService.getRequest("User/Read?userId="+u)}}`,
		[]string{"https://app.example.com"})

	result := c.analyze(config)
	if len(result.unrooted) != 0 {
		t.Fatalf("expected the literal to root against the targeted sibling, got %v", result.unrooted)
	}
	for _, application := range result.applications {
		if application.BaseUrl != "https://api.example.com" {
			continue
		}
		if len(application.Endpoints) != 1 || application.Endpoints[0].Path != "/v1/User/Read" {
			t.Fatalf("expected the rooted path under the serving host, got %v", application.Endpoints)
		}
		return
	}
	t.Fatalf("expected an application for the serving host, got %v", result.applications)
}

func TestAnalyzeDoesNotGuessASeededBaseForAnUnlinkedPath(t *testing.T) {
	config := enumerate.EnumerateJavascriptConfig{
		Targets:      []string{"https://www.example.com"},
		ScopeDomains: []string{"example.com", "partner.example"},
	}
	c := newCollector(config)
	c.analyzed("https://www.example.com/app.js", enumerate.JavascriptArtifactKindEntry,
		`const env={gatewayUrl:"https://api.partner.example/gateway"};`+
			`class A{lookup(q){return this.dataService.getRequest("services/LookupService.php?func=Find&"+q)}}`+
			`fetch("https://facebook.com/example/share");`,
		[]string{"https://www.example.com"})

	result := c.analyze(config)
	byBase := map[string]*enumerate.JavascriptApplicationDetails{}
	for _, application := range result.applications {
		byBase[application.BaseUrl] = application
	}
	if _, exists := byBase["https://facebook.com"]; exists {
		t.Fatalf("expected an unseeded host to be dropped, got %v", byBase["https://facebook.com"])
	}
	serving := byBase["https://api.partner.example"]
	if serving == nil || !hasEndpointPath(serving, "/gateway") {
		t.Fatalf("expected the seeded base literal to be kept, got %v", serving)
	}
	if hasEndpointPath(serving, "/gateway/services/LookupService.php") {
		t.Fatalf("expected the unlinked path not to be guessed onto the seeded base, got %v", serving.Endpoints)
	}
}

func hasEndpointPath(application *enumerate.JavascriptApplicationDetails, path string) bool {
	for _, endpoint := range application.Endpoints {
		if endpoint.Path == path {
			return true
		}
	}
	return false
}

func TestAnalyzeDropsAnUnseededDomainBase(t *testing.T) {
	config := enumerate.EnumerateJavascriptConfig{
		Targets:      []string{"https://www.example.com"},
		ScopeDomains: []string{"example.com"},
	}
	c := newCollector(config)
	c.analyzed("https://www.example.com/app.js", enumerate.JavascriptArtifactKindEntry,
		`const env={gatewayUrl:"https://api.partner.example/gateway"};`+
			`class A{lookup(q){return this.dataService.getRequest("services/LookupService.php?func=Find&"+q)}}`,
		[]string{"https://www.example.com"})

	for _, application := range c.analyze(config).applications {
		if application.BaseUrl == "https://api.partner.example" {
			t.Fatalf("expected no application on the unseeded host, got %v", application)
		}
	}
}

func TestAnalyzeFilesAConcatenatedPathUnderItsSeededBaseNotTheLoader(t *testing.T) {
	source := `var A={init:function(){var t=null!=CFG.gatewayUrl?CFG.gatewayUrl:"https://svc.partner.example/gateway";` +
		`this.lookupUrl=t+"/services/LookupService.php?func=Find&"}};`
	for _, scoped := range []bool{false, true} {
		config := enumerate.EnumerateJavascriptConfig{
			Targets:      []string{"https://www.example.com"},
			ScopeDomains: []string{"example.com"},
		}
		if scoped {
			config.ScopeDomains = append(config.ScopeDomains, "partner.example")
		}
		c := newCollector(config)
		c.analyzed("https://www.example.com/app.js", enumerate.JavascriptArtifactKindEntry, source, []string{"https://www.example.com"})

		byBase := map[string]*enumerate.JavascriptApplicationDetails{}
		for _, application := range c.analyze(config).applications {
			byBase[application.BaseUrl] = application
		}
		if loader := byBase["https://www.example.com"]; loader != nil && len(loader.Endpoints) != 0 {
			t.Fatalf("scoped=%v: expected nothing filed under the loading host, got %v", scoped, loader.Endpoints)
		}
		serving := byBase["https://svc.partner.example"]
		if scoped && (serving == nil || !hasEndpointPath(serving, "/gateway/services/LookupService.php")) {
			t.Fatalf("expected the lookup service under the seeded base, got %v", serving)
		}
		if !scoped && serving != nil {
			t.Fatalf("expected the unseeded base to be dropped, got %v", serving)
		}
	}
}
