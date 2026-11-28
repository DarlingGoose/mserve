package mserve

import (
	"context"
	"net/http"
	"testing"
)

func TestGenerateOpenAPIMergesMethodsAndQuery(t *testing.T) {
	doc, err := GenerateOpenAPI(&Server{ServiceName: "test"}, []Endpoint{
		{Path: "/courses/{course_id}", Methods: []string{http.MethodGet}, Request: Request{
			Params: map[string]ROption{"course_id": {Required: true, Type: "integer"}},
			Query:  map[string]ROption{"limit": {Type: "integer"}, "published": {Type: "boolean", Required: true}},
		}, Responses: []Response{{Status: http.StatusOK}}},
		{Path: "/courses/{course_id}", Methods: []string{http.MethodDelete}, Request: Request{
			Params: map[string]ROption{"course_id": {Required: true}},
		}, Responses: []Response{{Status: http.StatusNoContent}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := doc.Paths.Value("/courses/{course_id}")
	if path == nil || path.Get == nil || path.Delete == nil {
		t.Fatal("shared path lost an HTTP method")
	}
	found := false
	for _, parameter := range path.Get.Parameters {
		if parameter.Value.Name == "limit" && parameter.Value.In == "query" && parameter.Value.Schema.Value.Type.Is("integer") {
			found = true
		}
	}
	if !found {
		t.Fatal("GET limit query parameter missing or mistyped")
	}
	for _, parameter := range path.Get.Parameters {
		switch parameter.Value.Name {
		case "course_id":
			if !parameter.Value.Schema.Value.Type.Is("integer") || !parameter.Value.Required {
				t.Fatal("course_id path parameter should be a required integer")
			}
		case "published":
			if !parameter.Value.Schema.Value.Type.Is("boolean") || !parameter.Value.Required {
				t.Fatal("published query parameter should be a required boolean")
			}
		}
	}
}

func TestAddEndpointsUsesDistinctDefaultOperationNames(t *testing.T) {
	server := NewServer("test", nil, nil, nil, SSLConfig{})
	handler := func(http.ResponseWriter, *http.Request) {}
	get := &Endpoint{Path: "/courses", Methods: []string{http.MethodGet}, Handler: handler, Access: AccessPolicy{Public: true}}
	deleteEndpoint := &Endpoint{Path: "/courses", Methods: []string{http.MethodDelete}, Handler: handler, Access: AccessPolicy{Public: true}}
	if err := server.AddEndpoints(context.Background(), get, deleteEndpoint); err != nil {
		t.Fatal(err)
	}
	if get.Name == "" || deleteEndpoint.Name == "" || get.Name == deleteEndpoint.Name {
		t.Fatalf("default operation names should be distinct: GET %q, DELETE %q", get.Name, deleteEndpoint.Name)
	}
}

func TestSanitizeSchemaName(t *testing.T) {
	if got := sanitizeSchemaName("Page[main.Item]"); got != "Page_main.Item_" {
		t.Fatalf("sanitizeSchemaName() = %q", got)
	}
}
