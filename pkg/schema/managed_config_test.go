// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"encoding/xml"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestManagedConfigSchema(t *testing.T) {
	base := []byte(`{"control_url":"https://control.example.com","enrolment_token":"sce_` + strings.Repeat("0", 40) + `"}`)
	for _, tc := range []struct {
		name, key string
		value     any
		valid     bool
	}{
		{"minimal", "device_label", "", true},
		{"trailing slash", "control_url", "https://control.example.com/", true},
		{"port", "control_url", "https://control.example.com:8443", true},
		{"ipv6", "control_url", "https://[::1]:8443", true},
		{"http", "control_url", "http://control.example.com", false},
		{"path", "control_url", "https://control.example.com/api", false},
		{"query", "control_url", "https://control.example.com?", false},
		{"userinfo", "control_url", "https://alice@control.example.com", false},
		{"unknown", "extra", true, false},
		{"placeholder", "enrolment_token", "{{secret:enrolment-token:1}}", false},
		{"token alphabet", "enrolment_token", "sce_" + strings.Repeat("I", 40), false},
		{"label limit", "device_label", strings.Repeat("x", 257), false},
		{"user control", "asserted_user", "alice\n@example.com", false},
		{"user limit", "asserted_user", strings.Repeat("x", 255), false},
		{"clients", "guard_clients", []string{"claude-code", "cursor", "codex"}, true},
		{"no clients", "guard_clients", []string{}, true},
		{"duplicate clients accepted by loader", "guard_clients", []string{"cursor", "cursor"}, true},
		{"unknown client", "guard_clients", []string{"unknown"}, false},
		{"too many clients", "guard_clients", []string{"cursor", "cursor", "cursor", "cursor"}, false},
		{"logout", "allow_logout", false, true},
		{"logout type", "allow_logout", "false", false},
		{"lock type", "lock_settings", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate("managed-config-v1", withMember(t, base, tc.key, tc.value)); (err == nil) != tc.valid {
				t.Fatalf("valid = %v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
	for _, doc := range [][]byte{base, []byte(`{}`), []byte(`null`), []byte(`{"control_url":"https://control.example.com"}`)} {
		if err := Validate("managed-config-v1", doc); (err == nil) != reflect.DeepEqual(doc, base) {
			t.Fatalf("required keys: %v", err)
		}
	}
}

// TestManagedTemplates renders only synthetic values; no deployed file or credential is read.
func TestManagedTemplates(t *testing.T) {
	want := map[string]any{
		"control_url": "https://control.example.com", "enrolment_token": "sce_" + strings.Repeat("0", 40),
		"device_label": "{hostname}-{user}", "asserted_user": "alice@example.com",
		"guard_clients": []any{"claude-code", "cursor", "codex"}, "lock_settings": false, "allow_logout": true,
	}
	for _, name := range []string{"linux/managed.json", "macos/managed.json", "macos/jamf.mobileconfig", "macos/intune.mobileconfig", "windows/managed.reg"} {
		t.Run(name, func(t *testing.T) {
			raw := readFile(t, "../../integrations/mdm/"+name)
			rendered := strings.NewReplacer("{{secret:enrolment-token:1}}", want["enrolment_token"].(string),
				"{{asserted_user}}", "alice@example.com", "$EMAIL", "alice@example.com", "{{userprincipalname}}", "alice@example.com").Replace(string(raw))
			var doc map[string]any
			switch {
			case strings.HasSuffix(name, ".json"):
				if err := json.Unmarshal([]byte(rendered), &doc); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(name, ".mobileconfig"):
				var root plistNode
				if err := xml.Unmarshal([]byte(rendered), &root); err != nil {
					t.Fatal(err)
				}
				profile := plistValue(t, root.Children[0]).(map[string]any)
				doc = profile["PayloadContent"].([]any)[0].(map[string]any)
				if doc["PayloadType"] != "com.secruna.cli" {
					t.Fatal("wrong preferences domain")
				}
				for key := range doc {
					if strings.HasPrefix(key, "Payload") {
						delete(doc, key)
					}
				}
			default:
				doc = registryTemplate(t, rendered)
			}
			if !reflect.DeepEqual(doc, want) {
				t.Fatal("rendered configuration differs from the expected seven keys")
			}
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate("managed-config-v1", data); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type plistNode struct {
	XMLName  xml.Name
	Text     string      `xml:",chardata"`
	Children []plistNode `xml:",any"`
}

func plistValue(t *testing.T, n plistNode) any {
	t.Helper()
	switch n.XMLName.Local {
	case "dict":
		m := map[string]any{}
		for i := 0; i < len(n.Children); i += 2 {
			if i+1 == len(n.Children) || n.Children[i].XMLName.Local != "key" {
				t.Fatal("malformed plist dictionary")
			}
			m[n.Children[i].Text] = plistValue(t, n.Children[i+1])
		}
		return m
	case "array":
		a := []any{}
		for _, c := range n.Children {
			a = append(a, plistValue(t, c))
		}
		return a
	case "true", "false":
		return n.XMLName.Local == "true"
	case "string", "integer":
		return n.Text
	default:
		t.Fatalf("unexpected plist node %s", n.XMLName.Local)
		return nil
	}
}

func registryTemplate(t *testing.T, raw string) map[string]any {
	t.Helper()
	if !strings.Contains(raw, `[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Secruna\CLI]`) {
		t.Fatal("wrong policy key")
	}
	doc := map[string]any{}
	for line := range strings.Lines(raw) {
		if !strings.HasPrefix(line, `"`) {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		key, err := strconv.Unquote(k)
		if !ok || err != nil {
			t.Fatal("malformed registry value")
		}
		if strings.HasPrefix(v, "dword:") {
			if v != "dword:00000000" && v != "dword:00000001" {
				t.Fatal("invalid registry boolean")
			}
			doc[key] = v == "dword:00000001"
			continue
		}
		value, err := strconv.Unquote(v)
		if err != nil {
			t.Fatal("malformed registry string")
		}
		doc[key] = value
		if key == "guard_clients" {
			clients := []any{}
			for _, c := range strings.Split(value, ",") {
				clients = append(clients, c)
			}
			doc[key] = clients
		}
	}
	return doc
}
