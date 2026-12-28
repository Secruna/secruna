// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const (
	hookPackage   = "internal/guard/hook"
	clientPackage = "internal/controlclient"
)

// approverPath is every function (or type) of the production code that names a part of the hook's way to Control.
// Rule R4 judges imports, so it holds for the whole hook package; this list holds for single functions. The way starts
// in approverRoute, which builds the client, and in Resolver.approver, which calls it; both serve only an Ask that a
// rule routes to approvers.
func approverPath() map[string][]string {
	return map[string][]string{
		// The factory: made in package cli, handed over by main, called by approverRoute.
		"OpenApprovals": {"internal/cli.HookApprovals"},
		"HookApprovals": {"cmd/secruna.main"},
		"approvals":     {hookPackage + ".MainWith", hookPackage + ".approverRoute", hookPackage + ".pipeline", hookPackage + ".pipelineInputs"},
		// The client: set by approverRoute, called by approver.
		"Approvals":     {hookPackage + ".Resolver", hookPackage + ".approver", hookPackage + ".approverRoute"},
		"approver":      {hookPackage + ".ask"},
		"approverRoute": {hookPackage + ".runPipeline"},
	}
}

// Only the functions that handle an approver-routed Ask reach the approvals client: no other function of the
// production code names the factory, the client or the two functions that use them.
func TestOnlyTheApproverRouteReachesTheApprovalsClient(t *testing.T) {
	t.Parallel()

	if diff := cmp.Diff(approverPath(), approverMentions(t, productionSources(t))); diff != "" {
		t.Errorf("functions that name the approvals client (-allowed +found):\n%s", diff)
	}
}

// Negative controls: a second way to the client in any function, and a listed way that is gone, change the result.
func TestApproverRouteCheckCanFail(t *testing.T) {
	t.Parallel()

	const (
		ask      = hookPackage + "/ask.go"
		pipeline = hookPackage + "/pipeline.go"
	)

	sources := productionSources(t)

	for name, tc := range map[string]struct{ file, old, replacement, key, found string }{
		"the local Ask calls the client": {
			ask, "\tmsg.StaleHours = req.StaleHours\n", "\tr.Approvals(ctx, ApprovalQuery{})\n", "Approvals", hookPackage + ".local",
		},
		"the client under another name": {
			ask, "\tmsg.StaleHours = req.StaleHours\n", "\tcall := r.Approvals\n\tcall(ctx, ApprovalQuery{})\n", "Approvals", hookPackage + ".local",
		},
		"the local Ask takes the approver path": {
			ask, "\tmsg.StaleHours = req.StaleHours\n", "\tr.approver(ctx, req, session, msg, \"release\")\n", "approver", hookPackage + ".local",
		},
		"another function builds a client": {
			pipeline, "\tspawnSync(ctx, syncSpawn{\n", "\tin.approvals(ctx, home, in.version)\n\tspawnSync(ctx, syncSpawn{\n", "approvals", hookPackage + ".startSync",
		},
		"a package variable holds the factory": {
			"internal/cli/zz.go", "", "package cli\n\nvar open = controlclient.OpenApprovals\n", "OpenApprovals", "internal/cli.open",
		},
		"a client without the factory": {
			"internal/cli/zz.go", "", "package cli\n\nfunc direct() { controlclient.Approvals{}.Resolve(nil, q) }\n", "Approvals", "internal/cli.direct",
		},
		"the call of the route is gone": {
			pipeline, "\t\tapproverRoute(ctx, &r, &req, d, inv.Home, in, stamp)\n", "", "approverRoute", "",
		},
	} {
		changed := maps.Clone(sources)
		changed[tc.file] = strings.Replace(sources[tc.file], tc.old, tc.replacement, 1)

		if changed[tc.file] == sources[tc.file] {
			t.Errorf("%s: the control did not alter %s", name, tc.file)

			continue
		}

		got := approverMentions(t, changed)[tc.key]
		if tc.found == "" && len(got) != 0 || tc.found != "" && !slices.Contains(got, tc.found) {
			t.Errorf("%s: %s is named by %q, want the change found (%q)", name, tc.key, got, tc.found)
		}
	}
}

// productionSources returns the non-test Go files of the module's own packages by slash path. The device client is left
// out: it defines the names.
func productionSources(t *testing.T) map[string]string {
	t.Helper()

	root := os.DirFS("../../..")
	sources := map[string]string{}

	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := fs.WalkDir(root, dir, func(name string, e fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case e.IsDir() && (e.Name() == "testdata" || name == clientPackage):
				return fs.SkipDir
			case e.IsDir() || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go"):
				return nil
			}

			data, err := fs.ReadFile(root, name)
			sources[name] = string(data)

			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	return sources
}

// approverMentions returns, for each name of approverPath, the sorted functions, types and package variables whose
// declaration uses it as an identifier. The name of a declared function is not a use of it. Lower-case names are looked
// up in the hook package only; elsewhere they cannot mean the hook's.
func approverMentions(t *testing.T, sources map[string]string) map[string][]string {
	t.Helper()

	names, found := approverPath(), map[string][]string{}

	for file, text := range sources {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, text, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}

		dir := path.Dir(file)
		visit := func(owner string, node ast.Node) {
			ast.Inspect(node, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok || names[id.Name] == nil || !id.IsExported() && dir != hookPackage {
					return true
				}

				if where := dir + "." + owner; !slices.Contains(found[id.Name], where) {
					found[id.Name] = append(found[id.Name], where)
				}

				return true
			})
		}

		for _, decl := range parsed.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				visit(decl.Name.Name, decl.Type)

				if decl.Body != nil {
					visit(decl.Name.Name, decl.Body)
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						visit(spec.Name.Name, spec.Type)
					case *ast.ValueSpec:
						visit(spec.Names[0].Name, spec)
					}
				}
			}
		}
	}

	for _, where := range found {
		slices.Sort(where)
	}

	return found
}
