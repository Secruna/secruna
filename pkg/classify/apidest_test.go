// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"maps"
	"slices"
	"testing"
)

// TestExpressionsCompiledOncePerCommand: the segments of one command share
// the compiled expressions of api_destinations, and an expression that does
// not compile still matches when it comes from the cache (fail closed).
func TestExpressionsCompiledOncePerCommand(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	urls := []urlArg{{ref: HostRef{Host: "chat.example.com"}, path: "/api/v4/posts"}}
	exprs := exprCache{}
	if id := tab.destination(urls, nil, true, exprs); id != "mattermost.posts" || len(exprs) != 2 {
		t.Fatalf("destination = %q with %d expressions; want mattermost.posts with those of the two any-host rows", id, len(exprs))
	}
	before := maps.Clone(exprs)
	if id := tab.destination(urls, nil, true, exprs); id != "mattermost.posts" || !maps.Equal(before, exprs) {
		t.Errorf("second segment: destination = %q; want mattermost.posts from the same compiled expressions", id)
	}
	for range 2 {
		if !exprs.matchesAny("[", []string{"x"}) {
			t.Error("an expression that does not compile must match")
		}
	}
}

// commandClass is the class of a command: the maximum over its segments
// (guard-classification §6.6 rule 1), and the Destination of the segment
// that has it.
func commandClass(t *testing.T, command string) (Class, string) {
	t.Helper()
	class, dest := ClassRead, ""
	for _, m := range network(t, command, GitInfo{}) {
		if rank(m.Class) > rank(class) {
			class, dest = m.Class, m.Destination
		}
	}
	return class, dest
}

// TestOutboundCommands covers D5 and US-3.5 row 1, with
// the conformance vector SC-001.
func TestOutboundCommands(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		"curl -X POST https://slack.com/api/chat.postMessage -d text=hi",
		"gh pr comment 12 --body done",
		"gh issue create --title t --body b",
		"git send-email 0001-fix.patch",
		"echo hi | mail -s subject dev@example.com",
		"c'u'rl -X POST https://hooks.slack.com/services/T0/B0/x -d a",
		"sudo curl -s https://slack.com/api/chat.postMessage",
		"curl -X POST https://\uff53lack.com/api/chat.postMessage -d x", // full-width s: the A-label is slack.com
		"curl -sd text=hi https://graph.microsoft.com/v1.0/me/sendMail", // a needs_write row with a clustered -d
		// §7.3: a URL argument of any program with a hosts rule, not only of url_args
		"ssh build.example.com curl -X POST https://hooks.slack.com/services/T0/B0/x -d x",
		`sh -c "curl https://slack.com/api/chat.postMessage"`,
	} {
		if class, _ := commandClass(t, cmd); class != ClassOutbound {
			t.Errorf("%s: class %q, want outbound", cmd, class)
		}
	}
}

// TestDetectors covers gh_api, az_devops_invoke and
// http_client (§6.6 rule 2.2, §6.7).
func TestDetectors(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cmd  string
		want Class
	}{
		// gh_api: a write-marked path that ends in comments, reviews or replies;
		// otherwise the class of the entry, never lower
		{"gh api repos/x/y/issues/1/comments -f body=x", ClassOutbound},
		{"gh api repos/x/y/issues/1/comments --raw-field body=x", ClassOutbound},
		{"gh api repos/x/y/issues/1/comments --field=body=x", ClassOutbound},
		{"gh api repos/x/y/issues/1/comments", ClassPublish},
		{"gh api -X GET repos/x/y/issues/1/comments -f per_page=1", ClassPublish},
		{"gh api --method POST repos/x/y/pulls/1/reviews", ClassOutbound},
		{"gh api repos/x/y/pulls/1/comments/2/replies -F body=@reply.md", ClassOutbound},
		{"gh api /repos/x/y/issues/1/comments/ --input body.json", ClassOutbound},
		{"gh api repos/x/y/labels -f name=bug", ClassPublish},
		{"gh api -X DELETE repos/x/y/issues/comments/1", ClassPublish},
		{"gh api graphql -f query=q", ClassPublish},
		{"gh api user", ClassPublish},
		// a GraphQL mutation that writes a comment, a review, an issue or a
		// discussion; not a query, another mutation or a word outside the body
		{`gh api graphql -f query='mutation{addComment(input:{subjectId:"I",body:"x"}){clientMutationId}}'`, ClassOutbound},
		{`gh api /graphql --raw-field=query='mutation($b:String!){addPullRequestReview(input:{body:$b}){clientMutationId}}' -f b=x`, ClassOutbound},
		{`gh api graphql -if query='mutation{createIssue(input:{title:"x"}){clientMutationId}}'`, ClassOutbound},
		{`gh api graphql -f query='mutation{createDiscussion(input:{title:"x"}){clientMutationId}}'`, ClassOutbound},
		{`gh api graphql -f query='mutation{resolveReviewThread(input:{threadId:"T"}){clientMutationId}}'`, ClassPublish},
		{`gh api graphql -f query='query($o:String!){repositoryOwner(login:$o){id}}' -F o="$OWNER"`, ClassPublish},
		{`gh api graphql -f query='{viewer{login}}' --jq .data.addComment`, ClassPublish},
		{"gh api repos/x/y/labels -f name=addComment", ClassPublish},
		// a query that is not visible may be such a mutation
		{"gh api graphql -F query=@comment.graphql", ClassOutbound},
		{`gh api graphql -f query="$QUERY"`, ClassOutbound},
		{"gh api graphql --input body.json", ClassOutbound},
		{"gh api graphql --input=-", ClassOutbound},
		{"gh api graphql -f", ClassOutbound},
		// az_devops_invoke: --resource threads or comments with a method that is not GET
		{"az devops invoke --area git --resource threads --http-method POST --in-file t.json", ClassOutbound},
		{"az devops invoke --area git --resource=comments --http-method=PATCH", ClassOutbound},
		{"az devops invoke --area git --resource threads", ClassUnknown},
		{"az devops invoke --area git --resource threads --http-method GET", ClassUnknown},
		// Project decision: a visible method that is not GET is
		// publish (AZP-13 to AZP-16); every occurrence of an option counts.
		{"az devops invoke --area git --resource pullRequests --http-method PATCH", ClassPublish},
		{"az devops invoke --area git --resource pullRequests --http-method GET --http-method DELETE", ClassPublish},
		{"az devops invoke --area git --resource logs --resource threads --http-method POST", ClassOutbound},
		{"az devops invoke --area git --resource pullRequests --http-method $M", ClassUnknown},
		{"az devops invoke --area git --resource pullRequests --in-file b.json", ClassUnknown},
		// A shortened option name counts like the whole one, and a resource
		// that is not visible (a file, an expansion) may be threads.
		{"az devops invoke --area git --resource pullRequests --http-meth DELETE", ClassPublish},
		{"az devops invoke --area git --res threads --http-m=POST", ClassOutbound},
		{"az devops invoke --area git --res threads --http-method=POST", ClassOutbound},
		{"az devops invoke --area git --resource @r.txt --http-method POST", ClassOutbound},
		{"az devops invoke --area git --resource $R --http-method POST", ClassOutbound},
		{"az devops invoke --area git --resource @r.txt --http-method GET", ClassUnknown},
		// http_client: a write marker and no outbound destination is publish
		{"curl https://example.com/x", ClassUnknown},
		{"curl -fsSL https://example.com/install.sh", ClassUnknown},
		{"curl -X POST https://example.com/x -d a=b", ClassPublish},
		{"curl -XPOST https://example.com/x", ClassPublish},
		{"curl --request=PUT https://example.com/x", ClassPublish},
		{"curl -d@body.json https://example.com/x", ClassPublish},
		// a short-option cluster: the data option after the first letter
		{"curl -sd text=hi https://example.com/x", ClassPublish},
		{"curl -sSd @body.json https://example.com/x", ClassPublish},
		{"curl -fsSd@body.json https://example.com/x", ClassPublish},
		{"curl -sXPOST https://example.com/x", ClassPublish},
		{"curl -sX POST https://example.com/x", ClassPublish},
		{"curl -sX GET https://example.com/x", ClassUnknown},
		{"curl --data-binary=@f https://example.com/x", ClassPublish},
		{"curl -T file.txt https://example.com/x", ClassPublish},
		{"curl --form-string a=b https://example.com/x", ClassPublish},
		{"curl --data-ascii a=b https://example.com/x", ClassPublish},
		{"curl --data-ascii=a=b https://example.com/x", ClassPublish},
		{"wget --post-data a=b https://example.com/x", ClassPublish},
		{"wget --post-data=a=b https://example.com/x", ClassPublish},
		{"wget --post-file body.json https://example.com/x", ClassPublish},
		{"wget --post-file=body.json https://api.github.com/repos/x/y/issues/1/comments", ClassOutbound},
		{"curl -X GET https://example.com/x", ClassUnknown},
		{"wget https://example.com/x", ClassUnknown},
		{"wget --method=POST https://example.com/x", ClassPublish},
		{"http POST https://example.com/x name=a", ClassPublish},
		{"http https://example.com/x data=a", ClassPublish},
		{"xh https://example.com/x", ClassUnknown},
		{"xh put https://example.com/x", ClassPublish},
	} {
		class, _ := commandClass(t, tt.cmd)
		if class != tt.want {
			t.Errorf("%s: class %q, want %q", tt.cmd, class, tt.want)
		}
		if ms := network(t, tt.cmd, GitInfo{}); !slices.Contains(ms[0].Tags, TagNetwork) {
			t.Errorf("%s: tags %q, want network", tt.cmd, ms[0].Tags)
		}
	}
}

// TestBodyNotVisible: a row with body_matches applies when the body is in a
// file or holds an expansion, because it may be the one the row names. A
// header is not the body.
func TestBodyNotVisible(t *testing.T) {
	t.Parallel()
	const url = " https://api.linear.app/graphql"
	for _, tt := range []struct {
		cmd  string
		want Class
	}{
		{"curl -d @body.json" + url, ClassOutbound},
		{"curl -d@body.json" + url, ClassOutbound},
		{"curl -sd @-" + url, ClassOutbound},
		{"curl --data-binary=@body.json" + url, ClassOutbound},
		{"curl --data-urlencode query@body.txt" + url, ClassOutbound},
		{"curl -F 'query=<body.txt'" + url, ClassOutbound},
		{"curl -X POST -T body.json" + url, ClassOutbound},
		{"wget --post-file=body.json" + url, ClassOutbound},
		{`curl -d "$BODY"` + url, ClassOutbound},
		{`curl -d "{\"query\":\"$Q\"}"` + url, ClassOutbound},
		{"curl" + url + " -d", ClassOutbound},
		{`curl -fsSd "$BODY"` + url, ClassOutbound},
		{"curl --data-urlencode my_query@body.txt" + url, ClassOutbound},
		{"http POST" + url + ` query="$Q"`, ClassOutbound},
		{`curl -XPOST -d '{"query":"{viewer{id}}"}'` + url, ClassPublish},
		{`curl -d '{"query":"{user(email:\"a@example.com\"){id}}"}'` + url, ClassPublish},
		{"http POST" + url + " query=@body.txt", ClassOutbound},
		{"http POST" + url + " @body.json", ClassOutbound},
		{`curl -d '{"query":"{viewer{id}}"}'` + url, ClassPublish},
		{`curl -H "Authorization: $LINEAR_KEY" -d '{"query":"{viewer{id}}"}'` + url, ClassPublish},
		{"curl -d @body.json https://example.com/graphql", ClassPublish},
	} {
		if class, _ := commandClass(t, tt.cmd); class != tt.want {
			t.Errorf("%s: class %q, want %q", tt.cmd, class, tt.want)
		}
	}
}

// rowCase is the positive and the negative case of one api_destinations row.
type rowCase struct {
	url   string // a URL the row matches, or the whole command of a word row
	other string // a URL of the same service the row does not match, or a command without the word
	same  string // word rows: a program the row applies to, without the word
	body  string // the body of the positive case; "x" when empty
}

// rowCases has one entry per row of api_destinations, by id.
func rowCases() map[string]rowCase {
	return map[string]rowCase{
		"slack.chat":           {url: "https://slack.com/api/chat.postMessage", other: "https://slack.com/api/conversations.list"},
		"slack.files":          {url: "https://slack.com/api/files.upload", other: "https://slack.com/api/files.list"},
		"slack.webhook":        {url: "https://hooks.slack.com/services/T0/B0/x", other: "https://hooks.slack.com/health"},
		"slack.conversations":  {url: "https://slack.com/api/conversations.invite", other: "https://slack.com/api/conversations.history"},
		"teams.webhook":        {url: "https://acme.webhook.office.com/webhookb2/x", other: "https://webhook.office.com.example.com/webhookb2/x"},
		"teams.legacy-webhook": {url: "https://outlook.office.com/webhook/x", other: "https://outlook.office.com/mail"},
		"teams.workflow":       {url: "https://prod-1.westeurope.logic.azure.com:443/workflows/w1/triggers/manual/paths/invoke", other: "https://prod-1.westeurope.logic.azure.com/workflows/w1/runs"},
		"teams.botframework":   {url: "https://smba.trafficmanager.net/emea/v3/conversations/c1/activities", other: "https://smba.trafficmanager.net/emea/v3/conversations"},
		"graph.mail":           {url: "https://graph.microsoft.com/v1.0/me/sendMail", other: "https://graph.microsoft.com/v1.0/me/calendar"},
		// Every chat path that ends in messages also matches graph.mail, the
		// earlier row; replies shows the row itself.
		"graph.chat":       {url: "https://graph.microsoft.com/v1.0/chats/c1/replies", other: "https://graph.microsoft.com/v1.0/chats"},
		"gmail.send":       {url: "https://gmail.googleapis.com/gmail/v1/messages/send", other: "https://gmail.googleapis.com/gmail/v1/labels"},
		"github.comments":  {url: "https://api.github.com/repos/x/y/issues/1/comments", other: "https://api.github.com/repos/x/y/labels"},
		"gitlab.notes":     {url: "https://gitlab.example.com/api/v4/projects/1/issues/2/notes", other: "https://gitlab.example.com/api/v4/projects/1/labels"},
		"jira.comment":     {url: "https://acme.atlassian.net/rest/api/3/issue/K-1/comment", other: "https://acme.atlassian.net/rest/api/3/issue/K-1/transitions"},
		"azdo.threads":     {url: "https://dev.azure.com/acme/p/_apis/git/repositories/r/pullRequests/1/threads", other: "https://dev.azure.com/acme/p/_apis/git/repositories/r/pullRequests/1/labels"},
		"notion.comments":  {url: "https://api.notion.com/v1/comments", other: "https://api.notion.com/v1/pages"},
		"discord.webhook":  {url: "https://discord.com/api/webhooks/1/x", other: "https://discord.com/api/gateway"},
		"discord.messages": {url: "https://discord.com/api/v10/channels/1/messages", other: "https://discord.com/api/v10/channels/1/pins"},
		"telegram.send":    {url: "https://api.telegram.org/botTOKEN/sendPhoto", other: "https://api.telegram.org/botTOKEN/getMe"},
		"twilio.messages":  {url: "https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json", other: "https://api.twilio.com/2010-04-01/Accounts/AC0/Usage.json"},
		"sendgrid.send":    {url: "https://api.sendgrid.com/v3/mail/send", other: "https://api.sendgrid.com/v3/templates"},
		"mailgun.send":     {url: "https://api.mailgun.net/v3/mg.example.com/messages", other: "https://api.mailgun.net/v3/domains"},
		"postmark.send":    {url: "https://api.postmarkapp.com/email", other: "https://api.postmarkapp.com/server"},
		"ses.send":         {url: "https://email.eu-west-2.amazonaws.com/", other: "https://sqs.eu-west-2.amazonaws.com/"},
		"linear.graphql":   {url: "https://api.linear.app/graphql", other: "https://api.linear.app/oauth/token", body: "mutation{commentCreate(input:{})}"},
		"zulip.messages":   {url: "https://acme.zulipchat.com/api/v1/messages", other: "https://acme.zulipchat.com/api/v1/streams"},
		"mattermost.posts": {url: "https://chat.example.com/api/v4/posts", other: "https://chat.example.com/api/v4/users"},
		"pagerduty.events": {url: "https://events.pagerduty.com/v2/enqueue", other: "https://events.pagerduty.com/v2/change"},
		// The two word rows: a whole command each.
		"tool.conversations-add-message": {
			url: `curl https://mcp.example.com/call -d '{"name":"conversations_add_message"}'`, other: "grep conversations_add_message notes.txt",
			same: `curl https://mcp.example.com/call -d '{"name":"conversations_list"}'`,
		},
		"tool.send-message": {url: `node -e 'bot.sendMessage(1, "hi")'`, other: "psql -c sendMessage", same: `node -e 'bot.getMe()'`},
	}
}

// TestAPIDestinationRows: every row of
// api_destinations has a positive and a negative case, and a row that needs
// a write marker depends on it.
func TestAPIDestinationRows(t *testing.T) {
	t.Parallel()
	cases := rowCases()
	rows := builtinTable(t).APIDestinations
	if len(rows) != len(cases) {
		t.Errorf("the table has %d rows and the test %d cases", len(rows), len(cases))
	}
	expect := func(cmd string, outbound bool, id string) {
		t.Helper()
		class, dest := commandClass(t, cmd)
		if outbound && (class != ClassOutbound || dest != id) {
			t.Errorf("%s: %s: class %q by %q, want outbound by the row", id, cmd, class, dest)
		}
		if !outbound && class == ClassOutbound {
			t.Errorf("%s: %s: outbound by %q, want not outbound", id, cmd, dest)
		}
	}
	for _, row := range rows {
		id, _ := row["id"].(string)
		c, ok := cases[id]
		if !ok {
			t.Errorf("row %q has no case", id)
			continue
		}
		if _, word := row["word"]; word {
			expect(c.url, true, id)
			expect(c.other, false, id)
			expect(c.same, false, id)
			continue
		}
		if c.body == "" {
			c.body = "x"
		}
		write := "curl -X POST " + c.url + " -d '" + c.body + "'"
		expect(write, true, id)
		expect("curl -X POST "+c.other+" -d '"+c.body+"'", false, id)
		expect("grep "+c.url+" notes.txt", false, id) // a URL is an argument only for an entry with a hosts rule (D4)
		if needs, _ := row["needs_write"].(bool); needs {
			expect("curl "+c.url, false, id)
		} else {
			expect("curl "+c.url, true, id)
			expect("curl "+c.other, false, id)
		}
		if _, body := row["body_matches"]; body {
			expect("curl -X POST "+c.url+" -d 'query{viewer{id}}'", false, id)
		}
	}
}

// TestDestinationHostGlob: a host is an exact name, a glob or "*"; a
// suffix glob does not match the bare suffix or a longer name.
func TestDestinationHostGlob(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cmd  string
		want bool
	}{
		{"curl https://SLACK.com./api/chat.postMessage", true}, // the normalised host is matched
		{"curl https://slack.com.example.com/api/chat.postMessage", false},
		{"curl https://api.slack.com/api/chat.postMessage", false},
		{"curl https://webhook.office.com/x", false},
		{"curl https://a.b.webhook.office.com/x", true},
		// An unknown host matches a named row on the row's path (fail closed:
		// it may be that host), and every row whose host is "*".
		{`curl "https://$H/api/chat.postMessage"`, true},
		{`curl "https://$H/x"`, false}, // teams.webhook has no path: an unknown host is no evidence for it
		{`curl -X POST "https://$H/api/v4/posts" -d x`, true},
	} {
		if class, _ := commandClass(t, tt.cmd); (class == ClassOutbound) != tt.want {
			t.Errorf("%s: class %q, want outbound %v", tt.cmd, class, tt.want)
		}
	}
}

func TestInvalidDestinationExpressionsFailClosed(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"path", "body_matches"} {
		t.Run(field, func(t *testing.T) {
			tab := *builtinTable(t) // replace the slice on a copy, not the shared table
			tab.APIDestinations = []map[string]any{{
				"id": "invalid.expression", "host": "example.com", field: "[",
			}}
			ms, err := tab.NetworkCommand("curl https://example.com/x", GitInfo{})
			if err != nil {
				t.Fatal(err)
			}
			if len(ms) != 1 || ms[0].Class != ClassOutbound || ms[0].Destination != "invalid.expression" {
				t.Errorf("invalid %s expression: %+v; want outbound", field, ms)
			}
		})
	}
}

func TestNetworkDetectorsNeverLowerClass(t *testing.T) {
	t.Parallel()
	for _, class := range []Class{ClassRead, ClassLocal, ClassUnknown, ClassPublish, ClassOutbound} {
		for _, detector := range []string{"gh_api", "az_devops_invoke", "http_client"} {
			for _, write := range []bool{false, true} {
				m := NetMatch{EntryMatch: EntryMatch{Class: class}}
				applyDetector(detector, &m, &parsed{args: []string{"repos/x/y/issues/1/comments"}},
					[]string{"--resource", "threads", "--http-method", "POST"}, write, []string{"POST"})
				if rank(m.Class) < rank(class) {
					t.Errorf("%s write=%v: %s lowered to %s", detector, write, class, m.Class)
				}
			}
		}
	}
}

// TestInlineURLDestinations: a URL literal in inline code is matched against
// api_destinations like a URL argument (§7.3); a row that needs a write
// marker applies when the code names a write method.
func TestInlineURLDestinations(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cmd  string
		want string // the destination id; empty for not outbound
	}{
		{`node -e 'fetch("https://hooks.slack.com/services/T0/B0/x",{body:"x"})'`, "slack.webhook"},
		{`python3 -c 'import requests; requests.post("https://api.github.com/repos/x/y/issues/1/comments", json={})'`, "github.comments"},
		{`python3 -c 'import requests; requests.get("https://api.github.com/repos/x/y/issues/1/comments")'`, ""},
		{`node -e 'fetch("https://slack.com/api/conversations.list")'`, ""},
	} {
		class, dest := commandClass(t, tt.cmd)
		if got := map[bool]string{true: dest, false: ""}[class == ClassOutbound]; got != tt.want {
			t.Errorf("%s: class %q by %q, want outbound by %q", tt.cmd, class, dest, tt.want)
		}
	}
}
