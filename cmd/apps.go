package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/pkg/browser"
	"github.com/spf13/cobra"

	"github.com/contro1-hq/contro1-cli/internal/doctor"
	"github.com/contro1-hq/contro1-cli/internal/localipc"
	"github.com/contro1-hq/contro1-cli/internal/output"
	"github.com/contro1-hq/contro1-cli/internal/platforms"
)

/*
`contro1 apps enable` is the whole of "let this agent use company applications".

It exists because that used to be five steps across three tools, one of which
asked a person to copy a socket path out of another command's output, and two of
which failed silently when skipped. What happened instead was predictable: the
agent kept an older MCP entry pointing at the public API with no key, answered
401 to everything, and told its owner it was connected. The owner went looking
for a wrong address. Nothing in the system said which of the five steps was
missing, because nothing knew there were five.

The decision that matters is not automated. Allowing applications for a
connection is the owner's, it is made in Contro1 where they are already signed
in, and this command opens that page and waits rather than asking anybody to
paste a token into a terminal. Everything after it is mechanical and is done
here, previewed first, so a person reads four lines instead of running four
commands they will not remember.
*/

// runtimeStatus is the live answer from the agent's own endpoint. Asked through
// the broker rather than read from the mapping file, because the mapping is
// written at connect time and the mode changes afterwards.
type runtimeStatus struct {
	EndpointMode string `json:"endpoint_mode"`
	ModeLabel    string `json:"mode_label"`
	AgentID      string `json:"agent_id"`
}

func fetchRuntimeStatus(ctx context.Context, conn platforms.LocalConnection) (runtimeStatus, error) {
	var out runtimeStatus
	ep, err := localipc.ParseEndpoint(conn.Endpoint)
	if err != nil {
		return out, err
	}
	client := localipc.HTTPClient(ep, brokerServerPrincipal())
	req, err := http.NewRequestWithContext(ctx, "GET", localipc.BaseURL+"/api/centcom/v1/runtime/status", nil)
	if err != nil {
		return out, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, fmt.Errorf("could not reach this agent's Contro1 service: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("the Contro1 service answered %d for this agent", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, err
	}
	/*
	 * The credential description lives under `auth`. It was read from
	 * `credential` once, which decodes to an empty struct rather than an error,
	 * so a working service produced "did not report this connection's mode" and
	 * sent somebody looking for a broken broker. Both names are accepted now,
	 * and a shape that carries neither says so with what it did receive, which
	 * is the part that was missing.
	 */
	var body struct {
		Auth       *runtimeStatus `json:"auth"`
		Credential *runtimeStatus `json:"credential"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return out, fmt.Errorf("the Contro1 service answered something this version cannot read: %w", err)
	}
	for _, candidate := range []*runtimeStatus{body.Auth, body.Credential} {
		if candidate != nil && candidate.EndpointMode != "" {
			return *candidate, nil
		}
	}
	return out, fmt.Errorf("the Contro1 service did not report this connection's mode. It answered: %s", truncateForError(string(raw)))
}

// truncateForError keeps an unexpected body short enough to read and short
// enough not to paste a wall of JSON into somebody's terminal.
/*
appsEnableClosing is the last thing `contro1 apps enable` says.

WHY NOT ALWAYS "Try it". It used to end with "Done. Try it: ask Claude Code
to run a command that needs approval." on a computer where the approval hook
was not installed, so the try failed with nothing to show why. Connect
already names what is still missing instead of the try line; this says the
same thing the same way. remaining is what the platform still needs by hand;
mcpTodo was printed above as "Still to do", so it only holds back the try line.
optional follows a finished setup only, after the try line, as connect does.
*/
func appsEnableClosing(platform string, remaining, mcpTodo, optional []string, safeTest string) []string {
	if len(remaining) == 0 && len(mcpTodo) == 0 {
		return append([]string{"Done. " + safeTest}, optional...)
	}
	if len(remaining) == 0 {
		return []string{"Applications are set up. Finish the step above, then: " + safeTest}
	}
	lines := []string{"Applications are set up, but " + platform + " is not working end to end yet. Still to do:"}
	for _, step := range remaining {
		lines = append(lines, "  - "+step)
	}
	return append(lines, "Then check it with: contro1 doctor "+platform)
}

/*
nanoRemainingSetup keeps only the NanoClaw steps that are not done.

The steps were printed after every apps enable, on hosts where the channel was
long installed and Contro1 already the approver, so a finished setup ended
with "not working end to end yet". The platform is asked the same questions
doctor asks. When it cannot answer, the steps stay, said as conditional.

unchecked is what nothing here can see (platforms.NanoPreferContro1Step): with
the channel and the approver in place it is still named, so a setup where
cards stay in WhatsApp never ends with a plain "Done.".
*/
func nanoRemainingSetup(steps []string, status doctor.ApproverStatus, err error) (remaining, unchecked []string) {
	switch {
	case err != nil:
		out := make([]string, 0, len(steps))
		for _, s := range steps {
			out = append(out, "If not done yet: "+s)
		}
		return out, nil
	case status.ChannelPresent && status.ApproverMayResolve:
		return nil, []string{platforms.NanoPreferContro1Step}
	case status.ChannelPresent:
		for _, s := range steps {
			if strings.Contains(s, "--confirm-roles") || strings.Contains(s, "contro1 doctor") {
				remaining = append(remaining, s)
			}
		}
		return remaining, []string{platforms.NanoPreferContro1Step}
	}
	return steps, nil
}

/*
withUnchecked adds what could not be checked to the closing lines. After a
setup with nothing left, it replaces "Done." with what to confirm by hand and
how to see that it works; with steps left, it joins them as conditional.
*/
func withUnchecked(lines, unchecked []string, remaining, mcpTodo []string, safeTest string) []string {
	if len(unchecked) == 0 {
		return lines
	}
	if len(remaining) == 0 && len(mcpTodo) == 0 {
		out := []string{"Applications are set up. One step cannot be checked from here; confirm it once:"}
		for _, u := range unchecked {
			out = append(out, "  - "+u)
		}
		out = append(out, "If an approval card does not reach Contro1, that step is missing. "+safeTest)
		return append(out, lines[1:]...)
	}
	out := make([]string, 0, len(lines)+len(unchecked))
	for i, line := range lines {
		if i == len(lines)-1 && strings.HasPrefix(line, "Then check it with:") {
			for _, u := range unchecked {
				out = append(out, "  - If not done yet: "+u)
			}
		}
		out = append(out, line)
	}
	return out
}

func truncateForError(body string) string {
	body = strings.TrimSpace(body)
	if len(body) > 300 {
		return body[:300] + "..."
	}
	return body
}

func init() {
	appsCmd := &cobra.Command{
		Use:     "apps",
		Short:   "Let a connected agent reach company applications through Contro1",
		GroupID: groupAgent,
		Long: "Applications are a separate, later decision from connecting. Connecting lets an agent ask " +
			"people for approval; this lets it use a mailbox, a calendar or a tracker, and only what its " +
			"owner allowed in Contro1.",
	}

	var (
		appsAgent string
		appsYes   bool
		appsWait  time.Duration
	)

	enable := &cobra.Command{
		Use:   "enable <platform>",
		Short: "Set up the Contro1 MCP server for one agent, end to end",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			platform := args[0]
			ctx := cmd.Context()
			prompt := terminalPrompt{json: flagFormat == "json"}

			conn, err := platforms.SelectLocalConnectionFor(platform, appsAgent)
			if err != nil {
				if errors.Is(err, platforms.ErrNoLocalConnection) {
					return output.Errf(output.CodeBadArgs,
						"this computer has no Contro1 connection yet. Connect the agent first: contro1 connect %s", platform)
				}
				return output.Errf(output.CodeBadArgs, "%v", err)
			}
			if conn.Platform != platform {
				return output.Errf(output.CodeBadArgs,
					"that connection is a %s agent, not %s; name the one you mean with --agent", conn.Platform, platform)
			}

			adapter, err := platforms.New(platform, platforms.Options{McpURL: mcpURL()})
			if err != nil {
				return output.Errf(output.CodeBadArgs, "%v", err)
			}

			// 1. The owner's decision. Asked for, never assumed, and never
			//    taken from a flag: it permits software to read their mail.
			status, err := fetchRuntimeStatus(ctx, conn)
			if err != nil {
				return output.Errf(output.CodeNetwork, "%v", err)
			}
			if status.EndpointMode != "agent_runtime" {
				// The setup page, which is where allowing applications lives. Not a
				// generic agent page: this link exists to get one decision made.
				url := fmt.Sprintf("%s/agents/setup?ids=%s", frontendURL(), conn.AgentID)
				prompt.Progress(fmt.Sprintf(
					"This connection is %q. Its owner has to allow applications, and choose which ones, in Contro1.",
					status.ModeLabel))
				prompt.Progress("  " + url)
				if prompt.Interactive() {
					_ = browser.OpenURL(url)
				}
				status, err = waitForApplications(ctx, conn, appsWait, prompt)
				if err != nil {
					return output.Errf(output.CodeNetwork, "%v", err)
				}
			}
			prompt.Progress("Applications are allowed for this connection.")

			// 2. The local work. Shown before it happens, because two of these
			//    change how a container starts. The same step `contro1 connect`
			//    runs last, so a second run here changes nothing.
			changes := adapter.ApplicationChanges(conn)
			lines := make([]string, 0, len(changes))
			for _, c := range changes {
				line := c.Description
				if c.Before != "" {
					line += " (now: " + c.Before + ")"
				}
				lines = append(lines, line)
			}
			if !appsYes && len(changes) > 0 {
				if !prompt.Interactive() || !prompt.Confirm(fmt.Sprintf("Set up applications for %s?", displayOf(conn)), lines) {
					fmt.Println(strings.Join(commandsOf(changes), "\n"))
					return output.Errf(output.CodeUnsafeBlocked,
						"review what will change on this computer, then run again with --yes")
				}
			}

			if platform == "nanoclaw" {
				if err := provisionNanoClawLease(ctx, conn, prompt.Progress); err != nil {
					return err
				}
			}

			journal := &platforms.Journal{}
			var mcpTodo []string
			if installer, ok := adapter.(platforms.McpInstaller); ok {
				outcome, err := installer.InstallMcp(ctx, platforms.McpSubjects(platform, conn.PlatformSubject), journal)
				if err != nil {
					return output.Errf(output.CodeNetwork, "%v", err)
				}
				for _, line := range outcome.Done {
					prompt.Progress(line)
				}
				for _, line := range outcome.ToDo {
					prompt.Progress("Still to do: " + line)
				}
				mcpTodo = outcome.ToDo
			} else if err := adapter.ApplyApplications(ctx, conn, journal); err != nil {
				return output.Errf(output.CodeNetwork, "%v", err)
			}

			remaining := adapter.RemainingSetup()
			var unchecked []string
			if platform == "nanoclaw" {
				status, err := (&systemDoctorEnv{}).ApproverStatus(ctx, platform, conn.PlatformSubject)
				remaining, unchecked = nanoRemainingSetup(remaining, status, err)
			}
			closing := appsEnableClosing(platform, remaining, mcpTodo, adapter.OptionalSetup(), adapter.SafeTest())
			for _, line := range withUnchecked(closing, unchecked, remaining, mcpTodo, adapter.SafeTest()) {
				prompt.Progress(line)
			}
			return renderApplicationsResult(conn, status, journal)
		},
	}
	enable.Flags().StringVar(&appsAgent, "agent", "", "Contro1 agent id or the platform's own id; only needed with more than one connection")
	enable.Flags().BoolVar(&appsYes, "yes", false, "apply the local changes without asking. It never stands in for the owner's decision in Contro1")
	enable.Flags().DurationVar(&appsWait, "wait", 10*time.Minute, "how long to wait for the owner to allow applications")

	appsCmd.AddCommand(enable)
	claim := &cobra.Command{
		Use:    "claim-nanoclaw <request-id> <agent-group-id>",
		Short:  "Complete an owner-approved NanoClaw MCP connection on the host",
		Hidden: true,
		Args:   cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			endpoint := os.Getenv("CONTRO1_BROKER_ENDPOINT")
			if endpoint == "" {
				return output.Errf(output.CodeUnsafeBlocked, "this command requires the connected agent's host broker endpoint")
			}
			if _, err := exec.LookPath("onecli"); err != nil {
				return output.Errf(output.CodeNetwork, "OneCLI CLI is required on the NanoClaw host")
			}
			ep, err := localipc.ParseEndpoint(endpoint)
			if err != nil {
				return output.Errf(output.CodeBadArgs, "invalid broker endpoint")
			}
			client := localipc.HTTPClient(ep, brokerServerPrincipal())
			body, _ := json.Marshal(map[string]string{"request_id": args[0]})
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost,
				localipc.BaseURL+"/api/centcom/v1/runtime/nanoclaw/mcp-lease", strings.NewReader(string(body)))
			if err != nil {
				return output.Errf(output.CodeNetwork, "could not prepare the host claim")
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return output.Errf(output.CodeNetwork, "the Contro1 host broker could not claim this approval")
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return output.Errf(output.CodeNetwork, "Contro1 refused the NanoClaw MCP claim (HTTP %d)", resp.StatusCode)
			}
			var claimed struct {
				Lease     string `json:"lease"`
				LeaseID   string `json:"lease_id"`
				ExpiresAt string `json:"expires_at"`
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&claimed); err != nil || claimed.Lease == "" {
				return output.Errf(output.CodeNetwork, "Contro1 returned an unreadable MCP claim")
			}
			if err := installOnecliLease(cmd.Context(), platforms.LocalConnection{PlatformSubject: args[1]}, mcpURL(), claimed.Lease, runOnecliCommand); err != nil {
				if claimed.LeaseID != "" {
					releaseBody, _ := json.Marshal(map[string]string{"request_id": args[0], "lease_id": claimed.LeaseID})
					releaseReq, requestErr := http.NewRequestWithContext(cmd.Context(), http.MethodPost,
						localipc.BaseURL+"/api/centcom/v1/runtime/nanoclaw/mcp-lease/release", strings.NewReader(string(releaseBody)))
					if requestErr == nil {
						releaseReq.Header.Set("Content-Type", "application/json")
						if releaseResp, releaseErr := client.Do(releaseReq); releaseErr == nil {
							releaseResp.Body.Close()
						}
					}
				}
				return output.Errf(output.CodeNetwork, "could not grant Contro1 MCP to this NanoClaw agent in OneCLI: %v", err)
			}
			expires, _ := time.Parse(time.RFC3339, claimed.ExpiresAt)
			afterNanoLeaseInstalled(cmd.Context(),
				nanoLease{Subject: args[1], LeaseID: claimed.LeaseID, ExpiresAt: expires, Endpoint: endpoint},
				func(line string) { fmt.Fprintln(os.Stderr, line) })
			return nil
		},
	}
	appsCmd.AddCommand(claim)

	var renewAgent string
	var renewForce, renewQuiet bool
	renew := &cobra.Command{
		Use:   "renew-nanoclaw",
		Short: "Renew the Contro1 credential OneCLI holds for NanoClaw agents, before it expires",
		Long: "Runs on a schedule that `apps enable nanoclaw` installs. Renews each recorded lease a week " +
			"before it expires and hands the new one to OneCLI. A lease that already expired needs its owner " +
			"to approve the connection again.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := nanoLeasePath()
			if err != nil {
				return output.Errf(output.CodeNetwork, "%v", err)
			}
			state, err := loadNanoLeases(path)
			if err != nil {
				return output.Errf(output.CodeNetwork, "%v", err)
			}
			say := func(line string) {
				if !renewQuiet {
					fmt.Println(line)
				}
			}
			if len(state.Leases) == 0 {
				say("No NanoClaw credential is recorded on this computer. Set one up with: contro1 apps enable nanoclaw")
				return nil
			}
			if _, err := exec.LookPath("onecli"); err != nil {
				return output.Errf(output.CodeNetwork, "OneCLI CLI is required on the NanoClaw host")
			}
			upgradeRenewalSchedule(cmd.Context())
			now := time.Now()
			var failures []string
			for _, lease := range state.Leases {
				if renewAgent != "" && lease.Subject != renewAgent {
					continue
				}
				if !renewForce && !renewDue(lease, now) {
					say(fmt.Sprintf("%s: valid until %s, nothing to do.", lease.Subject, lease.ExpiresAt.Format("2006-01-02")))
					continue
				}
				renewed, err := renewNanoLease(cmd.Context(), lease, runOnecliCommand)
				if err != nil {
					failures = append(failures, lease.Subject+": "+err.Error())
					continue
				}
				say(fmt.Sprintf("%s: renewed, valid until %s.", renewed.Subject, renewed.ExpiresAt.Format("2006-01-02")))
			}
			if renewAgent == "" {
				_ = noteRenewCheck(now)
			}
			if len(failures) > 0 {
				msg := strings.Join(failures, "; ")
				if renewQuiet {
					// The scheduled run appends to a log; the time says which run.
					msg = time.Now().UTC().Format(time.RFC3339) + " " + msg
				}
				return output.Errf(output.CodeNetwork, "%s", msg)
			}
			return nil
		},
	}
	renew.Flags().StringVar(&renewAgent, "agent", "", "only this NanoClaw agent group")
	renew.Flags().BoolVar(&renewForce, "force", false, "renew now even if the credential is not close to expiring")
	renew.Flags().BoolVar(&renewQuiet, "quiet", false, "print nothing unless something fails")
	appsCmd.AddCommand(renew)
	rootCmd.AddCommand(appsCmd)
}

/*
provisionNanoClawLease puts the agent's Contro1 credential in OneCLI before
NanoClaw restarts with the MCP server. OneCLI grants this secret to exactly the
agent whose connection was approved; neither the secret nor a callback URL
enters its container config. Shared by `apps enable` and `connect`, so both
take the same steps.
*/
func provisionNanoClawLease(ctx context.Context, conn platforms.LocalConnection, progress func(string)) error {
	if _, err := exec.LookPath("onecli"); err != nil {
		return output.Errf(output.CodeNetwork, "OneCLI CLI is required on the NanoClaw host before its MCP server can be enabled")
	}
	lease, err := issueAgentLease(conn)
	if err != nil {
		return output.Errf(output.CodeNetwork, "%v", err)
	}
	if err := installOnecliLease(ctx, conn, mcpURL(), lease.Lease, runOnecliCommand); err != nil {
		return output.Errf(output.CodeNetwork, "could not grant the Contro1 credential to this NanoClaw agent in OneCLI: %v", err)
	}
	expires, _ := time.Parse(time.RFC3339, lease.ExpiresAt)
	afterNanoLeaseInstalled(ctx, nanoLease{Subject: conn.PlatformSubject, LeaseID: lease.LeaseID, ExpiresAt: expires, Endpoint: conn.Endpoint}, progress)
	return nil
}

// waitForApplications polls the agent's own endpoint until its owner widens the
// connection. Polling the endpoint rather than the API because this is the same
// answer the agent itself will get, so a success here cannot be a success the
// agent does not share.
func waitForApplications(ctx context.Context, conn platforms.LocalConnection, wait time.Duration, prompt terminalPrompt) (runtimeStatus, error) {
	deadline := time.Now().Add(wait)
	prompt.Progress("Waiting for that. This page stays valid; nothing here expires.")
	for {
		select {
		case <-ctx.Done():
			return runtimeStatus{}, ctx.Err()
		case <-time.After(3 * time.Second):
		}
		status, err := fetchRuntimeStatus(ctx, conn)
		if err == nil && status.EndpointMode == "agent_runtime" {
			return status, nil
		}
		if time.Now().After(deadline) {
			return runtimeStatus{}, errors.New(
				"applications were not allowed in time. Nothing was changed on this computer; run this again when the owner has done it")
		}
	}
}

/*
frontendURL derives where a person signs in from where the CLI talks to the API.

Derived rather than configured, because one more setting is one more thing to
get wrong for a link whose only job is to open the right page. `api.` is
stripped when it is there; anything else is used as it stands, so a self hosted
deployment on one host still gets a working link. CONTRO1_APP_URL overrides it
for a deployment that splits them differently.
*/
func frontendURL() string {
	if v := strings.TrimSpace(os.Getenv("CONTRO1_APP_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	api := flagAPIURL
	if api == "" {
		if _, profile, _, err := loadCtx(); err == nil {
			api = profile.APIURL
		}
	}
	api = strings.TrimRight(api, "/")
	if api == "" {
		return "https://contro1.com"
	}
	if i := strings.Index(api, "://api."); i >= 0 {
		return api[:i+3] + api[i+7:]
	}
	return api
}

func displayOf(conn platforms.LocalConnection) string {
	if conn.DisplayName != "" {
		return conn.DisplayName
	}
	return conn.PlatformSubject
}

func commandsOf(changes []platforms.Change) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		if c.After != "" {
			out = append(out, c.After)
		}
	}
	return out
}

func renderApplicationsResult(conn platforms.LocalConnection, status runtimeStatus, j *platforms.Journal) error {
	if flagFormat == "json" {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"agent_id":                      conn.AgentID,
			"platform":                      conn.Platform,
			"platform_subject":              conn.PlatformSubject,
			"endpoint_mode":                 status.EndpointMode,
			"applied":                       j.RoleCommands,
			"gateway_registration_required": false,
		})
	}
	fmt.Printf("%s can now reach the applications its owner allowed, through Contro1.\n", displayOf(conn))
	return nil
}

// mcpURL is where a platform that cannot use a local endpoint reaches Contro1.
func mcpURL() string {
	api := flagAPIURL
	if api == "" {
		if _, profile, _, err := loadCtx(); err == nil {
			api = profile.APIURL
		}
	}
	if api == "" {
		api = "https://api.contro1.com"
	}
	return strings.TrimRight(api, "/") + "/api/centcom/mcp"
}

/*
issueAgentLease asks Contro1 for a bounded credential for this agent.

Only its accountable owner may ask, which the server enforces: whoever set up a
computer is not whoever answers for what the agent then reads.
*/
func issueAgentLease(conn platforms.LocalConnection) (renewedLease, error) {
	c, _, err := newClient()
	if err != nil {
		return renewedLease{}, err
	}
	resp, err := c.Do("POST",
		"/api/centcom/v1/runtime/connections/enrollments/"+url.PathEscape(conn.EnrollmentID)+"/lease",
		map[string]any{})
	if err != nil {
		return renewedLease{}, fmt.Errorf("Contro1 would not issue a credential for this agent: %w", err)
	}
	var issued renewedLease
	issued.Lease, _ = resp["lease"].(string)
	issued.LeaseID, _ = resp["lease_id"].(string)
	issued.ExpiresAt, _ = resp["expires_at"].(string)
	if issued.Lease == "" {
		return renewedLease{}, errors.New("Contro1 did not return a credential")
	}
	return issued, nil
}

type onecliRunner func(context.Context, ...string) ([]byte, error)

// runOnecliCommand never puts the lease in argv or a shell. OneCLI reads it
// from a short-lived, owner-only file; callers must not include command output
// in errors because gateway clients can echo request details on failure.
func runOnecliCommand(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "onecli", args...).Output()
}

// decodeOnecliJSON reads OneCLI output in either shape it has shipped: the bare
// value, or since 2.2.5 an envelope {"hint": "...", "data": <value>}. Only an
// object carrying both keys is unwrapped. An object result such as a created
// secret decodes without error either way, so falling back on failure alone
// would read the envelope as a secret with no id.
func decodeOnecliJSON(raw []byte, v any) error {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(raw, &envelope) == nil {
		data, hasData := envelope["data"]
		if _, hasHint := envelope["hint"]; hasHint && hasData {
			raw = data
		}
	}
	return json.Unmarshal(raw, v)
}

// onecliAgent is one row of `onecli agents list`. That output also carries
// each agent's gateway access token; it is decoded into this struct only and
// never printed, logged or put in an error.
type onecliAgent struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Identifier string `json:"identifier"`
	SecretMode string `json:"secretMode"`
}

// installOnecliLease keeps the runtime credential in the host vault and grants
// it only to NanoClaw's OneCLI identity (the NanoClaw agent group id). A
// hostname-wide secret without this explicit grant would let another group
// impersonate this agent at Contro1.
//
// OneCLI has shipped two ways to grant. Older releases attach one secret to one
// agent (`agents grants attach-secret`). 2.2.5 gives each agent a secretMode:
// "all" receives every secret in the vault, "selective" receives exactly the
// list `agents set-secrets` last wrote. That command replaces the list, so it
// is read first and written back whole. A row with no secretMode is the older
// release.
func installOnecliLease(ctx context.Context, conn platforms.LocalConnection, mcpAddress, lease string, run onecliRunner) error {
	u, err := url.Parse(mcpAddress)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "/api/centcom/mcp" {
		return errors.New("invalid Contro1 MCP address for gateway registration")
	}
	agentsRaw, err := run(ctx, "agents", "list", "--max", "0")
	if err != nil {
		return errors.New("could not list OneCLI agents")
	}
	var agents []onecliAgent
	if err := decodeOnecliJSON(agentsRaw, &agents); err != nil {
		return errors.New("OneCLI returned an unreadable agent list")
	}
	var me *onecliAgent
	for i := range agents {
		if agents[i].Identifier == conn.PlatformSubject {
			me = &agents[i]
			break
		}
	}
	if me == nil || me.ID == "" {
		return errors.New("this NanoClaw agent has no OneCLI identity yet; start it once with the OneCLI gateway enabled")
	}
	switch me.SecretMode {
	case "", "all", "selective":
	default:
		return fmt.Errorf("OneCLI reports secret mode %q for this agent, which this contro1 does not know; update contro1", me.SecretMode)
	}
	if me.SecretMode != "" {
		// Checked before anything is created: an agent in "all" mode would be
		// handed this agent's identity the moment the secret exists.
		var exposed []string
		for _, a := range agents {
			if a.ID != me.ID && a.SecretMode == "all" {
				exposed = append(exposed, onecliAgentLabel(a))
			}
		}
		if len(exposed) > 0 {
			return fmt.Errorf("OneCLI gives every secret in the vault to agents in %q mode, so %s would also receive this agent's Contro1 credential and could act as it. "+
				"For each of them run: onecli agents set-secrets --id <id> --secret-ids <the secrets it needs>, then onecli agents set-secret-mode --id <id> --mode selective. Then run this again",
				"all", strings.Join(exposed, ", "))
		}
	}
	var assigned []string
	if me.SecretMode == "selective" {
		assigned, err = onecliAgentSecretIDs(ctx, me.ID, run)
		if err != nil {
			return errors.New("OneCLI returned an unreadable secret list for this agent")
		}
	}
	f, err := os.CreateTemp("", "contro1-onecli-secret-*")
	if err != nil {
		return errors.New("could not create a temporary credential file")
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return errors.New("could not restrict the temporary credential file")
	}
	if _, err := f.WriteString(lease); err != nil {
		f.Close()
		return errors.New("could not prepare the gateway credential")
	}
	if err := f.Close(); err != nil {
		return errors.New("could not close the gateway credential file")
	}
	createdRaw, err := run(ctx, "secrets", "create", "--name", "Contro1 "+conn.PlatformSubject,
		"--type", "generic", "--file", f.Name(), "--host-pattern", u.Hostname(),
		"--path-pattern", u.Path, "--header-name", "Authorization", "--value-format", "Bearer {value}")
	if err != nil {
		return errors.New("OneCLI refused the credential")
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := decodeOnecliJSON(createdRaw, &created); err != nil || created.ID == "" {
		return errors.New("OneCLI created a credential but did not return its id; inspect the OneCLI vault before retrying")
	}
	stale := staleOnecliLeases(ctx, conn.PlatformSubject, u.Hostname(), u.Path, created.ID, run)
	switch me.SecretMode {
	case "":
		if _, err := run(ctx, "agents", "grants", "attach-secret", "--id", me.ID, "--secret-id", created.ID); err != nil {
			_, _ = run(ctx, "secrets", "delete", "--id", created.ID)
			return errors.New("OneCLI would not grant the credential to this agent")
		}
	case "selective":
		// The agent keeps every secret it had, gains the new one, and loses
		// only the Contro1 credentials the new one replaces.
		next := []string{created.ID}
		for _, id := range assigned {
			if id != created.ID && !containsString(stale, id) {
				next = append(next, id)
			}
		}
		if _, err := run(ctx, "agents", "set-secrets", "--id", me.ID, "--secret-ids", strings.Join(next, ",")); err != nil {
			_, _ = run(ctx, "secrets", "delete", "--id", created.ID)
			return errors.New("OneCLI would not grant the credential to this agent")
		}
	}
	// In "all" mode the agent already receives every secret, and the check
	// above made sure no other agent does.
	for _, id := range stale {
		_, _ = run(ctx, "secrets", "delete", "--id", id)
	}
	return nil
}

// onecliLeaseExposure answers, after the fact, the question installOnecliLease
// asks before it creates anything: is this agent's Contro1 lease in the vault,
// and which other agents receive it because they are in "all" mode. A group
// created after the lease was stored starts in "all" mode and nothing else
// would notice until the next renewal refuses. Older OneCLI has no modes and
// grants one agent at a time, so there is nothing to report.
func onecliLeaseExposure(ctx context.Context, subject, host, path string, run onecliRunner) (stored bool, exposed []string, err error) {
	agentsRaw, err := run(ctx, "agents", "list", "--max", "0")
	if err != nil {
		return false, nil, errors.New("could not list OneCLI agents")
	}
	var agents []onecliAgent
	if err := decodeOnecliJSON(agentsRaw, &agents); err != nil {
		return false, nil, errors.New("OneCLI returned an unreadable agent list")
	}
	var me *onecliAgent
	for i := range agents {
		if agents[i].Identifier == subject {
			me = &agents[i]
		}
	}
	if me == nil || me.SecretMode == "" {
		return false, nil, nil
	}
	stored = len(staleOnecliLeases(ctx, subject, host, path, "", run)) > 0
	if !stored {
		return false, nil, nil
	}
	for _, a := range agents {
		if a.ID != me.ID && a.SecretMode == "all" {
			exposed = append(exposed, onecliAgentLabel(a))
		}
	}
	return true, exposed, nil
}

func onecliAgentLabel(a onecliAgent) string {
	if a.Name != "" {
		return fmt.Sprintf("%q (%s)", a.Name, a.ID)
	}
	return a.ID
}

// onecliAgentSecretIDs reads `onecli agents secrets`, accepting a list of ids
// or a list of secret objects.
func onecliAgentSecretIDs(ctx context.Context, agentID string, run onecliRunner) ([]string, error) {
	raw, err := run(ctx, "agents", "secrets", "--id", agentID)
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := decodeOnecliJSON(raw, &items); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		var id string
		if json.Unmarshal(item, &id) == nil && id != "" {
			ids = append(ids, id)
			continue
		}
		var obj struct {
			ID       string `json:"id"`
			SecretID string `json:"secretId"`
		}
		if json.Unmarshal(item, &obj) != nil || (obj.ID == "" && obj.SecretID == "") {
			return nil, errors.New("unrecognised secret entry")
		}
		if obj.SecretID != "" {
			ids = append(ids, obj.SecretID)
		} else {
			ids = append(ids, obj.ID)
		}
	}
	return ids, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// staleOnecliLeases names earlier Contro1 credentials for the same agent and
// endpoint. Left in place, OneCLI would hold two secrets for one route and
// could keep injecting the expired one, which is the failure a renewal exists
// to prevent. Best effort: an unreadable list removes nothing.
func staleOnecliLeases(ctx context.Context, subject, host, path, keepID string, run onecliRunner) []string {
	raw, err := run(ctx, "secrets", "list", "--max", "0")
	if err != nil {
		return nil
	}
	var secrets []struct {
		ID          string  `json:"id"`
		Name        string  `json:"name"`
		HostPattern string  `json:"hostPattern"`
		PathPattern *string `json:"pathPattern"`
	}
	if decodeOnecliJSON(raw, &secrets) != nil {
		return nil
	}
	var stale []string
	for _, s := range secrets {
		if s.ID == keepID || s.Name != "Contro1 "+subject || s.HostPattern != host {
			continue
		}
		if s.PathPattern == nil || *s.PathPattern != path {
			continue
		}
		stale = append(stale, s.ID)
	}
	return stale
}
