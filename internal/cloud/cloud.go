// Package cloud identifies which cloud tenants the analyst workstation can
// reach and prepares collection against them. Collection runs from your lab,
// using read-only credentials the client granted; nothing is installed in the
// client's tenant.
package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"ircollect/internal/model"
)

// Options carries provider-specific identifiers from the command line.
type Options struct {
	Tenant      string // M365: tenant domain, e.g. contoso.onmicrosoft.com
	AppID       string // M365: app registration client ID (app-only auth)
	CertThumb   string // M365: certificate thumbprint for the app registration
	AWSProfile  string
	KubeContext string // Kubernetes: kubectl context (default: the current one)
	OktaOrg     string // Okta: org URL, e.g. https://example.okta.com (token in OKTA_API_TOKEN)
}

// Candidate is a cloud source that can be collected from.
type Candidate struct {
	Provider string
	Ready    bool
	Detail   string
	FP       *model.Fingerprint
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return strings.TrimSpace(string(out)), err
}

func newFP(provider, id, name string) *model.Fingerprint {
	f := &model.Fingerprint{Kind: model.KindCloud, Platform: provider, Hostname: name, Tags: []string{"cloud", provider}, TimeAtScan: time.Now().UTC(), Extra: map[string]string{}}
	f.SourceID = provider + "-" + strings.ToLower(id)
	return f
}

// Detect checks each provider's CLI and current sign-in.
func Detect(opt Options) []Candidate {
	var out []Candidate
	out = append(out, detectAWS(opt), detectAzure(), detectGCP(), detectM365(opt), detectKubernetes(opt), detectOkta(opt))
	return out
}

func detectAWS(opt Options) Candidate {
	c := Candidate{Provider: "aws"}
	if _, err := exec.LookPath("aws"); err != nil {
		c.Detail = "aws CLI not installed"
		return c
	}
	args := []string{"sts", "get-caller-identity", "--output", "json"}
	if opt.AWSProfile != "" {
		args = append(args, "--profile", opt.AWSProfile)
	}
	s, err := run(30*time.Second, "aws", args...)
	if err != nil {
		c.Detail = "not signed in (aws sts get-caller-identity failed)"
		return c
	}
	var id struct{ Account, Arn, UserId string }
	if json.Unmarshal([]byte(s), &id) != nil || id.Account == "" {
		c.Detail = "could not read account ID"
		return c
	}
	c.FP = newFP("aws", id.Account, "aws-"+id.Account)
	c.FP.Extra["caller_arn"] = id.Arn
	c.FP.SetVar("account", id.Account)
	if opt.AWSProfile != "" {
		c.FP.SetVar("aws_profile_flag", "--profile "+opt.AWSProfile)
	} else {
		c.FP.SetVar("aws_profile_flag", " ")
	}
	c.Ready, c.Detail = true, "account "+id.Account+" as "+id.Arn
	return c
}

func detectAzure() Candidate {
	c := Candidate{Provider: "azure"}
	if _, err := exec.LookPath("az"); err != nil {
		c.Detail = "az CLI not installed"
		return c
	}
	s, err := run(60*time.Second, "az", "account", "show", "-o", "json")
	if err != nil {
		c.Detail = "not signed in (run az login)"
		return c
	}
	var a struct {
		ID       string                `json:"id"`
		Name     string                `json:"name"`
		TenantID string                `json:"tenantId"`
		User     struct{ Name string } `json:"user"`
	}
	if json.Unmarshal([]byte(s), &a) != nil || a.ID == "" {
		c.Detail = "could not read subscription"
		return c
	}
	c.FP = newFP("azure", a.ID, "azure-"+a.Name)
	c.FP.Domain = a.TenantID
	c.FP.Extra["signed_in_as"] = a.User.Name
	c.FP.SetVar("subscription", a.ID)
	c.Ready, c.Detail = true, fmt.Sprintf("subscription %s (%s) as %s", a.Name, a.ID, a.User.Name)
	return c
}

func detectGCP() Candidate {
	c := Candidate{Provider: "gcp"}
	bin := "gcloud"
	if _, err := exec.LookPath(bin); err != nil {
		c.Detail = "gcloud CLI not installed"
		return c
	}
	project, _ := run(30*time.Second, bin, "config", "get-value", "project")
	account, _ := run(30*time.Second, bin, "config", "get-value", "account")
	if project == "" || strings.Contains(project, "unset") {
		c.Detail = "no project set (gcloud config set project <id>)"
		return c
	}
	if account == "" {
		c.Detail = "not signed in (gcloud auth login)"
		return c
	}
	c.FP = newFP("gcp", project, "gcp-"+project)
	c.FP.Extra["signed_in_as"] = account
	c.FP.SetVar("project", project)
	c.Ready, c.Detail = true, "project "+project+" as "+account
	return c
}

func pwshBin() string {
	if _, err := exec.LookPath("pwsh"); err == nil {
		return "pwsh"
	}
	if runtime.GOOS == "windows" {
		return "powershell.exe"
	}
	return ""
}

func detectM365(opt Options) Candidate {
	c := Candidate{Provider: "m365"}
	bin := pwshBin()
	if bin == "" {
		c.Detail = "PowerShell 7 (pwsh) not installed"
		return c
	}
	v, _ := run(60*time.Second, bin, "-NoProfile", "-Command", "(Get-Module -ListAvailable Microsoft-Extractor-Suite | Sort-Object Version -Descending | Select-Object -First 1).Version.ToString()")
	if v == "" {
		c.Detail = "Microsoft-Extractor-Suite not installed (Install-Module Microsoft-Extractor-Suite)"
		return c
	}
	if opt.Tenant == "" {
		c.Detail = "Extractor Suite " + v + " found; pass --tenant <tenant>.onmicrosoft.com"
		return c
	}
	c.FP = newFP("m365", opt.Tenant, opt.Tenant)
	c.FP.Domain = opt.Tenant
	c.FP.Extra["extractor_suite_version"] = v
	c.FP.SetVar("tenant", opt.Tenant)
	c.Ready, c.Detail = true, "tenant "+opt.Tenant+" via Extractor Suite "+v
	return c
}

// M365Preamble signs in once for every batched item. App-only auth with a
// certificate is used when the client created an app registration for you;
// otherwise the operator signs in interactively with a read-only account.
func M365Preamble(opt Options) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Continue'\n$ProgressPreference = 'SilentlyContinue'\n")
	b.WriteString("Import-Module Microsoft-Extractor-Suite\n")
	if opt.AppID != "" && opt.CertThumb != "" {
		fmt.Fprintf(&b, "Connect-ExchangeOnline -AppId '%s' -CertificateThumbprint '%s' -Organization '%s' -ShowBanner:$false\n", opt.AppID, opt.CertThumb, opt.Tenant)
		fmt.Fprintf(&b, "Connect-MgGraph -ClientId '%s' -CertificateThumbprint '%s' -TenantId '%s' -NoWelcome\n", opt.AppID, opt.CertThumb, opt.Tenant)
	} else {
		fmt.Fprintf(&b, "Connect-ExchangeOnline -Organization '%s' -ShowBanner:$false -Device\n", opt.Tenant)
		fmt.Fprintf(&b, "Connect-MgGraph -TenantId '%s' -UseDeviceCode -NoWelcome -Scopes 'AuditLog.Read.All','Directory.Read.All','Policy.Read.All','User.Read.All','UserAuthenticationMethod.Read.All','Application.Read.All','IdentityRiskEvent.Read.All','IdentityRiskyUser.Read.All'\n", opt.Tenant)
	}
	return b.String()
}

// AWSRegions lists enabled regions for per_region items.
func AWSRegions(opt Options) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		args := []string{"ec2", "describe-regions", "--query", "Regions[].RegionName", "--output", "text"}
		if opt.AWSProfile != "" {
			args = append(args, "--profile", opt.AWSProfile)
		}
		out, err := exec.CommandContext(ctx, "aws", args...).Output()
		if err != nil {
			return nil, err
		}
		return strings.Fields(string(out)), nil
	}
}

func detectKubernetes(opt Options) Candidate {
	c := Candidate{Provider: "kubernetes"}
	if _, err := exec.LookPath("kubectl"); err != nil {
		c.Detail = "kubectl not installed"
		return c
	}
	ctxName := opt.KubeContext
	if ctxName == "" {
		ctxName, _ = run(15*time.Second, "kubectl", "config", "current-context")
	}
	if ctxName == "" {
		c.Detail = "no kubectl context (set one or pass --kube-context)"
		return c
	}
	// kube-system's UID identifies the cluster across contexts and renames.
	uid, err := run(30*time.Second, "kubectl", "--context", ctxName, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}")
	if err != nil || uid == "" {
		c.Detail = "cluster not reachable with context " + ctxName
		return c
	}
	server, _ := run(15*time.Second, "kubectl", "--context", ctxName, "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	who, _ := run(15*time.Second, "kubectl", "--context", ctxName, "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}")
	id := strings.ReplaceAll(uid, "-", "")
	if len(id) > 16 {
		id = id[:16]
	}
	c.FP = newFP("kubernetes", id, "k8s-"+ctxName)
	c.FP.Extra["api_server"] = server
	c.FP.Extra["signed_in_as"] = who
	c.FP.HardwareUUID = uid
	c.FP.SetVar("kube_context", ctxName)
	c.Ready, c.Detail = true, fmt.Sprintf("context %s (%s)", ctxName, server)
	return c
}

func detectOkta(opt Options) Candidate {
	c := Candidate{Provider: "okta"}
	org := strings.TrimRight(opt.OktaOrg, "/")
	if org == "" {
		org = strings.TrimRight(os.Getenv("OKTA_ORG"), "/")
	}
	if org == "" {
		c.Detail = "no org (pass --okta-org https://<org>.okta.com)"
		return c
	}
	if !strings.HasPrefix(org, "https://") {
		org = "https://" + org
	}
	token := os.Getenv("OKTA_API_TOKEN")
	if token == "" {
		c.Detail = "OKTA_API_TOKEN is not set (create a read-only admin API token)"
		return c
	}
	req, _ := http.NewRequest(http.MethodGet, org+"/api/v1/users/me", nil)
	req.Header.Set("Authorization", "SSWS "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		c.Detail = "cannot reach " + org + ": " + err.Error()
		return c
	}
	defer resp.Body.Close()
	var me struct {
		ID      string `json:"id"`
		Profile struct {
			Login string `json:"login"`
		} `json:"profile"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&me) != nil {
		c.Detail = "token rejected by " + org + " (" + resp.Status + ")"
		return c
	}
	host := strings.TrimPrefix(org, "https://")
	c.FP = newFP("okta", strings.SplitN(host, ".", 2)[0], "okta-"+host)
	c.FP.Domain = host
	c.FP.Extra["signed_in_as"] = me.Profile.Login
	c.FP.SetVar("okta_org", org)
	c.Ready, c.Detail = true, org+" as "+me.Profile.Login
	return c
}
