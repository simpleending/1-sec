package apifortress

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// A cloud console login and a login to the monitored application are different
// even when they come from the same client address.
func TestCloudConsoleSignInIsNotApplicationLoginHistory(t *testing.T) {
	f := startedFortress(t, nil)
	t.Cleanup(func() { _ = f.Stop() })
	cloud := core.NewSecurityEvent("fixture", "auth_success", core.SeverityInfo, "reported console sign-in")
	cloud.SourceIP = "192.0.2.19"
	cloud.ObservationOnly = true
	cloud.Details["auth_scope"] = "aws_console"
	if err := f.HandleEvent(cloud); err != nil {
		t.Fatal(err)
	}
	if f.authFlowTracker.Contains(cloud.SourceIP) {
		t.Error("remote console session counted as an application login")
	}
	app := core.NewSecurityEvent("fixture", "login_success", core.SeverityInfo, "ordinary application sign-in")
	app.SourceIP = cloud.SourceIP
	if err := f.HandleEvent(app); err != nil {
		t.Fatal(err)
	}
	if !f.authFlowTracker.Contains(app.SourceIP) {
		t.Error("ordinary application login was not recorded")
	}
}
