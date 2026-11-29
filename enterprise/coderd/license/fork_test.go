package license_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/coder/coder/v2/coderd/database"
	"github.com/coder/coder/v2/codersdk"
	"github.com/coder/coder/v2/enterprise/coderd/license"
	"github.com/coder/coder/v2/testutil"
)

// TestForkLicenseEntitlements verifies that the built-in license this fork
// installs grants every Premium and AI Premium feature without any
// deployment configuration.
func TestForkLicenseEntitlements(t *testing.T) {
	t.Parallel()

	forkLicense, err := license.ForkLicense()
	require.NoError(t, err)

	entitlements, err := license.LicensesEntitlements(
		context.Background(),
		time.Now(),
		[]database.License{forkLicense},
		map[codersdk.FeatureName]bool{},
		license.ForkLicenseKeys(),
		license.FeatureArguments{
			Logger:              testutil.Logger(t),
			ActiveUserCount:     1,
			ReplicaCount:        1,
			ExternalAuthCount:   1,
			ManagedAgentCountFn: func(context.Context, time.Time, time.Time) (int64, error) { return 0, nil },
			AgentRuntimeMsFn:    func(context.Context, time.Time, time.Time) (int64, error) { return 0, nil },
		},
	)
	require.NoError(t, err)
	require.Empty(t, entitlements.Errors)
	require.Empty(t, entitlements.Warnings)
	require.True(t, entitlements.HasLicense)
	require.False(t, entitlements.Trial)
	require.False(t, entitlements.RequireTelemetry)

	for _, featureName := range codersdk.FeatureNames {
		feature, ok := entitlements.Features[featureName]
		require.True(t, ok, "feature %q missing from entitlements", featureName)
		require.Equal(t, codersdk.EntitlementEntitled, feature.Entitlement, "feature %q is not entitled", featureName)
	}

	// Features that only require a license are enabled without deployment
	// configuration.
	for _, featureName := range codersdk.FeatureNames {
		if featureName.AlwaysEnable() {
			require.True(t, entitlements.Features[featureName].Enabled, "feature %q is not enabled", featureName)
		}
	}

	// The AI Gateway is entitled but stays disabled until it is configured.
	require.Equal(t, codersdk.EntitlementEntitled, entitlements.Features[codersdk.FeatureAIBridge].Entitlement)

	// Every limit is high enough that it never binds.
	userLimit := entitlements.Features[codersdk.FeatureUserLimit]
	require.True(t, userLimit.Enabled)
	require.NotNil(t, userLimit.Limit)
	require.EqualValues(t, 1000000, *userLimit.Limit)

	aiGovernanceLimit := entitlements.Features[codersdk.FeatureAIGovernanceUserLimit]
	require.True(t, aiGovernanceLimit.Enabled)
	require.NotNil(t, aiGovernanceLimit.Limit)
	require.EqualValues(t, 1000000, *aiGovernanceLimit.Limit)

	managedAgentLimit := entitlements.Features[codersdk.FeatureManagedAgentLimit]
	require.True(t, managedAgentLimit.Enabled)
	require.NotNil(t, managedAgentLimit.Limit)
	require.EqualValues(t, 1000000, *managedAgentLimit.Limit)

	// An unlimited runtime-hour allocation removes the concurrent-agent
	// cap (the Community and Premium limit of five active agents).
	agentRuntimeHours := entitlements.Features[codersdk.FeatureAgentRuntimeHours]
	require.True(t, agentRuntimeHours.Enabled)
	require.Nil(t, agentRuntimeHours.Limit)
	require.Nil(t, agentRuntimeHours.HardLimit)
}
