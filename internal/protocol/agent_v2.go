package protocol

import (
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	diagnosticFile   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
	diagnosticTarget = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)
)

// ValidDiagnosticLocation limits public probe details to a basename, line and host.
func ValidDiagnosticLocation(file string, line int, target string) bool {
	return line >= 0 && line <= 100000000 && (line == 0 || file != "") &&
		(file == "" || diagnosticFile.MatchString(file) && !strings.Contains(file, "..")) &&
		(target == "" || diagnosticTarget.MatchString(target) && !strings.Contains(target, ".."))
}

// CapabilityDetail distinguishes absence of a feature from a missing local prerequisite.
type CapabilityDetail struct {
	Supported         bool   `json:"supported"`
	Detected          bool   `json:"detected,omitempty"`
	Configured        bool   `json:"configured,omitempty"`
	Ready             bool   `json:"ready"`
	ConfigTestReady   bool   `json:"config_test_ready,omitempty"`
	ReloadReady       bool   `json:"reload_ready,omitempty"`
	AutoTakeoverReady bool   `json:"auto_takeover_ready,omitempty"`
	Reason            string `json:"reason,omitempty"`
	ErrorFile         string `json:"error_file,omitempty"`
	ErrorLine         int    `json:"error_line,omitempty"`
	ErrorTarget       string `json:"error_target,omitempty"`
}

type DriftReport struct {
	BindingID             uuid.UUID `json:"binding_id"`
	AuthorizationRevision int64     `json:"authorization_revision"`
	Status                string    `json:"status"`
}

type HeartbeatV2Request struct {
	HeartbeatRequest
	AgentMode          string                      `json:"agent_mode"`
	CapabilitiesDetail map[string]CapabilityDetail `json:"capabilities_detail,omitempty"`
	DriftReports       []DriftReport               `json:"drift_reports,omitempty"`
}

type HeartbeatV2Response struct {
	HeartbeatResponse
	DiscoverEnabled bool `json:"discover_enabled"`
	RescanRequested bool `json:"rescan_requested"`
}

type DiscoveryDiagnostic struct {
	Code        string `json:"code"`
	Count       int    `json:"count"`
	ErrorFile   string `json:"error_file,omitempty"`
	ErrorLine   int    `json:"error_line,omitempty"`
	ErrorTarget string `json:"error_target,omitempty"`
}

type DiscoveredService struct {
	InstanceID   string `json:"instance_id"`
	Type         string `json:"type"`
	InstallKind  string `json:"install_kind,omitempty"`
	ConfigDigest string `json:"config_digest,omitempty"`
}

type DiscoveredCertificate struct {
	Fingerprint string     `json:"fingerprint"`
	Serial      string     `json:"serial,omitempty"`
	Issuer      string     `json:"issuer,omitempty"`
	SANs        []string   `json:"sans,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	SourceKind  string     `json:"source_kind,omitempty"`
}

type DiscoveredSiteV2 struct {
	DiscoveredSite
	InstanceID        string `json:"instance_id,omitempty"`
	Listeners         []int  `json:"listeners,omitempty"`
	TLSMode           string `json:"tls_mode,omitempty"`
	CertificateStatus string `json:"certificate_status,omitempty"`
	HTTP01State       string `json:"http01_state,omitempty"`
}

type DiscoveryV2Request struct {
	ScanID       string                  `json:"scan_id"`
	BatchID      string                  `json:"batch_id,omitempty"`
	Status       string                  `json:"status"`
	SkippedCount int                     `json:"skipped_count"`
	Services     []DiscoveredService     `json:"services"`
	Sites        []DiscoveredSiteV2      `json:"sites"`
	Certificates []DiscoveredCertificate `json:"certificates"`
	Diagnostics  []DiscoveryDiagnostic   `json:"diagnostics"`
	StartedAt    *time.Time              `json:"started_at,omitempty"`
	FinishedAt   *time.Time              `json:"finished_at,omitempty"`
}

// AgentTaskV2 only identifies an approved local target. The agent resolves its own paths.
type AgentTaskV2 struct {
	TaskID                uuid.UUID        `json:"task_id"`
	Type                  string           `json:"type"`
	SiteID                uuid.UUID        `json:"site_id"`
	BindingID             uuid.UUID        `json:"binding_id"`
	LocalVhostID          string           `json:"local_vhost_id,omitempty"`
	AuthorizationRevision int64            `json:"authorization_revision"`
	LeaseID               uuid.UUID        `json:"lease_id"`
	ExpiresAt             time.Time        `json:"expires_at"`
	ConfigDigest          string           `json:"config_digest,omitempty"`
	OperationID           *uuid.UUID       `json:"operation_id,omitempty"`
	OrderID               *uuid.UUID       `json:"order_id,omitempty"`
	Domain                string           `json:"domain,omitempty"`
	SANs                  []string         `json:"sans,omitempty"`
	KeyAlgorithm          string           `json:"key_algorithm,omitempty"`
	TargetType            string           `json:"target_type,omitempty"`
	VerifyServerName      string           `json:"verify_server_name,omitempty"`
	VerifyPort            int              `json:"verify_port,omitempty"`
	VerifyTopology        string           `json:"verify_topology,omitempty"`
	RecoveryMode          string           `json:"recovery_mode,omitempty"`
	DCVPlan               string           `json:"dcv_plan,omitempty"`
	Token                 string           `json:"token,omitempty"`
	KeyAuthorization      string           `json:"key_authorization,omitempty"`
	CertificateID         *uuid.UUID       `json:"certificate_id,omitempty"`
	Deployment            *DeploymentLease `json:"deployment,omitempty"`
}

type PollV2Response struct {
	Tasks []AgentTaskV2 `json:"tasks"`
}

type LeaseVerifyV2Request struct {
	TaskID                uuid.UUID `json:"task_id"`
	Type                  string    `json:"type"`
	BindingID             uuid.UUID `json:"binding_id"`
	AuthorizationRevision int64     `json:"authorization_revision"`
	LeaseID               uuid.UUID `json:"lease_id"`
}

type ReceiptV2Request struct {
	Type                  string          `json:"type"`
	BindingID             uuid.UUID       `json:"binding_id"`
	AuthorizationRevision int64           `json:"authorization_revision"`
	LeaseID               uuid.UUID       `json:"lease_id"`
	Status                string          `json:"status"`
	ErrorCode             string          `json:"error_code,omitempty"`
	SnapshotID            string          `json:"snapshot_id,omitempty"`
	ConfigDigest          string          `json:"config_digest,omitempty"`
	BaselineFingerprint   string          `json:"baseline_fingerprint,omitempty"`
	BaselineSerial        string          `json:"baseline_serial,omitempty"`
	Deployment            *ReceiptRequest `json:"deployment,omitempty"`
}

type AgentCSRV2Request struct {
	OperationID           *uuid.UUID `json:"operation_id,omitempty"`
	OrderID               *uuid.UUID `json:"order_id,omitempty"`
	BindingID             uuid.UUID  `json:"binding_id"`
	AuthorizationRevision int64      `json:"authorization_revision"`
	LeaseID               uuid.UUID  `json:"lease_id"`
	CSRPEM                string     `json:"csr_pem"`
	PublicKeySHA256       string     `json:"public_key_sha256"`
}
