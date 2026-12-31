package protocol

import (
	"time"

	"github.com/google/uuid"
)

// ActionResponse defines a generic status acknowledgment payload.
type ActionResponse struct {
	Status string `json:"status"`
}

// APIError defines the structured HTTP error envelope returned by the control plane.
type APIError struct {
	ErrorCode string         `json:"error_code"`
	Message   string         `json:"message"`
	Hint      string         `json:"hint"`
	Details   map[string]any `json:"details"`
	RequestID string         `json:"request_id"`
}

// AgentView defines the local agent status view emitted by CLI inspection commands.
type AgentView struct {
	ID                       uuid.UUID        `json:"id"`
	Name                     string           `json:"name"`
	Hostname                 string           `json:"hostname"`
	Region                   string           `json:"region"`
	AgentMode                string           `json:"agent_mode"`
	AgentVersion             string           `json:"agent_version"`
	OSArch                   string           `json:"os_arch"`
	Status                   string           `json:"status"`
	LastHeartbeatAt          time.Time        `json:"last_heartbeat_at"`
	Capabilities             []string         `json:"capabilities"`
	BindingCount             int              `json:"binding_count"`
	DiscoveredSites          []DiscoveredSite            `json:"discovered_sites"`
	DiscoverUnmanagedEnabled bool                        `json:"discover_unmanaged_enabled"`
	EnrollmentSessionID      *uuid.UUID                  `json:"enrollment_session_id,omitempty"`
	CapabilitiesDetail       map[string]CapabilityDetail `json:"capabilities_detail,omitempty"`
	LastDiscoveryStatus      string                      `json:"last_discovery_status,omitempty"`
	LastDiscoverySkipped     int                         `json:"last_discovery_skipped"`
	LastDiscoveryDiagnostics []DiscoveryDiagnostic       `json:"last_discovery_diagnostics,omitempty"`
}

// DiscoveredSite defines one read-only discovered TLS site metadata entry.
type DiscoveredSite struct {
	Domain         string     `json:"domain"`
	TargetType     string     `json:"target_type"`
	Conflict       *string    `json:"conflict,omitempty"`
	NotAfter       *time.Time `json:"not_after"`
	LocalVhostID   string     `json:"local_vhost_id,omitempty"`
	Domains        []string   `json:"domains,omitempty"`
	ConfigDigest   string     `json:"config_digest,omitempty"`
	RecoveryMode   string     `json:"recovery_mode,omitempty"`
	PanelType      string     `json:"panel_type,omitempty"`
	ReloadStrategy string     `json:"reload_strategy,omitempty"`
	HTTP01Eligible *bool      `json:"http01_eligible,omitempty"`
}

// EnrollRequest defines the V1 agent enrollment request payload.
type EnrollRequest struct {
	Token            string   `json:"token"`
	Name             string   `json:"name"`
	Hostname         string   `json:"hostname"`
	OSArch           string   `json:"os_arch"`
	AgentVersion     string   `json:"agent_version"`
	Ed25519PublicKey []byte   `json:"ed25519_public_key"`
	Capabilities     []string `json:"capabilities"`
	AgentMode        string   `json:"agent_mode,omitempty"`
}

// EnrollResponse defines the V1 agent enrollment response payload.
type EnrollResponse struct {
	AgentID   uuid.UUID `json:"agent_id"`
	AgentMode string    `json:"agent_mode"`
}

// HeartbeatRequest defines the V1 agent heartbeat request payload.
type HeartbeatRequest struct {
	AgentVersion string   `json:"agent_version"`
	Capabilities []string `json:"capabilities"`
}

// HeartbeatResponse defines the V1 agent heartbeat response payload.
type HeartbeatResponse struct {
	DesiredStateVersion int64  `json:"desired_state_version"`
	AgentMode           string `json:"agent_mode"`
}

// DiscoveryRequest defines the V1 read-only discovery report payload.
type DiscoveryRequest struct {
	Sites []DiscoveredSite `json:"sites"`
}

// PollRequest defines the V1 long-poll request payload.
type PollRequest struct {
	WaitSeconds *int `json:"wait_seconds,omitempty"`
}

// PollResponse defines the V1 long-poll response payload.
type PollResponse struct {
	Lease    *DeploymentLease `json:"lease"`
	CSRTasks []AgentCSRTask   `json:"csr_tasks,omitempty"`
}

// AgentCSRTask identifies the binding that must generate its private key locally.
type AgentCSRTask struct {
	OrderID      uuid.UUID `json:"order_id"`
	SiteID       uuid.UUID `json:"site_id"`
	BindingID    uuid.UUID `json:"binding_id"`
	Domain       string    `json:"domain"`
	SANs         []string  `json:"sans"`
	KeyAlgorithm string    `json:"key_algorithm"`
}

// AgentCSRRequest submits only the public CSR and public key digest.
type AgentCSRRequest struct {
	OrderID         uuid.UUID `json:"order_id"`
	BindingID       uuid.UUID `json:"binding_id"`
	CSRPEM          string    `json:"csr_pem"`
	PublicKeySHA256 string    `json:"public_key_sha256"`
}

// AgentBundleResponse contains only public certificate material (never private keys).
type AgentBundleResponse struct {
	CertificateID     uuid.UUID `json:"certificate_id"`
	SerialNumber      string    `json:"serial_number"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	CertPEM           string    `json:"cert_pem"`
	ChainPEM          string    `json:"chain_pem"`
}

// LeaseVerifyRequest rechecks the exact deployment attempt before execution.
type LeaseVerifyRequest struct {
	RunID                 uuid.UUID `json:"run_id"`
	LeaseID               uuid.UUID `json:"lease_id"`
	AttemptNo             int       `json:"attempt_no"`
	AuthorizationRevision int64     `json:"authorization_revision"`
	DeploymentGeneration  int64     `json:"deployment_generation"`
}

// LeaseVerifyResponse reports the control-plane authorization decision.
type LeaseVerifyResponse struct {
	Authorized bool   `json:"authorized"`
	Reason     string `json:"reason"`
}

// DeploymentLease defines the V1 deployment lease payload.
type DeploymentLease struct {
	RunID                 uuid.UUID `json:"run_id"`
	DeploymentJobID       uuid.UUID `json:"deployment_job_id"`
	BindingID             uuid.UUID `json:"binding_id"`
	AttemptNo             int       `json:"attempt_no"`
	LeaseID               uuid.UUID `json:"lease_id"`
	LeaseExpiresAt        time.Time `json:"lease_expires_at"`
	AuthorizationRevision int64     `json:"authorization_revision"`
	DeploymentGeneration  int64     `json:"deployment_generation"`
	TargetSerial          string    `json:"target_serial"`
	TargetFingerprint     string    `json:"target_fingerprint"`
}

// ReceiptRequest defines the V1 deployment and 3-state rollback evidence receipt payload.
type ReceiptRequest struct {
	RunID                    uuid.UUID `json:"run_id"`
	LeaseID                  uuid.UUID `json:"lease_id"`
	AttemptNo                int       `json:"attempt_no"`
	DeploymentGeneration     int64     `json:"deployment_generation"`
	AuthorizationRevision    int64     `json:"authorization_revision"`
	Status                   string    `json:"status"`
	FailedStage              *string   `json:"failed_stage"`
	SymlinkRestored          *bool     `json:"symlink_restored"`
	ReloadRestored           *bool     `json:"reload_restored"`
	LocalRollbackHandshakeOK *bool     `json:"local_rollback_handshake_ok"`
	ExternalVerifyStatus     string    `json:"external_verify_status"`
	CommitStatus             string    `json:"commit_status"`
	ServedSerialAfter        *string   `json:"served_serial_after"`
	ErrorCode                *string   `json:"error_code,omitempty"`
	ConfigFileBasename       *string   `json:"config_file_basename,omitempty"`
	ErrorLineNumber          *int      `json:"error_line_number,omitempty"`
	ServedFingerprintAfter   *string   `json:"served_fingerprint_after,omitempty"`
}
