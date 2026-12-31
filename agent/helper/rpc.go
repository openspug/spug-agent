// Package helper implements the fixed local protocol between the unprivileged
// agent and the network-restricted Linux service.
package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/openspug/spug-agent/agent/discovery"
	c "github.com/openspug/spug-agent/internal/protocol"
)

const DefaultSocket = "/run/spug-agent/helper.sock"

type Params struct {
	Domain                string    `json:"domain,omitempty"`
	BindingID             uuid.UUID `json:"binding_id,omitempty"`
	SiteID                uuid.UUID `json:"site_id,omitempty"`
	LocalVhostID          string    `json:"local_vhost_id,omitempty"`
	ConfigDigest          string    `json:"config_digest,omitempty"`
	RecoveryMode          string    `json:"recovery_mode,omitempty"`
	TargetType            string    `json:"target_type,omitempty"`
	SnapshotID            string    `json:"snapshot_id,omitempty"`
	InstanceID            string    `json:"instance_id,omitempty"`
	Hook                  string    `json:"hook,omitempty"`
	AuthorizationRevision int64     `json:"authorization_revision,omitempty"`
	Repair                bool      `json:"repair,omitempty"`
	Reload                bool      `json:"reload,omitempty"`
	ProbeOnly             bool      `json:"probe_only,omitempty"`
}

type ProbeError = discovery.ProbeError

// Only public inventory and validation evidence may cross the socket. Never
// serialize internal discovery objects, file contents or command output.
type Result struct {
	Report              c.DiscoveryV2Request  `json:"report,omitzero"`
	Inactive            []string              `json:"inactive,omitempty"`
	Ready               []string              `json:"ready,omitempty"`
	ProbeErrors         map[string]ProbeError `json:"probe_errors,omitempty"`
	Status              string                `json:"status,omitempty"`
	ConfigDigest        string                `json:"config_digest,omitempty"`
	RecoveryMode        string                `json:"recovery_mode,omitempty"`
	SnapshotID          string                `json:"snapshot_id,omitempty"`
	BaselineFingerprint string                `json:"baseline_fingerprint,omitempty"`
	BaselineSerial      string                `json:"baseline_serial,omitempty"`
	Fingerprint         string                `json:"fingerprint,omitempty"`
	Serial              string                `json:"serial,omitempty"`
	Matched             bool                  `json:"matched"`
	Expired             bool                  `json:"expired"`
	ErrorFile           string                `json:"error_file,omitempty"`
	ErrorLine           int                   `json:"error_line,omitempty"`
}

type request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  Params `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    Result `json:"data,omitzero"`
}

type response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      int64     `json:"id"`
	Result  *Result   `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

const maxReply = 16 << 20

func Call(ctx context.Context, socket, method string, params Params) (Result, error) {
	if socket == "" {
		socket = DefaultSocket
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := json.NewEncoder(conn).Encode(request{"2.0", 1, method, params}); err != nil {
		return Result{}, err
	}
	var resp response
	d := json.NewDecoder(io.LimitReader(conn, maxReply))
	d.DisallowUnknownFields()
	if d.Decode(&resp) != nil || resp.JSONRPC != "2.0" || resp.ID != 1 || (resp.Error == nil) == (resp.Result == nil) {
		return Result{}, errors.New("INVALID_HELPER_RESPONSE")
	}
	if resp.Error != nil {
		return resp.Error.Data, errors.New(resp.Error.Message)
	}
	return *resp.Result, nil
}

func (s *service) handle(conn net.Conn, uid int) {
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(5*time.Second)) != nil || !allowedPeer(uid, s.uid) {
		return
	}
	// One newline-delimited JSON request per connection. Bound the frame
	// before decoding so even an unterminated JSON string is size-limited.
	line, err := bufio.NewReaderSize(conn, 8192).ReadSlice('\n')
	var req request
	resp := response{JSONRPC: "2.0"}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || req.JSONRPC != "2.0" {
		resp.Error = &rpcError{Code: -32600, Message: "INVALID_REQUEST"}
	} else {
		resp.ID = req.ID
		out, err := s.dispatch(req.Method, req.Params)
		if err != nil {
			var code failure
			if !errors.As(err, &code) {
				code = "HELPER_FAILED"
			}
			resp.Error = &rpcError{Code: -32000, Message: string(code), Data: out}
			if code == "UNKNOWN_METHOD" {
				resp.Error.Code = -32601
			}
		} else {
			resp.Result = &out
		}
	}
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) >= maxReply {
		raw, _ = json.Marshal(response{JSONRPC: "2.0", ID: resp.ID, Error: &rpcError{Code: -32000, Message: "RESPONSE_TOO_LARGE"}})
	}
	if conn.SetWriteDeadline(time.Now().Add(5*time.Second)) == nil {
		conn.Write(append(raw, '\n'))
	}
}

func allowedPeer(uid, agentUID int) bool {
	return uid == 0 || uid > 0 && uid == agentUID
}

func listen(socket string, uid, gid int) (*net.UnixListener, error) {
	if fds := os.Getenv("LISTEN_FDS"); fds != "" && fds != "0" {
		if fds != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
			return nil, errors.New("invalid socket activation")
		}
		f := os.NewFile(3, "helper.socket")
		defer f.Close()
		l, err := net.FileListener(f)
		if err != nil {
			return nil, err
		}
		ul, ok := l.(*net.UnixListener)
		if !ok || ul.Addr().String() != socket {
			l.Close()
			return nil, errors.New("unexpected listener")
		}
		return ul, nil
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || !AdminPath(filepath.Dir(socket)) {
		return nil, errors.New("unsafe socket path")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if os.Chmod(socket, 0600) != nil || os.Chown(socket, uid, gid) != nil {
		l.Close()
		return nil, errors.New("cannot protect socket")
	}
	return l, nil
}

func Serve(socket string) error {
	if os.Geteuid() != 0 {
		return errors.New("helper requires root")
	}
	u, err := user.Lookup("spug-agent")
	if err != nil {
		return err
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	if uid <= 0 || gid <= 0 || e1 != nil || e2 != nil {
		return errors.New("invalid service account")
	}
	s := service{root: "/", uid: uid, gid: gid, run: run, signalMaster: signalNginxMaster}
	if _, err := s.config(); err != nil {
		return err
	}
	l, err := listen(socket, uid, gid)
	if err != nil {
		return err
	}
	defer l.Close()
	// Serialize scans and edits, including across different bindings sharing
	// one vhost file. Reload also takes a cross-process instance lock.
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		s.handle(conn, peerUID(conn))
	}
}
