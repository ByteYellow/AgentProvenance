package handoff

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"fmt"

	"github.com/byteyellow/agentprovenance/internal/attest"
	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/provenance"
	"github.com/byteyellow/agentprovenance/internal/store"
)

const (
	ProviderPredicate    = "https://agentprovenance.dev/ProviderRequestStatus/v1"
	providerEvidenceType = "execution_provider_statement"
)

// ProviderStatus is a terminal status assertion about one admitted request.
// It has no field for an OS event, output body or executable.
type ProviderStatus struct {
	Identity   ExecutionIdentity `json:"identity"`
	ReceiverID string            `json:"receiver_id"`
	Status     string            `json:"status"`
}

type ProviderReport struct {
	Status       string        `json:"status"`
	StatementRef string        `json:"statement_ref"`
	Attribution  c.Attribution `json:"attribution"`
}

type providerEvidence struct {
	Envelope     []byte `json:"envelope"`
	Verifier     string `json:"verifier"`
	AdmissionRef string `json:"admission_ref"`
}

func (p providerEvidence) verify(a SourceAdmission, ref string) (ProviderStatus, error) {
	var claim ProviderStatus
	pub, err := hex.DecodeString(p.Verifier)
	if err != nil || len(pub) != ed25519.PublicKeySize || attest.DigestSHA256(pub) != a.TargetKeySHA256 || p.AdmissionRef != ref {
		return claim, fmt.Errorf("%w: provider admission or key mismatch", ErrForbidden)
	}
	sub, err := verifyDelivery(p.Envelope, ed25519.PublicKey(pub), ProviderPredicate, &claim)
	if err != nil {
		return claim, err
	}
	if claim.Identity != a.Identity || claim.ReceiverID != a.ReceiverID || (claim.Status != "completed" && claim.Status != "failed") ||
		sub.Name != "provider-request/"+a.Identity.AttemptID || sub.Digest["sha256"] != a.Identity.RequestHash {
		return claim, fmt.Errorf("%w: provider statement outside admitted request", ErrConflict)
	}
	return claim, nil
}

// RecordProviderStatement consumes a DSSE envelope at the existing receiver.
// The verifier must match the separately recorded source admission, even on
// import/replay. There can be only one terminal statement for this admission.
func RecordProviderStatement(ctx context.Context, db *sql.DB, paths store.Paths, run, admissionRef string, pub ed25519.PublicKey, raw []byte) (*ProviderReport, error) {
	var result *ProviderReport
	err := store.WithWriteTx(ctx, db, func(tx *sql.Tx) error {
		a, err := readSourceAdmission(ctx, tx, run, admissionRef)
		if err != nil {
			return err
		}
		p := providerEvidence{raw, hex.EncodeToString(pub), admissionRef}
		if _, err := p.verify(a, admissionRef); err != nil {
			return err
		}
		obj, err := (provenance.ObjectStore{DB: db, Paths: paths, Tx: tx}).PutExternalObject(provenance.ExternalObjectInput{
			Type: providerEvidenceType, RunID: run, SourceID: admissionRef, Parents: []string{admissionRef},
			Payload: map[string]any{"admission_ref": admissionRef, "envelope": raw, "verifier": p.Verifier},
		})
		if err != nil {
			return err
		}
		result, err = readProviderReport(ctx, tx, a, admissionRef)
		if err == nil && (result == nil || result.StatementRef != obj.Hash) {
			return fmt.Errorf("%w: provider statement readback mismatch", ErrConflict)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func readProviderReport(ctx context.Context, tx *sql.Tx, a SourceAdmission, admissionRef string) (*ProviderReport, error) {
	var n int
	var ref string
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MIN(hash),'') FROM provenance_objects
		WHERE run_id=? AND object_type=? AND source_id=?`, a.Identity.Source.RunID, providerEvidenceType, admissionRef).Scan(&n, &ref); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	if n != 1 {
		return nil, fmt.Errorf("%w: competing terminal provider statements", ErrConflict)
	}
	var p providerEvidence
	if err := provenance.ReadObjectPayload(tx, a.Identity.Source.RunID, ref, &p); err != nil {
		return nil, err
	}
	claim, err := p.verify(a, admissionRef)
	if err != nil {
		return nil, err
	}
	h := c.Hop{From: "tool/" + a.Identity.Source.ToolCallID, To: "provider_request/" + a.Identity.AttemptID,
		Origin: c.Provider, Grade: c.Inferred, Verification: "checked", Rule: ProviderPredicate, Refs: []string{admissionRef, ref}}
	return &ProviderReport{claim.Status, ref, c.Compose(h)}, nil
}
