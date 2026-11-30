package tamga

import (
	"errors"
	"fmt"
)

// ErrActivationRollbackFailed is the contract's ACTIVATION_ROLLBACK_FAILED: the
// delete that undoes a rejected activation failed. Match it with errors.Is on
// the error ActivateMachine returned; it is in the chain of every
// *ActivationRejectedError whose RollbackErr is set.
var ErrActivationRollbackFailed = errors.New("tamga: ACTIVATION_ROLLBACK_FAILED: the rollback delete of the rejected machine failed")

// ActivationRejectedError is what ActivateMachine returns when the license is
// not unconditionally valid for the new machine: any verdict other than VALID
// (HEARTBEAT_NOT_STARTED excepted, which keeps the machine) — over-limit
// codes, SUSPENDED, EXPIRED, scope mismatches, and the client-side
// PRODUCT_SCOPE_MISMATCH / POLICY_SCOPE_MISMATCH. The machine ActivateMachine
// had just created is deleted before this is returned.
//
// If that rollback delete failed, RollbackErr says so (and the machine may
// still hold a seat); the error chain then carries both failures — it matches
// ErrActivationRollbackFailed, and errors.Is/As reach the delete's *APIError
// as well. An over-limit Code additionally matches ErrMachineOverLimit, as it
// always did.
type ActivationRejectedError struct {
	// RollbackErr is the failure of the cleanup delete, nil when it worked.
	RollbackErr error
	// Code is the verdict that rejected the activation.
	Code ValidationCode
	// Detail is the verdict's human-readable explanation.
	Detail string
}

func (e *ActivationRejectedError) Error() string {
	msg := fmt.Sprintf("tamga: machine activation rejected (code=%s): %s", e.Code, e.Detail)
	if isOverageCode(e.Code) {
		msg = fmt.Sprintf("%s (code=%s)", ErrMachineOverLimit, e.Code)
	}
	if e.RollbackErr != nil {
		msg += fmt.Sprintf("; additionally the rollback delete of the created machine failed: %v", e.RollbackErr)
	}
	return msg
}

// Unwrap exposes ErrMachineOverLimit for an over-limit verdict and the
// rollback failure, when there was one.
func (e *ActivationRejectedError) Unwrap() []error {
	var chain []error
	if isOverageCode(e.Code) {
		chain = append(chain, ErrMachineOverLimit)
	}
	if e.RollbackErr != nil {
		chain = append(chain, ErrActivationRollbackFailed, e.RollbackErr)
	}
	return chain
}

var _ interface{ Unwrap() []error } = (*ActivationRejectedError)(nil)
