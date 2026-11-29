package customercontract

import (
	"encoding/json"
	"reflect"
	"regexp"
	"unicode/utf8"
)

var staffSubject = regexp.MustCompile(`^[A-Za-z0-9_-]{1,200}$`)

// StaffAccountUnlockInput is the body of PUT /internal/v1/orgs/:id/staff-account-unlocks/:commandId.
// The tenant and command id come from the path; Helivanta IAM decides authority (helivanta#855).
type StaffAccountUnlockInput struct {
	ActorSubject         string `json:"actorSubject" pattern:"^[A-Za-z0-9_-]{1,200}$" required:"true"`
	Subject              string `json:"subject" pattern:"^[A-Za-z0-9_-]{1,200}$" required:"true"`
	StaffID              string `json:"staffId" format:"uuid" required:"true"`
	ExpectedStaffVersion int64  `json:"expectedStaffVersion" required:"true" minValue:"1" maxValue:"9007199254740991"`
	Reason               string `json:"reason" required:"true" clean:"true" max:"500"`
}

func (in StaffAccountUnlockInput) Validate() error {
	if validateTaggedFields(in, "") != nil || !profileStringsValid(in) || in.ActorSubject == in.Subject {
		return ErrInvalid
	}
	return nil
}

func (StaffAccountUnlockInput) String() string   { return "[redacted staff account unlock intent]" }
func (StaffAccountUnlockInput) GoString() string { return "[redacted staff account unlock intent]" }

func (in *StaffAccountUnlockInput) UnmarshalJSON(raw []byte) error {
	type wire StaffAccountUnlockInput
	var value wire
	if !utf8.Valid(raw) || strictProjectionObject(raw, reflect.TypeFor[wire]()) != nil || json.Unmarshal(raw, &value) != nil || StaffAccountUnlockInput(value).Validate() != nil {
		return ErrInvalid
	}
	*in = StaffAccountUnlockInput(value)
	return nil
}

// StaffAccountUnlockReceipt: completed (was locked, unlocked, readback active),
// not_locked (no native write), rejected (refused, final) or unavailable
// (retry the same command id; a native unlock may have been sent).
type StaffAccountUnlockReceipt struct {
	CommandID string `json:"commandId" format:"uuid" required:"true" pattern:"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"`
	Result    string `json:"result" required:"true" enum:"completed,not_locked,rejected,unavailable"`
}

func (in StaffAccountUnlockReceipt) Validate() error {
	if validateTaggedFields(in, "") != nil {
		return ErrInvalid
	}
	switch in.Result {
	case "completed", "not_locked", "rejected", "unavailable":
		return nil
	default:
		return ErrInvalid
	}
}

func (in *StaffAccountUnlockReceipt) UnmarshalJSON(raw []byte) error {
	type wire StaffAccountUnlockReceipt
	var out wire
	if !utf8.Valid(raw) || strictProjectionObject(raw, reflect.TypeFor[wire]()) != nil || json.Unmarshal(raw, &out) != nil || StaffAccountUnlockReceipt(out).Validate() != nil {
		return ErrInvalid
	}
	*in = StaffAccountUnlockReceipt(out)
	return nil
}

// StaffAccountLockState answers GET /v1/orgs/:id/staff-accounts/:subject/lock-state:
// whether the native account is USER_STATE_LOCKED now (helivanta#855).
type StaffAccountLockState struct {
	Subject string `json:"subject" pattern:"^[A-Za-z0-9_-]{1,200}$" required:"true"`
	Locked  bool   `json:"locked" required:"true"`
}

// Validate skips the tagged-field zero check: locked=false is a valid answer.
func (in StaffAccountLockState) Validate() error {
	if !staffSubject.MatchString(in.Subject) {
		return ErrInvalid
	}
	return nil
}

func (in *StaffAccountLockState) UnmarshalJSON(raw []byte) error {
	type wire StaffAccountLockState
	var out wire
	if !utf8.Valid(raw) || strictProjectionObject(raw, reflect.TypeFor[wire]()) != nil || json.Unmarshal(raw, &out) != nil || StaffAccountLockState(out).Validate() != nil {
		return ErrInvalid
	}
	*in = StaffAccountLockState(out)
	return nil
}
